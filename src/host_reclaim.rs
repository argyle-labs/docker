use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    BuildCache, ContainerSummary, ContainerSummaryStateEnum, HostConfig, ImageSummary,
    LocalNodeState, Network, SystemDataUsageResponse, Volume,
};
use bollard::query_parameters::{
    DataUsageOptionsBuilder, InspectContainerOptions, ListContainersOptionsBuilder,
    ListNetworksOptions, PruneBuildOptionsBuilder, RemoveContainerOptionsBuilder,
    RemoveImageOptionsBuilder, RemoveVolumeOptionsBuilder,
};
use plugin_toolkit::anyhow::{Result, anyhow};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::host_reclaim::{
    BuildCachePruneRequest, BuildCachePruneResult, EngineUsage, HostFilesystem, HostInventory,
    HostReclaimProvider, HostUsage, OwnerKind, ReclaimResource, RemovalResult, RemoveOutcome,
    RemoveRequest, ResourceKind, ResourceRef, ResourceState,
};

use crate::image_ref::ImageRef;
use crate::labels::{ANONYMOUS_VOLUME_LABEL, COMPOSE_PROJECT_LABEL, COMPOSE_VOLUME_LABEL};

const PROVIDER: &str = "docker";
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
const PRUNE_BUILD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MIN_CACHE_CAP_API: (u32, u32) = (1, 48);
const BUILTIN_NETWORKS: [&str; 3] = ["bridge", "host", "none"];
const UNTAGGED: &str = "<none>:<none>";
const BUILDER_PREFIX: &str = "buildx_buildkit_";
const BUILDKIT_STATE_DIR: &str = "/var/lib/buildkit";
const BUILDCTL_MB: u64 = 1_000_000;

#[derive(Default)]
pub struct DockerReclaim {
    client: Option<Docker>,
}

impl DockerReclaim {
    #[must_use]
    pub fn with_client(client: Docker) -> Self {
        Self {
            client: Some(client),
        }
    }

    fn docker(&self) -> Result<Docker> {
        match &self.client {
            Some(c) => Ok(c.clone()),
            None => crate::registration::adapter()
                .engine()
                .map(|(client, _)| client)
                .map_err(|e| anyhow!("docker engine: {e}")),
        }
    }
}

async fn call<T>(
    what: &str,
    fut: impl Future<Output = std::result::Result<T, bollard::errors::Error>>,
) -> Result<T> {
    plugin_toolkit::time::timeout(CALL_TIMEOUT, fut)
        .await
        .ok_or_else(|| anyhow!("{what}: timed out"))?
        .map_err(|e| anyhow!("{what}: {e}"))
}

fn epoch(date: Option<&str>) -> Option<i64> {
    plugin_toolkit::time::Timestamp::parse_rfc3339(date?)
        .ok()
        .map(|t| t.unix_seconds())
        .filter(|&t| t > 0)
}

fn bytes(n: i64) -> Option<u64> {
    u64::try_from(n).ok()
}

fn items<T: plugin_toolkit::serde::de::DeserializeOwned>(
    raw: Option<Vec<plugin_toolkit::serde_json::Value>>,
    what: &str,
) -> Result<Vec<T>> {
    raw.unwrap_or_default()
        .into_iter()
        .map(|v| {
            plugin_toolkit::serde_json::from_value(v)
                .map_err(|e| anyhow!("a {what} record could not be read: {e}"))
        })
        .collect()
}

fn dependencies(host: Option<&HostConfig>) -> Vec<String> {
    let Some(host) = host else {
        return Vec::new();
    };
    host.network_mode
        .as_deref()
        .and_then(|m| m.strip_prefix("container:"))
        .into_iter()
        .chain(
            host.volumes_from
                .iter()
                .flatten()
                .filter_map(|v| v.split(':').next()),
        )
        .map(str::to_owned)
        .collect()
}

#[derive(Debug, Default)]
pub struct Engine {
    pub containers: Vec<ContainerSummary>,
    pub images: Vec<ImageSummary>,
    pub volumes: Vec<Volume>,
    pub networks: Vec<Network>,
    pub build_cache: Vec<BuildCache>,
    pub finished_at: HashMap<String, i64>,
    pub tagged_at: HashMap<String, i64>,
    pub links: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

impl Engine {
    fn from_df(df: SystemDataUsageResponse) -> Result<Self> {
        Ok(Self {
            containers: items(df.container_usage.and_then(|u| u.items), "container")?,
            images: items(df.image_usage.and_then(|u| u.items), "image")?,
            volumes: items(df.volume_usage.and_then(|u| u.items), "volume")?,
            build_cache: items(df.build_cache_usage.and_then(|u| u.items), "build cache")?,
            ..Self::default()
        })
    }

    async fn df(docker: &Docker) -> Result<Self> {
        Self::from_df(
            call(
                "engine disk usage",
                docker.df(Some(DataUsageOptionsBuilder::new().verbose(true).build())),
            )
            .await?,
        )
    }

    async fn read(docker: &Docker) -> Result<Self> {
        let mut engine = Self::df(docker).await?;
        engine.networks = call(
            "list networks",
            docker.list_networks(None::<ListNetworksOptions>),
        )
        .await?;
        for c in &engine.containers {
            let Some(id) = c.id.as_deref() else {
                continue;
            };
            let inspected = plugin_toolkit::time::timeout(
                CALL_TIMEOUT,
                docker.inspect_container(id, None::<InspectContainerOptions>),
            )
            .await
            .unwrap_or(Err(bollard::errors::Error::RequestTimeoutError));
            let i = match inspected {
                Ok(i) => i,
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => continue,
                Err(e) => return Err(anyhow!("inspect container {id}: {e}")),
            };
            let name = container_name(c);
            engine.links.extend(
                dependencies(i.host_config.as_ref())
                    .into_iter()
                    .map(|target| (name.clone(), target)),
            );
            if container_state(c) != ResourceState::Stopped {
                continue;
            }
            if let Some(t) = epoch(i.state.and_then(|s| s.finished_at).as_deref()) {
                engine.finished_at.insert(id.to_owned(), t);
            }
        }
        for i in engine.images.iter().filter(|i| !tags(i).is_empty()) {
            match call("inspect image", docker.inspect_image(&i.id)).await {
                Ok(inspect) => {
                    if let Some(t) =
                        epoch(inspect.metadata.and_then(|m| m.last_tag_time).as_deref())
                    {
                        engine.tagged_at.insert(i.id.clone(), t);
                    }
                }
                Err(e) => engine.warnings.push(e.to_string()),
            }
        }
        Ok(engine)
    }
}

#[derive(Debug, Default)]
pub struct Owners {
    pub managed: HashMap<String, String>,
    pub unreadable: HashMap<String, String>,
    pub images: Vec<(String, String)>,
    pub unknown_images: Vec<(String, String)>,
    pub volumes: HashMap<String, String>,
    pub networks: HashMap<String, String>,
    pub warnings: Vec<String>,
}

impl Owners {
    fn absorb(&mut self, raw: &str, who: &str) {
        for image in crate::compose::parse_stack_images(raw) {
            self.images.push((image, who.to_owned()));
        }
        for v in crate::compose::parse_stack_volumes(raw) {
            self.volumes.insert(v, who.to_owned());
        }
        for n in crate::compose::parse_external_networks(raw) {
            self.networks.insert(n, who.to_owned());
        }
    }

    fn unreadable(&mut self, project: &str, why: String) {
        self.warnings.push(format!("project {project}: {why}"));
        self.unreadable.insert(project.to_owned(), why);
    }

    fn unread(&mut self, project: &str, u: Unread) {
        for image in u
            .raw
            .as_deref()
            .map(crate::compose::parse_stack_images)
            .into_iter()
            .flatten()
        {
            self.unknown_images.push((image, project.to_owned()));
        }
        self.unreadable(project, u.why);
    }

    async fn read(
        &mut self,
        dir: &Path,
        compose: &crate::compose::Compose,
        project: &str,
        who: &str,
    ) {
        match config(dir, compose).await {
            Ok(raw) => self.absorb(&raw, who),
            Err(u) => self.unread(project, u),
        }
    }

    fn owner(
        &self,
        labels: &HashMap<String, String>,
    ) -> (OwnerKind, Option<String>, Option<String>) {
        if let Some(stack) = labels.get(crate::labels::STACK) {
            return (OwnerKind::Stack, Some(stack.clone()), None);
        }
        match labels.get(COMPOSE_PROJECT_LABEL) {
            Some(project) => self.project_owner(project),
            None => (OwnerKind::Unowned, None, None),
        }
    }

    fn project_owner(&self, project: &str) -> (OwnerKind, Option<String>, Option<String>) {
        if let Some(stack) = self.managed.get(project) {
            return (OwnerKind::Stack, Some(stack.clone()), None);
        }
        match self.unreadable.get(project) {
            Some(why) => (
                OwnerKind::Unknown,
                Some(project.to_owned()),
                Some(format!(
                    "compose project {project} could not be read: {why}"
                )),
            ),
            None => (OwnerKind::Project, Some(project.to_owned()), None),
        }
    }
}

struct Unread {
    why: String,
    raw: Option<String>,
}

impl Unread {
    fn because(e: impl std::fmt::Display) -> Self {
        Self {
            why: e.to_string(),
            raw: None,
        }
    }
}

async fn config(
    dir: &Path,
    compose: &crate::compose::Compose,
) -> std::result::Result<String, Unread> {
    let args = crate::stacks::config_args(dir, compose).map_err(Unread::because)?;
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (raw, stderr) = crate::run_with_stderr(&argv)
        .await
        .map_err(Unread::because)?;
    let unset = unset_variables(&stderr);
    if unset.is_empty() {
        Ok(raw)
    } else {
        Err(Unread {
            why: format!("unset variables {}", unset.join(", ")),
            raw: Some(raw),
        })
    }
}

fn unset_variables(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter(|l| l.contains("variable is not set"))
        .filter_map(|l| {
            let after = l.split("The ").nth(1)?;
            let name = after.split("variable is not set").next()?;
            Some(
                name.trim()
                    .trim_matches(|c| c == '"' || c == '\\')
                    .to_owned(),
            )
        })
        .filter(|n| !n.is_empty())
        .collect()
}

fn compose_dirs(roots: &[String], known: &[PathBuf]) -> Vec<PathBuf> {
    roots
        .iter()
        .filter_map(|root| std::fs::read_dir(root).ok())
        .flatten()
        .filter_map(|entry| entry.ok()?.path().canonicalize().ok())
        .filter(|dir| dir.is_dir() && !known.contains(dir))
        .filter(|dir| crate::compose::Compose::find(dir).is_some())
        .collect()
}

fn canonical(dir: &Path) -> PathBuf {
    dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())
}

async fn owners(docker: &Docker) -> Result<Owners> {
    let mut out = Owners::default();
    let roots = crate::stacks::allowed_roots().map_err(|e| anyhow!("stack roots: {e}"))?;
    let mut known = Vec::new();
    for row in crate::stacks::list().map_err(|e| anyhow!("managed stacks: {e}"))? {
        let project = row.project_name();
        out.managed.insert(project.clone(), row.name.clone());
        known.push(canonical(Path::new(&row.dir)));
        let who = format!("stack {}", row.name);
        match row.compose(&roots) {
            Ok(compose) => {
                out.read(Path::new(&row.dir), &compose, &project, &who)
                    .await
            }
            Err(e) => out.unreadable(&project, e.to_string()),
        }
    }
    match crate::stacks::discover(docker).await {
        Ok(found) => {
            for d in found {
                discovered(&mut out, &roots, &mut known, d).await;
            }
        }
        Err(e) => out
            .warnings
            .push(format!("compose projects could not be listed: {e}")),
    }
    for dir in compose_dirs(&roots, &known) {
        let Some(compose) = crate::compose::Compose::find(&dir) else {
            continue;
        };
        let fallback = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        match config(&dir, &compose).await {
            Ok(raw) => {
                let project = crate::compose::parse_project_name(&raw).unwrap_or(fallback);
                out.absorb(&raw, &format!("project {project}"));
            }
            Err(u) => out.unread(&fallback, u),
        }
    }
    swarm(docker, &mut out).await;
    Ok(out)
}

async fn discovered(
    out: &mut Owners,
    roots: &[String],
    known: &mut Vec<PathBuf>,
    d: crate::stacks::Discovery,
) {
    use crate::stacks::Discovery;
    match d {
        Discovery::Ok(p) if out.managed.contains_key(&p.name) => known.push(canonical(&p.dir)),
        Discovery::Ok(p) if !p.problems.is_empty() => {
            known.push(canonical(&p.dir));
            out.unreadable(&p.name, p.problems.join("; "));
        }
        Discovery::Ok(p) => {
            known.push(canonical(&p.dir));
            let (name, dir) = (p.name.clone(), p.dir.clone());
            let row: crate::stacks::StackRow = p.into();
            match row.compose(roots) {
                Ok(compose) => {
                    out.read(&dir, &compose, &name, &format!("project {name}"))
                        .await
                }
                Err(e) => out.unreadable(&name, e.to_string()),
            }
        }
        Discovery::Conflict { name, detail, dirs } => {
            known.extend(dirs.iter().map(|d| canonical(d)));
            out.unreadable(&name, detail);
        }
        Discovery::Unreadable {
            name, dir, cause, ..
        } => {
            known.push(canonical(&dir));
            out.unreadable(&name, cause);
        }
    }
}

async fn swarm(docker: &Docker, out: &mut Owners) {
    let Ok(info) = call("engine info", docker.info()).await else {
        return;
    };
    if info.swarm.and_then(|s| s.local_node_state) != Some(LocalNodeState::ACTIVE) {
        return;
    }
    match call("list swarm services", docker.list_services(None)).await {
        Ok(services) => out.images.extend(
            services
                .into_iter()
                .filter_map(|s| s.spec?.task_template?.container_spec?.image)
                .map(|image| (image, "swarm service".to_owned())),
        ),
        Err(e) => out.warnings.push(e.to_string()),
    }
}

fn tags(i: &ImageSummary) -> Vec<String> {
    i.repo_tags
        .iter()
        .filter(|t| t.as_str() != UNTAGGED)
        .cloned()
        .collect()
}

fn container_name(c: &ContainerSummary) -> String {
    c.names
        .as_ref()
        .and_then(|n| n.first())
        .map(|n| n.trim_start_matches('/').to_owned())
        .or_else(|| c.id.clone())
        .unwrap_or_default()
}

fn container_state(c: &ContainerSummary) -> ResourceState {
    match c.state {
        Some(ContainerSummaryStateEnum::CREATED) => ResourceState::NeverStarted,
        Some(ContainerSummaryStateEnum::EXITED | ContainerSummaryStateEnum::DEAD) => {
            ResourceState::Stopped
        }
        _ => ResourceState::Running,
    }
}

fn sorted(labels: HashMap<String, String>) -> BTreeMap<String, String> {
    labels.into_iter().collect()
}

#[derive(Default)]
struct Users {
    containers: HashMap<String, Vec<String>>,
    images: HashMap<String, Vec<String>>,
    volumes: HashMap<String, Vec<String>>,
    networks: HashMap<String, Vec<String>>,
}

fn referenced_by(c: &ContainerSummary, target: &str) -> bool {
    c.id.as_deref().is_some_and(|id| id.starts_with(target)) || container_name(c) == target
}

fn users(e: &Engine) -> Users {
    let mut u = Users::default();
    for (user, target) in &e.links {
        for id in e
            .containers
            .iter()
            .filter(|c| referenced_by(c, target))
            .filter_map(|c| c.id.clone())
        {
            u.containers.entry(id).or_default().push(user.clone());
        }
    }
    for c in &e.containers {
        let name = container_name(c);
        if let Some(image) = &c.image_id {
            u.images
                .entry(image.clone())
                .or_default()
                .push(name.clone());
        }
        for m in c.mounts.iter().flatten() {
            if let Some(v) = &m.name {
                u.volumes.entry(v.clone()).or_default().push(name.clone());
            }
        }
        let nets = c
            .network_settings
            .as_ref()
            .and_then(|n| n.networks.as_ref());
        for n in nets.into_iter().flat_map(HashMap::keys) {
            u.networks.entry(n.clone()).or_default().push(name.clone());
        }
    }
    u
}

fn resource(kind: ResourceKind, id: String, state: ResourceState) -> ReclaimResource {
    ReclaimResource {
        kind,
        id,
        name: None,
        tags: Vec::new(),
        state,
        created_at: None,
        last_used_at: None,
        unique_bytes: None,
        shared_bytes: None,
        owner: OwnerKind::Unowned,
        owner_name: None,
        in_use_by: Vec::new(),
        labels: BTreeMap::new(),
        protected_reason: None,
    }
}

fn owned(
    mut r: ReclaimResource,
    owners: &Owners,
    labels: HashMap<String, String>,
) -> ReclaimResource {
    let (owner, owner_name, unresolved) = owners.owner(&labels);
    r.protected_reason = unresolved.or_else(|| match (&owner, &owner_name) {
        (OwnerKind::Stack, Some(stack)) => Some(format!("managed stack {stack}")),
        _ => orca_label(&labels).map(|k| format!("orca label {k}")),
    });
    r.owner = owner;
    r.owner_name = owner_name;
    r.labels = sorted(labels);
    r
}

fn orca_label(labels: &HashMap<String, String>) -> Option<&str> {
    labels
        .keys()
        .map(String::as_str)
        .filter(|k| k.starts_with("orca."))
        .min()
}

fn running(mut r: ReclaimResource) -> ReclaimResource {
    if r.state == ResourceState::Running && r.protected_reason.is_none() {
        r.protected_reason = Some("running".to_owned());
    }
    r
}

fn containers(e: &Engine, owners: &Owners, users: &Users) -> Vec<ReclaimResource> {
    e.containers
        .iter()
        .filter_map(|c| {
            let id = c.id.clone()?;
            let mut r = resource(ResourceKind::Container, id.clone(), container_state(c));
            r.name = Some(container_name(c));
            r.created_at = c.created;
            r.last_used_at = e.finished_at.get(&id).copied();
            r.unique_bytes = c.size_rw.and_then(bytes);
            r.in_use_by = users.containers.get(&id).cloned().unwrap_or_default();
            Some(running(owned(
                r,
                owners,
                c.labels.clone().unwrap_or_default(),
            )))
        })
        .collect()
}

fn refers(image: &str, i: &ImageSummary) -> bool {
    image == i.id || ImageRef::parse(image).matches(&i.repo_tags, &i.repo_digests)
}

fn unknown_owner(
    e: &Engine,
    owners: &Owners,
    i: &ImageSummary,
) -> Option<(OwnerKind, Option<String>, Option<String>)> {
    let by_container = e
        .containers
        .iter()
        .filter(|c| {
            c.image_id.as_deref() == Some(i.id.as_str())
                || c.image.as_deref().is_some_and(|image| refers(image, i))
        })
        .map(|c| owners.owner(&c.labels.clone().unwrap_or_default()));
    let by_config = owners
        .unknown_images
        .iter()
        .filter(|(image, _)| refers(image, i))
        .map(|(_, project)| owners.project_owner(project));
    by_container
        .chain(by_config)
        .find(|(kind, _, _)| *kind == OwnerKind::Unknown)
}

fn images(e: &Engine, owners: &Owners, users: &Users) -> Vec<ReclaimResource> {
    e.images
        .iter()
        .map(|i| {
            let tags = tags(i);
            let state = if tags.is_empty() {
                ResourceState::Dangling
            } else {
                ResourceState::Tagged
            };
            let mut r = resource(ResourceKind::Image, i.id.clone(), state);
            r.in_use_by = users.images.get(&i.id).cloned().unwrap_or_default();
            r.in_use_by.extend(
                owners
                    .images
                    .iter()
                    .filter(|(image, _)| refers(image, i))
                    .map(|(_, who)| who.clone()),
            );
            r.in_use_by.extend(
                e.images
                    .iter()
                    .filter(|child| child.parent_id == i.id)
                    .map(|child| format!("child image {}", child.id)),
            );
            r.name = tags.first().cloned();
            r.tags = tags;
            r.created_at = Some(i.created).filter(|t| *t > 0);
            r.last_used_at = e.tagged_at.get(&i.id).copied();
            let shared = bytes(i.shared_size);
            r.shared_bytes = shared;
            r.unique_bytes = bytes(i.size).map(|s| s.saturating_sub(shared.unwrap_or(0)));
            r.protected_reason = orca_label(&i.labels).map(|k| format!("orca label {k}"));
            if let Some((owner, owner_name, why)) = unknown_owner(e, owners, i) {
                r.owner = owner;
                r.owner_name = owner_name;
                r.protected_reason = why;
            }
            r.labels = sorted(i.labels.clone());
            r
        })
        .collect()
}

fn volumes(e: &Engine, owners: &Owners, users: &Users) -> Vec<ReclaimResource> {
    e.volumes
        .iter()
        .map(|v| {
            let anonymous = v.labels.contains_key(ANONYMOUS_VOLUME_LABEL)
                && !v.labels.contains_key(COMPOSE_VOLUME_LABEL);
            let state = if anonymous {
                ResourceState::Dangling
            } else {
                ResourceState::Present
            };
            let mut r = owned(
                resource(ResourceKind::Volume, v.name.clone(), state),
                owners,
                v.labels.clone(),
            );
            r.name = Some(v.name.clone());
            r.created_at = epoch(v.created_at.as_deref());
            r.unique_bytes = v.usage_data.as_ref().and_then(|u| bytes(u.size));
            r.in_use_by = users.volumes.get(&v.name).cloned().unwrap_or_default();
            r.in_use_by.extend(owners.volumes.get(&v.name).cloned());
            r
        })
        .collect()
}

fn networks(e: &Engine, owners: &Owners, users: &Users) -> Vec<ReclaimResource> {
    e.networks
        .iter()
        .filter_map(|n| {
            let name = n.name.clone()?;
            let mut r = owned(
                resource(
                    ResourceKind::Network,
                    n.id.clone().unwrap_or_else(|| name.clone()),
                    ResourceState::Present,
                ),
                owners,
                n.labels.clone().unwrap_or_default(),
            );
            if BUILTIN_NETWORKS.contains(&name.as_str()) {
                r.protected_reason = Some(format!("default network {name}"));
            } else if n.scope.as_deref() == Some("swarm") || n.ingress == Some(true) {
                r.protected_reason = Some("swarm network".to_owned());
            }
            r.created_at = epoch(n.created.as_deref());
            r.in_use_by = users.networks.get(&name).cloned().unwrap_or_default();
            r.in_use_by.extend(owners.networks.get(&name).cloned());
            r.name = Some(name);
            Some(r)
        })
        .collect()
}

fn build_cache(e: &Engine) -> Vec<ReclaimResource> {
    e.build_cache
        .iter()
        .filter_map(|b| {
            let mut r = resource(
                ResourceKind::BuildCache,
                b.id.clone()?,
                ResourceState::Present,
            );
            let size = b.size.and_then(bytes);
            if b.shared == Some(true) {
                r.shared_bytes = size;
            } else {
                r.unique_bytes = size;
            }
            if b.in_use == Some(true) {
                r.in_use_by.push("a running build".to_owned());
            }
            r.name = b.description.clone();
            r.created_at = epoch(b.created_at.as_deref());
            r.last_used_at = epoch(b.last_used_at.as_deref());
            Some(r)
        })
        .collect()
}

#[must_use]
pub fn inventory_of(e: Engine, owners: Owners) -> HostInventory {
    let users = users(&e);
    let mut resources = containers(&e, &owners, &users);
    resources.extend(images(&e, &owners, &users));
    resources.extend(volumes(&e, &owners, &users));
    resources.extend(networks(&e, &owners, &users));
    resources.extend(build_cache(&e));
    let mut warnings = e.warnings;
    warnings.extend(owners.warnings);
    HostInventory {
        provider: PROVIDER.to_owned(),
        resources,
        warnings,
    }
}

fn engine_usage(
    kind: ResourceKind,
    active: Option<i64>,
    total: Option<i64>,
    size: Option<i64>,
    reclaimable: Option<i64>,
) -> EngineUsage {
    let n = |v: Option<i64>| v.and_then(bytes).unwrap_or(0);
    EngineUsage {
        kind,
        count: n(total),
        active: n(active),
        total_bytes: n(size),
        reclaimable_bytes: n(reclaimable),
    }
}

#[must_use]
pub fn engine_totals(df: &SystemDataUsageResponse) -> Vec<EngineUsage> {
    let mut out = Vec::new();
    if let Some(u) = &df.container_usage {
        out.push(engine_usage(
            ResourceKind::Container,
            u.active_count,
            u.total_count,
            u.total_size,
            u.reclaimable,
        ));
    }
    if let Some(u) = &df.image_usage {
        out.push(engine_usage(
            ResourceKind::Image,
            u.active_count,
            u.total_count,
            u.total_size,
            u.reclaimable,
        ));
    }
    if let Some(u) = &df.volume_usage {
        out.push(engine_usage(
            ResourceKind::Volume,
            u.active_count,
            u.total_count,
            u.total_size,
            u.reclaimable,
        ));
    }
    if let Some(u) = &df.build_cache_usage {
        out.push(engine_usage(
            ResourceKind::BuildCache,
            u.active_count,
            u.total_count,
            u.total_size,
            u.reclaimable,
        ));
    }
    out
}

fn filesystem(path: &str) -> Option<HostFilesystem> {
    let st = rustix::fs::statvfs(path).ok()?;
    let block = st.f_frsize;
    let total = st.f_blocks.saturating_mul(block);
    Some(HostFilesystem {
        path: path.to_owned(),
        total_bytes: total,
        used_bytes: total.saturating_sub(st.f_bfree.saturating_mul(block)),
        available_bytes: st.f_bavail.saturating_mul(block),
    })
}

fn removal(
    r: &ResourceRef,
    outcome: RemoveOutcome,
    bytes_freed: Option<u64>,
    message: Option<String>,
) -> RemovalResult {
    RemovalResult {
        kind: r.kind,
        id: r.id.clone(),
        outcome,
        bytes_freed,
        message,
    }
}

fn outcome_of(
    r: &ResourceRef,
    result: std::result::Result<(), bollard::errors::Error>,
    size: Option<u64>,
) -> RemovalResult {
    use bollard::errors::Error::DockerResponseServerError;
    match result {
        Ok(()) => removal(r, RemoveOutcome::Removed, size, None),
        Err(DockerResponseServerError {
            status_code: 404, ..
        }) => removal(r, RemoveOutcome::Gone, Some(0), None),
        Err(DockerResponseServerError {
            status_code: 409,
            message,
        }) => removal(r, RemoveOutcome::Refused, Some(0), Some(message)),
        Err(e) => removal(r, RemoveOutcome::Failed, Some(0), Some(e.to_string())),
    }
}

async fn timed(
    fut: impl Future<Output = std::result::Result<(), bollard::errors::Error>>,
) -> std::result::Result<(), bollard::errors::Error> {
    plugin_toolkit::time::timeout(CALL_TIMEOUT, fut)
        .await
        .unwrap_or(Err(bollard::errors::Error::RequestTimeoutError))
}

async fn untag_and_remove(
    docker: &Docker,
    id: &str,
    tags: &[String],
) -> std::result::Result<(), bollard::errors::Error> {
    if image_has_containers(docker, id).await? {
        return Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 409,
            message: "a container uses this image".to_owned(),
        });
    }
    let opts = || Some(RemoveImageOptionsBuilder::new().force(false).build());
    for tag in tags {
        timed(async { docker.remove_image(tag, opts(), None).await.map(drop) }).await?;
    }
    match timed(async { docker.remove_image(id, opts(), None).await.map(drop) }).await {
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(()),
        other => other,
    }
}

async fn image_has_containers(
    docker: &Docker,
    id: &str,
) -> std::result::Result<bool, bollard::errors::Error> {
    let filters = HashMap::from([("ancestor".to_owned(), vec![id.to_owned()])]);
    let opts = ListContainersOptionsBuilder::new()
        .all(true)
        .filters(&filters)
        .build();
    plugin_toolkit::time::timeout(CALL_TIMEOUT, docker.list_containers(Some(opts)))
        .await
        .unwrap_or(Err(bollard::errors::Error::RequestTimeoutError))
        .map(|found| !found.is_empty())
}

async fn remove_image(
    docker: &Docker,
    id: &str,
    tags: &[String],
) -> std::result::Result<(), bollard::errors::Error> {
    let opts = Some(RemoveImageOptionsBuilder::new().force(false).build());
    match timed(async { docker.remove_image(id, opts, None).await.map(drop) }).await {
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 409,
            message,
        }) if message.contains("multiple repositories") && !tags.is_empty() => {
            untag_and_remove(docker, id, tags).await
        }
        other => other,
    }
}

async fn remove_one(docker: &Docker, e: &Engine, r: &ResourceRef) -> RemovalResult {
    match r.kind {
        ResourceKind::Container => {
            let held = e
                .containers
                .iter()
                .find(|c| c.id.as_deref() == Some(r.id.as_str()));
            if held.is_some_and(|c| container_state(c) == ResourceState::Running) {
                return removal(
                    r,
                    RemoveOutcome::Refused,
                    Some(0),
                    Some("running".to_owned()),
                );
            }
            let opts = Some(
                RemoveContainerOptionsBuilder::new()
                    .force(false)
                    .v(false)
                    .build(),
            );
            let result = timed(docker.remove_container(&r.id, opts)).await;
            outcome_of(r, result, held.and_then(|c| c.size_rw).and_then(bytes))
        }
        ResourceKind::Image => {
            let image = e.images.iter().find(|i| i.id == r.id);
            let freed = image.and_then(|i| {
                bytes(i.size).map(|s| s.saturating_sub(bytes(i.shared_size).unwrap_or(0)))
            });
            let tags = image.map(tags).unwrap_or_default();
            outcome_of(r, remove_image(docker, &r.id, &tags).await, freed)
        }
        ResourceKind::Volume => {
            let freed = e
                .volumes
                .iter()
                .find(|v| v.name == r.id)
                .and_then(|v| v.usage_data.as_ref())
                .and_then(|u| bytes(u.size));
            let opts = Some(RemoveVolumeOptionsBuilder::new().force(false).build());
            outcome_of(r, timed(docker.remove_volume(&r.id, opts)).await, freed)
        }
        ResourceKind::Network => outcome_of(r, timed(docker.remove_network(&r.id)).await, Some(0)),
        ResourceKind::BuildCache => removal(
            r,
            RemoveOutcome::Refused,
            Some(0),
            Some("build cache records are pruned by the cache cap".to_owned()),
        ),
    }
}

fn api_at_least(version: &str, min: (u32, u32)) -> bool {
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= min
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheSize {
    pub total: u64,
    pub held: u64,
}

#[must_use]
pub fn cache_size(records: &[BuildCache]) -> CacheSize {
    records.iter().fold(CacheSize::default(), |acc, r| {
        let size = r.size.and_then(bytes).unwrap_or(0);
        let held = r.in_use == Some(true) || r.shared == Some(true);
        CacheSize {
            total: acc.total + size,
            held: acc.held + if held { size } else { 0 },
        }
    })
}

#[must_use]
pub fn cache_message(after: CacheSize, keep: u64) -> Option<String> {
    (after.total > keep).then(|| {
        format!(
            "{} bytes remain above the {keep}-byte cap; {} of them are held by images or running builds and leave only when those images are removed",
            after.total - keep,
            after.held
        )
    })
}

#[must_use]
pub fn shares(sizes: &[u64], keep: u64) -> Vec<u64> {
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| sizes[i]);
    let mut out = vec![0; sizes.len()];
    let mut left = keep;
    for (done, &i) in order.iter().enumerate() {
        let remaining = u64::try_from(sizes.len() - done).unwrap_or(u64::MAX);
        let share = sizes[i].min(left / remaining);
        out[i] = share;
        left -= share;
    }
    out
}

struct Builder {
    id: String,
    name: String,
    bytes: Option<u64>,
    running: bool,
}

async fn run_in(docker: &Docker, id: &str, cmd: &[String]) -> Result<String> {
    use plugin_toolkit::containers::RuntimeAdapter;
    let adapter = crate::runtime_adapter::DockerAdapter::with_client(docker.clone());
    let out = plugin_toolkit::time::timeout(PRUNE_BUILD_TIMEOUT, adapter.exec(id, cmd, None))
        .await
        .ok_or_else(|| anyhow!("{} timed out", cmd.join(" ")))?
        .map_err(|e| anyhow!("{}: {e}", cmd.join(" ")))?;
    match out.exit_code {
        Some(0) => Ok(out.stdout),
        code => Err(anyhow!(
            "{} exited {code:?}: {}",
            cmd.join(" "),
            out.stderr.trim()
        )),
    }
}

#[must_use]
pub fn du_bytes(stdout: &str) -> Option<u64> {
    stdout
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

async fn builder_bytes(docker: &Docker, id: &str) -> Option<u64> {
    let cmd = ["du", "-sk", BUILDKIT_STATE_DIR].map(str::to_owned);
    du_bytes(&run_in(docker, id, &cmd).await.ok()?)
}

fn state_volume_bytes(volumes: &[Volume], builder: &str) -> Option<u64> {
    let name = format!("{builder}_state");
    volumes
        .iter()
        .find(|v| v.name == name)?
        .usage_data
        .as_ref()
        .and_then(|u| bytes(u.size))
}

async fn builders(docker: &Docker, volumes: &[Volume]) -> Result<Vec<Builder>> {
    let filters = HashMap::from([("name".to_owned(), vec![BUILDER_PREFIX.to_owned()])]);
    let listed = call(
        "list builders",
        docker.list_containers(Some(
            ListContainersOptionsBuilder::new()
                .all(true)
                .filters(&filters)
                .build(),
        )),
    )
    .await?;
    let mut out = Vec::new();
    for c in listed {
        let name = container_name(&c);
        let running = container_state(&c) == ResourceState::Running;
        let Some(id) = c.id.filter(|_| name.starts_with(BUILDER_PREFIX)) else {
            continue;
        };
        let bytes = if running {
            builder_bytes(docker, &id).await
        } else {
            state_volume_bytes(volumes, &name)
        };
        out.push(Builder {
            id,
            name,
            bytes,
            running,
        });
    }
    Ok(out)
}

#[must_use]
pub fn buildctl_prune(keep: u64) -> Vec<String> {
    let mb = keep.div_ceil(BUILDCTL_MB).to_string();
    ["buildctl", "prune", "--all", "--keep-storage", mb.as_str()]
        .map(str::to_owned)
        .to_vec()
}

async fn prune_engine(docker: &Docker, keep: u64) -> Result<()> {
    let api = call("engine version", docker.version())
        .await?
        .api_version
        .unwrap_or_default();
    if !api_at_least(&api, MIN_CACHE_CAP_API) {
        return Err(anyhow!(
            "engine API {api} predates 1.48 and ignores a build cache cap; refusing to prune the whole cache"
        ));
    }
    let cap = i64::try_from(keep).unwrap_or(i64::MAX);
    let opts = PruneBuildOptionsBuilder::new()
        .all(true)
        .max_used_space(cap)
        .reserved_space(cap)
        .build();
    plugin_toolkit::time::timeout(PRUNE_BUILD_TIMEOUT, docker.prune_build(Some(opts)))
        .await
        .ok_or_else(|| anyhow!("build cache prune timed out"))?
        .map_err(|e| anyhow!("build cache prune: {e}"))?;
    Ok(())
}

#[derive(Default)]
struct Tally {
    before: u64,
    after: u64,
    notes: Vec<String>,
}

impl Tally {
    fn stopped(&mut self, b: &Builder) {
        match b.bytes {
            Some(n) => {
                self.before += n;
                self.after += n;
                self.notes.push(format!(
                    "builder {} is stopped; its {n}-byte cache was not pruned",
                    b.name
                ));
            }
            None => self.notes.push(format!(
                "builder {} is stopped and could not be measured",
                b.name
            )),
        }
    }
}

async fn prune_builder(docker: &Docker, b: &Builder, cap: u64, tally: &mut Tally) {
    if let Some(n) = b.bytes.filter(|&n| n <= cap) {
        tally.before += n;
        tally.after += n;
        return;
    }
    if let Err(e) = run_in(docker, &b.id, &buildctl_prune(cap)).await {
        tally.notes.push(format!("builder {}: {e}", b.name));
    }
    match (b.bytes, builder_bytes(docker, &b.id).await) {
        (Some(was), Some(now)) => {
            tally.before += was;
            tally.after += now;
        }
        _ => tally
            .notes
            .push(format!("builder {} could not be measured", b.name)),
    }
}

async fn prune_cache(docker: &Docker, keep: u64) -> Result<BuildCachePruneResult> {
    let before = Engine::df(docker).await?;
    let engine_before = cache_size(&before.build_cache);
    let (builders, stopped): (Vec<Builder>, Vec<Builder>) = builders(docker, &before.volumes)
        .await?
        .into_iter()
        .partition(|b| b.running);
    let mut sizes = vec![engine_before.total];
    sizes.extend(builders.iter().map(|b| b.bytes.unwrap_or(u64::MAX)));
    let caps = shares(&sizes, keep);
    if engine_before.total > caps[0] {
        prune_engine(docker, caps[0]).await?;
    }
    let mut tally = Tally {
        before: engine_before.total,
        ..Tally::default()
    };
    let min_keep = u64::from(keep > 0);
    for (b, &cap) in builders.iter().zip(&caps[1..]) {
        prune_builder(docker, b, cap.max(min_keep), &mut tally).await;
    }
    for b in &stopped {
        tally.stopped(b);
    }
    let engine_after = cache_size(&Engine::df(docker).await?.build_cache);
    tally.after += engine_after.total;
    tally.notes.extend(cache_message(
        CacheSize {
            total: tally.after,
            held: engine_after.held,
        },
        keep,
    ));
    Ok(BuildCachePruneResult {
        before_bytes: tally.before,
        after_bytes: tally.after,
        bytes_freed: tally.before.saturating_sub(tally.after),
        held_bytes: engine_after.held,
        message: (!tally.notes.is_empty()).then(|| tally.notes.join("; ")),
    })
}

impl HostReclaimProvider for DockerReclaim {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn inventory(&self) -> BoxFuture<'_, Result<HostInventory>> {
        Box::pin(async move {
            let docker = self.docker()?;
            let engine = Engine::read(&docker).await?;
            Ok(inventory_of(engine, owners(&docker).await?))
        })
    }

    fn usage(&self) -> BoxFuture<'_, Result<HostUsage>> {
        Box::pin(async move {
            let docker = self.docker()?;
            let df = call("engine disk usage", docker.df(None)).await?;
            let root = call("engine info", docker.info()).await?.docker_root_dir;
            Ok(HostUsage {
                provider: PROVIDER.to_owned(),
                filesystems: root.as_deref().and_then(filesystem).into_iter().collect(),
                engine: engine_totals(&df),
            })
        })
    }

    fn remove(&self, request: RemoveRequest) -> BoxFuture<'_, Result<Vec<RemovalResult>>> {
        Box::pin(async move {
            let docker = self.docker()?;
            let engine = Engine::df(&docker).await?;
            let mut out = Vec::with_capacity(request.resources.len());
            for r in &request.resources {
                out.push(remove_one(&docker, &engine, r).await);
            }
            Ok(out)
        })
    }

    fn prune_build_cache(
        &self,
        request: BuildCachePruneRequest,
    ) -> BoxFuture<'_, Result<BuildCachePruneResult>> {
        Box::pin(async move { prune_cache(&self.docker()?, request.keep_bytes).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_engine::{FakeEngine, Route};

    fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn container(
        id: &str,
        state: ContainerSummaryStateEnum,
        project: Option<&str>,
    ) -> ContainerSummary {
        ContainerSummary {
            id: Some(id.to_owned()),
            names: Some(vec![format!("/{id}")]),
            image_id: Some("sha256:used".to_owned()),
            created: Some(10),
            size_rw: Some(5),
            state: Some(state),
            labels: Some(
                project.map_or_else(HashMap::new, |p| labels(&[(COMPOSE_PROJECT_LABEL, p)])),
            ),
            ..ContainerSummary::default()
        }
    }

    fn image(id: &str, tags: &[&str], size: i64, shared: i64) -> ImageSummary {
        ImageSummary {
            id: id.to_owned(),
            repo_tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            created: 1,
            size,
            shared_size: shared,
            ..ImageSummary::default()
        }
    }

    fn find<'a>(inv: &'a HostInventory, id: &str) -> &'a ReclaimResource {
        inv.resources.iter().find(|r| r.id == id).expect(id)
    }

    #[test]
    fn inventory_resolves_state_size_users_and_owners_per_item() {
        let engine = Engine {
            containers: vec![
                container("fresh", ContainerSummaryStateEnum::CREATED, Some("lost")),
                container("web", ContainerSummaryStateEnum::RUNNING, Some("app")),
            ],
            images: vec![
                image("sha256:used", &["app:1"], 100, 40),
                image("sha256:orphan", &[UNTAGGED], 30, -1),
                image("sha256:stacked", &["db:2"], 50, 0),
            ],
            volumes: vec![Volume {
                name: "anon".to_owned(),
                labels: labels(&[(ANONYMOUS_VOLUME_LABEL, "")]),
                usage_data: Some(bollard::models::VolumeUsageData {
                    size: 7,
                    ref_count: 0,
                }),
                ..Volume::default()
            }],
            networks: vec![Network {
                name: Some("bridge".to_owned()),
                id: Some("n0".to_owned()),
                ..Network::default()
            }],
            ..Engine::default()
        };
        let mut owners = Owners::default();
        owners
            .managed
            .insert("app".to_owned(), "app-stack".to_owned());
        owners.unreadable("lost", "missing .env".to_owned());
        owners
            .images
            .push(("db:2".to_owned(), "project other".to_owned()));
        let inv = inventory_of(engine, owners);

        let fresh = find(&inv, "fresh");
        assert_eq!(fresh.state, ResourceState::NeverStarted);
        assert_eq!(fresh.owner, OwnerKind::Unknown);
        assert!(
            fresh
                .protected_reason
                .as_deref()
                .is_some_and(|r| r.contains("missing .env"))
        );
        assert_eq!(find(&inv, "web").owner, OwnerKind::Stack);
        let used = find(&inv, "sha256:used");
        assert_eq!((used.unique_bytes, used.shared_bytes), (Some(60), Some(40)));
        assert_eq!(used.in_use_by, ["fresh", "web"]);
        let orphan = find(&inv, "sha256:orphan");
        assert_eq!(orphan.state, ResourceState::Dangling);
        assert_eq!(orphan.unique_bytes, Some(30));
        assert_eq!(find(&inv, "sha256:stacked").in_use_by, ["project other"]);
        let anon = find(&inv, "anon");
        assert_eq!(
            (anon.state, anon.unique_bytes),
            (ResourceState::Dangling, Some(7))
        );
        assert_eq!(
            find(&inv, "n0").protected_reason.as_deref(),
            Some("default network bridge")
        );
        assert!(inv.warnings.iter().any(|w| w.contains("lost")));
    }

    #[test]
    fn the_cache_cap_reports_what_images_still_hold() {
        let rec = |size, shared| BuildCache {
            id: Some("r".to_owned()),
            size: Some(size),
            shared: Some(shared),
            in_use: Some(false),
            ..BuildCache::default()
        };
        let after = cache_size(&[rec(6, true), rec(4, false)]);
        assert_eq!(after, CacheSize { total: 10, held: 6 });
        assert!(cache_message(after, 10).is_none());
        assert!(cache_message(after, 4).is_some_and(|m| m.contains("6 of them")));
        assert!(api_at_least("1.53", MIN_CACHE_CAP_API));
        assert!(!api_at_least("1.47", MIN_CACHE_CAP_API));
    }

    #[test]
    fn the_cap_is_shared_across_every_builder() {
        assert_eq!(shares(&[2, 30, 30], 20), [2, 9, 9]);
        assert_eq!(shares(&[1, 2], 20), [1, 2]);
        assert_eq!(shares(&[25, u64::MAX], 10), [5, 5]);
        assert_eq!(
            buildctl_prune(10_000_000_000)[2..],
            ["--all", "--keep-storage", "10000"]
        );
        assert_eq!(buildctl_prune(1)[4], "1");
        assert_eq!(buildctl_prune(1_500_000)[4], "2");
        assert_eq!(buildctl_prune(0)[4], "0");
        assert_eq!(du_bytes("2048\t/var/lib/buildkit\n"), Some(2_097_152));
        assert_eq!(du_bytes("du: no such file"), None);
    }

    #[test]
    fn an_unreadable_record_fails_the_whole_read() {
        let df: SystemDataUsageResponse = plugin_toolkit::serde_json::from_str(
            r#"{"ContainerUsage":{"Items":[{"Id":"ok"},{"Id":5}]}}"#,
        )
        .unwrap();
        assert!(Engine::from_df(df).is_err());
    }

    #[test]
    fn images_of_an_unreadable_project_are_protected() {
        let mut stopped = container("old", ContainerSummaryStateEnum::EXITED, Some("lost"));
        stopped.image_id = Some("sha256:ran".to_owned());
        let engine = Engine {
            containers: vec![stopped],
            images: vec![
                image("sha256:ran", &[UNTAGGED], 10, 0),
                image("sha256:named", &["cfg:1"], 10, 0),
                image("sha256:free", &["free:1"], 10, 0),
            ],
            ..Engine::default()
        };
        let mut owners = Owners::default();
        owners.unread(
            "lost",
            Unread {
                why: "unset variables X".to_owned(),
                raw: Some(r#"{"services":{"a":{"image":"cfg:1"}}}"#.to_owned()),
            },
        );
        let inv = inventory_of(engine, owners);
        for id in ["sha256:ran", "sha256:named"] {
            let r = find(&inv, id);
            assert_eq!(r.owner, OwnerKind::Unknown, "{id}");
            assert!(
                r.protected_reason
                    .as_deref()
                    .is_some_and(|w| w.contains("lost"))
            );
        }
        assert!(find(&inv, "sha256:free").protected_reason.is_none());
    }

    #[test]
    fn containers_used_by_other_containers_are_in_use() {
        let host = HostConfig {
            network_mode: Some("container:db".to_owned()),
            volumes_from: Some(vec!["data:ro".to_owned()]),
            ..HostConfig::default()
        };
        assert_eq!(dependencies(Some(&host)), ["db", "data"]);
        let engine = Engine {
            containers: vec![
                container("db", ContainerSummaryStateEnum::EXITED, None),
                container("data0123", ContainerSummaryStateEnum::CREATED, None),
                container("lone", ContainerSummaryStateEnum::EXITED, None),
            ],
            links: vec![
                ("app".to_owned(), "db".to_owned()),
                ("app".to_owned(), "data".to_owned()),
            ],
            ..Engine::default()
        };
        let inv = inventory_of(engine, Owners::default());
        assert_eq!(find(&inv, "db").in_use_by, ["app"]);
        assert_eq!(find(&inv, "data0123").in_use_by, ["app"]);
        assert!(find(&inv, "lone").in_use_by.is_empty());
    }

    #[test]
    fn stopped_builders_are_measured_and_reported() {
        let df = r#"{"BuildCacheUsage":{"Items":[]},"VolumeUsage":{"Items":[{"Name":"buildx_buildkit_b0_state","Driver":"local","Mountpoint":"/m","Labels":{},"Scope":"local","Options":{},"UsageData":{"Size":500,"RefCount":0}}]}}"#;
        let e = FakeEngine::routed(vec![
            Route::new("GET", "/system/df", 200, df),
            Route::new(
                "GET",
                "/containers/json",
                200,
                r#"[{"Id":"b0id","Names":["/buildx_buildkit_b0"],"State":"exited"}]"#,
            ),
        ]);
        let r = plugin_toolkit::reactor::block_on(
            DockerReclaim::with_client(e.client())
                .prune_build_cache(BuildCachePruneRequest { keep_bytes: 1_000 }),
        )
        .unwrap();
        assert_eq!((r.before_bytes, r.after_bytes), (500, 500));
        assert!(
            r.message
                .is_some_and(|m| m.contains("buildx_buildkit_b0 is stopped"))
        );
        assert!(e.targets("POST").is_empty());
        assert!(e.targets("GET").iter().any(|q| q.contains("all=true")));
    }

    #[test]
    fn unset_variables_are_named() {
        let stderr = r#"level=warning msg="The \"DATA\" variable is not set. Defaulting to a blank string.""#;
        assert_eq!(unset_variables(stderr), ["DATA"]);
    }

    #[test]
    fn build_cache_prune_caps_and_measures() {
        let df = |size: i64| {
            format!(
                r#"{{"BuildCacheUsage":{{"Items":[{{"ID":"a","Size":{size},"Shared":false,"InUse":false}}]}}}}"#
            )
        };
        let e = FakeEngine::routed(vec![
            Route::new("GET", "/version", 200, r#"{"ApiVersion":"1.53"}"#),
            Route::new("GET", "/system/df", 200, df(9_000)).times(1),
            Route::new("GET", "/containers/json", 200, "[]"),
            Route::new("POST", "/build/prune", 200, r#"{"SpaceReclaimed":8000}"#),
            Route::new("GET", "/system/df", 200, df(1_000)),
        ]);
        let r = plugin_toolkit::reactor::block_on(
            DockerReclaim::with_client(e.client())
                .prune_build_cache(BuildCachePruneRequest { keep_bytes: 1_000 }),
        )
        .unwrap();
        assert_eq!(
            (r.before_bytes, r.after_bytes, r.bytes_freed),
            (9_000, 1_000, 8_000)
        );
        assert!(r.message.is_none());
        assert!(
            e.targets("POST")
                .iter()
                .any(|q| q.contains("max-used-space=1000") && q.contains("reserved-space=1000"))
        );
    }

    #[test]
    fn removal_maps_engine_answers_to_outcomes() {
        let e = FakeEngine::routed(vec![
            Route::new("GET", "/system/df", 200, "{}"),
            Route::new(
                "DELETE",
                "/volumes/gone",
                404,
                r#"{"message":"no such volume"}"#,
            ),
            Route::new(
                "DELETE",
                "/volumes/busy",
                409,
                r#"{"message":"volume is in use"}"#,
            ),
            Route::new("DELETE", "/networks/n1", 204, ""),
        ]);
        let refs = [
            ("gone", ResourceKind::Volume),
            ("busy", ResourceKind::Volume),
            ("n1", ResourceKind::Network),
            ("cache", ResourceKind::BuildCache),
        ]
        .map(|(id, kind)| ResourceRef {
            kind,
            id: id.to_owned(),
        });
        let out = plugin_toolkit::reactor::block_on(DockerReclaim::with_client(e.client()).remove(
            RemoveRequest {
                resources: refs.to_vec(),
            },
        ))
        .unwrap();
        let outcomes: Vec<RemoveOutcome> = out.iter().map(|r| r.outcome).collect();
        assert_eq!(
            outcomes,
            [
                RemoveOutcome::Gone,
                RemoveOutcome::Refused,
                RemoveOutcome::Removed,
                RemoveOutcome::Refused
            ]
        );
    }
}
