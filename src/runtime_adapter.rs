//! Docker adapter — talks to the local Docker Engine API via bollard.
//!
//! Wraps [`bollard::Docker`] to satisfy the crate-level [`RuntimeAdapter`]
//! contract. `list()` does one `GET /containers/json?all=1` followed by an
//! inspect per container; inspect-per-container is acceptable for C2 because
//! the §2.1 reconciler probe loop runs at 30s cadence and even 200 inspects
//! complete well under a second on a local Unix socket. Batched/streamed
//! event consumption is a C3+ concern.
//!
//! The adapter is constructed eagerly (no network I/O at `new()`); failures
//! to connect are deferred until the first call, where they surface as
//! [`AdapterError::Unavailable`].

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{
    ContainerStateStatusEnum, HealthStatusEnum, MountPoint, PortMap,
    RestartPolicy as DockerRestartPolicy, RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    InspectContainerOptionsBuilder, ListContainersOptionsBuilder, LogsOptionsBuilder,
};
use plugin_toolkit::contract::health::Health;
use plugin_toolkit::orca_async;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use plugin_toolkit::containers::{
    AdapterError, Container, ContainerMount, ContainerPort, ContainerState, ExecOutput, ListFilter,
    LogTail, PruneReport, RestartPolicy, RuntimeAdapter, RuntimeKind, local_hostname,
};

/// Local docker adapter. Each operation resolves the active runtime host and
/// reuses a process-wide client cached per host, so runtime changes apply
/// without a restart.
pub struct DockerAdapter {
    fixed: Option<Docker>,
}

impl DockerAdapter {
    /// Construct a new docker adapter. Does no network I/O; clients are built
    /// on first use per host.
    pub fn new() -> Self {
        Self { fixed: None }
    }

    #[cfg(test)]
    fn with_client(client: Docker) -> Self {
        Self {
            fixed: Some(client),
        }
    }

    pub(crate) fn client(&self) -> Result<Docker, AdapterError> {
        self.engine().map(|(c, _)| c)
    }

    pub(crate) fn present_client(&self) -> Option<Docker> {
        if self.fixed.is_none() && crate::tools::docker_absent().unwrap_or(false) {
            return None;
        }
        self.client().ok()
    }

    fn host(&self) -> Result<Option<String>, AdapterError> {
        crate::tools::resolve_docker_host().map_err(|e| AdapterError::Unavailable(e.to_string()))
    }

    fn engine(&self) -> Result<(Docker, String), AdapterError> {
        if let Some(c) = &self.fixed {
            return Ok((c.clone(), "test".into()));
        }
        let host = self.host()?;
        let tls = Tls::from_env();
        let client = cached(clients(), host.as_deref(), &tls, |h| connect(h, &tls))?;
        Ok((client, label(host.as_deref())))
    }
}

fn label(host: Option<&str>) -> String {
    host.unwrap_or("default").to_string()
}

fn at(host: &str, e: AdapterError) -> AdapterError {
    match e {
        AdapterError::Unavailable(m) => AdapterError::Unavailable(format!("{host}: {m}")),
        other => other,
    }
}

type Clients = Mutex<HashMap<String, Docker>>;

fn clients() -> &'static Clients {
    static CLIENTS: OnceLock<Clients> = OnceLock::new();
    CLIENTS.get_or_init(Clients::default)
}

fn cached(
    clients: &Clients,
    host: Option<&str>,
    tls: &Tls,
    build: impl FnOnce(Option<&str>) -> Result<Docker, String>,
) -> Result<Docker, AdapterError> {
    let name = label(host);
    let key = format!("{name}|{:?}|{}", tls.cert_path, tls.verify);
    let mut map = clients
        .lock()
        .map_err(|_| AdapterError::Unavailable(format!("{name}: client cache poisoned")))?;
    if let Some(c) = map.get(&key) {
        return Ok(c.clone());
    }
    let built = build(host).map_err(|e| AdapterError::Unavailable(format!("{name}: {e}")))?;
    map.insert(key, built.clone());
    Ok(built)
}

#[derive(Debug, Default, Clone)]
struct Tls {
    cert_path: Option<PathBuf>,
    verify: bool,
}

impl Tls {
    fn from_env() -> Self {
        Self {
            cert_path: std::env::var_os("DOCKER_CERT_PATH").map(PathBuf::from),
            verify: std::env::var("DOCKER_TLS_VERIFY").is_ok_and(|v| !v.is_empty() && v != "0"),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Endpoint<'a> {
    Unix(&'a str),
    Http(&'a str),
    Ssl(&'a str, PathBuf),
    Defaults,
}

fn is_loopback(addr: &str) -> bool {
    if addr.contains(['@', '?', '#']) {
        return false;
    }
    let Some(authority) = addr
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.authority().cloned())
    else {
        return false;
    };
    let host = authority.host();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn endpoint<'a>(host: Option<&'a str>, tls: &Tls) -> Result<Endpoint<'a>, String> {
    let Some(h) = host else {
        return Ok(Endpoint::Defaults);
    };
    if let Some(path) = h.strip_prefix("unix://") {
        return Ok(Endpoint::Unix(path));
    }
    if h.starts_with('/') {
        return Ok(Endpoint::Unix(h));
    }
    let https = h.starts_with("https://");
    let plain = h.starts_with("tcp://") || h.starts_with("http://");
    if !https && !plain {
        return Err(format!("unsupported docker host scheme: {h}"));
    }
    if https || (h.starts_with("tcp://") && tls.verify) {
        return match &tls.cert_path {
            Some(dir) => Ok(Endpoint::Ssl(h, dir.clone())),
            None => Err(format!("{h} needs TLS material in DOCKER_CERT_PATH")),
        };
    }
    if is_loopback(h) {
        Ok(Endpoint::Http(h))
    } else {
        Err(format!(
            "refusing plaintext connection to non-loopback {h}; use TLS"
        ))
    }
}

fn connect(host: Option<&str>, tls: &Tls) -> Result<Docker, String> {
    let v = bollard::API_DEFAULT_VERSION;
    match endpoint(host, tls)? {
        Endpoint::Unix(path) => Docker::connect_with_unix(path, 120, v),
        Endpoint::Http(addr) => Docker::connect_with_http(addr, 120, v),
        Endpoint::Ssl(addr, dir) => Docker::connect_with_ssl(
            addr,
            &dir.join("key.pem"),
            &dir.join("cert.pem"),
            &dir.join("ca.pem"),
            120,
            v,
        ),
        Endpoint::Defaults => Docker::connect_with_defaults(),
    }
    .map_err(|e| e.to_string())
}

impl Default for DockerAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[orca_async]
impl RuntimeAdapter for DockerAdapter {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::Docker
    }

    async fn list(&self, filter: &ListFilter) -> Result<Vec<Container>, AdapterError> {
        if self.fixed.is_none()
            && crate::tools::docker_absent()
                .map_err(|e| AdapterError::Unavailable(e.to_string()))?
        {
            return Ok(Vec::new());
        }
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        let opts = ListContainersOptionsBuilder::new().all(filter.all).build();
        let summaries = client.list_containers(Some(opts)).await.map_err(err)?;

        let mut out = Vec::with_capacity(summaries.len());
        for summary in summaries {
            // Inspect-per-container in C2 — see module-level rationale.
            let id = match summary.id.clone() {
                Some(i) => i,
                None => {
                    // ContainerSummary.id is documented as always populated;
                    // a missing one is a real wire-protocol problem we want
                    // visible, not silently skipped.
                    return Err(AdapterError::Malformed(
                        "docker container summary missing id".into(),
                    ));
                }
            };
            match self.inspect(&id).await {
                Ok(c) => {
                    if labels_match(&c.labels, &filter.labels) {
                        out.push(c);
                    }
                }
                Err(AdapterError::NotFound(_)) => {
                    // Container disappeared between list and inspect — a
                    // routine race in a busy environment; the row simply
                    // drops out of the result.
                    plugin_toolkit::tracing::debug!(target: "containers::docker", id = %id, "container disappeared during list/inspect race");
                }
                Err(e) => return Err(e),
            }
            // Keep the summary alive so its drop happens after we use the
            // id; explicit drop is clearer than relying on iterator scope.
            drop(summary);
        }
        Ok(out)
    }

    async fn inspect(&self, id: &str) -> Result<Container, AdapterError> {
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        let opts = InspectContainerOptionsBuilder::new().build();
        let resp = client
            .inspect_container(id, Some(opts))
            .await
            .map_err(err)?;

        Ok(container_from_inspect(resp))
    }

    async fn start(&self, id: &str) -> Result<(), AdapterError> {
        // Idempotent by contract: the reconciler calls this whenever a
        // container it expects to be running looks stopped, so a container
        // that raced us into `running` must not be an error. Docker answers
        // 304 Not Modified for an already-started container, which bollard
        // reports as a server error; treat it as success.
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        match client
            .start_container(id, None::<bollard::query_parameters::StartContainerOptions>)
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if is_not_modified(&e) => Ok(()),
            Err(e) => Err(err(e)),
        }
    }

    async fn stop(&self, id: &str) -> Result<(), AdapterError> {
        // Same idempotence argument in reverse: already-stopped is 304.
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        match client
            .stop_container(id, None::<bollard::query_parameters::StopContainerOptions>)
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if is_not_modified(&e) => Ok(()),
            Err(e) => Err(err(e)),
        }
    }

    async fn restart(&self, id: &str) -> Result<(), AdapterError> {
        // No 304 case: docker restarts a stopped container happily.
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        client
            .restart_container(
                id,
                None::<bollard::query_parameters::RestartContainerOptions>,
            )
            .await
            .map_err(err)
    }

    async fn logs(&self, id: &str, tail: LogTail) -> Result<String, AdapterError> {
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        let opts = LogsOptionsBuilder::new()
            .stdout(true)
            .stderr(true)
            .tail(&tail.0.to_string())
            .build();
        let mut stream = client.logs(id, Some(opts));
        let mut out = String::new();
        while let Some(chunk) = plugin_toolkit::stream::next(&mut stream).await {
            let line = chunk.map_err(err)?;
            // `LogOutput`'s `Display`/`to_string` would re-frame; we want the
            // raw bytes (stdout+stderr interleaved as docker delivers them).
            out.push_str(&String::from_utf8_lossy(line.into_bytes().as_ref()));
        }
        Ok(out)
    }

    async fn exec(
        &self,
        id: &str,
        cmd: &[String],
        stdin: Option<String>,
    ) -> Result<ExecOutput, AdapterError> {
        let (client, host) = self.engine()?;
        let err = |e: bollard::errors::Error| at(&host, map_bollard_err(e));
        let exec = client
            .create_exec(
                id,
                CreateExecOptions {
                    cmd: Some(cmd.to_vec()),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    attach_stdin: Some(stdin.is_some()),
                    ..Default::default()
                },
            )
            .await
            .map_err(err)?;

        let started = client.start_exec(&exec.id, None).await.map_err(err)?;

        let mut stdout = String::new();
        let mut stderr = String::new();
        if let StartExecResults::Attached {
            mut output,
            mut input,
        } = started
        {
            if let Some(data) = stdin {
                plugin_toolkit::io::write_all_and_shutdown(&mut input, data.as_bytes())
                    .await
                    .map_err(|e| AdapterError::Transport(format!("exec stdin: {e}")))?;
            }
            drop(input);
            while let Some(chunk) = plugin_toolkit::stream::next(&mut output).await {
                match chunk.map_err(err)? {
                    LogOutput::StdOut { message } => {
                        stdout.push_str(&String::from_utf8_lossy(message.as_ref()))
                    }
                    LogOutput::StdErr { message } => {
                        stderr.push_str(&String::from_utf8_lossy(message.as_ref()))
                    }
                    // Console (tty) / stdin echo land on stdout.
                    LogOutput::Console { message } | LogOutput::StdIn { message } => {
                        stdout.push_str(&String::from_utf8_lossy(message.as_ref()))
                    }
                }
            }
        }

        // Exit code is only known after the process finishes — inspect once the
        // attached stream has drained.
        let exit_code = client.inspect_exec(&exec.id).await.map_err(err)?.exit_code;

        Ok(ExecOutput {
            exit_code,
            stdout,
            stderr,
        })
    }

    fn supports_build_cache_prune(&self) -> bool {
        true
    }

    async fn prune_build_cache(
        &self,
        keep_bytes: u64,
        dry_run: bool,
    ) -> Result<PruneReport, AdapterError> {
        let (client, host) = self.engine()?;
        let keep = i64::try_from(keep_bytes).unwrap_or(i64::MAX);
        crate::prune::build_cache(&client, keep, dry_run)
            .await
            .map_err(|e| at(&host, map_bollard_err(e)))?
            .map(report)
            .map_err(|d| declined(&host, d))
    }

    fn supports_dangling_image_prune(&self) -> bool {
        true
    }

    async fn prune_dangling_images(&self, dry_run: bool) -> Result<PruneReport, AdapterError> {
        let (client, host) = self.engine()?;
        let refs = crate::prune::stack_image_refs(&client).await;
        prune_dangling(&client, &host, refs.as_ref(), dry_run).await
    }
}

async fn prune_dangling(
    client: &Docker,
    host: &str,
    refs: Option<&std::collections::HashSet<String>>,
    dry_run: bool,
) -> Result<PruneReport, AdapterError> {
    crate::prune::dangling(client, refs, dry_run)
        .await
        .map(report)
        .map_err(|e| at(host, map_bollard_err(e)))
}

fn declined(host: &str, d: crate::prune::Declined) -> AdapterError {
    match d {
        crate::prune::Declined::Refused(m) => AdapterError::Refused(format!("{host}: {m}")),
        crate::prune::Declined::Malformed(m) => AdapterError::Malformed(format!("{host}: {m}")),
    }
}

fn report(r: crate::prune::Reclaimed) -> PruneReport {
    PruneReport {
        reclaimed_bytes: u64::try_from(r.bytes).unwrap_or(0),
        items: r.ids,
    }
}

/// Docker answers `304 Not Modified` when a start/stop is a no-op because the
/// container is already in the requested state. That is success for our
/// idempotent contract, not a failure, so callers filter it before mapping.
fn is_not_modified(e: &bollard::errors::Error) -> bool {
    matches!(
        e,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 304,
            ..
        }
    )
}

/// Classify a bollard error into our typed [`AdapterError`].
fn map_bollard_err(e: bollard::errors::Error) -> AdapterError {
    use bollard::errors::Error as B;
    match e {
        B::DockerResponseServerError {
            status_code: 404,
            message,
        } => AdapterError::NotFound(message),
        B::DockerResponseServerError {
            status_code: 403,
            message,
        }
        | B::DockerResponseServerError {
            status_code: 409,
            message,
        } => AdapterError::Refused(message),
        B::DockerResponseServerError {
            status_code,
            message,
        } => AdapterError::Transport(format!("docker {status_code}: {message}")),
        B::HyperResponseError { .. } | B::HttpClientError { .. } | B::IOError { .. } => {
            AdapterError::Unavailable(e.to_string())
        }
        // A dead engine socket surfaces as a legacy-client connect error, and
        // the contract classes "socket down / API timeout" as Unavailable.
        B::HyperLegacyError { ref err } if err.is_connect() => {
            AdapterError::Unavailable(e.to_string())
        }
        B::RequestTimeoutError => AdapterError::Unavailable(e.to_string()),
        B::JsonDataError { .. } | B::JsonSerdeError { .. } => {
            AdapterError::Malformed(e.to_string())
        }
        other => AdapterError::Transport(other.to_string()),
    }
}

/// Pure mapping from bollard's [`bollard::models::ContainerInspectResponse`]
/// to our typed [`Container`]. Separated from the adapter so unit tests can
/// hand-construct inspect responses without a live docker daemon.
pub(crate) fn container_from_inspect(resp: bollard::models::ContainerInspectResponse) -> Container {
    let id = resp.id.unwrap_or_default();
    let name = resp
        .name
        .as_deref()
        .map(|n| n.trim_start_matches('/').to_string())
        .unwrap_or_default();

    let host_config = resp.host_config;
    let restart_policy = host_config
        .as_ref()
        .and_then(|hc| hc.restart_policy.as_ref())
        .map(map_restart_policy)
        .unwrap_or(RestartPolicy::No);

    let state_struct = resp.state;
    let state = state_struct
        .as_ref()
        .and_then(|s| s.status)
        .map(map_state)
        .unwrap_or(ContainerState::Unknown);
    let started_at = state_struct
        .as_ref()
        .and_then(|s| s.started_at.clone())
        .filter(|s| !s.is_empty() && s != "0001-01-01T00:00:00Z");
    let finished_at = state_struct
        .as_ref()
        .and_then(|s| s.finished_at.clone())
        .filter(|s| !s.is_empty() && s != "0001-01-01T00:00:00Z");
    let exit_code = state_struct
        .as_ref()
        .and_then(|s| s.exit_code)
        .map(|v| v as i32);

    let restart_count = resp.restart_count.unwrap_or(0).max(0) as u32;

    let mounts = resp
        .mounts
        .unwrap_or_default()
        .into_iter()
        .filter_map(map_mount)
        .collect();

    let ports = resp
        .network_settings
        .and_then(|n| n.ports)
        .map(container_ports)
        .unwrap_or_default();

    let config = resp.config;
    let labels: Vec<(String, String)> = config
        .as_ref()
        .and_then(|c| c.labels.as_ref())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let image = config.and_then(|c| c.image);

    // Docker's own healthcheck verdict, when the image declares one. No
    // `HEALTHCHECK` → `NONE` → `NotApplicable`; absent state → `Unknown`.
    let health = state_struct
        .as_ref()
        .and_then(|s| s.health.as_ref())
        .and_then(|h| h.status)
        .map(map_health)
        .unwrap_or(Health::Unknown);

    Container {
        id,
        name,
        runtime: RuntimeKind::Docker,
        host: local_hostname().to_string(),
        state,
        health,
        restart_policy,
        image,
        labels,
        mounts,
        ports,
        started_at,
        finished_at,
        restart_count,
        exit_code,
        startup: None,
    }
}

fn map_restart_policy(p: &DockerRestartPolicy) -> RestartPolicy {
    match p.name {
        Some(RestartPolicyNameEnum::ALWAYS) => RestartPolicy::Always,
        Some(RestartPolicyNameEnum::UNLESS_STOPPED) => RestartPolicy::UnlessStopped,
        Some(RestartPolicyNameEnum::ON_FAILURE) => RestartPolicy::OnFailure,
        // Docker's "empty string means not to restart" — collapses to `No`.
        Some(RestartPolicyNameEnum::NO) | Some(RestartPolicyNameEnum::EMPTY) | None => {
            RestartPolicy::No
        }
    }
}

fn map_state(s: ContainerStateStatusEnum) -> ContainerState {
    match s {
        ContainerStateStatusEnum::CREATED => ContainerState::Created,
        ContainerStateStatusEnum::RUNNING => ContainerState::Running,
        ContainerStateStatusEnum::PAUSED => ContainerState::Paused,
        ContainerStateStatusEnum::RESTARTING => ContainerState::Starting,
        ContainerStateStatusEnum::REMOVING | ContainerStateStatusEnum::STOPPING => {
            ContainerState::Stopping
        }
        ContainerStateStatusEnum::EXITED => ContainerState::Exited,
        ContainerStateStatusEnum::DEAD => ContainerState::Dead,
        ContainerStateStatusEnum::EMPTY => ContainerState::Unknown,
    }
}

fn map_health(s: HealthStatusEnum) -> Health {
    match s {
        HealthStatusEnum::HEALTHY => Health::Healthy,
        HealthStatusEnum::STARTING => Health::Starting,
        HealthStatusEnum::UNHEALTHY => Health::Unhealthy,
        // No healthcheck declared → the signal doesn't apply here.
        HealthStatusEnum::NONE => Health::NotApplicable,
        HealthStatusEnum::EMPTY => Health::Unknown,
    }
}

/// A host publish as Docker reports it. `host_ip` is `None` for a wildcard
/// bind (every interface).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PublishedPort {
    host_ip: Option<String>,
    host_port: u16,
    container_port: u16,
    protocol: String,
}

/// The released `ContainerPort` has no host address yet, so the bind IP is
/// dropped here; it maps across once orca#1306 ships `host_ip`.
impl From<PublishedPort> for ContainerPort {
    fn from(p: PublishedPort) -> Self {
        ContainerPort {
            host_port: p.host_port,
            container_port: p.container_port,
            protocol: p.protocol,
        }
    }
}

/// Flattens inspect's `NetworkSettings.Ports` (`"80/tcp" -> [{HostIp, HostPort}]`)
/// into one row per host publish. Exposed-but-unpublished ports carry no
/// bindings and drop out. Docker lists a wildcard publish once per address
/// family (`0.0.0.0` and `::`); both collapse to a single wildcard row.
/// Binds that differ only by host IP become identical once the IP is
/// dropped; keep one row per host publish.
fn container_ports(map: PortMap) -> Vec<ContainerPort> {
    let mut out: Vec<ContainerPort> = Vec::new();
    for port in published_ports(map).into_iter().map(ContainerPort::from) {
        if !out.contains(&port) {
            out.push(port);
        }
    }
    out
}

fn published_ports(map: PortMap) -> Vec<PublishedPort> {
    let mut out: Vec<PublishedPort> = map
        .into_iter()
        .flat_map(|(key, bindings)| {
            let (port, proto) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
            let container_port = port.parse::<u16>().ok();
            let protocol = proto.to_string();
            bindings.into_iter().flatten().filter_map(move |b| {
                let host_port = b.host_port?.parse::<u16>().ok()?;
                let host_ip = b
                    .host_ip
                    .filter(|ip| !matches!(ip.as_str(), "" | "0.0.0.0" | "::"));
                Some(PublishedPort {
                    host_ip,
                    host_port,
                    container_port: container_port?,
                    protocol: protocol.clone(),
                })
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn map_mount(m: MountPoint) -> Option<ContainerMount> {
    // tmpfs / anonymous-volume mounts have an empty source on the host
    // side; they aren't dep-graph candidates so drop them rather than
    // letting them through as `PathBuf::new()`.
    let source = m.source?;
    if source.is_empty() {
        return None;
    }
    let target = m.destination?;
    if target.is_empty() {
        return None;
    }
    let read_only = !m.rw.unwrap_or(true);
    Some(ContainerMount {
        source: PathBuf::from(source),
        target: PathBuf::from(target),
        read_only,
    })
}

/// True when every `(k, v)` in `wanted` appears in `have`.
fn labels_match(have: &[(String, String)], wanted: &[(String, String)]) -> bool {
    wanted
        .iter()
        .all(|w| have.iter().any(|h| h.0 == w.0 && h.1 == w.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::{
        ContainerConfig, ContainerInspectResponse, ContainerState as DockerContainerState,
        HostConfig,
    };
    use std::collections::HashMap;

    fn sample_restart(name: RestartPolicyNameEnum) -> DockerRestartPolicy {
        DockerRestartPolicy {
            name: Some(name),
            maximum_retry_count: None,
        }
    }

    fn certs() -> Tls {
        Tls {
            cert_path: Some(PathBuf::from("/certs")),
            verify: false,
        }
    }

    #[test]
    fn endpoint_uses_a_configured_unix_socket() {
        let tls = Tls::default();
        assert_eq!(
            endpoint(Some("unix:///home/u/.colima/x/docker.sock"), &tls),
            Ok(Endpoint::Unix("/home/u/.colima/x/docker.sock"))
        );
        assert_eq!(
            endpoint(Some("/run/docker.sock"), &tls),
            Ok(Endpoint::Unix("/run/docker.sock"))
        );
    }

    #[test]
    fn endpoint_falls_back_to_defaults_only_when_unconfigured() {
        assert_eq!(endpoint(None, &Tls::default()), Ok(Endpoint::Defaults));
    }

    #[test]
    fn endpoint_rejects_unsupported_schemes() {
        let err = endpoint(Some("ssh://u@h"), &Tls::default()).unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
    }

    #[test]
    fn endpoint_allows_plain_tcp_only_on_loopback() {
        let tls = Tls::default();
        for h in [
            "tcp://127.0.0.1:2375",
            "tcp://localhost:2375",
            "http://[::1]:2375",
        ] {
            assert_eq!(endpoint(Some(h), &tls), Ok(Endpoint::Http(h)), "{h}");
        }
        for h in [
            "tcp://10.0.0.5:2375",
            "tcp://127.0.0.1:2375@evil.com:2375",
            "tcp://localhost:1@evil",
            "tcp://127.0.0.1:2375?x=1",
            "tcp://127.0.0.1:2375#x",
            "tcp://localhost.evil.com:2375",
        ] {
            let err = endpoint(Some(h), &tls).unwrap_err();
            assert!(err.contains("refusing plaintext"), "{h}: {err}");
        }
    }

    #[test]
    fn endpoint_https_requires_cert_material() {
        let err = endpoint(Some("https://10.0.0.5:2376"), &Tls::default()).unwrap_err();
        assert!(err.contains("DOCKER_CERT_PATH"), "{err}");
        assert_eq!(
            endpoint(Some("https://10.0.0.5:2376"), &certs()),
            Ok(Endpoint::Ssl(
                "https://10.0.0.5:2376",
                PathBuf::from("/certs")
            ))
        );
    }

    #[test]
    fn endpoint_tcp_with_tls_verify_uses_certs() {
        let tls = Tls {
            verify: true,
            ..certs()
        };
        assert_eq!(
            endpoint(Some("tcp://10.0.0.5:2376"), &tls),
            Ok(Endpoint::Ssl(
                "tcp://10.0.0.5:2376",
                PathBuf::from("/certs")
            ))
        );
        let err = endpoint(
            Some("tcp://10.0.0.5:2376"),
            &Tls {
                verify: true,
                cert_path: None,
            },
        )
        .unwrap_err();
        assert!(err.contains("DOCKER_CERT_PATH"), "{err}");
    }

    #[test]
    fn a_bad_socket_path_fails_with_the_host_named() {
        let clients = Clients::default();
        let host = "unix:///nonexistent/orca-test/docker.sock";
        let err = cached(&clients, Some(host), &Tls::default(), |h| {
            connect(h, &Tls::default())
        })
        .unwrap_err();
        match err {
            AdapterError::Unavailable(m) => assert!(m.contains(host), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_vanished_socket_fails_a_real_request() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("engine.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let host = format!("unix://{}", path.display());
        let docker = connect(Some(&host), &Tls::default()).expect("connect");
        drop(listener);
        std::fs::remove_file(&path).expect("remove");
        let adapter = DockerAdapter::with_client(docker);
        let res = plugin_toolkit::reactor::block_on(adapter.list(&ListFilter::default()));
        assert!(matches!(res, Err(AdapterError::Unavailable(_))), "{res:?}");
    }

    #[test]
    fn cache_builds_once_per_host_and_selects_by_host() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.sock");
        let b = dir.path().join("b.sock");
        let _la = std::os::unix::net::UnixListener::bind(&a).expect("bind");
        let _lb = std::os::unix::net::UnixListener::bind(&b).expect("bind");
        let ha = format!("unix://{}", a.display());
        let hb = format!("unix://{}", b.display());
        let clients = Clients::default();
        let built = std::cell::RefCell::new(Vec::new());
        let build = |h: Option<&str>| {
            built.borrow_mut().push(h.map(str::to_string));
            connect(h, &Tls::default())
        };
        cached(&clients, Some(&ha), &Tls::default(), build).expect("a");
        cached(&clients, Some(&ha), &Tls::default(), build).expect("a again");
        cached(&clients, Some(&hb), &Tls::default(), build).expect("b");
        assert_eq!(*built.borrow(), vec![Some(ha.clone()), Some(hb.clone())]);
        let keys: std::collections::BTreeSet<_> = clients.lock().unwrap().keys().cloned().collect();
        assert_eq!(keys.len(), 2);
        cached(&clients, Some(&ha), &certs(), build).expect("a with certs");
        assert_eq!(built.borrow().len(), 3);
    }

    #[test]
    fn bollard_and_compose_env_resolve_the_same_host() {
        crate::test_support::with_db(|| {
            use plugin_toolkit::contract::subprocess_env::EnvProvider;
            let env = crate::registration::DockerEnv.env().expect("env");
            let compose = env
                .into_iter()
                .find(|v| v.key == "DOCKER_HOST")
                .map(|v| v.value);
            assert_eq!(DockerAdapter::new().host().unwrap(), compose);
        });
    }

    #[test]
    #[ignore = "needs a live engine socket in ORCA_LIVE_DOCKER_SOCKET"]
    fn live_lists_through_configured_socket() {
        let sock = std::env::var("ORCA_LIVE_DOCKER_SOCKET").expect("ORCA_LIVE_DOCKER_SOCKET");
        let docker = connect(Some(&format!("unix://{sock}")), &Tls::default()).expect("connect");
        let adapter = DockerAdapter::with_client(docker);
        let listed =
            plugin_toolkit::reactor::block_on(async { adapter.list(&ListFilter::default()).await });
        listed.expect("list");
    }

    #[test]
    fn restart_policy_maps_all_variants() {
        assert_eq!(
            map_restart_policy(&sample_restart(RestartPolicyNameEnum::ALWAYS)),
            RestartPolicy::Always
        );
        assert_eq!(
            map_restart_policy(&sample_restart(RestartPolicyNameEnum::UNLESS_STOPPED)),
            RestartPolicy::UnlessStopped
        );
        assert_eq!(
            map_restart_policy(&sample_restart(RestartPolicyNameEnum::ON_FAILURE)),
            RestartPolicy::OnFailure
        );
        assert_eq!(
            map_restart_policy(&sample_restart(RestartPolicyNameEnum::NO)),
            RestartPolicy::No
        );
        assert_eq!(
            map_restart_policy(&sample_restart(RestartPolicyNameEnum::EMPTY)),
            RestartPolicy::No
        );
        assert_eq!(
            map_restart_policy(&DockerRestartPolicy {
                name: None,
                maximum_retry_count: None,
            }),
            RestartPolicy::No
        );
    }

    #[test]
    fn state_maps_all_variants() {
        assert_eq!(
            map_state(ContainerStateStatusEnum::CREATED),
            ContainerState::Created
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::RUNNING),
            ContainerState::Running
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::PAUSED),
            ContainerState::Paused
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::RESTARTING),
            ContainerState::Starting
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::REMOVING),
            ContainerState::Stopping
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::STOPPING),
            ContainerState::Stopping
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::EXITED),
            ContainerState::Exited
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::DEAD),
            ContainerState::Dead
        );
        assert_eq!(
            map_state(ContainerStateStatusEnum::EMPTY),
            ContainerState::Unknown
        );
    }

    fn make_mount(source: &str, dest: &str, rw: bool) -> MountPoint {
        MountPoint {
            typ: None,
            name: None,
            source: Some(source.to_string()),
            destination: Some(dest.to_string()),
            driver: None,
            mode: None,
            rw: Some(rw),
            propagation: None,
        }
    }

    #[test]
    fn mount_maps_rw_and_ro() {
        let m = map_mount(make_mount("/mnt/pool/data", "/data", false))
            .expect("mount with source+dest maps");
        assert_eq!(m.source, PathBuf::from("/mnt/pool/data"));
        assert_eq!(m.target, PathBuf::from("/data"));
        assert!(m.read_only);

        let m = map_mount(make_mount("/mnt/pool/data", "/data", true)).expect("rw mount maps");
        assert!(!m.read_only);
    }

    #[test]
    fn mount_drops_empty_source() {
        // tmpfs mounts surface as empty source.
        let m = map_mount(make_mount("", "/tmp", true));
        assert!(m.is_none());
    }

    #[test]
    fn mount_drops_missing_destination() {
        let m = MountPoint {
            typ: None,
            name: None,
            source: Some("/host".to_string()),
            destination: None,
            driver: None,
            mode: None,
            rw: Some(true),
            propagation: None,
        };
        assert!(map_mount(m).is_none());
    }

    fn full_inspect_response() -> ContainerInspectResponse {
        let mut labels = HashMap::new();
        labels.insert(crate::labels::HEAL.to_string(), "manual".to_string());
        labels.insert(
            "com.docker.compose.project".to_string(),
            "media".to_string(),
        );

        ContainerInspectResponse {
            id: Some(
                "9c2f4a1b8e7d4c5fa1b2c3d4e5f607189c2f4a1b8e7d4c5fa1b2c3d4e5f60718".to_string(),
            ),
            name: Some("/sabnzbd".to_string()),
            state: Some(DockerContainerState {
                status: Some(ContainerStateStatusEnum::EXITED),
                running: Some(false),
                paused: Some(false),
                restarting: Some(false),
                oom_killed: Some(false),
                dead: Some(false),
                pid: Some(0),
                exit_code: Some(137),
                error: Some(String::new()),
                started_at: Some("2026-06-12T01:23:45Z".to_string()),
                finished_at: Some("2026-06-12T02:00:00Z".to_string()),
                health: None,
            }),
            restart_count: Some(2),
            host_config: Some(HostConfig {
                restart_policy: Some(sample_restart(RestartPolicyNameEnum::UNLESS_STOPPED)),
                ..Default::default()
            }),
            config: Some(ContainerConfig {
                image: Some("lscr.io/linuxserver/sabnzbd:latest".to_string()),
                labels: Some(labels),
                ..Default::default()
            }),
            mounts: Some(vec![
                make_mount("/mnt/pool/data", "/data", true),
                make_mount("/mnt/pool/config/sabnzbd", "/config", false),
                make_mount("", "/tmp", true), // tmpfs, should drop
            ]),
            ..Default::default()
        }
    }

    fn ports_from_json(network_settings: &str) -> Vec<PublishedPort> {
        let resp: ContainerInspectResponse = plugin_toolkit::serde_json::from_str(&format!(
            r#"{{"NetworkSettings":{network_settings}}}"#
        ))
        .expect("recorded inspect json parses");
        published_ports(
            resp.network_settings
                .and_then(|n| n.ports)
                .unwrap_or_default(),
        )
    }

    fn published(ip: Option<&str>, host: u16, container: u16, proto: &str) -> PublishedPort {
        PublishedPort {
            host_ip: ip.map(str::to_string),
            host_port: host,
            container_port: container,
            protocol: proto.to_string(),
        }
    }

    #[test]
    fn wildcard_publish_dedupes_ipv4_and_ipv6() {
        let ports = ports_from_json(
            r#"{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"::","HostPort":"8080"}]}}"#,
        );
        assert_eq!(ports, vec![published(None, 8080, 8080, "tcp")]);
    }

    #[test]
    fn empty_host_ip_is_wildcard() {
        let ports = ports_from_json(r#"{"Ports":{"53/udp":[{"HostIp":"","HostPort":"5353"}]}}"#);
        assert_eq!(ports, vec![published(None, 5353, 53, "udp")]);
    }

    #[test]
    fn lan_bind_keeps_its_address() {
        let ports = ports_from_json(
            r#"{"Ports":{"32400/tcp":[{"HostIp":"192.168.1.20","HostPort":"32400"}]}}"#,
        );
        assert_eq!(
            ports,
            vec![published(Some("192.168.1.20"), 32400, 32400, "tcp")]
        );
    }

    #[test]
    fn loopback_bind_keeps_its_address() {
        let ports = ports_from_json(
            r#"{"Ports":{"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"15432"}]}}"#,
        );
        assert_eq!(
            ports,
            vec![published(Some("127.0.0.1"), 15432, 5432, "tcp")]
        );
    }

    #[test]
    fn unpublished_ports_drop_out() {
        let ports = ports_from_json(r#"{"Ports":{"9000/tcp":null,"9001/tcp":[]}}"#);
        assert!(ports.is_empty());
    }

    #[test]
    fn several_bindings_with_different_ips_each_report() {
        let ports = ports_from_json(
            r#"{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"},{"HostIp":"192.168.1.20","HostPort":"8080"}]}}"#,
        );
        assert_eq!(
            ports,
            vec![
                published(Some("127.0.0.1"), 8080, 80, "tcp"),
                published(Some("192.168.1.20"), 8080, 80, "tcp"),
            ]
        );
    }

    #[test]
    fn sctp_protocol_passes_through() {
        let ports = ports_from_json(r#"{"Ports":{"3868/sctp":[{"HostIp":"","HostPort":"3868"}]}}"#);
        assert_eq!(ports, vec![published(None, 3868, 3868, "sctp")]);
    }

    #[test]
    fn port_range_reports_one_row_per_port() {
        let ports = ports_from_json(
            r#"{"Ports":{"7000/tcp":[{"HostIp":"0.0.0.0","HostPort":"7000"}],"7001/tcp":[{"HostIp":"0.0.0.0","HostPort":"7001"}],"7002/tcp":[{"HostIp":"0.0.0.0","HostPort":"7002"}]}}"#,
        );
        assert_eq!(
            ports,
            vec![
                published(None, 7000, 7000, "tcp"),
                published(None, 7001, 7001, "tcp"),
                published(None, 7002, 7002, "tcp"),
            ]
        );
    }

    #[test]
    fn empty_or_non_numeric_host_port_drops_out() {
        let ports = ports_from_json(
            r#"{"Ports":{"80/tcp":[{"HostIp":"","HostPort":""},{"HostIp":"","HostPort":"http"}]}}"#,
        );
        assert!(ports.is_empty());
    }

    #[test]
    fn key_without_protocol_defaults_to_tcp() {
        let ports = ports_from_json(r#"{"Ports":{"80":[{"HostIp":"","HostPort":"8080"}]}}"#);
        assert_eq!(ports, vec![published(None, 8080, 80, "tcp")]);
    }

    #[test]
    fn container_ports_dedupe_binds_differing_only_by_ip() {
        let resp: ContainerInspectResponse = plugin_toolkit::serde_json::from_str(
            r#"{"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"},{"HostIp":"192.168.1.20","HostPort":"8080"}]}}}"#,
        )
        .expect("recorded inspect json parses");
        let ports = container_ports(
            resp.network_settings
                .and_then(|n| n.ports)
                .unwrap_or_default(),
        );
        assert_eq!(
            ports,
            vec![ContainerPort {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".to_string(),
            }]
        );
    }

    #[test]
    fn inspect_carries_published_ports_onto_the_container() {
        let mut resp = full_inspect_response();
        resp.network_settings = plugin_toolkit::serde_json::from_str(
            r#"{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"8081"},{"HostIp":"::","HostPort":"8081"}]}}"#,
        )
        .expect("recorded network settings parse");
        let c = container_from_inspect(resp);
        assert_eq!(
            c.ports,
            vec![ContainerPort {
                host_port: 8081,
                container_port: 8080,
                protocol: "tcp".to_string(),
            }]
        );
    }

    #[test]
    fn container_from_inspect_maps_full_shape() {
        let c = container_from_inspect(full_inspect_response());
        assert_eq!(c.runtime, RuntimeKind::Docker);
        assert_eq!(c.name, "sabnzbd"); // leading / stripped
        assert_eq!(c.state, ContainerState::Exited);
        assert_eq!(c.restart_policy, RestartPolicy::UnlessStopped);
        assert_eq!(
            c.image.as_deref(),
            Some("lscr.io/linuxserver/sabnzbd:latest")
        );
        assert_eq!(c.exit_code, Some(137));
        assert_eq!(c.restart_count, 2);
        assert_eq!(c.started_at.as_deref(), Some("2026-06-12T01:23:45Z"));
        assert_eq!(c.finished_at.as_deref(), Some("2026-06-12T02:00:00Z"));
        assert_eq!(c.mounts.len(), 2);
        let labels_have_heal = c
            .labels
            .iter()
            .any(|(k, v)| k == crate::labels::HEAL && v == "manual");
        assert!(labels_have_heal);
        assert!(c.startup.is_none()); // docker has no ordering
    }

    #[test]
    fn container_from_inspect_handles_zero_value_timestamps() {
        let mut resp = full_inspect_response();
        if let Some(s) = resp.state.as_mut() {
            s.started_at = Some("0001-01-01T00:00:00Z".to_string());
            s.finished_at = Some(String::new());
        }
        let c = container_from_inspect(resp);
        assert!(c.started_at.is_none());
        assert!(c.finished_at.is_none());
    }

    #[test]
    fn container_from_inspect_defaults_missing_restart_policy_to_no() {
        let mut resp = full_inspect_response();
        resp.host_config = Some(HostConfig {
            restart_policy: None,
            ..Default::default()
        });
        let c = container_from_inspect(resp);
        assert_eq!(c.restart_policy, RestartPolicy::No);
    }

    #[test]
    fn labels_match_requires_all_wanted_present() {
        let have = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ];
        assert!(labels_match(&have, &[]));
        assert!(labels_match(&have, &[("a".to_string(), "1".to_string())]));
        assert!(!labels_match(
            &have,
            &[("a".to_string(), "wrong".to_string())]
        ));
        assert!(!labels_match(
            &have,
            &[("missing".to_string(), "x".to_string())]
        ));
    }

    fn server_err(status_code: u16) -> bollard::errors::Error {
        bollard::errors::Error::DockerResponseServerError {
            status_code,
            message: "x".into(),
        }
    }

    #[test]
    fn not_modified_is_recognised_only_for_304() {
        assert!(is_not_modified(&server_err(304)));
        // Anything else must fall through to the normal mapping.
        assert!(!is_not_modified(&server_err(404)));
        assert!(!is_not_modified(&server_err(409)));
        assert!(!is_not_modified(&server_err(500)));
    }

    #[test]
    fn a_304_would_otherwise_be_mapped_to_transport() {
        // Guards the reason `is_not_modified` exists: without filtering it
        // first, an already-started container would surface as a transport
        // failure and make an idempotent start look broken.
        assert!(matches!(
            map_bollard_err(server_err(304)),
            AdapterError::Transport(_)
        ));
    }

    #[test]
    fn write_path_error_statuses_keep_their_classification() {
        assert!(matches!(
            map_bollard_err(server_err(404)),
            AdapterError::NotFound(_)
        ));
        assert!(matches!(
            map_bollard_err(server_err(409)),
            AdapterError::Refused(_)
        ));
    }

    /// One-shot fake Docker Engine on a Unix socket: answers every request
    /// with `status` and records the request lines it saw.
    struct FakeEngine {
        _dir: tempfile::TempDir,
        path: PathBuf,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl FakeEngine {
        fn answering(status: u16) -> Self {
            use std::io::{BufRead, BufReader, Write};
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("docker.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = seen.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        continue;
                    }
                    log.lock()
                        .expect("lock")
                        .push(request_line.trim_end().to_string());
                    let mut header = String::new();
                    while reader
                        .read_line(&mut header)
                        .map(|n| n > 2)
                        .unwrap_or(false)
                    {
                        header.clear();
                    }
                    // 204/304 must not carry a body; error statuses carry
                    // docker's `{"message": ...}` envelope.
                    let body = if status >= 400 {
                        format!(r#"{{"message":"fake {status}"}}"#)
                    } else {
                        String::new()
                    };
                    let response = format!(
                        "HTTP/1.1 {status} Fake\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).expect("write");
                }
            });
            Self {
                _dir: dir,
                path,
                seen,
            }
        }

        fn adapter(&self) -> DockerAdapter {
            let client = Docker::connect_with_unix(
                self.path.to_str().expect("utf8 path"),
                5,
                bollard::API_DEFAULT_VERSION,
            )
            .expect("client");
            DockerAdapter::with_client(client)
        }

        fn requests(&self) -> Vec<String> {
            self.seen.lock().expect("lock").clone()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Write {
        Start,
        Stop,
        Restart,
    }

    impl Write {
        const ALL: [Write; 3] = [Write::Start, Write::Stop, Write::Restart];

        fn path_suffix(self) -> &'static str {
            match self {
                Write::Start => "/containers/abc/start",
                Write::Stop => "/containers/abc/stop",
                Write::Restart => "/containers/abc/restart",
            }
        }

        fn run(self, adapter: &DockerAdapter) -> Result<(), AdapterError> {
            plugin_toolkit::reactor::block_on(async {
                match self {
                    Write::Start => adapter.start("abc").await,
                    Write::Stop => adapter.stop("abc").await,
                    Write::Restart => adapter.restart("abc").await,
                }
            })
        }
    }

    fn run_against(op: Write, status: u16) -> (Result<(), AdapterError>, Vec<String>) {
        let engine = FakeEngine::answering(status);
        let result = op.run(&engine.adapter());
        (result, engine.requests())
    }

    #[test]
    fn writes_post_to_the_engine_and_succeed_on_204() {
        for op in Write::ALL {
            let (result, requests) = run_against(op, 204);
            assert!(result.is_ok(), "{op:?}: {result:?}");
            assert_eq!(requests.len(), 1, "{op:?}: {requests:?}");
            let line = &requests[0];
            assert!(line.starts_with("POST "), "{op:?}: {line}");
            let path = line.split(' ').nth(1).unwrap_or_default();
            assert!(
                path.split('?')
                    .next()
                    .unwrap_or_default()
                    .ends_with(op.path_suffix()),
                "{op:?}: {line}"
            );
        }
    }

    #[test]
    fn start_and_stop_treat_304_as_already_in_state() {
        for op in [Write::Start, Write::Stop] {
            let (result, _) = run_against(op, 304);
            assert!(result.is_ok(), "{op:?}: {result:?}");
        }
    }

    #[test]
    fn writes_map_404_to_not_found() {
        for op in Write::ALL {
            let (result, _) = run_against(op, 404);
            assert!(
                matches!(result, Err(AdapterError::NotFound(_))),
                "{op:?}: {result:?}"
            );
        }
    }

    #[test]
    fn writes_map_409_to_refused() {
        for op in Write::ALL {
            let (result, _) = run_against(op, 409);
            assert!(
                matches!(result, Err(AdapterError::Refused(_))),
                "{op:?}: {result:?}"
            );
        }
    }

    #[test]
    fn writes_map_engine_500_to_transport() {
        for op in Write::ALL {
            let (result, _) = run_against(op, 500);
            assert!(
                matches!(result, Err(AdapterError::Transport(_))),
                "{op:?}: {result:?}"
            );
        }
    }

    #[test]
    fn writes_map_an_unreachable_engine_to_unavailable() {
        // bollard checks the socket exists at construction, so build against a
        // live one and then take the engine away.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gone.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let client = Docker::connect_with_unix(
            path.to_str().expect("utf8 path"),
            5,
            bollard::API_DEFAULT_VERSION,
        )
        .expect("client");
        drop(listener);
        std::fs::remove_file(&path).expect("remove socket");
        let adapter = DockerAdapter::with_client(client);
        for op in Write::ALL {
            let result = op.run(&adapter);
            assert!(
                matches!(result, Err(AdapterError::Unavailable(_))),
                "{op:?}: {result:?}"
            );
        }
    }

    #[test]
    fn adapter_reports_both_prunes_as_supported() {
        let adapter = DockerAdapter::new();
        assert!(adapter.supports_build_cache_prune());
        assert!(adapter.supports_dangling_image_prune());
    }

    #[test]
    fn build_cache_prune_reports_deleted_caches_and_bytes() {
        use crate::test_engine::{FakeEngine, Route};
        let e = FakeEngine::routed(vec![
            Route::new("GET", "/version", 200, r#"{"ApiVersion":"1.52"}"#),
            Route::new(
                "POST",
                "/build/prune",
                200,
                r#"{"CachesDeleted":["x"],"SpaceReclaimed":42}"#,
            ),
        ]);
        let adapter = DockerAdapter::with_client(e.client());
        let r = plugin_toolkit::reactor::block_on(adapter.prune_build_cache(1000, false)).unwrap();
        assert_eq!(
            r,
            PruneReport {
                reclaimed_bytes: 42,
                items: vec!["x".into()],
            }
        );
    }

    #[test]
    fn build_cache_prune_on_an_old_engine_is_refused() {
        use crate::test_engine::{FakeEngine, Route};
        let e = FakeEngine::routed(vec![Route::new(
            "GET",
            "/version",
            200,
            r#"{"ApiVersion":"1.47"}"#,
        )]);
        let adapter = DockerAdapter::with_client(e.client());
        let r = plugin_toolkit::reactor::block_on(adapter.prune_build_cache(1000, false));
        assert!(
            matches!(r, Err(AdapterError::Refused(m)) if m.starts_with("test: ") && m.contains("1.48"))
        );
    }

    fn dangling_engine(remove_status: u16) -> crate::test_engine::FakeEngine {
        use crate::test_engine::{FakeEngine, Route};
        FakeEngine::routed(vec![
            Route::new(
                "GET",
                "/images/json",
                200,
                r#"[{"Id":"sha256:dead","ParentId":"","RepoTags":[],"RepoDigests":[],"Created":0,"Size":100,"SharedSize":-1,"Labels":{},"Containers":-1},{"Id":"sha256:pinned","ParentId":"","RepoTags":["<none>:<none>"],"RepoDigests":["app@sha256:abc"],"Created":0,"Size":50,"SharedSize":-1,"Labels":{},"Containers":-1}]"#,
            ),
            Route::new("GET", "/containers/json", 200, "[]"),
            Route::new(
                "DELETE",
                "/images/sha256:dead",
                remove_status,
                if remove_status == 200 {
                    "[]"
                } else {
                    r#"{"message":"boom"}"#
                },
            ),
            Route::new("DELETE", "/images/sha256:pinned", 200, "[]"),
        ])
    }

    #[test]
    fn dangling_image_prune_with_unknown_refs_keeps_digest_pinned_images() {
        let e = dangling_engine(200);
        let r = plugin_toolkit::reactor::block_on(prune_dangling(&e.client(), "h", None, false))
            .unwrap();
        assert_eq!(
            r,
            PruneReport {
                reclaimed_bytes: 100,
                items: vec!["sha256:dead".into()],
            }
        );
        assert_eq!(e.paths("DELETE"), vec!["/images/sha256:dead"]);
    }

    #[test]
    fn dangling_image_prune_takes_a_pinned_image_no_stack_references() {
        let e = dangling_engine(200);
        let refs = std::collections::HashSet::from(["other@sha256:def".to_string()]);
        let r =
            plugin_toolkit::reactor::block_on(prune_dangling(&e.client(), "h", Some(&refs), true))
                .unwrap();
        assert_eq!(r.items, vec!["sha256:dead", "sha256:pinned"]);
        assert_eq!(r.reclaimed_bytes, 150);
        assert!(e.paths("DELETE").is_empty());
    }

    #[test]
    fn dangling_image_prune_maps_an_engine_failure() {
        let e = dangling_engine(500);
        let r = plugin_toolkit::reactor::block_on(prune_dangling(&e.client(), "h", None, false));
        assert!(
            matches!(&r, Err(AdapterError::Transport(m)) if m.contains("500")),
            "{r:?}"
        );
    }
}
