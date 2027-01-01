use std::path::PathBuf;

use plugin_toolkit::anyhow;
use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{InstanceConfig, PluginInstance, instances};
use plugin_toolkit::prelude::*;
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::container_inspect::RUNTIME_SOCKETS;

pub const DEFAULT_STACKS_ROOT: &str = "/opt/stacks";

#[orca::object]
pub struct DockerInstance {
    #[orca(default)]
    pub socket_path: Option<String>,
    #[orca(default)]
    pub host: Option<String>,
    #[orca(default)]
    pub url: Option<String>,
    #[orca(default)]
    pub stacks_root: Option<String>,
    #[orca(default)]
    pub data_roots: Vec<String>,
    #[orca(default)]
    pub discovery_roots: Vec<String>,
    #[orca(default)]
    pub registries: Vec<String>,
}

impl InstanceConfig for DockerInstance {
    const PLUGIN: &'static str = "docker";
}

#[derive(Debug, Clone, PartialEq)]
pub struct Runtime {
    pub name: String,
    pub socket_path: Option<String>,
    pub host: Option<String>,
    pub url: Option<String>,
    pub stacks_root: Option<String>,
    pub data_roots: Vec<String>,
    pub discovery_roots: Vec<String>,
    pub registries: Vec<String>,
    pub enabled: bool,
}

impl Runtime {
    pub fn docker_host(&self) -> Option<String> {
        if let Some(sock) = &self.socket_path {
            Some(format!(
                "unix://{}",
                plugin_toolkit::path::expand_tilde(sock)
            ))
        } else {
            self.host.clone()
        }
    }
}

impl From<PluginInstance<DockerInstance>> for Runtime {
    fn from(i: PluginInstance<DockerInstance>) -> Self {
        let c = i.config;
        Self {
            name: i.name,
            socket_path: c.socket_path,
            host: c.host,
            url: c.url,
            stacks_root: c.stacks_root,
            data_roots: c.data_roots,
            discovery_roots: c.discovery_roots,
            registries: c.registries,
            enabled: i.enabled,
        }
    }
}

pub fn runtimes() -> Result<Vec<Runtime>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(DockerInstance::PLUGIN);
    let mut all: Vec<Runtime> = instances::<DockerInstance>(&ctx)?
        .into_iter()
        .map(Runtime::from)
        .collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

pub fn runtime(name: &str) -> Result<Option<Runtime>> {
    Ok(runtimes()?.into_iter().find(|r| r.name == name))
}
const HOST_PARENTS: &[&str] = &["/mnt", "/media", "/data", "/home", "/Users"];

pub(crate) fn host_parents() -> Vec<PathBuf> {
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut extra: Vec<PathBuf> = HOST_PARENTS.iter().map(PathBuf::from).collect();
    #[cfg(test)]
    {
        let tmp = std::env::temp_dir();
        extra.push(tmp.clone());
        if let Ok(canonical) = tmp.canonicalize() {
            extra.push(canonical);
        }
    }
    plugin_toolkit::host_paths::allowed_parents(&extra)
}

fn validate_planned_root(kind: &str, root: &str, allowed: &[PathBuf]) -> Result<PathBuf> {
    use std::path::Component;
    let refs: Vec<&std::path::Path> = allowed.iter().map(PathBuf::as_path).collect();
    let path = std::path::Path::new(root);
    if path.is_dir() {
        return Ok(plugin_toolkit::host_paths::validate_root(
            kind, root, &refs,
        )?);
    }
    if !path.is_absolute() {
        anyhow::bail!("{kind} '{root}' is not an absolute path");
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        anyhow::bail!("{kind} '{root}' contains '.' or '..'");
    }
    let mut existing = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        let Some(parent) = existing.parent() else {
            anyhow::bail!("{kind} '{root}' has no existing ancestor directory");
        };
        tail.push(
            existing
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("{kind} '{root}' has no file name"))?,
        );
        existing = parent;
        if existing.is_dir() {
            break;
        }
    }
    let existing_str = existing
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{kind} '{root}' is not valid UTF-8"))?;
    let base = plugin_toolkit::host_paths::validate_root(kind, existing_str, &refs)?;
    Ok(tail.iter().rev().fold(base, |p, n| p.join(n)))
}

pub(crate) fn validated_roots(roots: &[String]) -> Vec<PathBuf> {
    let parents = host_parents();
    roots
        .iter()
        .filter_map(|r| validate_planned_root("stacks_root", r, &parents).ok())
        .collect()
}

pub fn configured_stacks_roots() -> Result<Vec<String>> {
    let mut roots = Vec::new();
    for rt in runtimes()? {
        if let Some(root) = rt.stacks_root
            && !roots.contains(&root)
        {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        roots.push(DEFAULT_STACKS_ROOT.to_string());
    }
    Ok(roots)
}

pub fn validated_stacks_roots() -> Result<Vec<PathBuf>> {
    let parents = host_parents();
    let mut ok = Vec::new();
    for root in configured_stacks_roots()? {
        match validate_planned_root("stacks_root", &root, &parents) {
            Ok(p) => ok.push(p),
            Err(e) => {
                plugin_toolkit::tracing::warn!(error = %e, "docker: configured stacks root ignored");
            }
        }
    }
    Ok(ok)
}

pub fn stacks_roots() -> Result<Vec<String>> {
    Ok(validated_stacks_roots()?
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

pub fn validated_discovery_roots() -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    for rt in runtimes()? {
        for root in rt.discovery_roots {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    let parents = host_parents();
    let allowed: Vec<&std::path::Path> = parents.iter().map(PathBuf::as_path).collect();
    let (ok, bad) = plugin_toolkit::host_paths::valid_roots("discovery_root", &roots, &allowed);
    for e in bad {
        plugin_toolkit::tracing::warn!(error = %e, "docker: stored discovery root ignored");
    }
    Ok(ok
        .iter()
        .filter_map(|r| std::path::Path::new(r).canonicalize().ok())
        .collect())
}

pub fn discovery_roots() -> Result<Vec<String>> {
    Ok(validated_discovery_roots()?
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

pub(crate) fn validate_stacks_root(root: &str) -> Result<()> {
    validate_planned_root("stacks_root", root, &host_parents())?;
    Ok(())
}

pub fn active_host() -> Result<Option<String>> {
    one_engine(runtimes())
}

fn one_engine(read: Result<Vec<Runtime>>) -> Result<Option<String>> {
    let all = read.map_err(|e| e.context("reading docker runtimes"))?;
    let engines: Vec<&Runtime> = all
        .iter()
        .filter(|r| r.enabled && r.docker_host().is_some())
        .collect();
    match engines.as_slice() {
        [] => Ok(None),
        [one] => Ok(one.docker_host()),
        many => {
            let names: Vec<&str> = many.iter().map(|r| r.name.as_str()).collect();
            plugin_toolkit::anyhow::bail!(
                "multiple enabled docker runtimes ({}); enable exactly one",
                names.join(", ")
            )
        }
    }
}

fn first_existing_socket<P: AsRef<str>>(paths: &[P]) -> Option<String> {
    paths
        .iter()
        .map(AsRef::as_ref)
        .find(|p| std::path::Path::new(p).try_exists().unwrap_or(true))
        .map(|p| format!("unix://{p}"))
}

fn socket_candidates(xdg_runtime_dir: Option<&str>, uid: u32) -> Vec<String> {
    let mut out = Vec::new();
    match xdg_runtime_dir.filter(|d| !d.is_empty()) {
        Some(dir) => out.push(format!("{dir}/docker.sock")),
        None => out.push(format!("/run/user/{uid}/docker.sock")),
    }
    out.extend(
        RUNTIME_SOCKETS
            .iter()
            .filter(|p| p.ends_with("/docker.sock"))
            .map(|p| p.to_string()),
    );
    out
}

pub fn docker_absent() -> Result<bool> {
    Ok(resolve_docker_host()?.is_none())
}

pub fn resolve_docker_host() -> Result<Option<String>> {
    if let Some(host) = active_host()? {
        return Ok(Some(host));
    }
    if let Some(host) = std::env::var("DOCKER_HOST").ok().filter(|h| !h.is_empty()) {
        return Ok(Some(host));
    }
    if let Ok(home) = std::env::var("HOME") {
        let colima = format!("{home}/.colima/default/docker.sock");
        if std::path::Path::new(&colima).exists() {
            return Ok(Some(format!("unix://{colima}")));
        }
    }
    let uid = unsafe { libc::geteuid() };
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    Ok(first_existing_socket(&socket_candidates(
        xdg.as_deref(),
        uid,
    )))
}

#[cfg(test)]
mod resolve_tests {
    use super::{first_existing_socket, socket_candidates};

    #[test]
    fn socket_candidates_try_rootless_then_system_sockets() {
        assert_eq!(
            socket_candidates(Some("/run/user/1000"), 1000),
            [
                "/run/user/1000/docker.sock",
                "/var/run/docker.sock",
                "/run/docker.sock"
            ]
        );
        assert_eq!(
            socket_candidates(Some(""), 1001)[0],
            "/run/user/1001/docker.sock"
        );
        assert_eq!(
            socket_candidates(None, 1001)[0],
            "/run/user/1001/docker.sock"
        );
    }

    #[test]
    fn a_socket_behind_an_unreadable_dir_counts_as_present() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let sock = locked.join("docker.sock").to_string_lossy().into_owned();
        assert_eq!(
            first_existing_socket(&["/definitely/not/a/real/docker.sock", sock.as_str()]),
            Some(format!("unix://{sock}"))
        );
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn first_existing_socket_picks_present_path_and_formats_unix() {
        let dir = std::env::temp_dir();
        let present = dir.join("orca-docker-test.sock");
        std::fs::write(&present, b"").unwrap();
        let present = present.to_str().unwrap().to_string();
        let missing = "/definitely/not/a/real/docker.sock";

        assert_eq!(
            first_existing_socket(&[missing, &present]),
            Some(format!("unix://{present}"))
        );
        assert_eq!(first_existing_socket(&[missing]), None);

        std::fs::remove_file(&present).ok();
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    fn engine(name: &str, sock: Option<&str>, enabled: bool) -> Runtime {
        Runtime {
            name: name.into(),
            socket_path: sock.map(Into::into),
            host: None,
            url: None,
            stacks_root: None,
            data_roots: Vec::new(),
            discovery_roots: Vec::new(),
            registries: Vec::new(),
            enabled,
        }
    }

    #[test]
    fn one_enabled_engine_is_the_active_host() {
        let all = [
            engine("a", Some("/a.sock"), true),
            engine("b", Some("/b.sock"), false),
            engine("web", None, true),
        ];
        assert_eq!(
            one_engine(Ok(all.to_vec())).unwrap().as_deref(),
            Some("unix:///a.sock")
        );
        assert_eq!(one_engine(Ok(Vec::new())).unwrap(), None);
    }

    #[test]
    fn an_unreadable_runtime_table_is_an_error() {
        let err = one_engine(Err(plugin_toolkit::anyhow::anyhow!("db down")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("reading docker runtimes"), "{err}");
    }

    #[test]
    fn several_enabled_engines_are_an_error_naming_them() {
        let all = [
            engine("a", Some("/a.sock"), true),
            engine("b", Some("/b.sock"), true),
        ];
        let err = one_engine(Ok(all.to_vec())).unwrap_err().to_string();
        assert!(err.contains("a, b"), "{err}");
    }
}
