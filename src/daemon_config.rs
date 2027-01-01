#![allow(clippy::disallowed_types)]

use std::path::{Path, PathBuf};

use plugin_toolkit::prelude::*;
use plugin_toolkit::privileged::{self, PrivilegedOps};
use plugin_toolkit::process::Command;
use plugin_toolkit::serde_json::{Map, Value};

use crate::init::{self, Init};

const READ_OP: &str = "daemon_config";
const UPDATE_OP: &str = "daemon_config_update";
const CALLER_UID_ENV: &str = "ORCA_CALLER_UID";
const TOOL: &str = "docker.daemon_config";
const UPDATE_TOOL: &str = "docker.daemon_config_update";
const DAEMON_JSON: &str = "etc/docker/daemon.json";
const UNRAID_VERSION: &str = "etc/unraid-version";
const UNRAID_CFG: &str = "boot/config/docker.cfg";
const UNRAID_RC: &str = "etc/rc.d/rc.docker";
const OPTS_KEY: &str = "DOCKER_OPTS";
const MIRRORS: &str = "registry-mirrors";
const INSECURE: &str = "insecure-registries";
const MIRROR_FLAG: &str = "--registry-mirror";
const INSECURE_FLAG: &str = "--insecure-registry";
const MANAGED: [&str; 2] = [MIRRORS, INSECURE];
const CFG_BACKUP: &str = "docker.cfg.bak";
const JSON_BACKUPS_KEPT: usize = 3;
const SHELL_UNSAFE: [char; 6] = ['$', '`', '"', '\'', '\\', ';'];
const SYSTEMCTL: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];
const DOCKERD: [&str; 3] = [
    "/usr/bin/dockerd",
    "/usr/local/bin/dockerd",
    "/usr/sbin/dockerd",
];
const MACOS: &str = "unsupported on macOS: the engine runs inside the colima VM, whose daemon config is edited with `colima start --edit` (the `docker:` section)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    Unraid,
    Standard(Init),
}

impl Host {
    pub fn as_str(self) -> &'static str {
        match self {
            Host::Unraid => "unraid",
            Host::Standard(i) => i.as_str(),
        }
    }
}

pub fn detect(root: &Path) -> Host {
    if root.join(UNRAID_VERSION).is_file() {
        Host::Unraid
    } else {
        Host::Standard(init::detect(root))
    }
}

fn refuse_macos(tool: &str) -> Result<()> {
    if cfg!(target_os = "macos") {
        bail!("{tool}: {MACOS}");
    }
    Ok(())
}

pub fn read_json(root: &Path) -> Result<Map<String, Value>> {
    let Some(text) = read_opt(root, DAEMON_JSON)? else {
        return Ok(Map::new());
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match plugin_toolkit::serde_json::from_str(&text)
        .with_context(|| format!("'/{DAEMON_JSON}' is not valid JSON"))?
    {
        Value::Object(m) => Ok(m),
        _ => bail!("'/{DAEMON_JSON}' is not a JSON object"),
    }
}

pub fn deep_merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

#[orca::object(verbatim, default, eq)]
pub struct DaemonConfigPatch {
    #[orca(default)]
    pub registry_mirrors: Option<Vec<String>>,
    #[orca(default)]
    pub insecure_registries: Option<Vec<String>>,
}

impl DaemonConfigPatch {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(v) = &self.registry_mirrors {
            m.insert(MIRRORS.into(), v.clone().into());
        }
        if let Some(v) = &self.insecure_registries {
            m.insert(INSECURE.into(), v.clone().into());
        }
        Value::Object(m)
    }

    pub fn is_empty(&self) -> bool {
        self.registry_mirrors.is_none() && self.insecure_registries.is_none()
    }
}

fn strings(config: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    match config.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("'{key}' must hold only strings"))
            })
            .collect(),
        Some(_) => bail!("'{key}' must be an array of strings"),
    }
}

fn allowed(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:/[]%".contains(c))
}

fn shown(value: &str) -> String {
    let (scheme, rest) = match value.split_once("://") {
        Some((s, r)) => (format!("{s}://"), r),
        None => (String::new(), value),
    };
    let host = rest.split('/').next().unwrap_or_default();
    format!("{scheme}{host}").escape_debug().to_string()
}

fn no_credentials(what: &str, value: &str) -> Result<()> {
    if value.contains('@') {
        bail!("{what} must not carry credentials; use `docker login` for the registry");
    }
    Ok(())
}

pub fn mirror_authority(url: &str) -> Result<(&str, &str)> {
    no_credentials("a mirror", url)?;
    if !allowed(url) {
        bail!(
            "mirror '{}' may hold only ASCII letters, digits and . - _ : / [ ] %",
            shown(url)
        );
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow!("mirror '{}' is not a URL", shown(url)))?;
    if scheme != "http" && scheme != "https" {
        bail!("mirror '{}' must be http or https", shown(url));
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.starts_with(':') {
        bail!("mirror '{}' has no host", shown(url));
    }
    Ok((scheme, authority))
}

pub fn validate(config: &Map<String, Value>) -> Result<()> {
    let mirrors = strings(config, MIRRORS)?;
    let insecure = strings(config, INSECURE)?;
    for r in &insecure {
        no_credentials("an insecure registry", r)?;
        if !allowed(r) {
            bail!(
                "insecure registry '{}' may hold only ASCII letters, digits and . - _ : / [ ] %",
                shown(r)
            );
        }
    }
    for m in &mirrors {
        let (scheme, authority) = mirror_authority(m)?;
        if scheme == "http" && !insecure.iter().any(|r| r == authority) {
            bail!(
                "http mirror '{}' needs '{}' in insecure_registries; add it to the same update",
                shown(m),
                authority.escape_debug()
            );
        }
    }
    Ok(())
}

fn bracketed_ipv6(value: &str) -> bool {
    let rest = value.split_once("://").map_or(value, |(_, r)| r);
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if path.contains(['[', ']']) {
        return false;
    }
    let Some((ip, port)) = authority.strip_prefix('[').and_then(|a| a.split_once(']')) else {
        return false;
    };
    ip.parse::<std::net::Ipv6Addr>().is_ok()
        && (port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())))
}

fn unraid_brackets(config: &Map<String, Value>) -> Result<()> {
    for key in MANAGED {
        if let Some(bad) = strings(config, key)?
            .iter()
            .find(|v| v.contains(['[', ']']) && !bracketed_ipv6(v))
        {
            bail!(
                "{UPDATE_TOOL}: refused on Unraid: '{key}' value '{}' holds '[' or ']' outside a bracketed IPv6 host, which the shell sourcing '/{UNRAID_CFG}' would glob",
                shown(bad)
            );
        }
    }
    Ok(())
}

#[orca::object(rename_all = "camelCase", partial_eq)]
pub struct KeyChange {
    pub key: String,
    #[orca(default)]
    pub before: Option<Value>,
    #[orca(default)]
    pub after: Option<Value>,
}

pub fn diff(before: &Map<String, Value>, after: &Map<String, Value>) -> Vec<KeyChange> {
    let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| KeyChange {
            key: k.clone(),
            before: before.get(k).cloned(),
            after: after.get(k).cloned(),
        })
        .collect()
}

pub fn parse_opts(opts: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut mirrors, mut insecure, mut rest) = (Vec::new(), Vec::new(), Vec::new());
    let mut words = opts.split_whitespace().peekable();
    while let Some(w) = words.next() {
        let (flag, inline) = match w.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (w, None),
        };
        let into = match flag {
            MIRROR_FLAG => &mut mirrors,
            INSECURE_FLAG => &mut insecure,
            _ => {
                rest.push(w.to_owned());
                continue;
            }
        };
        let next = || words.next_if(|n| !n.starts_with('-')).map(str::to_owned);
        if let Some(v) = inline.or_else(next) {
            into.push(v);
        }
    }
    (mirrors, insecure, rest)
}

fn opts_of(cfg: &str) -> String {
    cfg.lines()
        .rev()
        .find_map(|l| init::assignment(l, OPTS_KEY))
        .map(|(v, _)| v.to_owned())
        .unwrap_or_default()
}

pub fn set_opts(cfg: &str, mirrors: &[String], insecure: &[String]) -> Result<String> {
    let (_, _, mut words) = parse_opts(&opts_of(cfg));
    words.extend(mirrors.iter().map(|m| format!("{MIRROR_FLAG}={m}")));
    words.extend(insecure.iter().map(|r| format!("{INSECURE_FLAG}={r}")));
    if let Some(bad) = words.iter().find(|w| {
        w.chars()
            .any(|c| c.is_whitespace() || SHELL_UNSAFE.contains(&c))
    }) {
        bail!(
            "{UPDATE_TOOL}: refused: {OPTS_KEY} word '{}' would be interpreted by the shell that sources '/{UNRAID_CFG}'",
            bad.escape_debug()
        );
    }
    Ok(init::set_var(cfg, OPTS_KEY, &words.join(" ")))
}

fn sources_cfg(rc: &str) -> bool {
    rc.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .any(|l| {
            [". ", "source "].iter().any(|cmd| {
                ["$DOCKER_CFG", "\"$DOCKER_CFG\"", "${DOCKER_CFG}"]
                    .iter()
                    .any(|v| l.contains(&format!("{cmd}{v}")))
            })
        })
}

fn read_opt(root: &Path, rel: &str) -> Result<Option<String>> {
    let path = root.join(rel);
    match read_nofollow(&path) {
        Ok(b) => String::from_utf8(b)
            .map(Some)
            .with_context(|| format!("'/{rel}' is not UTF-8")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => bail!(
            "refused: '{}' is a symlink; point it at a real file first",
            path.display()
        ),
        Err(e) => Err(e).with_context(|| format!("failed to read '/{rel}'")),
    }
}

fn unraid_cfg(root: &Path) -> Result<String> {
    let rc = read_opt(root, UNRAID_RC)?.unwrap_or_default();
    if !rc.contains(OPTS_KEY) || !sources_cfg(&rc) {
        bail!(
            "{UPDATE_TOOL}: refused on Unraid: '/{UNRAID_RC}' does not source DOCKER_CFG and pass {OPTS_KEY} to dockerd, so the change cannot be persisted and '/{DAEMON_JSON}' is rebuilt at boot"
        );
    }
    read_opt(root, UNRAID_CFG)?.ok_or_else(|| {
        anyhow!(
            "{UPDATE_TOOL}: refused on Unraid: '/{UNRAID_CFG}' is missing; enable Docker in Settings > Docker first so its settings live on the flash"
        )
    })
}

fn flags_json(mirrors: Vec<String>, insecure: Vec<String>) -> Map<String, Value> {
    let mut m = Map::new();
    if !mirrors.is_empty() {
        m.insert(MIRRORS.into(), mirrors.into());
    }
    if !insecure.is_empty() {
        m.insert(INSECURE.into(), insecure.into());
    }
    m
}

fn conflicts(json: &Map<String, Value>, flags: &Map<String, Value>) -> Vec<String> {
    MANAGED
        .iter()
        .filter_map(|k| match (json.get(*k), flags.get(*k)) {
            (Some(a), Some(b)) if a != b => Some(format!(
                "'{k}' differs: /{DAEMON_JSON} has {a}, {OPTS_KEY} in /{UNRAID_CFG} has {b}"
            )),
            _ => None,
        })
        .collect()
}

fn merged(base: &Map<String, Value>, patch: &DaemonConfigPatch) -> Map<String, Value> {
    let mut v = Value::Object(base.clone());
    deep_merge(&mut v, &patch.to_json());
    let Value::Object(mut m) = v else {
        unreachable!()
    };
    for k in MANAGED {
        if m.get(k)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            m.remove(k);
        }
    }
    m
}

#[orca::object(rename_all = "camelCase", partial_eq)]
pub struct FileWrite {
    pub path: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub host: Host,
    pub current: Map<String, Value>,
    pub effective: Map<String, Value>,
    pub writes: Vec<FileWrite>,
    pub candidate: Option<String>,
    pub conflicts: Vec<String>,
}

fn pretty(m: &Map<String, Value>) -> Result<String> {
    if m.is_empty() {
        return Ok(String::new());
    }
    Ok(plugin_toolkit::serde_json::to_string_pretty(m)? + "\n")
}

fn write_if_changed(writes: &mut Vec<FileWrite>, rel: &str, before: String, after: String) {
    if before != after {
        writes.push(FileWrite {
            path: format!("/{rel}"),
            before,
            after,
        });
    }
}

pub fn plan(root: &Path, patch: &DaemonConfigPatch) -> Result<Plan> {
    let host = detect(root);
    let json = read_json(root)?;
    let json_text = read_opt(root, DAEMON_JSON)?.unwrap_or_default();
    let mut writes = Vec::new();
    let (current, effective, candidate, conflicts) = match host {
        Host::Unraid => {
            let raw = unraid_cfg(root)?;
            let crlf = raw.contains("\r\n");
            let cfg = if crlf {
                raw.replace("\r\n", "\n")
            } else {
                raw.clone()
            };
            if cfg.lines().any(|l| {
                l.trim_start().starts_with(&format!("{OPTS_KEY}="))
                    && init::assignment(l, OPTS_KEY).is_none()
            }) {
                bail!(
                    "{UPDATE_TOOL}: refused on Unraid: a {OPTS_KEY} line in '/{UNRAID_CFG}' spans lines or has an unterminated quote; fix it by hand first"
                );
            }
            let (mirrors, insecure, _) = parse_opts(&opts_of(&cfg));
            let flags = flags_json(mirrors, insecure);
            let conflicts = conflicts(&json, &flags);
            let mut current = json.clone();
            current.extend(flags.clone());
            let effective = merged(&current, patch);
            validate(&effective)?;
            unraid_brackets(&effective)?;
            let mut stripped = json.clone();
            for k in MANAGED {
                stripped.remove(k);
            }
            if stripped != json {
                write_if_changed(&mut writes, DAEMON_JSON, json_text, pretty(&stripped)?);
            }
            let wanted = flags_json(
                strings(&effective, MIRRORS)?,
                strings(&effective, INSECURE)?,
            );
            if wanted != flags {
                let mut new_cfg = set_opts(
                    &cfg,
                    &strings(&effective, MIRRORS)?,
                    &strings(&effective, INSECURE)?,
                )?;
                if crlf {
                    new_cfg = new_cfg.replace('\n', "\r\n");
                }
                write_if_changed(&mut writes, UNRAID_CFG, raw, new_cfg);
            }
            let mut candidate = stripped;
            candidate.extend(wanted);
            (current, effective, candidate, conflicts)
        }
        Host::Standard(_) => {
            let effective = merged(&json, patch);
            validate(&effective)?;
            if effective != json {
                write_if_changed(&mut writes, DAEMON_JSON, json_text, pretty(&effective)?);
            }
            let candidate = effective.clone();
            (json, effective, candidate, Vec::new())
        }
    };
    let candidate = if writes.is_empty() {
        None
    } else {
        Some(plugin_toolkit::serde_json::to_string_pretty(&candidate)? + "\n")
    };
    Ok(Plan {
        host,
        current,
        effective,
        writes,
        candidate,
        conflicts,
    })
}

fn backup_path(path: &Path, ts: u128) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!("{name}.bak-{ts}"))
}

fn prune_backups(path: &Path) -> Result<()> {
    let dir = path.parent().unwrap_or(path);
    let prefix = format!(
        "{}.bak-",
        path.file_name().unwrap_or_default().to_string_lossy()
    );
    let mut found: Vec<(u128, PathBuf)> = std::fs::read_dir(dir)?
        .filter_map(|e| {
            let e = e.ok()?;
            let ts = e
                .file_name()
                .to_str()?
                .strip_prefix(&prefix)?
                .parse()
                .ok()?;
            Some((ts, e.path()))
        })
        .collect();
    found.sort();
    let excess = found.len().saturating_sub(JSON_BACKUPS_KEPT);
    for (_, old) in found.into_iter().take(excess) {
        std::fs::remove_file(&old)
            .with_context(|| format!("failed to prune '{}'", old.display()))?;
    }
    Ok(())
}

fn read_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut buf = Vec::new();
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .read_to_end(&mut buf)?;
    Ok(buf)
}

struct Written {
    path: PathBuf,
    mode: u32,
    bak: Option<PathBuf>,
    fresh_bak: bool,
}

fn write_one(root: &Path, w: &FileWrite, ts: u128, done: &mut Vec<Written>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let path = root.join(w.path.trim_start_matches('/'));
    let is_cfg = w.path == format!("/{UNRAID_CFG}");
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("failed to stat '{}'", path.display())),
    };
    if meta.as_ref().is_some_and(|m| m.file_type().is_symlink()) {
        bail!(
            "refused: '{}' is a symlink; point it at a real file first",
            path.display()
        );
    }
    let mode = meta
        .as_ref()
        .map_or(0o644, |m| m.permissions().mode() & 0o7777);
    match &meta {
        Some(_) => {
            let original = read_nofollow(&path)
                .with_context(|| format!("failed to read '{}'", path.display()))?;
            if is_cfg {
                let bak = path.with_file_name(CFG_BACKUP);
                init::write_atomic(&bak, &String::from_utf8_lossy(&original), mode)?;
                done.push(Written {
                    path: path.clone(),
                    mode,
                    bak: Some(bak),
                    fresh_bak: false,
                });
            } else {
                let bak = backup_path(&path, ts);
                let mut f = init::create_new(&bak, mode)
                    .with_context(|| format!("failed to create '{}'", bak.display()))?;
                if let Err(e) = f.write_all(&original).and_then(|()| f.sync_all()) {
                    let _removed = std::fs::remove_file(&bak);
                    return Err(e)
                        .with_context(|| format!("failed to back up '{}'", path.display()));
                }
                done.push(Written {
                    path: path.clone(),
                    mode,
                    bak: Some(bak),
                    fresh_bak: true,
                });
            }
        }
        None => {
            done.push(Written {
                path: path.clone(),
                mode,
                bak: None,
                fresh_bak: false,
            });
        }
    }
    init::write_atomic(&path, &w.after, mode)
}

fn rollback(done: &[Written]) -> Vec<String> {
    done.iter()
        .rev()
        .filter_map(|w| {
            let result = match &w.bak {
                Some(b) => std::fs::read_to_string(b)
                    .context("failed to read the backup")
                    .and_then(|t: String| init::write_atomic(&w.path, &t, w.mode))
                    .and_then(|()| {
                        if w.fresh_bak {
                            std::fs::remove_file(b)?;
                        }
                        Ok(())
                    }),
                None => match std::fs::remove_file(&w.path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        Err(e).context("failed to remove")
                    }
                    _ => Ok(()),
                },
            };
            result
                .err()
                .map(|e| format!("'{}': {e:#}", w.path.display()))
        })
        .collect()
}

pub async fn apply<F, Fut>(
    root: &Path,
    writes: &[FileWrite],
    candidate: Option<&str>,
    ts: u128,
    check: F,
) -> Result<(Vec<String>, Option<String>, Vec<String>)>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    use std::io::Write;
    let mut validated = None;
    if let Some(c) = candidate {
        let path = root.join(DAEMON_JSON).with_file_name(format!(
            ".daemon.json.orca-candidate-{}-{ts}",
            std::process::id()
        ));
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let written = (|| -> std::io::Result<()> {
            let mut f = init::create_new(&path, 0o600)?;
            f.write_all(c.as_bytes())?;
            f.sync_all()
        })();
        let checked = match written.context("failed to write the candidate config") {
            Ok(()) => check(path.clone()).await,
            Err(e) => Err(e),
        };
        let _removed = std::fs::remove_file(&path);
        validated = Some(checked.with_context(|| {
            format!("{UPDATE_TOOL}: the new daemon config failed validation; nothing was written")
        })?);
    }
    let mut done = Vec::new();
    for w in writes {
        if let Err(e) = write_one(root, w, ts, &mut done) {
            let failed = rollback(&done);
            if failed.is_empty() {
                bail!("{UPDATE_TOOL}: {e:#}; rolled back");
            }
            bail!(
                "{UPDATE_TOOL}: {e:#}; rollback failed for {}",
                failed.join(", ")
            );
        }
    }
    let warnings = done
        .iter()
        .filter(|w| w.fresh_bak)
        .filter_map(|w| prune_backups(&w.path).err())
        .map(|e| format!("backups kept: {e:#}"))
        .collect();
    let backups = done
        .into_iter()
        .filter_map(|w| w.bak.map(|b| b.display().to_string()))
        .collect();
    Ok((backups, validated, warnings))
}

async fn dockerd_validate(candidate: PathBuf) -> Result<String> {
    let Some(bin) = DOCKERD.iter().find(|b| Path::new(b).exists()) else {
        return Ok("skipped: dockerd not found".into());
    };
    let path = candidate.display().to_string();
    let out = Command::new(*bin)
        .args(["--validate", "--config-file", path.as_str()])
        .output()
        .await
        .context("failed to spawn dockerd --validate")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success {
        bail!("dockerd --validate: {}", text.trim());
    }
    Ok(format!("dockerd --validate: {}", text.trim()))
}

fn systemctl() -> &'static str {
    SYSTEMCTL
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or(SYSTEMCTL[1])
}

pub fn restart_command(host: Host) -> Result<Vec<&'static str>> {
    match host {
        Host::Unraid => Ok(vec!["/etc/rc.d/rc.docker", "restart"]),
        Host::Standard(Init::Systemd) => Ok(vec![systemctl(), "restart", "docker"]),
        Host::Standard(Init::OpenRc) => Ok(vec!["/sbin/rc-service", "docker", "restart"]),
        Host::Standard(Init::Other) => {
            bail!(
                "{UPDATE_TOOL}: no known init system on this host, so dockerd cannot be restarted; restart it by hand or omit `restart`"
            )
        }
    }
}

async fn run_restart(cmd: &[&str]) -> Result<String> {
    let out = Command::new(cmd[0])
        .args(&cmd[1..])
        .output()
        .await
        .with_context(|| format!("failed to spawn {}", cmd.join(" ")))?;
    if !out.status.success {
        bail!(
            "{UPDATE_TOOL}: `{}` failed: {}",
            cmd.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

async fn running_containers() -> std::result::Result<Vec<String>, String> {
    let docker = &crate::registration::adapter()
        .client()
        .map_err(|e| e.to_string())?;
    let list = docker
        .list_containers(None::<bollard::query_parameters::ListContainersOptions>)
        .await
        .map_err(|e| e.to_string())?;
    let mut names: Vec<String> = list
        .into_iter()
        .filter_map(|c| c.names?.into_iter().next())
        .map(|n| n.trim_start_matches('/').to_owned())
        .collect();
    names.sort();
    Ok(names)
}

pub fn restart_warning(running: &std::result::Result<Vec<String>, String>) -> String {
    match running {
        Ok(names) if names.is_empty() => {
            "restarting dockerd stops every container; none is running now".into()
        }
        Ok(names) => format!(
            "restarting dockerd stops every container; {} running now: {}",
            names.len(),
            names.join(", ")
        ),
        Err(e) => format!(
            "restarting dockerd stops every container; the running ones could not be listed: {e}"
        ),
    }
}

fn redacted(m: &Map<String, Value>) -> Value {
    plugin_toolkit::scrub::redact_json(Value::Object(m.clone()))
}

fn scrubbed(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|l| plugin_toolkit::scrub::scrub_line(l).into_owned())
        .collect()
}

fn scrub_write(w: &FileWrite) -> FileWrite {
    FileWrite {
        path: w.path.clone(),
        before: scrubbed(&w.before),
        after: scrubbed(&w.after),
    }
}

fn scrub_change(c: KeyChange) -> KeyChange {
    KeyChange {
        key: c.key,
        before: c.before.map(plugin_toolkit::scrub::redact_json),
        after: c.after.map(plugin_toolkit::scrub::redact_json),
    }
}

#[orca::object(args)]
pub struct DockerDaemonConfigArgs {}

#[orca::object(rename_all = "camelCase")]
pub struct DaemonConfigDetail {
    pub host: String,
    pub path: String,

    pub daemon_json: Value,

    #[orca(default)]
    pub persisted_in: Option<String>,

    pub effective: Value,

    #[orca(default)]
    pub conflicts: Vec<String>,
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn caller_uid(raw: Option<&str>) -> Option<u32> {
    raw?.parse().ok()
}

fn authorize_privileged(caller: Option<u32>, euid_root: bool) -> Result<()> {
    plugin_toolkit::anyhow::ensure!(
        euid_root,
        "{} must run as root",
        privileged::PRIVILEGED_FLAG
    );
    plugin_toolkit::anyhow::ensure!(
        caller.is_some(),
        "{CALLER_UID_ENV} is missing or invalid; refusing every privileged op"
    );
    Ok(())
}

pub fn privileged_ops() -> PrivilegedOps {
    PrivilegedOps::new()
        .op(READ_OP, |(): ()| async {
            authorize_privileged(
                caller_uid(std::env::var(CALLER_UID_ENV).ok().as_deref()),
                is_root(),
            )?;
            refuse_macos(TOOL)?;
            Ok(plugin_toolkit::serde_json::to_string(&detail(Path::new(
                "/",
            ))?)?)
        })
        .op(UPDATE_OP, |args: DockerDaemonConfigUpdateArgs| async move {
            authorize_privileged(
                caller_uid(std::env::var(CALLER_UID_ENV).ok().as_deref()),
                is_root(),
            )?;
            refuse_macos(UPDATE_TOOL)?;
            Ok(plugin_toolkit::serde_json::to_string(
                &update(Path::new("/"), &args).await?,
            )?)
        })
}

pub fn detail(root: &Path) -> Result<DaemonConfigDetail> {
    let host = detect(root);
    let json = read_json(root)?;
    let (persisted_in, effective, conflicts) = match host {
        Host::Unraid => {
            let cfg = read_opt(root, UNRAID_CFG)?.unwrap_or_default();
            let (mirrors, insecure, _) = parse_opts(&opts_of(&cfg));
            let flags = flags_json(mirrors, insecure);
            let conflicts = conflicts(&json, &flags);
            let mut effective = json.clone();
            effective.extend(flags);
            (Some(format!("/{UNRAID_CFG}")), effective, conflicts)
        }
        Host::Standard(_) => (None, json.clone(), Vec::new()),
    };
    Ok(DaemonConfigDetail {
        host: host.as_str().to_owned(),
        path: format!("/{DAEMON_JSON}"),
        daemon_json: redacted(&json),
        persisted_in,
        effective: redacted(&effective),
        conflicts,
    })
}

#[orca::object(args)]
pub struct DockerDaemonConfigUpdateArgs {
    #[arg(long, value_delimiter = ',')]
    #[orca(default)]
    pub registry_mirrors: Option<Vec<String>>,

    #[arg(long, value_delimiter = ',')]
    #[orca(default)]
    pub insecure_registries: Option<Vec<String>>,

    #[arg(long)]
    #[orca(default)]
    pub restart: bool,

    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[orca::object(rename_all = "camelCase")]
pub struct DaemonConfigUpdateOutput {
    pub dry_run: bool,

    pub host: String,

    pub changes: Vec<KeyChange>,

    pub writes: Vec<FileWrite>,
    #[orca(default)]
    pub backups: Vec<String>,

    #[orca(default)]
    pub validated: Option<String>,

    #[orca(default)]
    pub conflicts: Vec<String>,

    #[orca(default)]
    pub restart_warning: Option<String>,
    pub restarted: bool,

    #[orca(default)]
    pub restart_error: Option<String>,
    #[orca(default)]
    pub warnings: Vec<String>,
}

fn require_patch(args: &DockerDaemonConfigUpdateArgs) -> Result<()> {
    if args.registry_mirrors.is_none() && args.insecure_registries.is_none() {
        bail!("{UPDATE_TOOL}: pass registry_mirrors and/or insecure_registries");
    }
    Ok(())
}

pub async fn update(
    root: &Path,
    args: &DockerDaemonConfigUpdateArgs,
) -> Result<DaemonConfigUpdateOutput> {
    let patch = DaemonConfigPatch {
        registry_mirrors: args.registry_mirrors.clone(),
        insecure_registries: args.insecure_registries.clone(),
    };
    require_patch(args)?;
    let plan = plan(root, &patch)?;
    let restart_cmd = if args.restart {
        Some(restart_command(plan.host)?)
    } else {
        None
    };
    let changes = diff(&plan.current, &plan.effective)
        .into_iter()
        .map(scrub_change)
        .collect();
    let changed = !plan.writes.is_empty();
    let restart_warning = if changed {
        Some(restart_warning(&running_containers().await))
    } else {
        None
    };
    let mut out = DaemonConfigUpdateOutput {
        dry_run: args.dry_run,
        host: plan.host.as_str().to_owned(),
        changes,
        writes: plan.writes.iter().map(scrub_write).collect(),
        backups: Vec::new(),
        validated: None,
        conflicts: plan.conflicts.clone(),
        restart_warning,
        restarted: false,
        restart_error: None,
        warnings: Vec::new(),
    };
    if args.dry_run {
        return Ok(out);
    }
    if !changed {
        return Ok(out);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let (backups, validated, warnings) = apply(
        root,
        &plan.writes,
        plan.candidate.as_deref(),
        ts,
        dockerd_validate,
    )
    .await?;
    plugin_toolkit::tracing::info!(
        target: "docker::daemon_config",
        host = plan.host.as_str(),
        effective = %redacted(&plan.effective),
        "daemon config written"
    );
    out.backups = backups;
    out.validated = validated;
    out.warnings = warnings;
    if let Some(cmd) = restart_cmd {
        match run_restart(&cmd).await {
            Ok(_) => out.restarted = true,
            Err(e) => out.restart_error = Some(format!("{e:#}")),
        }
    }
    Ok(out)
}
