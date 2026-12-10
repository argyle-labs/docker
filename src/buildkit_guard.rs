//! `docker.buildkit_guard`: leaked buildx builders and oversized BuildKit
//! caches, and the data root's disk use.
//!
//! "Anonymous" is a naming convention, not a buildx property: a builder named
//! `builder-<uuid>` (what `docker/setup-buildx-action` and an unnamed
//! `buildx create` produce). Any other name is a named builder and is never
//! removed, only pruned.
//!
//! Disk pressure only reports; it never changes what cleanup does.
//!
//! Cache size is `du` inside the builder: the engine's verbose disk usage
//! also sizes every image and takes over a minute on a busy host.
#![allow(clippy::disallowed_types)]

use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::exec::{CreateExecOptions, StartExecOptions};
use bollard::models::{ContainerInspectResponse, ContainerSummary};
use bollard::query_parameters::{
    InspectContainerOptionsBuilder, ListContainersOptionsBuilder, RemoveContainerOptionsBuilder,
    RemoveVolumeOptionsBuilder, StopContainerOptionsBuilder,
};
use plugin_toolkit::containers::RuntimeAdapter;
use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;

const TOOL: &str = "docker.buildkit_guard";
pub const PROVIDER: &str = "docker";

const BUILDER_PREFIX: &str = "buildx_buildkit_";
const ANONYMOUS_BUILDER_PREFIX: &str = "buildx_buildkit_builder-";
const BUILDKIT_STATE_DIR: &str = "/var/lib/buildkit";
const POLICY_TOOL: &str = "system.remediation.get";

const DEFAULT_WARN_PCT: u8 = 80;
const DEFAULT_CRIT_PCT: u8 = 90;
const DEFAULT_IDLE_HOURS: u64 = 6;
const DEFAULT_CACHE_CAP_GB: u64 = 20;
const MAX_IDLE_HOURS: u64 = 24 * 365;
const MAX_CACHE_CAP_GB: u64 = 1 << 20;
const GB: i64 = 1 << 30;
const MB: i64 = 1 << 20;

/// Under orca's 35 s plugin call timeout, scan and apply together.
const BUDGET: Duration = Duration::from_secs(25);
const STOP_GRACE_SECS: i32 = 5;
const STOP_MARGIN: Duration = Duration::from_secs(3);
const STOP_NEEDS: Duration =
    Duration::from_secs(STOP_GRACE_SECS as u64).saturating_add(STOP_MARGIN);
const MIN_PRUNE_TIME: Duration = Duration::from_secs(3);
const POLICY_LIMIT: Duration = Duration::from_secs(5);
/// Exit codes of a command the shell cannot find or run.
const NOT_FOUND: [i64; 2] = [126, 127];

pub fn is_builder(name: &str) -> bool {
    name.trim_start_matches('/').starts_with(BUILDER_PREFIX)
}

pub fn is_anonymous_builder(name: &str) -> bool {
    let Some(rest) = name
        .trim_start_matches('/')
        .strip_prefix(ANONYMOUS_BUILDER_PREFIX)
    else {
        return false;
    };
    const UUID_LEN: usize = 36;
    if rest.len() <= UUID_LEN || !rest.is_char_boundary(UUID_LEN) {
        return false;
    }
    let (uuid, node) = rest.split_at(UUID_LEN);
    is_uuid(uuid) && node.bytes().all(|b| b.is_ascii_digit())
}

fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, len)| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn state_volume_name(container: &str) -> String {
    format!("{}_state", container.trim_start_matches('/'))
}

fn basename(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or_default()
}

/// Whether a `docker top` command line is the builder's init, entrypoint or
/// `buildkitd` itself.
pub fn is_builder_daemon(cmd: &str) -> bool {
    let mut tokens = cmd.split_whitespace().map(basename);
    match tokens.next() {
        Some("buildkitd" | "buildkitd-entrypoint" | "docker-init" | "tini") => true,
        Some("sh" | "ash" | "bash") => tokens.next() == Some("buildkitd-entrypoint"),
        _ => false,
    }
}

/// Newest change in a builder's BuildKit state, as read inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    At(i64),
    Unknown,
    /// The image lacks `timeout` or `find`, so activity can never be read.
    ProbeUnavailable,
}

impl Activity {
    pub fn from_exec(exit: Option<i64>, stdout: &str) -> Self {
        match exit {
            Some(code) if NOT_FOUND.contains(&code) => Self::ProbeUnavailable,
            Some(0) => stdout.trim().parse().map_or(Self::Unknown, Self::At),
            _ => Self::Unknown,
        }
    }

    fn at(self) -> Option<i64> {
        match self {
            Self::At(t) => Some(t),
            _ => None,
        }
    }
}

/// Unknown BuildKit activity is busy.
pub fn is_busy(processes: &[String], activity: Activity) -> bool {
    processes.iter().any(|p| !is_builder_daemon(p)) || activity.at().is_none()
}

/// Why an anonymous builder must be kept, checked right before its stop.
pub fn keep_reason(
    b: &Builder,
    now: i64,
    limits: &Limits,
    remaining: Duration,
) -> Option<&'static str> {
    if b.paused {
        Some("it is paused; an operator may have paused it")
    } else if b.busy || !b.idle_since.is_some_and(|t| now - t >= limits.idle_secs) {
        Some("it showed BuildKit activity on the re-check")
    } else if b.running && remaining < STOP_NEEDS {
        Some("not enough time left to stop it; next run")
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builder {
    pub id: String,
    pub name: String,
    pub running: bool,
    pub paused: bool,
    pub busy: bool,
    pub probe_unavailable: bool,
    pub idle_since: Option<i64>,
    pub state_volume: Option<String>,
    pub state_bytes: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub warn_pct: u8,
    pub crit_pct: u8,
    pub idle_secs: i64,
    pub cache_cap_bytes: i64,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        warn_pct: DEFAULT_WARN_PCT,
        crit_pct: DEFAULT_CRIT_PCT,
        idle_secs: (DEFAULT_IDLE_HOURS * 3600) as i64,
        cache_cap_bytes: DEFAULT_CACHE_CAP_GB as i64 * GB,
    };

    pub fn new(
        warn_pct: Option<u8>,
        crit_pct: Option<u8>,
        idle_hours: Option<u64>,
        cache_cap_gb: Option<u64>,
    ) -> Result<Self> {
        let warn_pct = warn_pct.unwrap_or(DEFAULT_WARN_PCT);
        let crit_pct = crit_pct.unwrap_or(DEFAULT_CRIT_PCT);
        plugin_toolkit::anyhow::ensure!(
            warn_pct < crit_pct && crit_pct <= 100,
            "{TOOL}: need warnPct < critPct <= 100, got {warn_pct} and {crit_pct}"
        );
        let idle_hours = idle_hours.unwrap_or(DEFAULT_IDLE_HOURS);
        plugin_toolkit::anyhow::ensure!(
            (1..=MAX_IDLE_HOURS).contains(&idle_hours),
            "{TOOL}: idleHours must be 1 to {MAX_IDLE_HOURS}, got {idle_hours}"
        );
        let cache_cap_gb = cache_cap_gb.unwrap_or(DEFAULT_CACHE_CAP_GB);
        plugin_toolkit::anyhow::ensure!(
            (1..=MAX_CACHE_CAP_GB).contains(&cache_cap_gb),
            "{TOOL}: cacheCapGb must be 1 to {MAX_CACHE_CAP_GB}, got {cache_cap_gb}"
        );
        let checked = |v: u64, unit: i64| i64::try_from(v).ok().and_then(|v| v.checked_mul(unit));
        Ok(Self {
            warn_pct,
            crit_pct,
            idle_secs: checked(idle_hours, 3600)
                .ok_or_else(|| anyhow!("{TOOL}: idleHours overflows"))?,
            cache_cap_bytes: checked(cache_cap_gb, GB)
                .ok_or_else(|| anyhow!("{TOOL}: cacheCapGb overflows"))?,
        })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    RemoveBuilder {
        id: String,
        name: String,
        volume: Option<String>,
    },
    PruneCache {
        id: String,
        name: String,
        volume: String,
        bytes: i64,
    },
}

impl Action {
    fn name(&self) -> &str {
        match self {
            Self::RemoveBuilder { name, .. } | Self::PruneCache { name, .. } => name,
        }
    }

    /// The least time left in which this action may start and still finish.
    fn needs(&self) -> Duration {
        match self {
            Self::RemoveBuilder { .. } => STOP_NEEDS,
            Self::PruneCache { .. } => MIN_PRUNE_TIME,
        }
    }
}

pub fn fits(action: &Action, remaining: Duration) -> bool {
    remaining >= action.needs()
}

/// `mounts` maps each volume to every container that mounts it.
pub fn plan(
    builders: &[Builder],
    mounts: &HashMap<String, Vec<String>>,
    now: i64,
    limits: &Limits,
) -> Vec<Action> {
    builders
        .iter()
        .filter(|b| is_builder(&b.name) && !b.paused)
        .filter_map(|b| {
            if is_anonymous_builder(&b.name) {
                let idle = b.idle_since.is_some_and(|t| now - t >= limits.idle_secs);
                (!b.busy && idle).then(|| Action::RemoveBuilder {
                    id: b.id.clone(),
                    name: b.name.clone(),
                    volume: own_volume(b, mounts),
                })
            } else {
                let volume = b.state_volume.clone()?;
                let bytes = b.state_bytes?;
                (b.running && !b.busy && bytes > limits.cache_cap_bytes).then(|| {
                    Action::PruneCache {
                        id: b.id.clone(),
                        name: b.name.clone(),
                        volume,
                        bytes,
                    }
                })
            }
        })
        .collect()
}

fn own_volume(b: &Builder, mounts: &HashMap<String, Vec<String>>) -> Option<String> {
    let v = b.state_volume.as_ref()?;
    let only_this = mounts
        .get(v)
        .is_none_or(|users| users.iter().all(|u| u.trim_start_matches('/') == b.name));
    (*v == state_volume_name(&b.name) && only_this).then(|| v.clone())
}

fn finding(id: String, severity: Severity, title: String, detail: String) -> Finding {
    Finding {
        id,
        provider: PROVIDER.to_string(),
        severity,
        title,
        detail,
        repair: None,
    }
}

fn gib(bytes: i64) -> String {
    format!("{:.1} GiB", bytes as f64 / GB as f64)
}

pub fn disk_finding(root: &str, used_pct: u8, free_bytes: i64, limits: &Limits) -> Finding {
    let severity = if used_pct >= limits.crit_pct {
        Severity::Crit
    } else if used_pct >= limits.warn_pct {
        Severity::Warn
    } else {
        Severity::Ok
    };
    finding(
        "data-root-disk".to_string(),
        severity,
        format!("Docker data root {root} is {used_pct}% full"),
        format!(
            "{} free; warn at {}%, critical at {}%",
            gib(free_bytes),
            limits.warn_pct,
            limits.crit_pct
        ),
    )
}

pub fn plan_findings(actions: &[Action], limits: &Limits) -> Vec<Finding> {
    if actions.is_empty() {
        return vec![finding(
            "buildkit-builders".to_string(),
            Severity::Ok,
            "No leaked buildx builders or oversized BuildKit caches".to_string(),
            format!(
                "anonymous builders idle under {} h are kept; named builders' cache cap is {}",
                limits.idle_secs / 3600,
                gib(limits.cache_cap_bytes)
            ),
        )];
    }
    actions
        .iter()
        .map(|a| match a {
            Action::RemoveBuilder { name, volume, .. } => finding(
                format!("leaked-builder:{name}"),
                Severity::Warn,
                format!("Leaked anonymous buildx builder {name}"),
                format!(
                    "no BuildKit activity for over {} h; state volume {}; cleaned up by {TOOL}",
                    limits.idle_secs / 3600,
                    volume.as_deref().unwrap_or("(none of its own)")
                ),
            ),
            Action::PruneCache {
                name,
                volume,
                bytes,
                ..
            } => finding(
                format!("builder-cache:{name}"),
                Severity::Warn,
                format!("BuildKit cache of builder {name} is over the cap"),
                format!(
                    "{volume} holds {}, cap {}; pruned by {TOOL}",
                    gib(*bytes),
                    gib(limits.cache_cap_bytes)
                ),
            ),
        })
        .collect()
}

/// Paused builders are never acted on: an operator may have paused them. A
/// builder whose activity probe cannot run is never cleaned, so it is said.
pub fn builder_findings(builders: &[Builder]) -> Vec<Finding> {
    builders
        .iter()
        .filter(|b| is_builder(&b.name))
        .filter_map(|b| {
            if b.paused {
                Some(finding(
                    format!("paused-builder:{}", b.name),
                    Severity::Warn,
                    format!("Builder {} is paused", b.name),
                    "left alone: it is neither checked, pruned nor removed while paused"
                        .to_string(),
                ))
            } else if b.probe_unavailable {
                Some(finding(
                    format!("activity-probe-unavailable:{}", b.name),
                    Severity::Warn,
                    format!("Cannot read BuildKit activity in {}", b.name),
                    "the builder image lacks `timeout` or `find`, so it always counts as busy and is never cleaned"
                        .to_string(),
                ))
            } else {
                None
            }
        })
        .collect()
}

pub fn policy_acts(policy: &str) -> bool {
    matches!(policy, "auto_fix" | "auto_fix_notify")
}

// ── engine reads ─────────────────────────────────────────────────────────────

fn engine_err(what: &str, e: bollard::errors::Error) -> plugin_toolkit::anyhow::Error {
    anyhow!("{TOOL}: {what}: {e}")
}

fn epoch(date: Option<&str>) -> Option<i64> {
    plugin_toolkit::time::Timestamp::parse_rfc3339(date?)
        .ok()
        .map(|t| t.unix_seconds())
        .filter(|&t| t > 0)
}

fn now() -> Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow!("{e}"))?
        .as_secs() as i64)
}

/// `fut`'s output, or `None` once `deadline` passes.
async fn by<F: Future>(deadline: Instant, fut: F) -> Option<F::Output> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    plugin_toolkit::time::timeout(left, fut).await
}

fn secs_left(deadline: Instant) -> Option<String> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then(|| left.as_secs().max(1).to_string())
}

async fn exec_in(
    docker: &Docker,
    id: &str,
    cmd: &[&str],
    deadline: Instant,
) -> Option<(Option<i64>, String)> {
    let cmd: Vec<String> = cmd.iter().map(|s| s.to_string()).collect();
    let adapter = crate::runtime_adapter::DockerAdapter::with_client(docker.clone());
    let out = by(deadline, adapter.exec(id, &cmd, None)).await?.ok()?;
    Some((out.exit_code, out.stdout))
}

async fn state_bytes(docker: &Docker, id: &str, deadline: Instant) -> Option<i64> {
    let secs = secs_left(deadline)?;
    let cmd = ["timeout", secs.as_str(), "du", "-sk", BUILDKIT_STATE_DIR];
    let (exit, out) = exec_in(docker, id, &cmd, deadline).await?;
    let kib: i64 = (exit == Some(0))
        .then_some(out)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// Newest modification time in the BuildKit state (metadata, history and
/// content stores), which every pull, solve, export and push writes. `find`
/// runs under `timeout`, which ends the whole pipeline at the deadline.
async fn last_activity(docker: &Docker, id: &str, deadline: Instant) -> Activity {
    let Some(secs) = secs_left(deadline) else {
        return Activity::Unknown;
    };
    let script = format!(
        "set -o pipefail; timeout {secs} find {BUILDKIT_STATE_DIR} -maxdepth 3 -exec stat -c %Y {{}} + | sort -n | tail -n 1"
    );
    match exec_in(docker, id, &["sh", "-c", &script], deadline).await {
        Some((exit, out)) => Activity::from_exec(exit, &out),
        None => Activity::Unknown,
    }
}

async fn processes(docker: &Docker, id: &str, deadline: Instant) -> Result<Vec<String>> {
    let top = by(deadline, docker.top_processes(id, None))
        .await
        .ok_or_else(|| anyhow!("{TOOL}: out of time listing processes"))?
        .map_err(|e| engine_err("list builder processes", e))?;
    let col = top
        .titles
        .unwrap_or_default()
        .iter()
        .position(|t| t == "CMD" || t == "COMMAND")
        .ok_or_else(|| anyhow!("{TOOL}: docker top returned no command column"))?;
    Ok(top
        .processes
        .unwrap_or_default()
        .into_iter()
        .filter_map(|mut p| (col < p.len()).then(|| p.swap_remove(col)))
        .collect())
}

async fn inspect(docker: &Docker, id: &str, deadline: Instant) -> Result<ContainerInspectResponse> {
    by(
        deadline,
        docker.inspect_container(id, Some(InspectContainerOptionsBuilder::new().build())),
    )
    .await
    .ok_or_else(|| anyhow!("{TOOL}: out of time inspecting {id}"))?
    .map_err(|e| engine_err("inspect builder", e))
}

fn is_running(c: &ContainerInspectResponse) -> bool {
    c.state.as_ref().and_then(|s| s.running) == Some(true)
}

fn is_paused(c: &ContainerInspectResponse) -> bool {
    c.state.as_ref().and_then(|s| s.paused) == Some(true)
}

/// A paused builder cannot exec, so it is not probed.
async fn builder_of(
    docker: &Docker,
    c: &ContainerInspectResponse,
    deadline: Instant,
) -> Result<Builder> {
    let id = c.id.clone().unwrap_or_default();
    let paused = is_paused(c);
    let running = is_running(c) && !paused;
    let mut probe_unavailable = false;
    let name = c
        .name
        .as_deref()
        .unwrap_or_default()
        .trim_start_matches('/')
        .to_string();
    let (busy, idle_since) = if paused {
        (true, None)
    } else if running {
        let activity = last_activity(docker, &id, deadline).await;
        probe_unavailable = activity == Activity::ProbeUnavailable;
        let procs = processes(docker, &id, deadline).await?;
        (is_busy(&procs, activity), activity.at())
    } else {
        let state = c.state.as_ref();
        let stopped = epoch(state.and_then(|s| s.finished_at.as_deref()))
            .or_else(|| epoch(c.created.as_deref()));
        (false, stopped)
    };
    let state_volume = c
        .mounts
        .iter()
        .flatten()
        .find(|m| m.destination.as_deref() == Some(BUILDKIT_STATE_DIR))
        .and_then(|m| m.name.clone());
    let state_bytes = if running && !is_anonymous_builder(&name) {
        state_bytes(docker, &id, deadline).await
    } else {
        None
    };
    Ok(Builder {
        id,
        name,
        running,
        paused,
        busy,
        probe_unavailable,
        idle_since,
        state_volume,
        state_bytes,
    })
}

fn mounts_by_volume(containers: &[ContainerSummary]) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for c in containers {
        let name = c
            .names
            .iter()
            .flatten()
            .next()
            .map(|n| n.trim_start_matches('/').to_string())
            .unwrap_or_default();
        for v in c.mounts.iter().flatten().filter_map(|m| m.name.clone()) {
            out.entry(v).or_default().push(name.clone());
        }
    }
    out
}

struct Scan {
    builders: Vec<Builder>,
    mounts: HashMap<String, Vec<String>>,
    disk: Finding,
    unscanned: Vec<String>,
}

fn disk_usage(root: &str) -> Option<(u8, i64)> {
    let path = std::ffi::CString::new(root).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-terminated path and a properly sized out-param.
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let frsize = st.f_frsize as u128;
    let total = st.f_blocks as u128 * frsize;
    let free = st.f_bavail as u128 * frsize;
    let used = total.saturating_sub(st.f_bfree as u128 * frsize);
    let usable = used + free;
    (usable > 0).then(|| ((used * 100).div_ceil(usable) as u8, free as i64))
}

fn local_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer outlives the call and its length is passed.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
}

async fn scan(docker: &Docker, limits: &Limits, deadline: Instant) -> Result<Scan> {
    let info = by(deadline, docker.info())
        .await
        .ok_or_else(|| anyhow!("{TOOL}: out of time reading engine info"))?
        .map_err(|e| engine_err("engine info", e))?;
    let root = info
        .docker_root_dir
        .unwrap_or_else(|| "/var/lib/docker".to_string());
    let local = info.name.is_some_and(|n| Some(n) == local_hostname());
    let disk = match disk_usage(&root).filter(|_| local) {
        Some((pct, free)) => disk_finding(&root, pct, free, limits),
        None => finding(
            "data-root-disk".to_string(),
            Severity::Info,
            format!("Docker data root {root} not measured"),
            "the engine runs on another host or in a VM, so its data root is not on this filesystem"
                .to_string(),
        ),
    };
    let containers = by(
        deadline,
        docker.list_containers(Some(ListContainersOptionsBuilder::new().all(true).build())),
    )
    .await
    .ok_or_else(|| anyhow!("{TOOL}: out of time listing containers"))?
    .map_err(|e| engine_err("list containers", e))?;
    let mut builders = Vec::new();
    let mut unscanned = Vec::new();
    for c in &containers {
        let Some(name) = c.names.iter().flatten().find(|n| is_builder(n)) else {
            continue;
        };
        let Some(id) = c.id.as_deref() else {
            continue;
        };
        if Instant::now() >= deadline {
            unscanned.push(name.trim_start_matches('/').to_string());
            continue;
        }
        let inspected = by(
            deadline,
            docker.inspect_container(id, Some(InspectContainerOptionsBuilder::new().build())),
        )
        .await;
        match inspected {
            None => unscanned.push(name.trim_start_matches('/').to_string()),
            Some(Ok(i)) => match builder_of(docker, &i, deadline).await {
                Ok(b) => builders.push(b),
                Err(_) => unscanned.push(name.trim_start_matches('/').to_string()),
            },
            Some(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404,
                ..
            })) => {}
            Some(Err(_)) => unscanned.push(name.trim_start_matches('/').to_string()),
        }
    }
    Ok(Scan {
        builders,
        mounts: mounts_by_volume(&containers),
        disk,
        unscanned,
    })
}

// ── remediation ──────────────────────────────────────────────────────────────

fn done(id: String, title: String, detail: String) -> Finding {
    finding(id, Severity::Info, title, detail)
}

fn failed(name: &str, what: &str, e: impl std::fmt::Display) -> Finding {
    finding(
        format!("remediation-failed:{name}"),
        Severity::Crit,
        format!("Could not {what} {name}"),
        e.to_string(),
    )
}

fn kept(name: &str, why: &str) -> Finding {
    done(
        format!("kept-builder:{name}"),
        format!("Kept builder {name}"),
        why.to_string(),
    )
}

/// Re-checks the builder with a fresh clock and the time left, then stops
/// and removes it.
async fn remove_builder(
    docker: &Docker,
    id: &str,
    name: &str,
    volume: Option<&str>,
    limits: &Limits,
    deadline: Instant,
) -> Finding {
    let current = match inspect(docker, id, deadline).await {
        Ok(c) => c,
        Err(e) => return failed(name, "re-check builder", e),
    };
    let b = match builder_of(docker, &current, deadline).await {
        Ok(b) => b,
        Err(e) => return failed(name, "re-check builder", e),
    };
    let now = match now() {
        Ok(n) => n,
        Err(e) => return failed(name, "read the clock for", e),
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if let Some(why) = keep_reason(&b, now, limits, remaining) {
        return kept(name, why);
    }
    if b.running {
        let stop = docker.stop_container(
            id,
            Some(
                StopContainerOptionsBuilder::new()
                    .t(STOP_GRACE_SECS)
                    .build(),
            ),
        );
        match by(deadline, stop).await {
            Some(Ok(())) => {}
            Some(Err(e)) => return failed(name, "stop builder", e),
            None => return failed(name, "stop builder", "out of time"),
        }
    }
    match by(
        deadline,
        docker.remove_container(id, Some(RemoveContainerOptionsBuilder::new().build())),
    )
    .await
    {
        Some(Ok(())) => {}
        Some(Err(e)) => return failed(name, "remove builder", e),
        None => return failed(name, "remove builder", "out of time"),
    }
    let detail = match volume {
        Some(v) => match by(
            deadline,
            docker.remove_volume(v, Some(RemoveVolumeOptionsBuilder::new().build())),
        )
        .await
        {
            Some(Ok(())) => format!("removed container and its BuildKit state volume {v}"),
            Some(Err(e)) => format!("removed container; kept volume {v}: {e}"),
            None => format!("removed container; volume {v} left for the next run (out of time)"),
        },
        None => "removed container; it had no state volume of its own".to_string(),
    };
    done(
        format!("removed-builder:{name}"),
        format!("Removed leaked buildx builder {name}"),
        detail,
    )
}

pub enum Pruned {
    Done,
    StillRunning,
    AlreadyRunning,
    Kept(&'static str),
}

pub fn is_buildctl_prune(cmd: &str) -> bool {
    let mut tokens = cmd.split_whitespace().map(basename);
    tokens.next() == Some("buildctl") && tokens.any(|t| t == "prune")
}

async fn prune_cache(
    docker: &Docker,
    id: &str,
    name: &str,
    limits: &Limits,
    deadline: Instant,
) -> std::result::Result<Pruned, String> {
    let current = inspect(docker, id, deadline)
        .await
        .map_err(|e| e.to_string())?;
    if is_paused(&current) {
        return Ok(Pruned::Kept("it is paused; an operator may have paused it"));
    }
    let b = builder_of(docker, &current, deadline)
        .await
        .map_err(|e| e.to_string())?;
    if b.busy {
        return Ok(Pruned::Kept("it showed BuildKit activity on the re-check"));
    }
    let procs = processes(docker, id, deadline)
        .await
        .map_err(|e| e.to_string())?;
    if procs.iter().any(|p| is_buildctl_prune(p)) {
        return Ok(Pruned::AlreadyRunning);
    }
    let keep_mb = (limits.cache_cap_bytes / MB).to_string();
    let create = docker.create_exec(
        id,
        CreateExecOptions {
            cmd: Some(vec![
                "buildctl".to_string(),
                "prune".to_string(),
                "--keep-storage".to_string(),
                keep_mb,
            ]),
            ..Default::default()
        },
    );
    let exec = by(deadline, create)
        .await
        .ok_or("out of time")?
        .map_err(|e| format!("create prune in {name}: {e}"))?;
    let detached = StartExecOptions {
        detach: true,
        ..Default::default()
    };
    by(deadline, docker.start_exec(&exec.id, Some(detached)))
        .await
        .ok_or("out of time")?
        .map_err(|e| format!("start prune in {name}: {e}"))?;
    match crate::exec::wait_exit_until(docker, &exec.id, deadline).await {
        Ok(Some(0)) => Ok(Pruned::Done),
        Ok(Some(code)) => Err(format!("buildctl prune in {name} exited {code}")),
        Ok(None) => Ok(Pruned::StillRunning),
        Err(e) => Err(e.to_string()),
    }
}

fn deferred(name: &str) -> Finding {
    done(
        format!("deferred:{name}"),
        format!("Deferred {name} to the next run"),
        format!("not enough of the {} s budget left", BUDGET.as_secs()),
    )
}

async fn apply(
    docker: &Docker,
    actions: &[Action],
    limits: &Limits,
    deadline: Instant,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for a in actions {
        if !fits(a, deadline.saturating_duration_since(Instant::now())) {
            out.push(deferred(a.name()));
            continue;
        }
        match a {
            Action::RemoveBuilder { id, name, volume } => out
                .push(remove_builder(docker, id, name, volume.as_deref(), limits, deadline).await),
            Action::PruneCache {
                id, name, bytes, ..
            } => out.push(
                match prune_cache(docker, id, name, limits, deadline).await {
                    Ok(Pruned::Done) => done(
                        format!("pruned-cache:{name}"),
                        format!("Pruned BuildKit cache of {name} to the cap"),
                        format!(
                            "was {}, kept at most {}",
                            gib(*bytes),
                            gib(limits.cache_cap_bytes)
                        ),
                    ),
                    Ok(Pruned::StillRunning) => done(
                        format!("pruning-cache:{name}"),
                        format!("Pruning BuildKit cache of {name}"),
                        "buildctl prune is still running past the budget".to_string(),
                    ),
                    Ok(Pruned::AlreadyRunning) => done(
                        format!("pruning-cache:{name}"),
                        format!("Pruning BuildKit cache of {name}"),
                        "a buildctl prune is already running in it; none started".to_string(),
                    ),
                    Ok(Pruned::Kept(why)) => kept(name, why),
                    Err(e) => failed(name, "prune the cache of", e),
                },
            ),
        }
    }
    out
}

// ── entry points ─────────────────────────────────────────────────────────────

fn client() -> Result<Docker> {
    crate::registration::adapter()
        .client()
        .map_err(|e| anyhow!("{e}"))
}

fn unscanned_finding(names: &[String]) -> Option<Finding> {
    (!names.is_empty()).then(|| {
        finding(
            "builders-unscanned".to_string(),
            Severity::Info,
            "Some builders could not be checked".to_string(),
            names.join(", "),
        )
    })
}

pub fn deadline() -> Instant {
    Instant::now() + BUDGET
}

/// Detects, and remediates too when `act`, all before `deadline`.
pub async fn run(limits: &Limits, act: bool, deadline: Instant) -> Result<Vec<Finding>> {
    let docker = client()?;
    let now = now()?;
    let s = scan(&docker, limits, deadline).await?;
    let actions = plan(&s.builders, &s.mounts, now, limits);
    let mut out = vec![s.disk];
    out.extend(unscanned_finding(&s.unscanned));
    out.extend(builder_findings(&s.builders));
    out.extend(plan_findings(&actions, limits));
    if act {
        out.extend(apply(&docker, &actions, limits, deadline).await);
    }
    Ok(out)
}

/// `f` on a detached thread, abandoned after `limit`: the process exits
/// without joining it, so a hung call cannot outlive the plugin call.
async fn blocking_within<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, String> {
    plugin_toolkit::time::timeout(limit, plugin_toolkit::reactor::spawn_blocking(f))
        .await
        .ok_or_else(|| format!("no answer within {} s", limit.as_secs()))?
        .map_err(|e| e.to_string())
}

async fn host_policy(limit: Duration) -> std::result::Result<String, String> {
    let called = blocking_within(limit, || {
        plugin_toolkit::tool_call::call_json(POLICY_TOOL, plugin_toolkit::serde_json::json!({}))
    })
    .await?
    .map_err(|e| format!("{e:#}"))?;
    called
        .get("policy")
        .and_then(|p| p.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("{POLICY_TOOL} returned no policy"))
}

#[orca_struct(args)]
pub struct DockerBuildkitGuardArgs {
    /// Only detect; never remediate, whatever the policy.
    #[arg(long)]
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    /// Data-root percent full that warns (default 80). Reporting only.
    #[arg(long)]
    #[serde(default, rename = "warnPct")]
    pub warn_pct: Option<u8>,
    /// Data-root percent full that is critical (default 90); above `warnPct`.
    #[arg(long)]
    #[serde(default, rename = "critPct")]
    pub crit_pct: Option<u8>,
    /// Hours without BuildKit activity before an anonymous builder is leaked
    /// (default 6, 1 to 8760).
    #[arg(long)]
    #[serde(default, rename = "idleHours")]
    pub idle_hours: Option<u64>,
    /// BuildKit cache cap per named builder, in GiB (default 20).
    #[arg(long)]
    #[serde(default, rename = "cacheCapGb")]
    pub cache_cap_gb: Option<u64>,
}

#[orca_struct]
#[serde(rename_all = "camelCase")]
#[derive(Debug, Clone)]
pub struct BuildkitGuardReport {
    /// The host's `system.remediation` policy, or why it could not be read.
    pub policy: String,
    pub applied: bool,
    pub findings: Vec<Finding>,
}

/// **Guard the Docker data root against BuildKit**: reports the data root's
/// disk use (`warnPct`/`critPct`, reporting only), anonymous buildx builders
/// (named `builder-<uuid>`, the setup-buildx-action convention) with no
/// BuildKit activity for `idleHours`, and named builders whose cache exceeds
/// `cacheCapGb`. When the host's `system.remediation` policy is `auto_fix` or
/// `auto_fix_notify` and `dryRun` is not set, removes the leaked builders and
/// their own state volumes and prunes named builders' cache to the cap; every
/// action is a finding. Never touches other containers, images, other volumes
/// or a named builder's existence. Finishes within 25 s; the rest waits for
/// the next run. Admin.
#[orca_tool(
    domain = "docker",
    verb = "buildkit_guard",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true,
    tool_calls = ["system.remediation.get"]
)]
async fn docker_buildkit_guard(
    args: DockerBuildkitGuardArgs,
    ctx: &ToolCtx,
) -> Result<BuildkitGuardReport> {
    crate::execute::require_admin(TOOL, ctx)?;
    let limits = Limits::new(
        args.warn_pct,
        args.crit_pct,
        args.idle_hours,
        args.cache_cap_gb,
    )?;
    let dry_run = args.dry_run || ctx.dry_run();
    let deadline = deadline();
    let policy = host_policy(POLICY_LIMIT.min(deadline.saturating_duration_since(Instant::now())))
        .await
        .map_err(|e| format!("{POLICY_TOOL}: {e}"));
    let acts = !dry_run && policy.as_deref().is_ok_and(policy_acts);
    let findings = run(&limits, acts, deadline).await?;
    for f in findings.iter().filter(|f| f.severity != Severity::Ok) {
        plugin_toolkit::tracing::warn!(id = %f.id, title = %f.title, detail = %f.detail, "docker: buildkit guard");
    }
    Ok(BuildkitGuardReport {
        policy: policy.unwrap_or_else(|e| format!("unreadable: {e}")),
        applied: acts,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "3f2b9c1e-8a4d-4e6f-9b0a-1c2d3e4f5a6b";
    const NOW: i64 = 100 * 3600;

    fn builder(name: &str) -> Builder {
        Builder {
            id: format!("id-{name}"),
            name: name.to_string(),
            running: true,
            paused: false,
            busy: false,
            probe_unavailable: false,
            idle_since: Some(0),
            state_volume: Some(state_volume_name(name)),
            state_bytes: Some(10 * GB),
        }
    }

    fn anon() -> String {
        format!("buildx_buildkit_builder-{UUID}0")
    }

    fn procs(cmds: &[&str]) -> Vec<String> {
        cmds.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn anonymous_matcher_accepts_uuid_builders_only() {
        assert!(is_anonymous_builder(&anon()));
        assert!(is_anonymous_builder(&format!("/{}", anon())));
        assert!(is_anonymous_builder(&format!(
            "buildx_buildkit_builder-{UUID}12"
        )));
        assert!(!is_anonymous_builder("buildx_buildkit_uat-baldur0"));
        assert!(!is_anonymous_builder("buildx_buildkit_builder-ci0"));
        assert!(!is_anonymous_builder(&format!(
            "buildx_buildkit_builder-{UUID}"
        )));
        assert!(!is_anonymous_builder(&format!(
            "buildx_buildkit_builder-{UUID}x"
        )));
        assert!(!is_anonymous_builder(&format!("builder-{UUID}0")));
        assert!(!is_anonymous_builder(&format!(
            "buildx_buildkit_builder-{}0",
            UUID.replace('-', "_")
        )));
        assert!(!is_anonymous_builder(&format!(
            "buildx_buildkit_builder-{}0",
            UUID.replace('a', "g")
        )));
    }

    #[test]
    fn builder_matcher_covers_named_and_anonymous() {
        assert!(is_builder("buildx_buildkit_uat-baldur0"));
        assert!(is_builder(&anon()));
        assert!(!is_builder("gitea"));
        assert!(!is_builder("my_buildx_buildkit_x"));
    }

    #[test]
    fn daemon_is_matched_exactly() {
        assert!(is_builder_daemon(
            "/sbin/docker-init -- buildkitd-entrypoint"
        ));
        assert!(is_builder_daemon(
            "/bin/sh /usr/bin/buildkitd-entrypoint --allow-insecure-entitlement=network.host"
        ));
        assert!(is_builder_daemon(
            "buildkitd --allow-insecure-entitlement=network.host"
        ));
        assert!(!is_builder_daemon(
            "buildkit-runc --log /var/lib/buildkit/runc"
        ));
        assert!(!is_builder_daemon("/bin/sh -c echo buildkitd"));
        assert!(!is_builder_daemon("cargo build --release"));
    }

    #[test]
    fn busy_needs_known_activity_and_only_daemon_processes() {
        let idle = procs(&["/sbin/docker-init -- buildkitd-entrypoint", "buildkitd"]);
        assert!(!is_busy(&idle, Activity::At(0)));
        assert!(is_busy(&idle, Activity::Unknown));
        assert!(is_busy(&idle, Activity::ProbeUnavailable));
        let building = procs(&["buildkitd", "buildkit-runc run"]);
        assert!(is_busy(&building, Activity::At(0)));
    }

    #[test]
    fn missing_timeout_or_find_makes_the_probe_unavailable() {
        assert_eq!(
            Activity::from_exec(Some(127), ""),
            Activity::ProbeUnavailable
        );
        assert_eq!(
            Activity::from_exec(Some(126), ""),
            Activity::ProbeUnavailable
        );
        assert_eq!(
            Activity::from_exec(Some(0), "1700000000\n"),
            Activity::At(1_700_000_000)
        );
        assert_eq!(Activity::from_exec(Some(143), ""), Activity::Unknown);
        assert_eq!(Activity::from_exec(Some(0), ""), Activity::Unknown);
        let blind = Builder {
            busy: true,
            probe_unavailable: true,
            ..builder(&anon())
        };
        let found = builder_findings(std::slice::from_ref(&blind));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Warn);
        assert_eq!(
            found[0].id,
            format!("activity-probe-unavailable:{}", blind.name)
        );
        assert!(plan(&[blind], &HashMap::new(), NOW, &Limits::default()).is_empty());
    }

    #[test]
    fn prune_already_running_is_recognised() {
        assert!(is_buildctl_prune("buildctl prune --keep-storage 20480"));
        assert!(is_buildctl_prune("/usr/bin/buildctl --addr x prune"));
        assert!(!is_buildctl_prune("buildctl du"));
        assert!(!is_buildctl_prune("buildkitd"));
    }

    #[test]
    fn recent_buildkit_activity_keeps_an_idle_looking_builder() {
        let pulling = Builder {
            idle_since: Some(NOW - 30),
            ..builder(&anon())
        };
        assert!(plan(&[pulling], &HashMap::new(), NOW, &Limits::default()).is_empty());
    }

    #[test]
    fn paused_builders_are_reported_and_left_alone() {
        let anon_paused = Builder {
            paused: true,
            running: false,
            busy: true,
            idle_since: None,
            ..builder(&anon())
        };
        let named = Builder {
            paused: true,
            running: false,
            busy: true,
            state_bytes: Some(500 * GB),
            ..builder("buildx_buildkit_uat-baldur0")
        };
        let both = [anon_paused.clone(), named.clone()];
        assert!(plan(&both, &HashMap::new(), NOW, &Limits::default()).is_empty());
        let found = builder_findings(&both);
        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .all(|f| f.severity == Severity::Warn && f.id.starts_with("paused-builder:"))
        );
        assert!(keep_reason(&anon_paused, NOW, &Limits::default(), BUDGET).is_some());
    }

    #[test]
    fn a_paused_builder_is_never_unpaused_or_removed() {
        use crate::test_engine::{FakeEngine, Route};
        let name = anon();
        let engine = FakeEngine::routed(vec![Route::new(
            "GET",
            "/containers/b1/json",
            200,
            format!(
                r#"{{"Id":"b1","Name":"/{name}","State":{{"Running":true,"Paused":true}},"Mounts":[]}}"#
            ),
        )]);
        let f = plugin_toolkit::reactor::block_on(remove_builder(
            &engine.client(),
            "b1",
            &name,
            Some("v"),
            &Limits::default(),
            deadline(),
        ));
        assert_eq!(f.id, format!("kept-builder:{name}"));
        assert!(
            engine.paths("POST").is_empty(),
            "{:?}",
            engine.paths("POST")
        );
        assert!(
            engine.paths("DELETE").is_empty(),
            "{:?}",
            engine.paths("DELETE")
        );
    }

    #[test]
    fn a_busy_named_builder_is_not_pruned() {
        let busy = Builder {
            busy: true,
            state_bytes: Some(30 * GB),
            ..builder("buildx_buildkit_uat-baldur0")
        };
        assert!(plan(&[busy], &HashMap::new(), NOW, &Limits::default()).is_empty());
    }

    #[test]
    fn a_builder_paused_before_its_prune_is_kept() {
        use crate::test_engine::{FakeEngine, Route};
        let name = "buildx_buildkit_uat-baldur0";
        let engine = FakeEngine::routed(vec![Route::new(
            "GET",
            "/containers/n1/json",
            200,
            format!(
                r#"{{"Id":"n1","Name":"/{name}","State":{{"Running":true,"Paused":true}},"Mounts":[]}}"#
            ),
        )]);
        let out = plugin_toolkit::reactor::block_on(prune_cache(
            &engine.client(),
            "n1",
            name,
            &Limits::default(),
            deadline(),
        ));
        assert!(matches!(out, Ok(Pruned::Kept(_))));
        assert!(
            engine.paths("POST").is_empty(),
            "{:?}",
            engine.paths("POST")
        );
        let actions = [Action::PruneCache {
            id: "n1".into(),
            name: name.into(),
            volume: "v".into(),
            bytes: 30 * GB,
        }];
        let found = plugin_toolkit::reactor::block_on(apply(
            &engine.client(),
            &actions,
            &Limits::default(),
            deadline(),
        ));
        assert_eq!(found[0].id, format!("kept-builder:{name}"));
        assert_eq!(found[0].severity, Severity::Info);
    }

    #[test]
    fn a_hung_policy_read_is_abandoned_at_its_limit() {
        let started = Instant::now();
        let out =
            plugin_toolkit::reactor::block_on(blocking_within(Duration::from_millis(50), || {
                std::thread::sleep(Duration::from_secs(30))
            }));
        assert!(out.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(POLICY_LIMIT < BUDGET);
    }

    #[test]
    fn a_stop_that_no_longer_fits_keeps_the_builder() {
        let b = builder(&anon());
        let l = Limits::default();
        assert_eq!(keep_reason(&b, NOW, &l, STOP_NEEDS), None);
        assert!(keep_reason(&b, NOW, &l, STOP_NEEDS - Duration::from_millis(1)).is_some());
        let stopped = Builder {
            running: false,
            ..b.clone()
        };
        assert_eq!(keep_reason(&stopped, NOW, &l, Duration::ZERO), None);
        let fresh = Builder {
            idle_since: Some(NOW - 60),
            ..b
        };
        assert!(keep_reason(&fresh, NOW, &l, BUDGET).is_some());
    }

    fn engine_routes(state: &str) -> Vec<crate::test_engine::Route> {
        use crate::test_engine::Route;
        let name = anon();
        vec![
            Route::new(
                "GET",
                "/info",
                200,
                r#"{"Name":"not-this-host","DockerRootDir":"/var/lib/docker"}"#,
            ),
            Route::new(
                "GET",
                "/containers/json",
                200,
                format!(
                    r#"[{{"Id":"b1","Names":["/{name}"],"Mounts":[]}},{{"Id":"a1","Names":["/gitea"],"Mounts":[]}}]"#
                ),
            ),
            Route::new(
                "GET",
                "/containers/b1/json",
                200,
                format!(r#"{{"Id":"b1","Name":"/{name}","State":{state},"Mounts":[]}}"#),
            ),
        ]
    }

    fn scan_with(engine: &crate::test_engine::FakeEngine, deadline: Instant) -> Result<Scan> {
        plugin_toolkit::reactor::block_on(scan(&engine.client(), &Limits::default(), deadline))
    }

    #[test]
    fn a_failing_builder_is_unscanned_and_the_scan_continues() {
        let engine = crate::test_engine::FakeEngine::routed(engine_routes(
            r#"{"Running":true,"Paused":false}"#,
        ));
        let s = scan_with(&engine, Instant::now() + BUDGET).unwrap();
        assert!(s.builders.is_empty());
        assert_eq!(s.unscanned, vec![anon()]);
        assert!(
            engine
                .targets("GET")
                .iter()
                .all(|t| !t.contains("/containers/a1/"))
        );
    }

    #[test]
    fn a_non_404_inspect_error_is_unscanned_not_fatal() {
        let mut routes = engine_routes("{}");
        routes.pop();
        routes.push(crate::test_engine::Route::new(
            "GET",
            "/containers/b1/json",
            500,
            r#"{"message":"boom"}"#,
        ));
        let engine = crate::test_engine::FakeEngine::routed(routes);
        let s = scan_with(&engine, deadline()).unwrap();
        assert!(s.builders.is_empty());
        assert_eq!(s.unscanned, vec![anon()]);
    }

    #[test]
    fn a_paused_builder_is_scanned_without_exec() {
        let engine = crate::test_engine::FakeEngine::routed(engine_routes(
            r#"{"Running":true,"Paused":true}"#,
        ));
        let s = scan_with(&engine, Instant::now() + BUDGET).unwrap();
        assert!(s.unscanned.is_empty());
        assert!(s.builders[0].paused && !s.builders[0].running);
        assert!(
            engine.paths("POST").is_empty(),
            "{:?}",
            engine.paths("POST")
        );
    }

    #[test]
    fn a_passed_deadline_stops_the_scan_and_any_stop() {
        let engine = crate::test_engine::FakeEngine::routed(engine_routes(r#"{"Running":true}"#));
        let err = scan_with(&engine, Instant::now()).err().unwrap();
        assert!(err.to_string().contains("out of time"), "{err}");
    }

    #[test]
    fn idle_anonymous_builder_is_removed_with_its_own_volume() {
        let b = builder(&anon());
        let mounts = HashMap::from([(state_volume_name(&b.name), vec![b.name.clone()])]);
        let actions = plan(std::slice::from_ref(&b), &mounts, NOW, &Limits::default());
        assert_eq!(
            actions,
            vec![Action::RemoveBuilder {
                id: b.id,
                name: b.name.clone(),
                volume: Some(state_volume_name(&b.name)),
            }]
        );
    }

    #[test]
    fn busy_or_recent_anonymous_builders_are_kept() {
        let busy = Builder {
            busy: true,
            ..builder(&anon())
        };
        let recent = Builder {
            idle_since: Some(NOW - 60),
            ..builder(&anon())
        };
        let unknown = Builder {
            idle_since: None,
            ..builder(&anon())
        };
        assert!(
            plan(
                &[busy, recent, unknown],
                &HashMap::new(),
                NOW,
                &Limits::default()
            )
            .is_empty()
        );
    }

    #[test]
    fn shared_or_foreign_volume_is_never_removed() {
        let b = builder(&anon());
        let shared = HashMap::from([(
            state_volume_name(&b.name),
            vec![b.name.clone(), "app".to_string()],
        )]);
        let foreign = Builder {
            state_volume: Some("app_data".to_string()),
            ..b.clone()
        };
        for (b, mounts) in [(b.clone(), shared), (foreign, HashMap::new())] {
            let actions = plan(&[b], &mounts, NOW, &Limits::default());
            assert!(
                matches!(&actions[..], [Action::RemoveBuilder { volume: None, .. }]),
                "{actions:?}"
            );
        }
    }

    #[test]
    fn named_builder_is_never_removed_only_pruned_over_cap() {
        let named = Builder {
            state_bytes: Some(30 * GB),
            ..builder("buildx_buildkit_uat-baldur0")
        };
        let actions = plan(
            std::slice::from_ref(&named),
            &HashMap::new(),
            NOW,
            &Limits::default(),
        );
        assert_eq!(
            actions,
            vec![Action::PruneCache {
                id: named.id.clone(),
                name: named.name.clone(),
                volume: state_volume_name(&named.name),
                bytes: 30 * GB,
            }]
        );
        let under = Builder {
            state_bytes: Some(GB),
            ..named.clone()
        };
        let stopped = Builder {
            running: false,
            ..named
        };
        assert!(plan(&[under, stopped], &HashMap::new(), NOW, &Limits::default()).is_empty());
    }

    #[test]
    fn non_builder_containers_are_never_acted_on() {
        let app = Builder {
            state_bytes: Some(500 * GB),
            ..builder("gitea")
        };
        let lookalike = builder(&format!("builder-{UUID}0"));
        assert!(plan(&[app, lookalike], &HashMap::new(), NOW, &Limits::default()).is_empty());
    }

    #[test]
    fn an_action_starts_only_when_its_worst_case_fits() {
        let remove = Action::RemoveBuilder {
            id: "i".into(),
            name: "n".into(),
            volume: None,
        };
        let worst = Duration::from_secs(STOP_GRACE_SECS as u64) + STOP_MARGIN;
        assert!(fits(&remove, worst));
        assert!(!fits(&remove, worst - Duration::from_millis(1)));
        let prune = Action::PruneCache {
            id: "i".into(),
            name: "n".into(),
            volume: "v".into(),
            bytes: 1,
        };
        assert!(fits(&prune, MIN_PRUNE_TIME));
        assert!(!fits(&prune, Duration::ZERO));
        assert!(BUDGET + Duration::from_secs(5) < Duration::from_secs(35));
    }

    #[test]
    fn limits_are_validated() {
        assert_eq!(
            Limits::new(None, None, None, None).unwrap(),
            Limits::DEFAULT
        );
        assert!(Limits::new(Some(90), Some(80), None, None).is_err());
        assert!(Limits::new(Some(80), Some(80), None, None).is_err());
        assert!(Limits::new(None, Some(101), None, None).is_err());
        assert!(Limits::new(None, None, Some(0), None).is_err());
        assert!(Limits::new(None, None, Some(u64::MAX), None).is_err());
        assert!(Limits::new(None, None, None, Some(u64::MAX)).is_err());
        assert!(Limits::new(None, None, None, Some(0)).is_err());
        let max = Limits::new(None, None, Some(MAX_IDLE_HOURS), Some(MAX_CACHE_CAP_GB)).unwrap();
        assert_eq!(max.cache_cap_bytes, MAX_CACHE_CAP_GB as i64 * GB);
    }

    #[test]
    fn disk_severity_follows_limits() {
        let l = Limits::default();
        assert_eq!(disk_finding("/", 79, GB, &l).severity, Severity::Ok);
        assert_eq!(disk_finding("/", 80, GB, &l).severity, Severity::Warn);
        assert_eq!(disk_finding("/", 100, 0, &l).severity, Severity::Crit);
    }

    #[test]
    fn findings_report_healthy_or_name_the_tool() {
        let healthy = plan_findings(&[], &Limits::default());
        assert_eq!(healthy[0].severity, Severity::Ok);
        let found = plan_findings(
            &plan(
                &[builder(&anon())],
                &HashMap::new(),
                NOW,
                &Limits::default(),
            ),
            &Limits::default(),
        );
        assert_eq!(found[0].severity, Severity::Warn);
        assert!(found[0].repair.is_none());
        assert!(found[0].detail.contains(TOOL));
    }

    #[test]
    fn only_acting_policies_remediate() {
        assert!(policy_acts("auto_fix"));
        assert!(policy_acts("auto_fix_notify"));
        assert!(!policy_acts("notify"));
        assert!(!policy_acts("disabled"));
        assert!(!policy_acts(""));
    }
}
