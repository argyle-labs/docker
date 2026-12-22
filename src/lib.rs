//! Docker integration. CLI-based today (matches every existing caller —
//! server, plugin, ops scripts). Two layers:
//!
//! - [`engine`] — Engine status / start (colima vs Docker Desktop probing).
//! - [`compose`] — Compose project wrapper (find file, services, action, ps).
//!
//! No bollard yet. When a real Engine API call site lands (exec streaming,
//! event subscription) we'll add a third layer rather than retro-fitting.

pub mod buildkit_guard;
#[allow(clippy::disallowed_methods)]
pub mod cgroup;
pub mod compose;
pub mod compose_config;
pub mod container_delete;
pub mod container_inspect;
pub mod containers;
#[allow(clippy::disallowed_methods)]
pub mod daemon_config;
pub mod deploy;
pub mod engine;
pub mod engine_resources;
pub mod engine_state;
mod exec;
pub mod execute;
pub mod fsat;
pub mod image_ref;
pub mod image_update;
#[allow(clippy::disallowed_methods)]
pub mod init;
pub mod label_audit;
pub mod labels;
#[allow(clippy::disallowed_methods)]
pub mod lifecycle;
pub mod lint;
pub mod manageability;
#[allow(clippy::disallowed_methods)]
pub mod mounts;
pub mod normalize;
pub mod ownership;
pub mod path_writable;
pub mod policy;
pub mod prune;
pub mod registration;
pub mod runtime_adapter;
pub mod stack_health;
pub mod stack_manifest;
pub mod stack_move;
pub mod stack_pull;
pub mod stack_relocate;
pub mod stack_volumes;
pub mod stacks;
pub mod stacks_root_drift;
#[cfg(test)]
mod test_engine;
#[cfg(test)]
mod test_support;
pub mod tools;
pub mod topology;
pub mod unit_provider;
pub mod volume_coverage;

pub use compose::{Compose, ComposeError, ServiceStatus, ServiceSummary};
pub use containers::ContainerSummary;
pub use engine::{Engine, EngineStatus};

pub fn resolve_docker_bin() -> &'static str {
    static DOCKER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DOCKER.get_or_init(|| {
        let well_known = [
            "/opt/homebrew/bin/docker",
            "/usr/local/bin/docker",
            "/usr/bin/docker",
            "/snap/bin/docker",
        ]
        .map(std::path::Path::new);
        plugin_toolkit::path::resolve_bin("docker", None, None, &well_known).map_or_else(
            |_| "docker".to_string(),
            |p| p.to_string_lossy().into_owned(),
        )
    })
}

/// Returns the DOCKER_HOST value to inject when the engine isn't on the
/// default unix socket. Resolves through the shared fallback chain: the first
/// enabled socket/tcp registry entry → colima's socket → a docker socket
/// present at a well-known path (e.g. Unraid's standard socket). Returns None
/// when nothing is discoverable and the client's own default should be used.
pub async fn docker_host() -> plugin_toolkit::anyhow::Result<Option<String>> {
    tools::resolve_docker_host()
}

/// The daemon's environment variables a docker or compose child gets; every
/// other one is withheld, since compose interpolates its environment into a
/// stack's config, which is then run and echoed.
/// - `PATH`: the CLI finds `docker-credential-*` helpers, and a bare
///   `docker`, on it.
/// - `HOME`, `DOCKER_CONFIG`: the CLI config dir (auth, contexts,
///   `cli-plugins` where compose itself lives).
/// - `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH`:
///   which engine to reach and how, when no registered runtime says.
const PASSED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "DOCKER_CONFIG",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
];

fn passed_env(
    get: impl Fn(&str) -> Option<String>,
    host: Option<String>,
) -> Vec<(&'static str, String)> {
    PASSED_ENV
        .iter()
        .filter_map(|key| {
            let value = match (*key, &host) {
                ("DOCKER_HOST", Some(h)) => Some(h.clone()),
                _ => get(key),
            };
            value.map(|v| (*key, v))
        })
        .collect()
}

pub async fn clean_command(
    program: &str,
) -> plugin_toolkit::anyhow::Result<plugin_toolkit::process::Command> {
    let env = passed_env(|k| std::env::var(k).ok(), docker_host().await?);
    Ok(plugin_toolkit::process::Command::new(program)
        .env_clear()
        .envs(env))
}

pub async fn run(args: &[&str]) -> plugin_toolkit::anyhow::Result<String> {
    run_bounded(args, CLI_BUDGET).await
}

pub(crate) async fn run_bounded(
    args: &[&str],
    budget: std::time::Duration,
) -> plugin_toolkit::anyhow::Result<String> {
    run_within(
        clean_command(resolve_docker_bin()).await?.args(args),
        budget,
    )
    .await
}

pub async fn run_with_stderr(args: &[&str]) -> plugin_toolkit::anyhow::Result<(String, String)> {
    run_split(
        clean_command(resolve_docker_bin()).await?.args(args),
        CLI_BUDGET,
    )
    .await
}

const CLI_BUDGET: std::time::Duration = std::time::Duration::from_secs(30 * 60);
#[cfg(not(test))]
const DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(test)]
const DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

async fn run_within(
    cmd: plugin_toolkit::process::Command,
    budget: std::time::Duration,
) -> plugin_toolkit::anyhow::Result<String> {
    let (stdout, stderr) = run_split(cmd, budget).await?;
    Ok(if stdout.is_empty() { stderr } else { stdout })
}

async fn run_split(
    cmd: plugin_toolkit::process::Command,
    budget: std::time::Duration,
) -> plugin_toolkit::anyhow::Result<(String, String)> {
    let Some(out) = cmd
        .kill_process_group_on_exit()
        .drain_budget(DRAIN_BUDGET)
        .output_within(budget)
        .await?
    else {
        plugin_toolkit::anyhow::bail!(
            "docker CLI timed out after {:?} and was killed; the daemon-side operation may still be running",
            budget
        );
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success {
        let why = if stderr.trim().is_empty() {
            &stdout
        } else {
            &stderr
        };
        plugin_toolkit::anyhow::bail!("{}", why.trim());
    }
    Ok((stdout, stderr))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_taking_dry_run_lets_core_forward_it() {
        use plugin_toolkit::abi::{ToolDef, ToolFlag};
        let manifest = plugin_toolkit::tool_manifest::manifest_for(
            &plugin_toolkit::tool_registry::INVENTORY_DISPATCHER,
            "docker.",
        )
        .unwrap();
        let defs: Vec<ToolDef> = plugin_toolkit::serde_json::from_str(&manifest).unwrap();
        let prune = defs.iter().find(|d| d.name == "docker.prune").unwrap();
        assert!(prune.has(ToolFlag::DryRunAware), "{:?}", prune.flags);
        for def in &defs {
            let reads_dry_run = def
                .input_schema
                .get("properties")
                .and_then(|p| p.get("dryRun"))
                .is_some();
            if reads_dry_run {
                assert!(
                    def.has(ToolFlag::DryRunAware) || !def.has(ToolFlag::Ungated),
                    "{} reads dryRun but core refuses to forward it",
                    def.name
                );
            }
        }
    }

    fn sh(script: &str) -> plugin_toolkit::process::Command {
        plugin_toolkit::process::Command::new("/bin/sh").args(["-c", script])
    }

    #[test]
    fn a_non_zero_exit_fails_even_with_stdout() {
        let err = plugin_toolkit::reactor::block_on(run_within(
            sh("echo partial; echo boom >&2; exit 3"),
            std::time::Duration::from_secs(10),
        ))
        .unwrap_err();
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn a_zero_exit_returns_stdout() {
        let out = plugin_toolkit::reactor::block_on(run_within(
            sh("echo ok"),
            std::time::Duration::from_secs(10),
        ))
        .unwrap();
        assert_eq!(out, "ok\n");
    }

    #[test]
    fn a_hung_cli_times_out() {
        let err = plugin_toolkit::reactor::block_on(run_within(
            sh("sleep 30"),
            std::time::Duration::from_millis(100),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(err.to_string().contains("may still be running"), "{err}");
    }

    #[test]
    fn a_timeout_kills_the_whole_process_group() {
        let alive = Liveness::new("pg");
        plugin_toolkit::reactor::block_on(run_within(
            sh(&alive.script()),
            std::time::Duration::from_millis(300),
        ))
        .unwrap_err();
        assert!(alive.died(), "grandchild never started");
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("docker-{tag}-{}", std::process::id()));
            std::fs::remove_dir_all(&dir).ok();
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl std::ops::Deref for TempDir {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    // The grandchild holds a FIFO's write end; EOF after its "up" line proves
    // it exited, since the kernel closes its fds at death even before reaping.
    struct Liveness {
        dir: TempDir,
        reader: Option<std::thread::JoinHandle<String>>,
    }

    impl Liveness {
        fn new(tag: &str) -> Self {
            let dir = TempDir::new(tag);
            let fifo = dir.join("alive");
            let path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            let reader = std::thread::spawn(move || std::fs::read_to_string(fifo).unwrap());
            Self {
                dir,
                reader: Some(reader),
            }
        }

        fn script(&self) -> String {
            format!(
                "{} 3>{} & wait",
                self.grandchild(""),
                self.dir.join("alive").display()
            )
        }

        // `exec` makes the reported `$$` the sleep's pid, which Drop kills.
        fn grandchild(&self, ready: &str) -> String {
            format!(
                "sh -c 'echo $$ >{}; echo up >&3; {ready} exec sleep 3600'",
                self.dir.join("pid").display()
            )
        }

        // Unblocks the reader's open if the grandchild never opened the FIFO.
        fn unblock(&self) {
            let path = std::ffi::CString::new(self.dir.join("alive").to_str().unwrap()).unwrap();
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }

        fn died(mut self) -> bool {
            self.unblock();
            self.reader.take().unwrap().join().unwrap() == "up\n"
        }
    }

    // Runs before `dir` is removed: kills a surviving grandchild and unblocks
    // the reader, so a panicking test strands neither.
    impl Drop for Liveness {
        fn drop(&mut self) {
            if self.reader.is_some() {
                if let Some(pid) = std::fs::read_to_string(self.dir.join("pid"))
                    .ok()
                    .and_then(|p| p.trim().parse::<libc::pid_t>().ok())
                {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
                self.unblock();
            }
        }
    }

    #[test]
    fn large_output_on_both_pipes_does_not_deadlock() {
        let out = plugin_toolkit::reactor::block_on(run_within(
            sh("head -c 200000 /dev/zero | tr '\\0' a; head -c 200000 /dev/zero | tr '\\0' b >&2"),
            std::time::Duration::from_secs(20),
        ))
        .unwrap();
        assert_eq!(out.len(), 200000);
    }

    #[test]
    fn a_grandchild_holding_the_pipe_does_not_stall_the_return() {
        let alive = Liveness::new("holder");
        let ready = alive.dir.join("ready");
        let path = std::ffi::CString::new(ready.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        // The leader exits only once the grandchild holds stdout, so a return
        // that waited for pipe EOF would hang here instead of passing.
        let script = format!(
            "(exec 3>{a}; exec {g}) & read x <{r}; echo ok",
            a = alive.dir.join("alive").display(),
            g = alive.grandchild(&format!("echo r >{};", ready.display())),
            r = ready.display()
        );
        let out = plugin_toolkit::reactor::block_on(run_within(
            sh(&script),
            std::time::Duration::from_secs(3600),
        ))
        .unwrap();
        assert_eq!(out, "ok\n");
        assert!(alive.died(), "grandchild never held the pipe");
    }

    #[test]
    fn cancelling_the_future_kills_the_group() {
        let alive = Liveness::new("cancel");
        let done = plugin_toolkit::reactor::block_on(plugin_toolkit::time::timeout(
            std::time::Duration::from_millis(300),
            run_within(sh(&alive.script()), std::time::Duration::from_secs(60)),
        ));
        assert!(done.is_none());
        assert!(alive.died(), "grandchild never started");
    }

    #[test]
    fn a_process_outside_the_group_holding_stdout_is_an_error() {
        let dir = TempDir::new("setsid");
        let fifo = dir.join("ready");
        let path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        // The leader blocks on the FIFO until the grandchild has left the group,
        // so the group kill on leader exit can never reach it pre-setsid.
        let script = format!(
            "perl -e 'use POSIX; exit if fork; POSIX::setsid(); open F, \">{f}\"; print F $$; close F; sleep 30' & cat {f} > {d}/pid; echo ok",
            f = fifo.display(),
            d = dir.display()
        );
        let err = plugin_toolkit::reactor::block_on(run_within(
            sh(&script),
            std::time::Duration::from_secs(20),
        ))
        .unwrap_err();
        let pid: libc::pid_t = std::fs::read_to_string(dir.join("pid"))
            .unwrap_or_else(|e| panic!("{e}: {err}"))
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("{e}: {err}"));
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        drop(dir);
        assert!(
            err.downcast_ref::<std::io::Error>()
                .and_then(|e| e.get_ref())
                .and_then(|e| e.downcast_ref::<plugin_toolkit::process::PipeHeldOpen>())
                .is_some(),
            "{err}"
        );
    }

    #[test]
    fn a_clean_command_child_sees_only_allowlisted_variables() {
        let withheld: Vec<String> = std::env::vars()
            .map(|(k, _)| k)
            .filter(|k| !PASSED_ENV.contains(&k.as_str()))
            .collect();
        assert!(!withheld.is_empty());
        let out = crate::test_support::with_db(|| {
            plugin_toolkit::reactor::block_on(async {
                run_within(
                    clean_command("/usr/bin/env").await?,
                    std::time::Duration::from_secs(10),
                )
                .await
            })
        })
        .0
        .unwrap();
        for line in out.lines() {
            let key = line.split('=').next().unwrap_or_default();
            assert!(PASSED_ENV.contains(&key), "{key} leaked: {out}");
        }
    }

    #[test]
    fn only_the_listed_variables_reach_a_child() {
        let env = |k: &str| match k {
            "PATH" => Some("/usr/bin".to_string()),
            "DOCKER_HOST" => Some("unix:///inherited.sock".to_string()),
            "AWS_SECRET_ACCESS_KEY" => Some("leak".to_string()),
            _ => None,
        };
        assert_eq!(
            passed_env(env, None),
            [
                ("PATH", "/usr/bin".to_string()),
                ("DOCKER_HOST", "unix:///inherited.sock".to_string())
            ]
        );
        assert_eq!(
            passed_env(env, Some("unix:///registered.sock".into())),
            [
                ("PATH", "/usr/bin".to_string()),
                ("DOCKER_HOST", "unix:///registered.sock".to_string())
            ]
        );
    }

    #[test]
    fn compose_cannot_interpolate_the_daemons_environment() {
        // Cargo sets CARGO_PKG_NAME in the test process's environment.
        let Ok(name) = std::env::var("CARGO_PKG_NAME") else {
            return;
        };
        if !crate::test_support::have_compose() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("compose.yaml");
        std::fs::write(
            &file,
            "services:\n  app:\n    image: x:1\n    environment:\n      LEAK: ${CARGO_PKG_NAME:-unset}\n",
        )
        .unwrap();
        let file = file.to_string_lossy().into_owned();
        let out = crate::test_support::with_db(|| {
            plugin_toolkit::reactor::block_on(run(&[
                "compose", "-f", &file, "config", "--format", "json",
            ]))
        })
        .0
        .unwrap();
        let cfg: plugin_toolkit::serde_json::Value =
            plugin_toolkit::serde_json::from_str(&out).unwrap();
        assert_eq!(
            cfg["services"]["app"]["environment"]["LEAK"], "unset",
            "{name}: {out}"
        );
    }
}
