#![allow(clippy::disallowed_types)]

use plugin_toolkit::prelude::*;

#[orca::object(args)]
pub struct DockerMountCheckArgs {
    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,

    #[arg(long, value_delimiter = ',')]
    #[orca(default)]
    pub items: Vec<String>,
}

const DOCKERD_PID: &str = "/var/run/docker.pid";

pub trait Proc {
    fn read(&self, path: &str) -> std::io::Result<String>;
    fn readlink(&self, path: &str) -> std::io::Result<String>;
    fn exists(&self, path: &str) -> bool;
}

pub struct HostProc;

impl Proc for HostProc {
    fn read(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn readlink(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_link(path).map(|t| t.to_string_lossy().into_owned())
    }

    fn exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }
}

pub(crate) fn dockerd_pid(proc: &impl Proc) -> Option<u32> {
    let pid: u32 = proc.read(DOCKERD_PID).ok()?.trim().parse().ok()?;
    let comm = proc.read(&format!("/proc/{pid}/comm")).ok()?;
    let ours = proc.readlink("/proc/self/ns/pid").ok()?;
    let theirs = proc.readlink(&format!("/proc/{pid}/ns/pid")).ok()?;
    (comm.trim() == "dockerd" && ours == theirs).then_some(pid)
}

#[orca::object(args)]
pub struct DockerMountGateArgs {
    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn the_gate_applies_unless_dry_run() {
        let args: DockerMountGateArgs = plugin_toolkit::serde_json::from_value(json!({})).unwrap();
        assert!(!args.dry_run);
        for key in ["dryRun", "dry_run"] {
            let args: DockerMountGateArgs =
                plugin_toolkit::serde_json::from_value(json!({ key: true })).unwrap();
            assert!(args.dry_run, "{key}");
        }
    }
}
