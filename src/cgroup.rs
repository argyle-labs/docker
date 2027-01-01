#![allow(clippy::disallowed_types)]

use std::path::Path;

use plugin_toolkit::prelude::*;

const PROBE_TOOL: &str = "docker.host_probe";
const CGROUP: &str = "sys/fs/cgroup";

#[orca::object(rename_all = "camelCase", eq, default)]
pub struct CgroupAssessment {
    pub in_lxc: bool,
    pub cgroup_v2: bool,

    pub init: String,

    pub root_procs: usize,
    pub controllers: Vec<String>,
    pub delegated: Vec<String>,

    pub missing: Vec<String>,

    #[orca(default)]
    pub nofile_hard: Option<u64>,
    pub needs_delegation: bool,
}

fn read(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok()
}

fn words(s: Option<String>) -> Vec<String> {
    s.unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn in_lxc(root: &Path) -> bool {
    let environ = std::fs::read(root.join("proc/1/environ")).unwrap_or_default();
    environ.split(|b| *b == 0).any(|kv| kv == b"container=lxc")
        || read(root, "run/systemd/container").is_some_and(|s| s.trim() == "lxc")
}

pub(crate) fn nofile_hard(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    let hard = line["Max open files".len()..].split_whitespace().nth(1)?;
    hard.parse().ok()
}

pub fn assess(root: &Path) -> CgroupAssessment {
    let cg = root.join(CGROUP);
    let cgroup_v2 = cg.join("cgroup.subtree_control").exists();
    let controllers = words(read(&cg, "cgroup.controllers"));
    let delegated = words(read(&cg, "cgroup.subtree_control"));
    let missing: Vec<String> = controllers
        .iter()
        .filter(|c| !delegated.contains(c))
        .cloned()
        .collect();
    let root_procs = read(&cg, "cgroup.procs")
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    let in_lxc = in_lxc(root);
    CgroupAssessment {
        in_lxc,
        cgroup_v2,
        init: crate::init::detect(root).as_str().to_owned(),
        root_procs,
        needs_delegation: in_lxc && cgroup_v2 && !missing.is_empty(),
        controllers,
        delegated,
        missing,
        nofile_hard: read(root, "proc/self/limits")
            .as_deref()
            .and_then(nofile_hard),
    }
}

#[orca::object(args)]
pub struct DockerHostProbeArgs {
    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

const PREPARE_TOOL: &str = "docker.host_prepare";
const SERVICE: &str = "cgroup-delegate";
const SERVICE_PATH: &str = "etc/init.d/cgroup-delegate";
const SERVICE_SH: &str = include_str!("../scripts/cgroup-delegate.openrc");
const DOCKER_CONF: &str = "etc/conf.d/docker";
const RC_UPDATE: &str = "/sbin/rc-update";
const RC_SERVICE: &str = "/sbin/rc-service";
const WANT_NOFILE: u64 = 524_288;

pub(crate) fn set_ulimit(conf: &str, nofile: u64) -> String {
    crate::init::set_var(conf, "DOCKER_ULIMIT", &format!("-n {nofile}"))
}

pub(crate) fn plan(a: &CgroupAssessment, service: Option<&str>, conf: Option<&str>) -> Vec<String> {
    let mut steps = Vec::new();
    if !a.needs_delegation || a.init != crate::init::Init::OpenRc.as_str() {
        return steps;
    }
    if service != Some(SERVICE_SH) {
        steps.push(format!("write /{SERVICE_PATH}"));
    }
    steps.push(format!("{RC_UPDATE} add {SERVICE} boot"));
    steps.push(format!("{RC_SERVICE} {SERVICE} start"));
    let nofile = a.nofile_hard.map_or(WANT_NOFILE, |h| h.min(WANT_NOFILE));
    let conf = conf.unwrap_or_default();
    if set_ulimit(conf, nofile) != conf {
        steps.push(format!(
            "set DOCKER_ULIMIT=\"-n {nofile}\" in /{DOCKER_CONF}"
        ));
    }
    steps
}

pub(crate) fn write_files(root: &Path, a: &CgroupAssessment) -> Result<()> {
    let service = root.join(SERVICE_PATH);
    if std::fs::read_to_string(&service).ok().as_deref() != Some(SERVICE_SH) {
        crate::init::write_atomic(&service, SERVICE_SH, 0o755)?;
    }
    let conf_path = root.join(DOCKER_CONF);
    let conf = std::fs::read_to_string(&conf_path).unwrap_or_default();
    let nofile = a.nofile_hard.map_or(WANT_NOFILE, |h| h.min(WANT_NOFILE));
    let next = set_ulimit(&conf, nofile);
    if next != conf {
        crate::init::write_atomic(&conf_path, &next, 0o644)?;
    }
    Ok(())
}

#[orca::object(args)]
pub struct DockerHostPrepareArgs {
    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[orca::object(rename_all = "camelCase")]
pub struct DockerHostPrepareOutput {
    pub dry_run: bool,
    pub cgroup: CgroupAssessment,
    pub plan: Vec<String>,

    #[orca(default)]
    pub note: Option<String>,

    #[orca(default)]
    pub after: Option<CgroupAssessment>,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    pub(crate) fn fake_lxc(delegated: &str, procs: &str) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let cg = t.path().join(CGROUP);
        fs::create_dir_all(&cg).unwrap();
        fs::write(cg.join("cgroup.controllers"), "cpuset cpu io memory pids\n").unwrap();
        fs::write(cg.join("cgroup.subtree_control"), delegated).unwrap();
        fs::write(cg.join("cgroup.procs"), procs).unwrap();
        fs::create_dir_all(t.path().join("proc/1")).unwrap();
        fs::write(
            t.path().join("proc/1/environ"),
            b"PATH=/bin\0container=lxc\0",
        )
        .unwrap();
        fs::create_dir_all(t.path().join("run/openrc")).unwrap();
        t
    }

    #[test]
    fn an_undelegated_lxc_needs_delegation() {
        let t = fake_lxc("", "1\n42\n");
        let a = assess(t.path());
        assert!(a.in_lxc && a.cgroup_v2);
        assert_eq!(a.init, "openrc");
        assert_eq!(a.root_procs, 2);
        assert_eq!(a.missing, ["cpuset", "cpu", "io", "memory", "pids"]);
        assert!(a.needs_delegation);
    }

    #[test]
    fn a_delegated_lxc_is_fine() {
        let t = fake_lxc("cpuset cpu io memory pids\n", "");
        let a = assess(t.path());
        assert!(a.missing.is_empty());
        assert!(!a.needs_delegation);
    }

    #[test]
    fn outside_an_lxc_nothing_is_needed() {
        let t = fake_lxc("", "1\n");
        fs::write(t.path().join("proc/1/environ"), b"PATH=/bin\0").unwrap();
        assert!(!assess(t.path()).needs_delegation);
        fs::create_dir_all(t.path().join("run/systemd")).unwrap();
        fs::write(t.path().join("run/systemd/container"), "lxc\n").unwrap();
        assert!(
            assess(t.path()).in_lxc,
            "systemd's marker also identifies an LXC"
        );
    }

    #[test]
    fn cgroup_v1_is_not_assessed_as_v2() {
        let t = tempfile::tempdir().unwrap();
        let a = assess(t.path());
        assert!(!a.cgroup_v2 && !a.needs_delegation);
        assert_eq!(a.init, "other");
    }

    #[test]
    fn reads_the_hard_nofile_limit() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max processes             63432                63432                processes\n\
                      Max open files            1024                 524288               files\n";
        assert_eq!(nofile_hard(limits), Some(524288));
        assert_eq!(nofile_hard("Max open files  1024  unlimited  files"), None);
    }

    #[test]
    fn set_ulimit_replaces_or_appends() {
        assert_eq!(set_ulimit("", 1024), "DOCKER_ULIMIT=\"-n 1024\"\n");
        let conf = "# opts\nDOCKER_OPTS=\"\"\nDOCKER_ULIMIT=\"-n 1048576\"\n";
        assert_eq!(
            set_ulimit(conf, 524288),
            "# opts\nDOCKER_OPTS=\"\"\nDOCKER_ULIMIT=\"-n 524288\"\n"
        );
        let middle = "A=1\nDOCKER_ULIMIT=\"-n 1\"\nB=2\n";
        assert_eq!(
            set_ulimit(middle, 9),
            "A=1\nDOCKER_ULIMIT=\"-n 9\"\nB=2\n",
            "edited in place"
        );
    }

    #[test]
    fn plan_installs_service_and_caps_ulimit_at_the_hard_limit() {
        let t = fake_lxc("", "1\n");
        let mut a = assess(t.path());
        a.nofile_hard = Some(65536);
        let p = plan(&a, None, None);
        assert_eq!(p[0], "write /etc/init.d/cgroup-delegate");
        assert!(p.contains(&"/sbin/rc-service cgroup-delegate start".to_string()));
        assert!(p.last().unwrap().contains("-n 65536"));
    }

    #[test]
    fn plan_is_empty_when_delegated_or_not_openrc() {
        let done = assess(fake_lxc("cpuset cpu io memory pids", "").path());
        assert!(plan(&done, None, None).is_empty());
        let mut systemd = assess(fake_lxc("", "1\n").path());
        systemd.init = "systemd".into();
        assert!(plan(&systemd, None, None).is_empty());
    }

    #[test]
    fn write_files_is_idempotent() {
        let t = fake_lxc("", "1\n");
        let a = assess(t.path());
        write_files(t.path(), &a).unwrap();
        let service = read(t.path(), SERVICE_PATH);
        let conf = read(t.path(), DOCKER_CONF);
        assert_eq!(service.as_deref(), Some(SERVICE_SH));
        assert!(conf.as_deref().unwrap().contains("DOCKER_ULIMIT"));
        let remaining = plan(&a, service.as_deref(), conf.as_deref());
        assert!(
            !remaining
                .iter()
                .any(|s| s.starts_with("write") || s.starts_with("set"))
        );
        write_files(t.path(), &a).unwrap();
        assert_eq!(read(t.path(), DOCKER_CONF), conf);
    }
}

#[orca::tool(
    id = "01a263f2-a828-7bcc-bba0-8cde4e905293",
    description = "**Prepare this docker host to enforce container limits.** Inside an LXC on cgroup v2 with OpenRC, installs and starts a boot service that moves every process in the root cgroup (init, gettys, anything else running there) into `/init.scope`, then delegates every controller, and caps docker's `DOCKER_ULIMIT` at the CT's hard open-files limit. dockerd is not restarted: the ulimit applies on its next start. Verify with `docker.host_probe`. With `dry_run`, returns the plan.",
    domain = "docker",
    verb = "host_prepare",
    local_only = true,
    role = "admin",
    dry_run_aware = true
)]
async fn docker_host_prepare(
    args: DockerHostPrepareArgs,
    ctx: &ToolCtx,
) -> Result<DockerHostPrepareOutput> {
    let mut args = args;
    args.dry_run |= ctx.dry_run();
    crate::execute::require_admin(PREPARE_TOOL, ctx)?;
    let root = Path::new("/");
    let cgroup = assess(root);
    let plan = plan(
        &cgroup,
        read(root, SERVICE_PATH).as_deref(),
        read(root, DOCKER_CONF).as_deref(),
    );
    let note = (cgroup.needs_delegation && plan.is_empty()).then(|| {
        format!(
            "init is '{}': only OpenRC is handled; systemd delegates through \
             Delegate=yes, verify with {PROBE_TOOL}",
            cgroup.init
        )
    });
    if args.dry_run || plan.is_empty() {
        return Ok(DockerHostPrepareOutput {
            dry_run: args.dry_run,
            cgroup,
            plan,
            note,
            after: None,
        });
    }
    write_files(root, &cgroup)?;
    let commands: [&[&str]; 2] = [
        &[RC_UPDATE, "add", SERVICE, "boot"],
        &[RC_SERVICE, SERVICE, "start"],
    ];
    for argv in commands {
        let out = plugin_toolkit::process::Command::new(argv[0])
            .args(argv[1..].iter().copied())
            .output()
            .await
            .with_context(|| format!("failed to spawn {}", argv[0]))?;
        if !out.status.success {
            bail!(
                "{} failed: {}",
                argv.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    Ok(DockerHostPrepareOutput {
        dry_run: false,
        after: Some(assess(root)),
        cgroup,
        plan,
        note,
    })
}
