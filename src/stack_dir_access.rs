//! Repair of the plugin user's write access to a stack directory.
//!
//! orca stages every compose rewrite as a temp file in the stack dir and
//! renames it into place, so the plugin user needs write on that one
//! directory. [`finding`] reports a dir it cannot write as a `fix` finding;
//! [`repair`] grants the write through orca's privileged seam, where
//! [`grant`] runs as root and trusts only the caller uid the seam sets.
//!
//! Root acts only on a dir the engine vouches for: a compose container whose
//! `working_dir` label is exactly `dir` and whose config files list
//! `dir/file`. The payload alone names nothing root will touch.
//!
//! The grant touches the stack dir alone, never its contents or parents:
//! group write when the dir's group is (or can harmlessly become) the
//! caller's private primary group, else a POSIX ACL entry for the caller's
//! uid when `setfacl` is installed, else a refusal naming the command to run.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path};

use plugin_toolkit::anyhow::ensure;
use plugin_toolkit::prelude::*;
use plugin_toolkit::privileged;
use plugin_toolkit::process::Command;

use crate::lint::{Finding, FindingKind};

pub const GRANT_OP: &str = "stack_dir_grant_write";
const PLUGIN: &str = "docker";
const FINDING_PREFIX: &str = "dir_write:";
const SETFACL: [&str; 2] = ["/usr/bin/setfacl", "/bin/setfacl"];
const PROTECTED: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/run", "/sbin",
    "/sys", "/usr",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", deny_unknown_fields)]
pub struct GrantPayload {
    pub dir: String,
    pub file: String,
}

/// A fixable finding when the plugin user cannot create files in `dir`.
pub fn finding(dir: &str) -> Option<Finding> {
    let probe = crate::path_writable::probe(dir).ok()?;
    if probe.writable {
        return None;
    }
    Some(Finding {
        id: format!("{FINDING_PREFIX}{dir}"),
        kind: FindingKind::DirNotWritable,
        service: String::new(),
        detail: format!(
            "uid {} cannot create files in the stack dir, so orca cannot stage and rename compose writes there: {}",
            probe.uid,
            probe.error.unwrap_or_default()
        ),
        current: dir.to_owned(),
        proposed: Some(format!("grant uid {} write on {dir} only", probe.uid)),
        fixable: true,
    })
}

/// Grant the plugin user write on `dir` through `orca admin plugin-apply`.
pub async fn repair(dir: &str, file: &str) -> Result<String> {
    let payload = GrantPayload {
        dir: dir.to_owned(),
        file: file.to_owned(),
    };
    privileged::apply(PLUGIN, GRANT_OP, Some(&payload))
        .await
        .with_context(|| format!("{PLUGIN} {GRANT_OP} through `orca admin plugin-apply`"))
}

/// How [`grant`] gives `uid` write on a dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// The dir's group is already the caller's: add `g+w`.
    GroupWrite,
    /// The dir's group grants nothing beyond what others get, so moving it to
    /// the caller's group takes no access from anyone.
    Regroup,
    /// `keep_mask`: the dir already has named ACL entries, so the mask must
    /// not be recalculated (`-n`) or they would gain rights.
    Acl {
        keep_mask: bool,
    },
    Refuse(String),
}

/// What [`plan`] knows about the dir and the caller.
#[derive(Debug, Clone, Copy)]
pub struct Facts {
    pub mode: u32,
    pub dir_gid: u32,
    pub uid: u32,
    pub gid: u32,
    pub setfacl: bool,
    pub has_acl: bool,
    /// The caller is the only member of its primary group, so group write
    /// reaches no one else.
    pub private_group: bool,
}

/// `has_acl`: with an access ACL the mode's group bits are the ACL mask, so
/// `chmod g+rwx` would widen every named entry; only `setfacl` is safe then.
pub fn plan(dir: &Path, f: Facts) -> Plan {
    let Facts {
        mode,
        dir_gid,
        uid,
        gid,
        setfacl,
        has_acl,
        private_group,
    } = f;
    let group = (mode >> 3) & 0o7;
    let other = mode & 0o7;
    let setgid = mode & 0o2000 != 0;
    if has_acl {
        if !setfacl {
            Plan::Refuse(format!(
                "{} carries a POSIX ACL and setfacl is not installed; install the acl package and re-run fix, or run as root: setfacl -m u:{uid}:rwx {}",
                dir.display(),
                dir.display()
            ))
        } else if group & 0o3 != 0o3 {
            Plan::Refuse(format!(
                "{} carries a POSIX ACL whose mask lacks wx, and widening the mask would widen its other entries; run as root after review: setfacl -m u:{uid}:rwx {}",
                dir.display(),
                dir.display()
            ))
        } else {
            Plan::Acl { keep_mask: true }
        }
    } else if private_group && dir_gid == gid {
        Plan::GroupWrite
    } else if private_group && !setgid && group & !other == 0 {
        Plan::Regroup
    } else if setfacl {
        Plan::Acl { keep_mask: false }
    } else {
        Plan::Refuse(format!(
            "{} is group-owned by gid {dir_gid} with access others lack (or orca's group is shared, or the dir is setgid), so it is not regrouped, and setfacl is not installed; install the acl package and re-run fix, or run as root: setfacl -m u:{uid}:rwx {}",
            dir.display(),
            dir.display()
        ))
    }
}

/// The root half: only a real stack dir, never a system path, and only for
/// the uid the seam reports as the caller.
pub fn validate(dir: &Path, file: &str) -> Result<()> {
    ensure!(dir.is_absolute(), "{} is not absolute", dir.display());
    ensure!(
        dir.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "{} is not a normalized path",
        dir.display()
    );
    ensure!(dir != Path::new("/"), "refusing /");
    ensure!(
        !PROTECTED.iter().any(|p| dir.starts_with(p)),
        "{} is under a system directory",
        dir.display()
    );
    let meta = std::fs::symlink_metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
    ensure!(
        meta.file_type().is_dir(),
        "{} is not a directory",
        dir.display()
    );
    let real = dir
        .canonicalize()
        .with_context(|| format!("resolve {}", dir.display()))?;
    ensure!(
        real == dir,
        "{} resolves through a symlink to {}",
        dir.display(),
        real.display()
    );
    ensure!(
        !file.contains('/') && (file.ends_with(".yml") || file.ends_with(".yaml")),
        "{file} is not a compose file name"
    );
    let compose = std::fs::symlink_metadata(dir.join(file))
        .with_context(|| format!("{} holds no {file}", dir.display()))?;
    ensure!(
        compose.file_type().is_file(),
        "{file} in {} is not a regular file",
        dir.display()
    );
    Ok(())
}

pub async fn grant(p: GrantPayload, uid: u32) -> Result<String> {
    let dir = Path::new(&p.dir);
    validate(dir, &p.file)?;
    engine_vouches(dir, &p.file).await?;
    let gid = primary_gid(uid)?;
    let handle = open_dir(dir)?;
    let meta = handle.metadata()?;
    let setfacl = SETFACL.iter().find(|p| Path::new(p).is_file());
    let mode = meta.mode() & 0o7777;
    let plan = plan(
        dir,
        Facts {
            mode,
            dir_gid: meta.gid(),
            uid,
            gid,
            setfacl: setfacl.is_some(),
            has_acl: has_access_acl(&handle),
            private_group: private_group(uid, gid)?,
        },
    );
    match plan {
        Plan::GroupWrite => {
            set_mode(&handle, dir, mode | 0o070)?;
            Ok(format!("group write on {} for gid {gid}", p.dir))
        }
        Plan::Regroup => {
            std::os::unix::fs::fchown(&handle, None, Some(gid))
                .with_context(|| format!("chgrp {gid} {}", p.dir))?;
            set_mode(&handle, dir, mode | 0o070)?;
            Ok(format!("{} regrouped to gid {gid} with group write", p.dir))
        }
        Plan::Acl { keep_mask } => {
            let bin = setfacl.context("setfacl vanished")?;
            let target = fd_path(&handle, dir);
            let entry = format!("u:{uid}:rwx");
            let mut args = vec!["-m", entry.as_str(), "--", target.as_str()];
            if keep_mask {
                args.insert(0, "-n");
            }
            let out = Command::new(*bin)
                .args(args)
                .output()
                .await
                .context("failed to spawn setfacl")?;
            ensure!(
                out.status.success,
                "setfacl on {} failed: {}",
                p.dir,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(format!("ACL u:{uid}:rwx on {}", p.dir))
        }
        Plan::Refuse(why) => bail!(why),
    }
}

/// Every change after validation goes through this handle, so a rename or
/// symlink swap of the path after the checks cannot redirect it.
fn open_dir(dir: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .with_context(|| format!("open {}", dir.display()))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let at = std::fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd()))
            .with_context(|| format!("resolve the opened {}", dir.display()))?;
        ensure!(
            at == dir,
            "{} changed to {} while it was checked",
            dir.display(),
            at.display()
        );
    }
    Ok(handle)
}

/// A path the setfacl child resolves to the opened dir itself, not the name.
fn fd_path(handle: &std::fs::File, dir: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = dir;
        format!("/proc/{}/fd/{}", std::process::id(), handle.as_raw_fd())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = handle;
        dir.to_string_lossy().into_owned()
    }
}

fn has_access_acl(handle: &std::fs::File) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: a null buffer of size 0 only queries the attribute's size.
        let n = unsafe {
            libc::fgetxattr(
                handle.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        n > 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = handle;
        false
    }
}

fn set_mode(handle: &std::fs::File, dir: &Path, mode: u32) -> Result<()> {
    handle
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod g+rwx {}", dir.display()))
}

const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";
const CONFIG_FILES_LABEL: &str = "com.docker.compose.project.config_files";

/// Whether any container's compose labels name exactly `dir` and `dir/file`.
pub fn vouched(
    labels: &[std::collections::HashMap<String, String>],
    dir: &Path,
    file: &str,
) -> bool {
    let compose = dir.join(file);
    labels.iter().any(|l| {
        l.get(WORKING_DIR_LABEL)
            .is_some_and(|w| Path::new(w) == dir)
            && l.get(CONFIG_FILES_LABEL)
                .is_some_and(|c| c.split(',').any(|f| Path::new(f.trim()) == compose))
    })
}

/// Read as root from the local engine, never from the payload.
async fn engine_vouches(dir: &Path, file: &str) -> Result<()> {
    let docker = bollard::Docker::connect_with_unix_defaults()
        .context("connect to the local docker engine")?;
    let filter = format!("{WORKING_DIR_LABEL}={}", dir.display());
    let all = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::new()
                .all(true)
                .filters(&std::collections::HashMap::from([(
                    "label",
                    vec![filter.as_str()],
                )]))
                .build(),
        ))
        .await
        .map_err(|e| plugin_toolkit::anyhow::anyhow!("list containers: {e}"))?;
    let labels: Vec<_> = all.into_iter().filter_map(|c| c.labels).collect();
    ensure!(
        vouched(&labels, dir, file),
        "no compose container on this engine has working_dir {} and config file {file}; root grants write only on a stack dir the engine knows (run `up` once as root, or grant it by hand)",
        dir.display()
    );
    Ok(())
}

/// True when no other account shares `gid`: no supplementary members and no
/// other passwd entry with it as primary group.
fn private_group(uid: u32, gid: u32) -> Result<bool> {
    // SAFETY: the plugin runs this one-shot and single-threaded as root;
    // the returned pointers are read before the next call.
    unsafe {
        let gr = libc::getgrgid(gid);
        ensure!(!gr.is_null(), "gid {gid} has no group entry");
        if !(*gr).gr_mem.is_null() && !(*(*gr).gr_mem).is_null() {
            return Ok(false);
        }
        libc::setpwent();
        let mut others = Vec::new();
        loop {
            let pw = libc::getpwent();
            if pw.is_null() {
                break;
            }
            others.push(((*pw).pw_uid, (*pw).pw_gid));
        }
        libc::endpwent();
        Ok(sole_primary(uid, gid, &others))
    }
}

pub fn sole_primary(uid: u32, gid: u32, accounts: &[(u32, u32)]) -> bool {
    accounts.iter().all(|&(u, g)| g != gid || u == uid)
}

fn primary_gid(uid: u32) -> Result<u32> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call and `buf` outlives `pw`.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    ensure!(rc == 0 && !out.is_null(), "uid {uid} has no passwd entry");
    Ok(pw.pw_gid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "/opt/halvor/compose/app";

    fn facts(mode: u32, dir_gid: u32) -> Facts {
        Facts {
            mode,
            dir_gid,
            uid: 999,
            gid: 999,
            setfacl: false,
            has_acl: false,
            private_group: true,
        }
    }

    fn p(f: Facts) -> Plan {
        plan(Path::new(D), f)
    }

    #[test]
    fn the_callers_own_private_group_just_gains_write() {
        assert_eq!(p(facts(0o755, 999)), Plan::GroupWrite);
    }

    #[test]
    fn a_group_with_no_extra_access_is_regrouped() {
        for mode in [0o755, 0o700, 0o711, 0o705] {
            assert_eq!(p(facts(mode, 0)), Plan::Regroup, "{mode:o}");
        }
    }

    #[test]
    fn a_shared_group_or_setgid_dir_is_never_given_group_write() {
        for f in [
            Facts {
                private_group: false,
                ..facts(0o755, 0)
            },
            Facts {
                private_group: false,
                ..facts(0o755, 999)
            },
            facts(0o2755, 0),
        ] {
            assert!(matches!(p(f), Plan::Refuse(_)), "{f:?}");
            assert_eq!(
                p(Facts { setfacl: true, ..f }),
                Plan::Acl { keep_mask: false },
                "{f:?}"
            );
        }
    }

    #[test]
    fn a_group_with_extra_access_gets_an_acl_or_a_remediation() {
        assert_eq!(
            p(Facts {
                setfacl: true,
                ..facts(0o775, 100)
            }),
            Plan::Acl { keep_mask: false }
        );
        let Plan::Refuse(why) = p(facts(0o770, 100)) else {
            panic!("expected a refusal");
        };
        assert!(
            why.contains("setfacl -m u:999:rwx /opt/halvor/compose/app"),
            "{why}"
        );
    }

    #[test]
    fn an_existing_acl_is_never_widened() {
        let acl = Facts {
            setfacl: true,
            has_acl: true,
            ..facts(0o775, 999)
        };
        assert_eq!(p(acl), Plan::Acl { keep_mask: true });
        assert_eq!(
            p(Facts { dir_gid: 0, ..acl }),
            Plan::Acl { keep_mask: true }
        );
        assert!(matches!(p(Facts { mode: 0o755, ..acl }), Plan::Refuse(_)));
        assert!(matches!(
            p(Facts {
                setfacl: false,
                ..acl
            }),
            Plan::Refuse(_)
        ));
    }

    #[test]
    fn another_account_on_the_group_makes_it_shared() {
        assert!(sole_primary(999, 999, &[(0, 0), (999, 999)]));
        assert!(!sole_primary(999, 999, &[(999, 999), (1000, 999)]));
    }

    #[test]
    fn only_a_dir_the_engine_labels_is_vouched_for() {
        let l = |w: &str, c: &str| {
            std::collections::HashMap::from([
                (WORKING_DIR_LABEL.to_string(), w.to_string()),
                (CONFIG_FILES_LABEL.to_string(), c.to_string()),
            ])
        };
        let dir = Path::new(D);
        let ok = l(
            D,
            "/opt/halvor/compose/app/compose.yaml,/opt/halvor/compose/app/compose.orca.yaml",
        );
        assert!(vouched(std::slice::from_ref(&ok), dir, "compose.yaml"));
        assert!(!vouched(&[], dir, "compose.yaml"));
        assert!(!vouched(
            std::slice::from_ref(&ok),
            Path::new("/home/someone"),
            "compose.yaml"
        ));
        assert!(!vouched(&[ok], dir, "other.yaml"));
        assert!(!vouched(
            &[l(
                "/opt/halvor/compose",
                "/opt/halvor/compose/app/compose.yaml"
            )],
            dir,
            "compose.yaml"
        ));
        assert!(!vouched(
            &[l(D, "/elsewhere/compose.yaml")],
            dir,
            "compose.yaml"
        ));
    }

    #[test]
    fn a_dir_no_container_labels_is_refused_before_any_change() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        std::fs::write(dir.join("compose.yaml"), "services: {}\n").unwrap();
        let payload = GrantPayload {
            dir: dir.to_string_lossy().into_owned(),
            file: "compose.yaml".into(),
        };
        let before = std::fs::metadata(&dir).unwrap().mode();
        let err = plugin_toolkit::reactor::block_on(grant(payload, 999)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("docker engine")
                || msg.contains("no compose container")
                || msg.contains("list containers"),
            "{msg}"
        );
        assert_eq!(std::fs::metadata(&dir).unwrap().mode(), before);
    }

    #[test]
    fn open_dir_refuses_a_symlinked_final_component() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        open_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("link")).unwrap();
        assert!(open_dir(&dir.join("link")).is_err());
    }

    #[test]
    fn only_a_real_stack_dir_is_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        std::fs::write(dir.join("compose.yaml"), "services: {}\n").unwrap();
        validate(&dir, "compose.yaml").unwrap();
        assert!(validate(&dir, "missing.yml").is_err());
        assert!(validate(&dir, "../compose.yaml").is_err());
        assert!(validate(&dir, "notes.txt").is_err());
        assert!(validate(&dir.join("x/.."), "compose.yaml").is_err());
        std::os::unix::fs::symlink(&dir, dir.join("link")).unwrap();
        assert!(validate(&dir.join("link"), "compose.yaml").is_err());
        for bad in ["/", "/etc/app", "/usr/local/app", "relative/app"] {
            assert!(validate(Path::new(bad), "compose.yaml").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_writable_dir_is_no_finding_and_a_missing_one_is_left_to_others() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(finding(&tmp.path().to_string_lossy()).is_none());
        assert!(finding("/nonexistent/orca/stack").is_none());
    }

    #[test]
    fn an_unwritable_dir_is_a_fixable_finding() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_string_lossy().into_owned();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let f = finding(&dir).unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(f.id, format!("dir_write:{dir}"));
        assert_eq!(f.kind, FindingKind::DirNotWritable);
        assert!(f.fixable);
    }

    #[test]
    fn the_grant_payload_refuses_extra_fields() {
        let bad = r#"{"dir":"/opt/a","file":"compose.yaml","uid":0}"#;
        assert!(plugin_toolkit::serde_json::from_str::<GrantPayload>(bad).is_err());
    }
}
