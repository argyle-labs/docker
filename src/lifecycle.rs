#![allow(clippy::disallowed_types)]

use std::path::{Component, Path, PathBuf};

use plugin_toolkit::prelude::*;
use plugin_toolkit::process::{Command, Output};

use crate::{engine_state, execute};

const INSTALL_TOOL: &str = "docker.install";
const ENGINE_UPDATE_TOOL: &str = "docker.engine_update";

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
    plugin_toolkit::clap::ValueEnum,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "lowercase")]
pub enum ContainerRuntime {
    #[default]
    Colima,
    Docker,
    Podman,
}

impl ContainerRuntime {
    fn as_arg(self) -> &'static str {
        match self {
            ContainerRuntime::Colima => "colima",
            ContainerRuntime::Docker => "docker",
            ContainerRuntime::Podman => "podman",
        }
    }
}

const INSTALL_SH: &str = include_str!("../scripts/install.sh");
const UPDATE_SH: &str = include_str!("../scripts/update.sh");

fn script_command(name: &str, embedded: &str, args: &[&str]) -> Command {
    Command::new("bash")
        .arg("-c")
        .arg(embedded)
        .arg(name)
        .args(args)
}

pub(crate) fn resolve(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("'{}' is not an absolute path", path.display());
    }
    if path.components().any(|c| c == Component::ParentDir) {
        bail!("'{}' contains '..'", path.display());
    }
    let mut existing = path;
    let mut tail = Vec::new();
    while existing.symlink_metadata().is_err() {
        let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
            bail!("'{}' has no existing ancestor", path.display());
        };
        tail.push(name);
        existing = parent;
    }
    let mut out = existing
        .canonicalize()
        .with_context(|| format!("failed to resolve '{}'", existing.display()))?;
    out.extend(tail.iter().rev());
    Ok(out)
}

pub(crate) fn state_dir(requested: Option<&str>, home: &str) -> Result<PathBuf> {
    if home.is_empty() {
        bail!("HOME is unset, so the engine state root cannot be located");
    }
    let root = resolve(&Path::new(home).join(".colima"))?;
    let Some(requested) = requested else {
        return Ok(root);
    };
    let state = resolve(Path::new(requested))?;
    if !state.starts_with(&root) {
        bail!(
            "state path '{requested}' resolves to '{}', outside the engine state root '{}'",
            state.display(),
            root.display()
        );
    }
    Ok(state)
}

pub(crate) fn in_backup_root(requested: &str, roots: &[String]) -> Result<PathBuf> {
    let dest = resolve(Path::new(requested))?;
    let allowed: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| resolve(Path::new(r)).ok())
        .collect();
    if !allowed.iter().any(|root| dest.starts_with(root)) {
        bail!(
            "'{requested}' resolves to '{}', outside the backup roots ({}); set {} on the daemon to allow another root",
            dest.display(),
            roots.join(", "),
            engine_state::BACKUP_ROOTS_ENV
        );
    }
    Ok(dest)
}

async fn run(cmd: Command) -> Result<Output> {
    let output = cmd
        .output()
        .await
        .with_context(|| "failed to spawn command".to_string())?;
    if !output.status.success {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "command failed ({:?}): {}",
            output.status.code,
            stderr.trim()
        );
    }
    Ok(output)
}

#[orca::object(args)]
pub struct DockerInstallArgs {
    #[arg(long, value_enum, default_value_t = ContainerRuntime::Colima)]
    #[orca(default)]
    pub runtime: ContainerRuntime,

    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[orca::object(rename_all = "camelCase")]
pub struct DockerInstallOutput {
    pub dry_run: bool,

    pub plan: String,
    pub provisioned: bool,

    #[orca(default)]
    pub log: Option<String>,
}

#[orca::object(args)]
pub struct DockerEngineUpdateArgs {
    #[arg(long, value_enum, default_value_t = ContainerRuntime::Colima)]
    #[orca(default)]
    pub runtime: ContainerRuntime,

    #[arg(long)]
    #[orca(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[orca::object(rename_all = "camelCase")]
pub struct DockerEngineUpdateOutput {
    pub dry_run: bool,

    pub plan: String,
    pub updated: bool,

    #[orca(default)]
    pub log: Option<String>,
}

pub(crate) fn open_archive(requested: &str, roots: &[String]) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let archive = in_backup_root(requested, roots)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&archive)
        .with_context(|| format!("archive '{requested}' cannot be opened"))?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        bail!("archive '{requested}' is not a file");
    }
    let at_path = std::fs::symlink_metadata(&archive)?;
    if (opened.dev(), opened.ino()) != (at_path.dev(), at_path.ino()) {
        bail!("archive '{requested}' changed while it was opened");
    }
    let real = engine_state::fd_path(&file)?;
    in_backup_root(&real.to_string_lossy(), roots)?;
    Ok(file)
}

#[orca::tool(
    id = "01a263f2-a830-7f00-8803-ee5ada4a5d95",
    description = "**Provision a container runtime on this host.** Runs `scripts/install.sh`, which installs the requested runtime (docker engine, colima, or podman) via the right method for this target — brew on macOS; apt/apk/pacman/dnf on Linux; rpm-ostree layering on atomic hosts (Bazzite/Silverblue) — and starts it. Idempotent: a present, running runtime is left untouched. With `dry_run`, returns what would run and changes nothing.",
    domain = "docker",
    verb = "install",
    local_only = true,
    role = "admin",
    dry_run_aware = true
)]
async fn docker_install(args: DockerInstallArgs, ctx: &ToolCtx) -> Result<DockerInstallOutput> {
    let args = DockerInstallArgs {
        dry_run: args.dry_run || ctx.dry_run(),
        ..args
    };
    execute::require_admin(INSTALL_TOOL, ctx)?;
    let runtime = args.runtime.as_arg();
    let plan = format!("run the embedded install.sh {runtime}");
    if args.dry_run {
        return Ok(DockerInstallOutput {
            dry_run: true,
            plan,
            provisioned: false,
            log: None,
        });
    }
    let output = run(script_command("install.sh", INSTALL_SH, &[runtime])).await?;
    Ok(DockerInstallOutput {
        dry_run: false,
        plan,
        provisioned: true,
        log: Some(String::from_utf8_lossy(&output.stdout).into_owned()),
    })
}

#[orca::tool(
    id = "01a263f2-a830-7c02-b800-e72dfd14be58",
    description = "**Upgrade a container runtime** on this host. Runs `scripts/update.sh`, which bumps the runtime (docker engine, colima/lima, or podman) to the latest available release and restarts the daemon. Distinct from `docker.update`, which patches a registered runtime. With `dry_run`, returns what would run and changes nothing.",
    domain = "docker",
    verb = "engine_update",
    local_only = true,
    role = "admin",
    dry_run_aware = true
)]
async fn docker_engine_update(
    args: DockerEngineUpdateArgs,
    ctx: &ToolCtx,
) -> Result<DockerEngineUpdateOutput> {
    let args = DockerEngineUpdateArgs {
        dry_run: args.dry_run || ctx.dry_run(),
        ..args
    };
    execute::require_admin(ENGINE_UPDATE_TOOL, ctx)?;
    let runtime = args.runtime.as_arg();
    let plan = format!("run the embedded update.sh {runtime}");
    if args.dry_run {
        return Ok(DockerEngineUpdateOutput {
            dry_run: true,
            plan,
            updated: false,
            log: None,
        });
    }
    let output = run(script_command("update.sh", UPDATE_SH, &[runtime])).await?;
    Ok(DockerEngineUpdateOutput {
        dry_run: false,
        plan,
        updated: true,
        log: Some(String::from_utf8_lossy(&output.stdout).into_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::CallerIdentity;
    use std::os::unix::fs::symlink;

    fn block<F: std::future::Future>(f: F) -> F::Output {
        plugin_toolkit::reactor::block_on(f)
    }

    fn s(p: &Path) -> String {
        p.to_str().unwrap().to_string()
    }

    #[test]
    fn install_and_engine_update_execute_unless_dry_run() {
        let ctx = admin();
        block(async {
            let args: DockerInstallArgs =
                plugin_toolkit::serde_json::from_value(plugin_toolkit::serde_json::json!({}))
                    .unwrap();
            assert!(!args.dry_run);
            let args: DockerInstallArgs = plugin_toolkit::serde_json::from_value(
                plugin_toolkit::serde_json::json!({"dryRun": true}),
            )
            .unwrap();
            let out = docker_install(args, &ctx).await.unwrap();
            assert!(out.dry_run && !out.provisioned && out.log.is_none());
            assert_eq!(out.plan, "run the embedded install.sh colima");

            let args = DockerEngineUpdateArgs {
                runtime: ContainerRuntime::Podman,
                dry_run: true,
            };
            let out = docker_engine_update(args, &ctx).await.unwrap();
            assert!(out.dry_run && !out.updated && out.log.is_none());
            assert_eq!(out.plan, "run the embedded update.sh podman");
        });
    }

    #[test]
    fn backup_destination_must_resolve_inside_a_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.path().join("escape")).unwrap();
        let roots = [s(root.path())];
        let r = s(root.path());
        let err = |p: &str| in_backup_root(p, &roots).unwrap_err().to_string();
        assert!(err("relative/dir").contains("not an absolute path"));
        assert!(err(&format!("{r}/a/../../etc")).contains("contains '..'"));
        assert!(err("/etc").contains("outside the backup roots"));
        assert!(err(&format!("{r}/escape/sub")).contains("outside the backup roots"));
        assert_eq!(
            in_backup_root(&format!("{r}/engine"), &roots).unwrap(),
            root.path().canonicalize().unwrap().join("engine")
        );
    }

    fn crafted_archive(root: &Path, setup: impl FnOnce(&Path), members: &[&str]) -> String {
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        setup(&work);
        let archive = root.join("crafted.tar.gz");
        let status = std::process::Command::new("tar")
            .arg("-czPf")
            .arg(&archive)
            .arg("-C")
            .arg(&work)
            .args(members)
            .status()
            .unwrap();
        assert!(status.success());
        s(&archive)
    }

    fn built_archive(root: &Path, entries: &[(EntryKind, &str, &str)]) -> String {
        let path = root.join("built.tar.gz");
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::default(),
        );
        let mut builder = tar::Builder::new(gz);
        for (kind, name, target) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_username("x n -> safe").unwrap();
            h.set_groupname("g").unwrap();
            h.set_size(0);
            let name_bytes = name.as_bytes();
            h.as_old_mut().name[..name_bytes.len()].copy_from_slice(name_bytes);
            match kind {
                EntryKind::File => h.set_entry_type(tar::EntryType::Regular),
                EntryKind::Symlink | EntryKind::Hardlink => {
                    h.set_entry_type(if matches!(kind, EntryKind::Symlink) {
                        tar::EntryType::Symlink
                    } else {
                        tar::EntryType::Link
                    });
                    let t = target.as_bytes();
                    h.as_old_mut().linkname[..t.len()].copy_from_slice(t);
                }
            }
            h.set_cksum();
            builder.append(&h, std::io::empty()).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        s(&path)
    }

    enum EntryKind {
        File,
        Symlink,
        Hardlink,
    }

    fn archive_error(archive: &str) -> String {
        let mut file = std::fs::File::open(archive).unwrap();
        engine_state::validate(&mut file).unwrap_err().to_string()
    }

    #[test]
    fn archive_check_accepts_files_dirs_and_inward_links() {
        let root = tempfile::tempdir().unwrap();
        let archive = crafted_archive(
            root.path(),
            |src| {
                std::fs::create_dir_all(src.join("sub")).unwrap();
                std::fs::write(src.join("sub/a"), b"x").unwrap();
                std::fs::hard_link(src.join("sub/a"), src.join("h")).unwrap();
                symlink("sub/a", src.join("my link")).unwrap();
            },
            &["."],
        );
        engine_state::validate(&mut std::fs::File::open(archive).unwrap()).unwrap();
    }

    #[test]
    fn archive_check_refuses_an_absolute_entry() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let file = outside.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let archive = crafted_archive(root.path(), |_| {}, &[file.to_str().unwrap()]);
        let err = archive_error(&archive);
        assert!(err.contains("would extract outside"), "{err}");
    }

    #[test]
    fn archive_check_refuses_a_dotdot_entry() {
        let root = tempfile::tempdir().unwrap();
        let archive = crafted_archive(
            root.path(),
            |src| std::fs::write(src.parent().unwrap().join("up"), b"x").unwrap(),
            &["../up"],
        );
        let err = archive_error(&archive);
        assert!(err.contains("would extract outside"), "{err}");
    }

    #[test]
    fn archive_check_refuses_escaping_symlinks() {
        for target in ["/etc", "../outside", "sub/../.."] {
            let root = tempfile::tempdir().unwrap();
            let archive = crafted_archive(
                root.path(),
                |src| symlink(target, src.join("link")).unwrap(),
                &["."],
            );
            let err = archive_error(&archive);
            assert!(
                err.contains(&format!("links to '{target}'")),
                "{target}: {err}"
            );
        }
    }

    #[test]
    fn archive_check_refuses_an_escaping_hard_link() {
        let root = tempfile::tempdir().unwrap();
        let archive = built_archive(
            root.path(),
            &[
                (EntryKind::File, "ok", ""),
                (EntryKind::Hardlink, "h", "../up"),
            ],
        );
        let err = archive_error(&archive);
        assert!(err.contains("'h' links to '../up'"), "{err}");
    }

    #[test]
    fn archive_check_ignores_owner_names_that_look_like_link_syntax() {
        let root = tempfile::tempdir().unwrap();
        let archive = built_archive(root.path(), &[(EntryKind::Symlink, "n", "/etc")]);
        let err = archive_error(&archive);
        assert!(err.contains("'n' links to '/etc'"), "{err}");
    }

    #[test]
    fn state_dir_defaults_to_the_colima_root() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().canonicalize().unwrap().join(".colima");
        assert_eq!(
            state_dir(None, home.path().to_str().unwrap()).unwrap(),
            root
        );
        let nested = home.path().join(".colima/profiles/default");
        assert_eq!(
            state_dir(nested.to_str(), home.path().to_str().unwrap()).unwrap(),
            root.join("profiles/default")
        );
    }

    #[test]
    fn state_dir_refuses_paths_outside_the_root() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path().to_str().unwrap();
        let err = |p: &str| state_dir(Some(p), h).unwrap_err().to_string();
        assert!(err("relative/.colima").contains("not an absolute path"));
        assert!(err(&format!("{h}/.colima/../.ssh")).contains("contains '..'"));
        assert!(err("/etc").contains("outside the engine state root"));
        assert!(err(&format!("{h}/.colimax")).contains("outside the engine state root"));
        assert!(state_dir(None, "").is_err());
    }

    #[test]
    fn state_dir_refuses_a_symlink_escaping_the_root() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = home.path().join(".colima");
        std::fs::create_dir_all(&root).unwrap();
        symlink(outside.path(), root.join("escape")).unwrap();
        symlink(outside.path().join("missing"), root.join("dangling")).unwrap();
        let h = home.path().to_str().unwrap();
        let escape = root.join("escape/sub");
        let err = state_dir(escape.to_str(), h).unwrap_err();
        assert!(
            err.to_string().contains("outside the engine state root"),
            "{err}"
        );
        let dangling = root.join("dangling");
        assert!(state_dir(dangling.to_str(), h).is_err());
    }

    #[test]
    fn embedded_scripts_are_the_shipped_ones() {
        let shipped = |name: &str| {
            std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("scripts")
                    .join(name),
            )
            .unwrap()
        };
        assert_eq!(INSTALL_SH, shipped("install.sh"));
        assert_eq!(UPDATE_SH, shipped("update.sh"));
    }

    fn caller(role: &str) -> CallerIdentity {
        CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: role.into(),
            can_mutate: true,
        }
    }

    fn admin() -> ToolCtx {
        test_ctx().with_auth(caller("admin"))
    }

    fn test_ctx() -> ToolCtx {
        use plugin_toolkit::contract::config::Config;
        use std::sync::Arc;
        ToolCtx::new(Arc::new(Config::under(&std::env::temp_dir())))
    }
}
