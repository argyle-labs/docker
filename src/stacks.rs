use std::path::{Path, PathBuf};

use plugin_toolkit::anyhow::{self, Context, Result};
use plugin_toolkit::serde::{Deserialize, Serialize};

use crate::Compose;
use crate::{fsat, policy};

const KEY_PREFIX: &str = "stack/";

pub const DEFAULT_COMPOSE_FILE: &str = "docker-compose.yml";
pub const ENV_FILE: &str = ".env";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "plugin_toolkit::serde")]
pub struct StackRow {
    pub name: String,
    pub dir: String,
    #[serde(default = "default_compose_file")]
    pub file: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow: Vec<policy::Grant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

fn default_compose_file() -> String {
    DEFAULT_COMPOSE_FILE.to_string()
}
fn default_true() -> bool {
    true
}

impl StackRow {
    pub fn project_name(&self) -> String {
        self.project.clone().unwrap_or_else(|| self.name.clone())
    }

    pub fn open_dir(&self, roots: &[String]) -> Result<StackDir> {
        StackDir::open(&self.dir, roots, false)?
            .ok_or_else(|| anyhow::anyhow!("stack dir {} does not exist", self.dir))
    }

    pub fn compose_path(&self, roots: &[String]) -> Result<PathBuf> {
        let dir = self.open_dir(roots)?;
        let name = self.compose_name(&dir);
        if dir.stat(&name)?.is_some() {
            file_in_roots(&dir, &name, roots)?;
        }
        Ok(dir.path().join(name))
    }

    pub fn compose_name(&self, dir: &StackDir) -> String {
        if dir.path().join(&self.file).is_file() {
            return self.file.clone();
        }
        Compose::find(dir.path())
            .and_then(|c| {
                c.file()
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| self.file.clone())
    }

    fn listed_compose(&self, roots: &[String]) -> Result<Compose, crate::ComposeError> {
        self.open_dir(roots).map_err(crate::ComposeError::Refused)?;
        let check = |list: &[String]| -> Result<Vec<PathBuf>, crate::ComposeError> {
            list.iter()
                .map(|f| {
                    listed_file(f, roots).map_err(|cause| {
                        crate::ComposeError::Refused(anyhow::anyhow!("{f}: {cause}"))
                    })
                })
                .collect()
        };
        Compose::new(
            check(&self.files)?,
            check(&self.env_files)?,
            Some(self.name.clone()),
        )
        .map(|c| c.with_project_dir(anchored(Path::new(&self.dir))))
        .ok_or_else(|| crate::ComposeError::NoComposeFile(PathBuf::from(&self.dir)))
    }

    pub fn emitted_dir(&self, roots: &[String]) -> Option<String> {
        canonical_in_roots(&self.dir, roots).map(|d| d.to_string_lossy().into_owned())
    }

    pub fn read_compose(&self, roots: &[String]) -> Result<String> {
        let dir = self.open_dir(roots)?;
        self.read_file(&self.compose_name(&dir), roots)
    }

    pub fn read_file(&self, name: &str, roots: &[String]) -> Result<String> {
        let dir = self.open_dir(roots)?;
        let (dir, name) = file_in_roots(&dir, name, roots)?;
        dir.read(&name)
    }

    pub fn read_env(&self, roots: &[String]) -> Option<String> {
        self.open_dir(roots).ok()?.read(ENV_FILE).ok()
    }

    pub fn redact(&self, text: &str, roots: &[String]) -> String {
        redact(text, &env_values(&self.read_env(roots).unwrap_or_default()))
    }

    pub async fn write_checked(
        &self,
        yaml: Option<&str>,
        env: Option<&str>,
        stacks_roots: &[String],
        docker: Option<&bollard::Docker>,
    ) -> Result<()> {
        check_file_name(&self.file)?;
        let env = env.filter(|e| !e.is_empty());
        let Some(dir) = StackDir::open(&self.dir, stacks_roots, yaml.is_some() || env.is_some())?
        else {
            return Ok(());
        };
        let name = self.compose_name(&dir);
        let compose = yaml.map(|y| StagedWrite::new(&dir, &name, y)).transpose()?;
        let env = env
            .map(|e| StagedWrite::new(&dir, ENV_FILE, e))
            .transpose()?;
        let file = match &compose {
            Some(staged) => staged.temp_path(),
            None => match dir.stat(&name)? {
                Some(st) if st.kind == fsat::Kind::File => dir.path().join(&name),
                Some(st)
                    if st.kind == fsat::Kind::Symlink
                        && regular_file_in_roots(&dir.path().join(&name), stacks_roots) =>
                {
                    dir.path().join(&name)
                }
                Some(_) => anyhow::bail!(
                    "compose file '{name}' in {} is not a regular file",
                    dir.path().display()
                ),
                None => {
                    if let Some(staged) = env {
                        staged.commit()?;
                    }
                    return Ok(());
                }
            },
        };
        let env_file = env.as_ref().map(StagedWrite::temp_path);
        let checked =
            self.checked_compose(dir.path(), &name, &file, env_file.as_deref(), stacks_roots)?;
        let raw = resolved_config(dir.path(), &checked)
            .await
            .context("nothing was written")?;
        let cfg = policy::prepare(&raw, dir.path(), &dir)?;
        policy::check_stack(docker, &cfg, &cfg, self, dir.path(), stacks_roots).await?;
        if let Some(staged) = compose {
            staged.commit()?;
        }
        if let Some(staged) = env {
            staged.commit()?;
        }
        Ok(())
    }

    fn checked_compose(
        &self,
        dir: &Path,
        name: &str,
        file: &Path,
        env: Option<&Path>,
        roots: &[String],
    ) -> Result<Compose> {
        let live_file = entry(&dir.join(name));
        let listed = match self.compose(roots) {
            Ok(c) => c,
            Err(crate::ComposeError::NoComposeFile(_)) if self.files.is_empty() => {
                let mut files = vec![dir.join(name)];
                files.extend(crate::compose::override_in(dir));
                Compose::new(files, Vec::new(), None).context("no compose file")?
            }
            Err(e) => return Err(e.into()),
        };
        if entry(file) != live_file && !listed.files().iter().any(|f| entry(f) == live_file) {
            anyhow::bail!(
                "compose file {} is not one of the files the stack runs",
                live_file.display()
            );
        }
        let live_env = entry(&dir.join(ENV_FILE));
        if env.is_some()
            && !listed.env_files().is_empty()
            && !listed.env_files().iter().any(|e| entry(e) == live_env)
        {
            anyhow::bail!(
                "the stack runs with env files {}, not {}; a .env would not take effect",
                listed
                    .env_files()
                    .iter()
                    .map(|e| e.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                live_env.display()
            );
        }
        let swapped = listed.map_paths(|p| {
            let a = entry(p);
            if a == live_file {
                file.to_path_buf()
            } else if let Some(env) = env.filter(|_| a == live_env) {
                env.to_path_buf()
            } else {
                p.to_path_buf()
            }
        });
        let swapped = match env {
            Some(env) if swapped.env_files().is_empty() => swapped.with_env_file(env.to_path_buf()),
            _ => swapped,
        };
        Ok(if dir.join(crate::compose::ORCA_FILE).is_file() {
            swapped.with_orca(roots)?
        } else {
            swapped
        })
    }

    pub async fn write_compose_if_unchanged(
        &self,
        yaml: &str,
        read_before: &str,
        stacks_roots: &[String],
        docker: Option<&bollard::Docker>,
    ) -> Result<()> {
        let dir = StackDir::open(&self.dir, stacks_roots, false)?
            .ok_or_else(|| anyhow::anyhow!("stack dir {} does not exist", self.dir))?;
        let name = self.compose_name(&dir);
        let now = dir.read(&name)?;
        if content_hash(&now) != content_hash(read_before) {
            anyhow::bail!(
                "compose file {} changed since it was read; re-run the dry run",
                dir.path().join(&name).display()
            );
        }
        let staged = StagedWrite::new(&dir, &name, yaml)?;
        let checked =
            self.checked_compose(dir.path(), &name, &staged.temp_path(), None, stacks_roots)?;
        let raw = resolved_config(dir.path(), &checked)
            .await
            .context("nothing was written")?;
        let cfg = policy::prepare(&raw, dir.path(), &dir)?;
        policy::check_stack(docker, &cfg, &cfg, self, dir.path(), stacks_roots).await?;
        staged.commit()
    }

    pub fn compose(&self, roots: &[String]) -> Result<Compose, crate::ComposeError> {
        if !self.files.is_empty() {
            return self.listed_compose(roots);
        }
        let missing = || crate::ComposeError::NoComposeFile(PathBuf::from(&self.dir));
        let path = self
            .compose_path(roots)
            .map_err(crate::ComposeError::Refused)?;
        let compose = Compose::at(&path).ok_or_else(missing)?;
        if let Some(o) = compose.override_file()
            && !regular_file_in_roots(o, roots)
        {
            return Err(crate::ComposeError::Refused(anyhow::anyhow!(
                "{} is not a regular file inside the stacks roots",
                o.display()
            )));
        }
        Ok(compose)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    pub expands: bool,
}

fn starts_var(chars: &[char], i: usize) -> bool {
    chars
        .get(i + 1)
        .is_some_and(|c| *c == '{' || *c == '_' || c.is_ascii_alphabetic())
}

pub fn parse_env(text: &str) -> Vec<EnvEntry> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut out = Vec::new();
    let skip_line = |i: &mut usize| {
        while *i < n && chars[*i] != '\n' {
            *i += 1;
        }
    };
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        if chars[i] == '#' {
            skip_line(&mut i);
            continue;
        }
        let rest: String = chars[i..n.min(i + 7)].iter().collect();
        if rest.starts_with("export") && rest[6..].starts_with([' ', '\t']) {
            i += 7;
        }
        let key_start = i;
        while i < n && !matches!(chars[i], '=' | ':' | '\n') {
            i += 1;
        }
        let key: String = chars[key_start..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_string();
        if i >= n || chars[i] == '\n' || key.is_empty() {
            skip_line(&mut i);
            continue;
        }
        i += 1;
        while i < n && matches!(chars[i], ' ' | '\t') {
            i += 1;
        }
        let mut value = String::new();
        let mut expands = false;
        match chars.get(i) {
            Some('\'') => {
                i += 1;
                while i < n && chars[i] != '\'' {
                    value.push(chars[i]);
                    i += 1;
                }
                i += 1;
                skip_line(&mut i);
            }
            Some('"') => {
                i += 1;
                while i < n && chars[i] != '"' {
                    match (chars[i], chars.get(i + 1)) {
                        ('\\', Some(&e)) => {
                            match e {
                                'n' => value.push('\n'),
                                'r' => value.push('\r'),
                                't' => value.push('\t'),
                                '\\' | '"' | '$' => value.push(e),
                                other => {
                                    value.push('\\');
                                    value.push(other);
                                }
                            }
                            i += 2;
                            continue;
                        }
                        ('$', _) if starts_var(&chars, i) => expands = true,
                        _ => {}
                    }
                    value.push(chars[i]);
                    i += 1;
                }
                i += 1;
                skip_line(&mut i);
            }
            _ => {
                let start = i;
                skip_line(&mut i);
                let line = &chars[start..i];
                let end = (0..line.len())
                    .find(|&j| line[j] == '#' && j > 0 && line[j - 1].is_whitespace())
                    .unwrap_or(line.len());
                let line = &line[..end];
                expands = (0..line.len()).any(|j| line[j] == '$' && starts_var(line, j));
                value = line.iter().collect::<String>().trim().to_string();
            }
        }
        out.push(EnvEntry {
            key,
            value,
            expands,
        });
    }
    out
}

pub fn env_pairs(env: &str) -> Vec<(String, String)> {
    parse_env(env)
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect()
}

const MIN_REDACTED_LEN: usize = 4;

pub fn env_values(env: &str) -> Vec<String> {
    env_pairs(env).into_iter().map(|(_, v)| v).collect()
}

pub fn redact(text: &str, values: &[String]) -> String {
    let values: Vec<&str> = values
        .iter()
        .map(String::as_str)
        .filter(|v| v.chars().count() >= MIN_REDACTED_LEN)
        .collect();
    plugin_toolkit::scrub::redact_values(text, &values)
}

pub fn config_args(dir: &Path, compose: &Compose) -> Result<Vec<String>> {
    if let Some(own) = compose.project_dir()
        && anchored(own) != anchored(dir)
    {
        anyhow::bail!(
            "compose project dir {} is not {}",
            own.display(),
            dir.display()
        );
    }
    let mut args: Vec<String> = vec!["compose".into()];
    args.extend(compose.clone().with_project_dir(dir.to_path_buf()).args());
    args.extend(
        [
            "--profile",
            "*",
            "config",
            "--no-env-resolution",
            "--format",
            "json",
        ]
        .map(String::from),
    );
    Ok(args)
}

pub async fn resolved_config(dir: &Path, compose: &Compose) -> Result<String> {
    let args = config_args(dir, compose)?;
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::run(&argv)
        .await
        .context("compose rejects the stack's config")
}

fn locate(dir: &str, roots: &[String]) -> Result<(PathBuf, PathBuf)> {
    let resolved = crate::lifecycle::resolve(Path::new(dir))?;
    for root in roots
        .iter()
        .filter_map(|r| crate::lifecycle::resolve(Path::new(r)).ok())
    {
        if let Ok(rel) = resolved.strip_prefix(&root)
            && rel.components().next().is_some()
        {
            return Ok((root.clone(), rel.to_path_buf()));
        }
    }
    anyhow::bail!(
        "stack dir '{dir}' resolves to '{}', outside the stacks roots ({}); set stacksRoot with docker.update or move the stack",
        resolved.display(),
        roots.join(", ")
    )
}

pub fn stack_dir_in_roots(dir: &str, roots: &[String]) -> Result<PathBuf> {
    let (root, rel) = locate(dir, roots)?;
    Ok(root.join(rel))
}

pub fn check_file_name(file: &str) -> Result<()> {
    if !fsat::is_single_component(file) {
        anyhow::bail!("compose file '{file}' must be a plain file name inside the stack dir");
    }
    Ok(())
}

fn file_in_roots(dir: &StackDir, name: &str, roots: &[String]) -> Result<(StackDir, String)> {
    let path = dir.path().join(name);
    match dir.stat(name)? {
        Some(st) if st.kind == fsat::Kind::File => Ok((
            StackDir {
                fd: dir.fd.try_clone()?,
                path: dir.path.clone(),
            },
            name.to_string(),
        )),
        Some(st) if st.kind == fsat::Kind::Symlink && regular_file_in_roots(&path, roots) => {
            let real = path.canonicalize()?;
            let (Some(parent), Some(file)) = (real.parent(), real.file_name()) else {
                anyhow::bail!("{} is not a file", real.display());
            };
            Ok((
                StackDir {
                    fd: fsat::open_dir(parent)?,
                    path: parent.to_path_buf(),
                },
                file.to_string_lossy().into_owned(),
            ))
        }
        _ => anyhow::bail!(
            "'{name}' in {} is not a regular file inside the stacks roots",
            dir.path().display()
        ),
    }
}

pub struct StackDir {
    fd: std::fs::File,
    path: PathBuf,
}

impl StackDir {
    pub fn open(dir: &str, roots: &[String], create: bool) -> Result<Option<Self>> {
        let (root, rel) = locate(dir, roots)?;
        let names: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        walk(dir, &root, &names, create)
    }

    pub fn open_parent(dir: &str, roots: &[String]) -> Result<(Self, String)> {
        let (root, rel) = locate(dir, roots)?;
        let mut names: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let base = names.pop().unwrap_or_default();
        let parent = walk(dir, &root, &names, false)?
            .ok_or_else(|| anyhow::anyhow!("the parent of stack dir {dir} does not exist"))?;
        Ok((parent, base))
    }

    pub fn child(&self, name: &str) -> Result<Self> {
        let fd = fsat::open_dir_at(&self.fd, name)
            .with_context(|| format!("opening '{name}' in {}", self.path.display()))?;
        Ok(StackDir {
            fd,
            path: self.path.join(name),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fd(&self) -> &std::fs::File {
        &self.fd
    }

    pub fn stat(&self, name: &str) -> Result<Option<fsat::Stat>> {
        Ok(fsat::stat_at(&self.fd, name)?)
    }

    pub fn open_rel(&self, rel: &Path) -> Result<Option<StackDir>> {
        let mut dir = StackDir {
            fd: self.fd.try_clone()?,
            path: self.path.clone(),
        };
        for c in rel.components() {
            let name = c.as_os_str().to_string_lossy().into_owned();
            dir = match fsat::open_dir_at(&dir.fd, &name) {
                Ok(fd) => StackDir {
                    fd,
                    path: dir.path.join(&name),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(anyhow::anyhow!(e).context(format!(
                        "opening '{name}' in {} (a symlink or not a directory)",
                        dir.path.display()
                    )));
                }
            };
        }
        Ok(Some(dir))
    }

    pub fn read_rel(&self, rel: &Path) -> Result<Option<String>> {
        let Some(file) = rel.file_name().map(|f| f.to_string_lossy().into_owned()) else {
            anyhow::bail!("no file named in {}", rel.display());
        };
        let Some(dir) = self.open_rel(rel.parent().unwrap_or(Path::new("")))? else {
            return Ok(None);
        };
        match dir.stat(&file)? {
            None => Ok(None),
            Some(_) => dir.read(&file).map(Some),
        }
    }

    pub fn read(&self, name: &str) -> Result<String> {
        use std::io::Read;
        let mut f = fsat::open_at(&self.fd, name, libc::O_RDONLY, 0)
            .with_context(|| format!("reading {name} in {}", self.path.display()))?;
        let mut s = String::new();
        f.read_to_string(&mut s)?;
        Ok(s)
    }
}

fn walk(dir: &str, root: &Path, names: &[String], create: bool) -> Result<Option<StackDir>> {
    let mut fd =
        fsat::open_dir(root).with_context(|| format!("opening stacks root {}", root.display()))?;
    for name in names {
        fd = match fsat::open_dir_at(&fd, name) {
            Ok(next) => next,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                fsat::mkdir_at(&fd, name, 0o755)
                    .with_context(|| format!("creating {name} under {}", root.display()))?;
                fsat::open_dir_at(&fd, name)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(anyhow::anyhow!(e).context(format!(
                    "opening '{name}' in {dir} (a symlink or not a directory)"
                )));
            }
        };
    }
    Ok(Some(StackDir {
        fd,
        path: names.iter().fold(root.to_path_buf(), |p, n| p.join(n)),
    }))
}

pub struct StagedRestore {
    parent: StackDir,
    base: String,
    staging: String,
    live: PathBuf,
    staged: PathBuf,
    moved: Vec<PathBuf>,
    done: bool,
}

impl StagedRestore {
    pub fn stage(row: &StackRow, archive: &mut std::fs::File, roots: &[String]) -> Result<Self> {
        let live = StackDir::open(&row.dir, roots, true)?
            .ok_or_else(|| anyhow::anyhow!("stack dir {} could not be created", row.dir))?;
        let (parent, base) = StackDir::open_parent(&row.dir, roots)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let staging = format!(".{base}.orca-restore-{}-{nanos}", std::process::id());
        fsat::mkdir_at(parent.fd(), &staging, 0o700)
            .with_context(|| format!("creating {staging} in {}", parent.path().display()))?;
        let staged = crate::engine_state::fd_path(parent.child(&staging)?.fd())?;
        let mut s = StagedRestore {
            live: crate::engine_state::fd_path(live.fd())?,
            parent,
            base,
            staging,
            staged,
            moved: Vec::new(),
            done: false,
        };
        if let Err(e) = crate::engine_state::extract_stack(archive, &s.staged) {
            return Err(s.fail(e));
        }
        let mut moved = Vec::new();
        let kept = crate::engine_state::carry_over(&s.live, &s.staged, Path::new(""), &mut moved);
        s.moved = moved;
        if let Err(e) = kept {
            return Err(s.fail(e));
        }
        Ok(s)
    }

    pub fn path(&self) -> &Path {
        &self.staged
    }

    pub fn dir(&self) -> Result<StackDir> {
        self.parent.child(&self.staging)
    }

    pub fn compose_sets(&self, row: &StackRow, roots: &[String]) -> Result<Vec<Compose>> {
        let env = self.env_file();
        let compose = if row.files.is_empty() {
            let named = self.staged.join(&row.file);
            let Some(c) = Compose::at(&named).or_else(|| Compose::find(&self.staged)) else {
                return Ok(Vec::new());
            };
            c.map_paths(Path::to_path_buf)
        } else {
            let live = anchored(Path::new(&row.dir));
            let staged = row.compose(roots)?.map_paths(|p| {
                let a = anchored(p);
                match a.strip_prefix(&live) {
                    Ok(rest) => self.staged.join(rest),
                    Err(_) => p.to_path_buf(),
                }
            });
            if !staged.file().is_file() {
                return Ok(Vec::new());
            }
            staged
        };
        let compose = match env {
            Some(env) if compose.env_files().is_empty() => compose.with_env_file(env),
            _ => compose,
        };
        let mut sets = vec![compose.clone()];
        if self.staged.join(crate::compose::ORCA_FILE).is_file()
            && let Ok(with) = compose.with_orca(roots)
        {
            sets.push(with);
        }
        Ok(sets)
    }

    pub fn read_env(&self) -> Option<String> {
        self.parent.child(&self.staging).ok()?.read(ENV_FILE).ok()
    }

    pub fn env_file(&self) -> Option<PathBuf> {
        let env = self.staged.join(ENV_FILE);
        env.is_file().then_some(env)
    }

    pub fn swap(mut self) -> Result<Option<PathBuf>> {
        let aside = format!(".{}.orca-replaced-{}", self.base, std::process::id());
        let fd = self.parent.fd();
        if let Err(e) = fsat::rename_at(fd, &self.base, &aside) {
            let e = anyhow::anyhow!(e).context(format!("moving {} aside", self.live.display()));
            return Err(self.fail(e));
        }
        if let Err(e) = fsat::rename_at(fd, &self.staging, &self.base) {
            let mut e = anyhow::anyhow!(e)
                .context(format!("moving the restore into {}", self.live.display()));
            if let Err(back) = fsat::rename_at(fd, &aside, &self.base) {
                self.done = true;
                e = e.context(format!(
                    "and failed to put the previous dir back from {aside} (kept entries are in {}): {back}",
                    self.staging
                ));
                return Err(e);
            }
            return Err(self.fail(e));
        }
        self.done = true;
        let old = self.live.with_file_name(&aside);
        Ok(std::fs::remove_dir_all(&old).err().map(|_| old))
    }

    pub fn fail(&mut self, e: anyhow::Error) -> anyhow::Error {
        self.done = true;
        crate::engine_state::abandon(e, &self.moved, &self.staged, &self.live)
    }
}

impl Drop for StagedRestore {
    fn drop(&mut self) {
        if !self.done {
            let _undone = self.fail(anyhow::anyhow!("restore abandoned"));
        }
    }
}

pub struct StagedWrite<'a> {
    dir: &'a StackDir,
    name: String,
    temp: String,
    committed: bool,
}

fn staging_error(e: std::io::Error, temp: &str, dir: &Path) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        let uid = unsafe { libc::geteuid() };
        return anyhow::anyhow!(
            "cannot write in stack dir {}: permission denied for uid {uid}; orca stages {temp} there and renames it into place, so the orca user needs write access to {} (owner or group write)",
            dir.display(),
            dir.display()
        );
    }
    anyhow::Error::new(e).context(format!("creating {temp} in {}", dir.display()))
}

impl<'a> StagedWrite<'a> {
    pub fn new(dir: &'a StackDir, name: &str, contents: &str) -> Result<Self> {
        use std::io::Write;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let original = dir.stat(name)?;
        if let Some(st) = original
            && st.kind != fsat::Kind::File
        {
            anyhow::bail!(
                "{name} in {} is not a regular file; refusing to replace it",
                dir.path().display()
            );
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = format!(".{name}.orca-{}-{nanos}-{seq}.tmp", std::process::id());
        let mut f = fsat::open_at(
            dir.fd(),
            &temp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .map_err(|e| staging_error(e, &temp, dir.path()))?;
        let staged = StagedWrite {
            dir,
            name: name.to_string(),
            temp: temp.clone(),
            committed: false,
        };
        f.write_all(contents.as_bytes())
            .with_context(|| format!("writing {temp}"))?;
        if let Some(st) = original {
            fsat::set_mode(&f, st.mode).with_context(|| format!("setting the mode of {temp}"))?;
            fsat::set_owner(&f, st.uid, st.gid)
                .with_context(|| format!("setting the owner of {temp}"))?;
        }
        f.sync_all().with_context(|| format!("syncing {temp}"))?;
        Ok(staged)
    }

    pub fn temp_path(&self) -> PathBuf {
        self.dir.path().join(&self.temp)
    }

    pub fn commit(self) -> Result<()> {
        use std::io::Write;
        let fd = self.dir.fd();
        if let Some(st) = self.dir.stat(&self.name)?
            && st.kind == fsat::Kind::File
        {
            let bak = format!("{}.bak", self.name);
            match self.dir.stat(&bak)? {
                Some(b) if b.kind == fsat::Kind::File => fsat::unlink_at(fd, &bak)?,
                Some(_) => anyhow::bail!(
                    "{bak} in {} is not a regular file; refusing to replace it",
                    self.dir.path().display()
                ),
                None => {}
            }
            let old = self.dir.read(&self.name)?;
            let mut f = fsat::open_at(
                fd,
                &bak,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
            .with_context(|| format!("keeping a backup at {bak}"))?;
            f.write_all(old.as_bytes())?;
            f.sync_all()?;
        }
        self.replace()
    }

    pub fn replace(mut self) -> Result<()> {
        fsat::rename_at(self.dir.fd(), &self.temp, &self.name)
            .with_context(|| format!("replacing {} in {}", self.name, self.dir.path().display()))?;
        self.committed = true;
        self.dir
            .fd()
            .sync_all()
            .with_context(|| format!("syncing {}", self.dir.path().display()))?;
        Ok(())
    }
}

impl Drop for StagedWrite<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _removed = fsat::unlink_at(self.dir.fd(), &self.temp);
        }
    }
}

fn content_hash(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}
pub fn list() -> Result<Vec<StackRow>> {
    plugin_toolkit::store::keys()?
        .iter()
        .filter(|k| k.starts_with(KEY_PREFIX))
        .filter_map(|k| plugin_toolkit::store::get::<StackRow>(k).transpose())
        .collect()
}

pub fn get(name: &str) -> Result<Option<StackRow>> {
    plugin_toolkit::store::get(&format!("{KEY_PREFIX}{name}"))
}

pub fn allowed_roots() -> Result<Vec<String>> {
    let mut roots = crate::tools::stacks_roots()?;
    for root in crate::tools::discovery_roots()? {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    Ok(roots)
}

pub const CONFIG_FILES_LABEL: &str = "com.docker.compose.project.config_files";
pub const ENV_FILE_LABEL: &str = "com.docker.compose.project.environment_file";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredProject {
    pub name: String,
    pub dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub env_files: Vec<PathBuf>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discovery {
    Ok(DiscoveredProject),
    Conflict {
        name: String,
        detail: String,
        dirs: Vec<PathBuf>,
    },
    Unreadable {
        name: String,
        dir: PathBuf,
        path: PathBuf,
        cause: String,
        running: bool,
    },
}

impl From<DiscoveredProject> for StackRow {
    fn from(p: DiscoveredProject) -> Self {
        let text = |v: Vec<PathBuf>| -> Vec<String> {
            v.into_iter()
                .map(|f| f.to_string_lossy().into_owned())
                .collect()
        };
        StackRow {
            file: p
                .files
                .first()
                .and_then(|f| f.file_name())
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(default_compose_file),
            name: p.name.clone(),
            dir: p.dir.to_string_lossy().into_owned(),
            enabled: true,
            allow: Vec::new(),
            files: text(p.files),
            env_files: text(p.env_files),
            project: Some(p.name),
        }
    }
}

pub fn discovered_rows(outcomes: Vec<Discovery>) -> Vec<StackRow> {
    outcomes
        .into_iter()
        .filter_map(|o| match o {
            Discovery::Ok(p) => Some(p.into()),
            _ => None,
        })
        .collect()
}

fn label_list(value: Option<&String>) -> Vec<&str> {
    value
        .map(|v| v.split(',').filter(|p| !p.is_empty()).collect())
        .unwrap_or_default()
}

fn listed_file(path: &str, roots: &[String]) -> std::result::Result<PathBuf, &'static str> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("not an absolute path");
    }
    if p.components().any(|c| c == std::path::Component::ParentDir) {
        return Err("has `..`");
    }
    let in_roots = p
        .parent()
        .and_then(|d| d.canonicalize().ok())
        .is_some_and(|d| {
            roots
                .iter()
                .filter_map(|r| Path::new(r).canonicalize().ok())
                .any(|r| d.starts_with(r))
        });
    if !in_roots || !regular_file_in_roots(p, roots) {
        return Err("not a regular file inside the stacks roots");
    }
    if std::fs::File::open(p).is_err() {
        return Err("cannot be opened");
    }
    Ok(p.to_path_buf())
}

type LabelSet<'a> = (Option<&'a String>, Option<&'a String>, Option<&'a String>);

fn one_project(
    name: &str,
    (dir, files, envs): LabelSet<'_>,
    running: bool,
    registered: &[StackRow],
    roots: &[String],
) -> Option<Discovery> {
    let raw_dir = PathBuf::from(dir.map(String::as_str).unwrap_or_default());
    let unreadable = |path: &Path, cause: &str| {
        Some(Discovery::Unreadable {
            name: name.to_string(),
            dir: raw_dir.clone(),
            path: path.to_path_buf(),
            cause: cause.to_string(),
            running,
        })
    };
    if !fsat::is_single_component(name) {
        return unreadable(
            Path::new(name),
            "the project name is not a single path component",
        );
    }
    let Some(dir) = dir else {
        return unreadable(Path::new(""), "no working_dir label");
    };
    let Some(real) = canonical_in_roots(dir, roots) else {
        return unreadable(
            Path::new(dir),
            "the working dir is not a directory inside the stacks roots",
        );
    };
    if registered.iter().any(|r| normalized(&r.dir) == real) {
        return None;
    }
    let files = label_list(files);
    if files.is_empty() {
        return unreadable(&real, "no config_files label");
    }
    let mut checked = Vec::new();
    for f in &files {
        match listed_file(f, roots) {
            Ok(p) => checked.push(p),
            Err(cause) => return unreadable(Path::new(f), cause),
        }
    }
    let mut env_files = Vec::new();
    let mut problems = Vec::new();
    for f in label_list(envs) {
        if let Err(cause) = listed_file(f, roots) {
            problems.push(format!("{f}: {cause}"));
        }
        env_files.push(PathBuf::from(f));
    }
    Some(Discovery::Ok(DiscoveredProject {
        name: name.to_string(),
        dir: real,
        files: checked,
        env_files,
        problems,
    }))
}

pub fn from_labels_claimed(
    containers: &[bollard::models::ContainerSummary],
    registered: &[StackRow],
    claimed: &[String],
    roots: &[String],
) -> Vec<Discovery> {
    let mut groups: std::collections::BTreeMap<
        &String,
        (std::collections::BTreeSet<LabelSet<'_>>, bool),
    > = Default::default();
    for c in containers {
        let Some(labels) = c.labels.as_ref() else {
            continue;
        };
        let Some(project) = labels.get(crate::labels::COMPOSE_PROJECT_LABEL) else {
            continue;
        };
        let entry = groups.entry(project).or_default();
        entry.0.insert((
            labels.get(crate::stacks_root_drift::WORKING_DIR_LABEL),
            labels.get(CONFIG_FILES_LABEL),
            labels.get(ENV_FILE_LABEL),
        ));
        entry.1 |= c.state == Some(bollard::models::ContainerSummaryStateEnum::RUNNING);
    }
    groups
        .into_iter()
        .filter(|(name, _)| {
            !registered.iter().any(|r| &r.name == *name) && !claimed.contains(*name)
        })
        .filter_map(|(name, (sets, running))| {
            if sets.len() > 1 {
                let mut dirs: Vec<PathBuf> = sets
                    .iter()
                    .filter_map(|(dir, _, _)| canonical_in_roots(dir.as_ref()?, roots))
                    .collect();
                dirs.sort();
                dirs.dedup();
                return Some(Discovery::Conflict {
                    name: name.clone(),
                    detail: "its containers disagree on the working dir, config files or env files"
                        .to_string(),
                    dirs,
                });
            }
            let set = sets.into_iter().next()?;
            one_project(name, set, running, registered, roots)
        })
        .collect()
}

fn normalized(dir: &str) -> PathBuf {
    Path::new(dir)
        .canonicalize()
        .unwrap_or_else(|_| Path::new(dir).components().collect())
}

fn canonical_in_roots(dir: &str, roots: &[String]) -> Option<PathBuf> {
    let path = Path::new(dir);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return None;
    }
    let real = path.canonicalize().ok().filter(|p| p.is_dir())?;
    crate::tools::validated_roots(roots)
        .iter()
        .any(|r| {
            real.strip_prefix(r)
                .is_ok_and(|rel| rel.components().next().is_some())
        })
        .then_some(real)
}

pub async fn discover(docker: &bollard::Docker) -> Result<Vec<Discovery>> {
    let filters = std::collections::HashMap::from([(
        "label",
        vec![crate::labels::COMPOSE_PROJECT_LABEL.to_string()],
    )]);
    let containers = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::new()
                .all(true)
                .filters(&filters)
                .build(),
        ))
        .await
        .map_err(|e| anyhow::anyhow!("list compose containers: {e}"))?;
    let registered = list()?;
    let roots = allowed_roots()?;
    let claimed = claimed_projects(&registered);
    Ok(from_labels_claimed(
        &containers,
        &registered,
        &claimed,
        &roots,
    ))
}

pub fn claimed_projects(rows: &[StackRow]) -> Vec<String> {
    rows.iter().map(StackRow::project_name).collect()
}

pub async fn resolve_project(row: &StackRow) -> Result<String> {
    let compose = row
        .compose(&allowed_roots()?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    compose
        .project_name()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

pub async fn store(row: &mut StackRow) -> Result<()> {
    if let Ok(p) = resolve_project(row).await {
        row.project = Some(p);
    }
    put(row)
}

pub async fn all(docker: Option<&bollard::Docker>) -> Result<Vec<StackRow>> {
    let mut rows = list()?;
    if let Some(docker) = docker {
        match discover(docker).await {
            Ok(found) => rows.extend(discovered_rows(found)),
            Err(e) => {
                plugin_toolkit::tracing::warn!(error = %e, "docker stacks: compose discovery failed")
            }
        }
    }
    Ok(rows)
}

pub async fn units(docker: Option<&bollard::Docker>) -> Result<Vec<StackRow>> {
    let registered = list()?;
    let Some(docker) = docker else {
        return Ok(registered);
    };
    let found = match discover(docker).await {
        Ok(found) => discovered_rows(found),
        Err(e) => {
            plugin_toolkit::tracing::warn!(error = %e, "docker stacks: compose discovery failed");
            Vec::new()
        }
    };
    let mut rows = registered;
    rows.extend(found);
    Ok(rows)
}

pub async fn find(name: &str, docker: Option<&bollard::Docker>) -> Result<StackRow> {
    if let Some(row) = get(name)? {
        return Ok(row);
    }
    if let Some(docker) = docker
        && let Some(row) = discovered(docker, name).await
    {
        return Ok(row);
    }
    Err(anyhow::anyhow!("no managed stack named '{name}'"))
}

async fn discovered(docker: &bollard::Docker, name: &str) -> Option<StackRow> {
    match discover(docker).await {
        Ok(found) => discovered_rows(found).into_iter().find(|r| r.name == name),
        Err(e) => {
            plugin_toolkit::tracing::warn!(error = %e, "docker stacks: compose discovery failed");
            None
        }
    }
}

pub fn carry_listed(row: &mut StackRow, source: Option<&StackRow>, roots: &[String]) {
    let dir = anchored(Path::new(&row.dir));
    let in_roots = roots
        .iter()
        .map(|r| anchored(Path::new(r)))
        .any(|r| dir.starts_with(&r) && dir != r);
    if let Some(s) = source
        && in_roots
        && anchored(Path::new(&s.dir)) == dir
    {
        row.files = s.files.clone();
        row.env_files = s.env_files.clone();
    }
}

pub fn payload_row(
    name: &str,
    dir: &Path,
    file: String,
    allow: Vec<policy::Grant>,
    source: Option<&StackRow>,
    roots: &[String],
) -> StackRow {
    let mut row = StackRow {
        name: name.to_string(),
        dir: dir.to_string_lossy().into_owned(),
        file,
        enabled: true,
        allow,
        files: Vec::new(),
        env_files: Vec::new(),
        project: None,
    };
    carry_listed(&mut row, source, roots);
    row
}

fn entry(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => anchored(parent).join(name),
        _ => anchored(path),
    }
}

fn anchored(path: &Path) -> PathBuf {
    let lexical: PathBuf = path.components().collect();
    let mut base = lexical.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = base.canonicalize() {
            return rest.iter().rev().fold(real, |p, c| p.join(c));
        }
        match (base.parent(), base.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                base = parent;
            }
            _ => return lexical,
        }
    }
}

pub async fn listed_source(name: &str) -> Option<StackRow> {
    match get(name) {
        Ok(Some(row)) => Some(row),
        _ => discovered_here(name).await,
    }
}

pub async fn discovered_here(name: &str) -> Option<StackRow> {
    let docker = crate::registration::adapter().present_client()?;
    discovered(&docker, name).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adoption {
    Refuse,
    Preview,
}

impl Adoption {
    pub fn for_call(dry_run: bool) -> Self {
        if dry_run {
            Adoption::Preview
        } else {
            Adoption::Refuse
        }
    }
}

pub async fn require_registered(
    name: &str,
    docker: Option<&bollard::Docker>,
    adoption: Adoption,
) -> Result<StackRow> {
    if let Some(row) = get(name)? {
        return Ok(row);
    }
    if let Some(docker) = docker
        && let Some(row) = discovered(docker, name).await
    {
        return match adoption {
            Adoption::Refuse => Err(anyhow::anyhow!(
                "stack '{name}' is a discovered compose project, not a registered one; adopt it with docker.stack_adopt first"
            )),
            Adoption::Preview => Ok(row),
        };
    }
    Err(anyhow::anyhow!("no managed stack named '{name}'"))
}

pub async fn require_not_discovered(name: &str, docker: Option<&bollard::Docker>) -> Result<()> {
    if get(name)?.is_none()
        && let Some(docker) = docker
        && discovered(docker, name).await.is_some()
    {
        anyhow::bail!(
            "stack '{name}' is a discovered compose project, not a registered one; adopt it with docker.stack_adopt before deploying over it"
        );
    }
    Ok(())
}

pub async fn require_registered_here(name: &str, adoption: Adoption) -> Result<StackRow> {
    require_registered(
        name,
        crate::registration::adapter().present_client().as_ref(),
        adoption,
    )
    .await
}

pub fn regular_file_in_roots(path: &Path, roots: &[String]) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.is_file() {
        return true;
    }
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    real.is_file()
        && roots
            .iter()
            .filter_map(|r| Path::new(r).canonicalize().ok())
            .any(|r| real.starts_with(r))
}

pub fn put(row: &StackRow) -> Result<()> {
    plugin_toolkit::store::set(&format!("{KEY_PREFIX}{}", row.name), row)
}

pub fn check_dir_free(name: &str, dir: &Path) -> Result<()> {
    let resolve =
        |p: &str| crate::lifecycle::resolve(Path::new(p)).unwrap_or_else(|_| PathBuf::from(p));
    let nests = |p: &Path| dir.starts_with(p) || p.starts_with(dir);
    for row in list()?.into_iter().filter(|r| r.name != name) {
        let other = resolve(&row.dir);
        if nests(&other) {
            anyhow::bail!(
                "stack dir {} overlaps stack '{}' at {}",
                dir.display(),
                row.name,
                other.display()
            );
        }
        for bind in row
            .allow
            .iter()
            .filter_map(|g| g.allow.strip_prefix(policy::ALLOW_BIND))
        {
            let bind = resolve(bind);
            if nests(&bind) {
                anyhow::bail!(
                    "stack dir {} overlaps {}, a bind granted to stack '{}'",
                    dir.display(),
                    bind.display(),
                    row.name
                );
            }
        }
    }
    Ok(())
}

pub fn remove(name: &str) -> Result<bool> {
    plugin_toolkit::store::delete(&format!("{KEY_PREFIX}{name}"))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn s(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn the_deploy_gate_reads_a_discovered_row_like_every_verb() {
        let r = Roots::new(&["web"]);
        std::fs::write(PathBuf::from(r.path("web/extra.yaml")), "services: {}\n").unwrap();
        std::fs::write(PathBuf::from(r.path("web/.env")), "A=1\n").unwrap();
        let row = StackRow {
            name: "web".into(),
            dir: r.path("web"),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: vec![r.path("web/compose.yaml"), r.path("web/extra.yaml")],
            env_files: vec![r.path("web/.env")],
            project: None,
        };
        let compose = row.compose(&r.roots).unwrap();
        let args = config_args(Path::new(&row.dir), &compose).unwrap();
        let has = |pair: [&str; 2]| args.windows(2).any(|w| w == pair);
        assert!(has(["--project-directory", &r.path("web")]), "{args:?}");
        assert!(has(["-p", "web"]), "{args:?}");
        assert!(has(["-f", &r.path("web/extra.yaml")]), "{args:?}");
        assert!(has(["--env-file", &r.path("web/.env")]), "{args:?}");
        assert!(has(["--profile", "*"]), "{args:?}");
        assert_eq!(&args[..1], ["compose"]);
    }

    fn listed_web(r: &Roots, files: &[&str]) -> StackRow {
        StackRow {
            name: "web".into(),
            dir: r.path("web"),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: files.iter().map(|f| r.path(f)).collect(),
            env_files: Vec::new(),
            project: None,
        }
    }

    #[test]
    fn a_staged_write_over_a_symlinked_compose_file_of_a_listed_stack_is_refused() {
        let r = Roots::new(&["web"]);
        let dir = PathBuf::from(r.path("web"));
        std::fs::rename(dir.join("compose.yaml"), dir.join("real.yaml")).unwrap();
        symlink(dir.join("real.yaml"), dir.join("compose.yaml")).unwrap();
        let row = listed_web(&r, &["web/real.yaml"]);
        let err = plugin_toolkit::reactor::block_on(row.write_checked(
            Some("services: {}\n"),
            None,
            &r.roots,
            None,
        ))
        .unwrap_err();
        assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
        assert!(
            std::fs::symlink_metadata(dir.join("compose.yaml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn the_unlisted_check_runs_what_compose_runs_including_the_orca_file() {
        let r = Roots::new(&["web"]);
        let dir = PathBuf::from(r.path("web"));
        std::fs::write(dir.join(crate::compose::ORCA_FILE), "services: {}\n").unwrap();
        let row = listed_web(&r, &[]);
        let staged = dir.join(".compose.yaml.staged");
        std::fs::write(&staged, "services: {}\n").unwrap();
        let checked = row
            .checked_compose(&dir, "compose.yaml", &staged, None, &r.roots)
            .unwrap();
        assert_eq!(
            checked.files(),
            vec![
                staged.as_path(),
                dir.join(crate::compose::ORCA_FILE).as_path()
            ]
        );
    }

    #[test]
    fn a_listed_stack_runs_and_is_checked_from_its_own_project_dir() {
        let r = Roots::new(&["web", "shared"]);
        let row = listed_web(&r, &["shared/compose.yaml", "web/compose.yaml"]);
        let compose = row.compose(&r.roots).unwrap();
        let args = compose.args();
        assert!(
            args.windows(2)
                .any(|w| w == ["--project-directory", &r.path("web")]),
            "{args:?}"
        );
        let checked = config_args(Path::new(&r.path("web")), &compose).unwrap();
        assert!(config_args(Path::new(&r.path("shared")), &compose).is_err());
        assert_eq!(
            checked
                .iter()
                .filter(|a| *a == "--project-directory")
                .count(),
            1,
            "{checked:?}"
        );
    }

    #[test]
    fn carrying_compares_through_symlinks_for_missing_dirs_and_checks_the_roots() {
        let r = Roots::new(&["web"]);
        let alias = tempdir().unwrap();
        let link = alias.path().join("stacks");
        symlink(&r.roots[0], &link).unwrap();
        let source = StackRow {
            name: "new".into(),
            dir: r.path("new"),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: vec![r.path("new/compose.yaml")],
            env_files: Vec::new(),
            project: None,
        };
        let mut row = StackRow {
            dir: link.join("new").to_string_lossy().into_owned(),
            files: Vec::new(),
            ..source.clone()
        };
        carry_listed(&mut row, Some(&source), &r.roots);
        assert_eq!(row.files, source.files);
        let outside = StackRow {
            dir: "/etc".into(),
            ..source.clone()
        };
        let mut at_etc = StackRow {
            dir: "/etc".into(),
            files: Vec::new(),
            ..source.clone()
        };
        carry_listed(&mut at_etc, Some(&outside), &r.roots);
        assert!(at_etc.files.is_empty());
    }

    #[test]
    fn normalizing_a_discovered_multi_file_stack_keeps_its_files() {
        let r = Roots::new(&["web"]);
        std::fs::write(PathBuf::from(r.path("web/extra.yaml")), "services: {}\n").unwrap();
        let discovered = StackRow {
            name: "web".into(),
            dir: r.path("web"),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: vec![r.path("web/compose.yaml"), r.path("web/extra.yaml")],
            env_files: Vec::new(),
            project: None,
        };
        let dir = PathBuf::from(format!("{}/./web", r.roots[0]));
        let row = payload_row(
            "web",
            &dir,
            "compose.yaml".into(),
            Vec::new(),
            Some(&discovered),
            &r.roots,
        );
        assert_eq!(row.files, discovered.files);
        let compose = row.compose(&r.roots).unwrap();
        assert_eq!(compose.files().len(), 2);
        let other = StackRow {
            dir: "/opt/stacks/other".into(),
            ..discovered.clone()
        };
        let row = payload_row(
            "web",
            &dir,
            "compose.yaml".into(),
            Vec::new(),
            Some(&other),
            &r.roots,
        );
        assert!(row.files.is_empty());
    }

    #[test]
    fn a_registered_stack_is_read_with_the_project_name_deploy_resolves() {
        let r = Roots::new(&["web"]);
        let row = StackRow {
            name: "registered-name".into(),
            dir: r.path("web"),
            file: DEFAULT_COMPOSE_FILE.into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        let args = row.compose(&r.roots).unwrap().args();
        assert!(
            !args.iter().any(|a| a == "-p" || a == "--env-file"),
            "{args:?}"
        );
        assert_eq!(args, vec!["-f".to_string(), r.path("web/compose.yaml")]);
    }

    fn compose_container(project: &str, dir: &str, files: &str) -> String {
        format!(
            r#"{{"Id":"{project}","Labels":{{"com.docker.compose.project":"{project}","com.docker.compose.project.working_dir":"{dir}","com.docker.compose.project.config_files":"{files}"}}}}"#
        )
    }

    struct Roots {
        _root: tempfile::TempDir,
        roots: Vec<String>,
    }

    impl Roots {
        fn new(stacks: &[&str]) -> Self {
            let root = tempdir().unwrap();
            let roots = vec![s(&root.path().canonicalize().unwrap())];
            for name in stacks {
                let dir = PathBuf::from(&roots[0]).join(name);
                std::fs::create_dir(&dir).unwrap();
                std::fs::write(dir.join("compose.yaml"), "services: {}\n").unwrap();
            }
            Roots { _root: root, roots }
        }

        fn path(&self, rel: &str) -> String {
            format!("{}/{rel}", self.roots[0])
        }
    }

    #[test]
    fn only_a_canonical_in_root_dir_is_emitted() {
        let r = Roots::new(&["web"]);
        let outside = tempdir().unwrap();
        symlink(outside.path(), PathBuf::from(&r.roots[0]).join("escape")).unwrap();
        let at = |dir: String| StackRow {
            name: "x".into(),
            dir,
            file: DEFAULT_COMPOSE_FILE.into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        let web = Some(r.path("web"));
        assert_eq!(at(r.path("web")).emitted_dir(&r.roots), web);
        assert_eq!(
            at(format!("{}/./web", r.roots[0])).emitted_dir(&r.roots),
            web
        );
        assert_eq!(
            at(format!("{}//web", r.roots[0])).emitted_dir(&r.roots),
            web
        );
        assert_eq!(
            at(format!("{}/web/../web", r.roots[0])).emitted_dir(&r.roots),
            None
        );
        assert_eq!(at(r.path("escape")).emitted_dir(&r.roots), None);
        assert_eq!(at("/etc".into()).emitted_dir(&r.roots), None);
        assert_eq!(at(r.roots[0].clone()).emitted_dir(&r.roots), None);
    }

    #[test]
    fn a_stack_file_name_with_a_path_is_never_read() {
        let r = Roots::new(&["web", "other"]);
        let row = StackRow {
            name: "web".into(),
            dir: r.path("web"),
            file: "../other/compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        assert!(row.compose_path(&r.roots).is_err());
        assert!(row.read_file("../other/compose.yaml", &r.roots).is_err());
    }

    fn discovered_engine(project: &str, dir: &str) -> crate::test_engine::FakeEngine {
        use crate::test_engine::{FakeEngine, Route};
        FakeEngine::routed(vec![Route::new(
            "GET",
            "/containers/json",
            200,
            format!(
                "[{}]",
                compose_container(project, dir, &format!("{dir}/compose.yaml"))
            ),
        )])
    }

    #[test]
    fn a_discovered_project_outside_the_roots_is_never_found() {
        crate::test_support::with_db(|| {
            let e = discovered_engine("x", "/etc/x");
            let docker = e.client();
            let err = plugin_toolkit::reactor::block_on(find("x", Some(&docker)))
                .unwrap_err()
                .to_string();
            assert!(err.contains("no managed stack"), "{err}");
            assert!(
                plugin_toolkit::reactor::block_on(all(Some(&docker)))
                    .unwrap()
                    .is_empty()
            );
        });
    }

    #[test]
    fn a_symlinked_working_dir_cannot_escape_the_stacks_root() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), root.path().join("web")).unwrap();
        let roots = vec![s(&root.path().canonicalize().unwrap())];
        let dir = PathBuf::from(&roots[0]).join("web");
        assert!(StackDir::open(&s(&dir), &roots, true).is_err());
    }

    #[test]
    fn a_symlink_counts_as_a_regular_file_only_inside_a_root() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let roots = vec![s(root.path())];
        let shared = root.path().join("shared.yaml");
        std::fs::write(&shared, "services: {}\n").unwrap();
        let evil = outside.path().join("evil.yaml");
        std::fs::write(&evil, "services: {}\n").unwrap();
        let inside = root.path().join("in.yaml");
        let escape = root.path().join("out.yaml");
        let dangling = root.path().join("gone.yaml");
        let to_dir = root.path().join("dir.yaml");
        symlink(&shared, &inside).unwrap();
        symlink(&evil, &escape).unwrap();
        symlink(root.path().join("missing"), &dangling).unwrap();
        symlink(outside.path(), &to_dir).unwrap();
        assert!(regular_file_in_roots(&shared, &roots));
        assert!(regular_file_in_roots(&inside, &roots));
        assert!(!regular_file_in_roots(&escape, &roots));
        assert!(!regular_file_in_roots(&dangling, &roots));
        assert!(!regular_file_in_roots(&to_dir, &roots));
        assert!(!regular_file_in_roots(&root.path().join("none"), &roots));
    }

    #[test]
    fn a_denied_staging_write_names_the_dir_and_the_grant() {
        let err = staging_error(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            ".x.tmp",
            Path::new("/opt/halvor/compose"),
        )
        .to_string();
        assert!(
            err.contains("/opt/halvor/compose") && err.contains("needs write access"),
            "{err}"
        );
        let err = staging_error(
            std::io::Error::from(std::io::ErrorKind::NotFound),
            ".x.tmp",
            Path::new("/d"),
        );
        assert!(
            format!("{err:#}").contains("creating .x.tmp in /d"),
            "{err:#}"
        );
    }

    struct Fixture {
        root: tempfile::TempDir,
        roots: Vec<String>,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempdir().unwrap();
            let roots = vec![s(&root.path().canonicalize().unwrap())];
            std::fs::create_dir(root.path().join("web")).unwrap();
            Fixture { root, roots }
        }

        fn dir(&self) -> PathBuf {
            PathBuf::from(&self.roots[0]).join("web")
        }

        fn open(&self) -> StackDir {
            StackDir::open(&s(&self.dir()), &self.roots, false)
                .unwrap()
                .unwrap()
        }

        fn row(&self) -> StackRow {
            row(&self.dir())
        }
    }

    fn no_engine() -> bollard::Docker {
        crate::test_engine::FakeEngine::routed(Vec::new()).client()
    }

    fn row(dir: &Path) -> StackRow {
        StackRow {
            name: "web".into(),
            dir: dir.to_string_lossy().into_owned(),
            file: DEFAULT_COMPOSE_FILE.into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        }
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_staged_write_keeps_mode_and_a_backup_and_leaves_the_original_until_commit() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let p = f.dir().join("compose.yaml");
        std::fs::write(&p, "old\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let dir = f.open();
        let a = StagedWrite::new(&dir, "compose.yaml", "new\n").unwrap();
        let b = StagedWrite::new(&dir, "compose.yaml", "other\n").unwrap();
        assert_ne!(a.temp_path(), b.temp_path(), "temp names are unique");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old\n");
        drop(b);
        a.commit().unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        assert_eq!(entries(&f.dir()), vec!["compose.yaml", "compose.yaml.bak"]);
        StagedWrite::new(&dir, "compose.yaml", "newer\n")
            .unwrap()
            .commit()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(f.dir().join("compose.yaml.bak")).unwrap(),
            "new\n",
            "a regular .bak is replaced"
        );
    }

    #[test]
    fn an_uncommitted_write_leaves_nothing_behind() {
        let f = Fixture::new();
        let p = f.dir().join("compose.yaml");
        std::fs::write(&p, "old\n").unwrap();
        drop(StagedWrite::new(&f.open(), "compose.yaml", "new\n").unwrap());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old\n");
        assert_eq!(entries(&f.dir()), vec!["compose.yaml"]);
    }

    #[test]
    fn a_bak_symlink_is_refused_not_written_through() {
        let f = Fixture::new();
        let outside = tempdir().unwrap();
        let victim = outside.path().join("authorized_keys");
        std::fs::write(&victim, "keep\n").unwrap();
        std::fs::write(f.dir().join("compose.yaml"), "old\n").unwrap();
        symlink(&victim, f.dir().join("compose.yaml.bak")).unwrap();
        let dir = f.open();
        let err = StagedWrite::new(&dir, "compose.yaml", "new\n")
            .unwrap()
            .commit()
            .unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        assert_eq!(
            std::fs::read_to_string(f.dir().join("compose.yaml")).unwrap(),
            "old\n"
        );
    }

    #[test]
    fn a_symlinked_compose_file_is_refused_not_written_through() {
        let f = Fixture::new();
        let outside = tempdir().unwrap();
        let real = outside.path().join("real.yaml");
        std::fs::write(&real, "old\n").unwrap();
        symlink(&real, f.dir().join("compose.yaml")).unwrap();
        assert!(StagedWrite::new(&f.open(), "compose.yaml", "new\n").is_err());
        assert!(f.open().read("compose.yaml").is_err());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "old\n");
    }

    #[test]
    fn a_stack_dir_swapped_for_a_symlink_is_refused() {
        let f = Fixture::new();
        let outside = tempdir().unwrap();
        let held = f.open();
        std::fs::remove_dir(f.dir()).unwrap();
        symlink(outside.path(), f.dir()).unwrap();
        let err = StackDir::open(&s(&f.dir()), &f.roots, true).err().unwrap();
        assert!(
            err.to_string().contains("outside the stacks roots"),
            "{err}"
        );
        assert!(StagedWrite::new(&held, "compose.yaml", "x\n").is_err());
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        let inner = f.root.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        symlink(&inner, f.root.path().join("linked")).unwrap();
        let resolved = s(&PathBuf::from(&f.roots[0]).join("linked/web"));
        let opened = StackDir::open(&resolved, &f.roots, true).unwrap().unwrap();
        assert!(
            opened
                .path()
                .starts_with(PathBuf::from(&f.roots[0]).join("inner"))
        );
    }

    #[test]
    fn write_compose_if_unchanged_refuses_a_file_edited_since_it_was_read() {
        let f = Fixture::new();
        let r = f.row();
        std::fs::write(r.compose_path(&f.roots).unwrap(), "a: 2\n").unwrap();
        let err = plugin_toolkit::reactor::block_on(r.write_compose_if_unchanged(
            "a: 3\n",
            "a: 1\n",
            &f.roots,
            Some(&no_engine()),
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("changed since it was read"),
            "{err}"
        );
        assert_eq!(r.read_compose(&f.roots).unwrap(), "a: 2\n");
    }

    #[test]
    fn writes_refuse_a_stack_outside_the_roots() {
        let f = Fixture::new();
        let elsewhere = tempdir().unwrap();
        let r = row(elsewhere.path());
        let err = plugin_toolkit::reactor::block_on(r.write_checked(
            Some("services: {}\n"),
            None,
            &f.roots,
            Some(&no_engine()),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("set stacksRoot"), "{err}");
        let err = plugin_toolkit::reactor::block_on(r.write_compose_if_unchanged(
            "x",
            "",
            &f.roots,
            Some(&no_engine()),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("set stacksRoot"), "{err}");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    #[test]
    fn config_runs_every_profile_over_exactly_the_given_files() {
        let files = [
            PathBuf::from("/s/web/compose.yaml"),
            PathBuf::from("/s/web/compose.orca.yaml"),
        ];
        let compose =
            Compose::new(files.to_vec(), vec![PathBuf::from("/s/web/.env.tmp")], None).unwrap();
        let a = config_args(Path::new("/s/web"), &compose).unwrap();
        assert_eq!(
            a,
            [
                "compose",
                "--project-directory",
                "/s/web",
                "--env-file",
                "/s/web/.env.tmp",
                "-f",
                "/s/web/compose.yaml",
                "-f",
                "/s/web/compose.orca.yaml",
                "--profile",
                "*",
                "config",
                "--no-env-resolution",
                "--format",
                "json"
            ]
        );
    }

    #[test]
    fn compose_path_is_the_named_file_else_the_one_compose_picks() {
        let f = Fixture::new();
        let mut r = f.row();
        r.file = "prod.yml".into();
        let path = |r: &StackRow| r.compose_path(&f.roots).unwrap();
        assert!(path(&r).ends_with("prod.yml"), "to be created");
        std::fs::write(f.dir().join("compose.yaml"), "services: {}\n").unwrap();
        assert!(path(&r).ends_with("compose.yaml"));
        std::fs::write(f.dir().join("prod.yml"), "services: {}\n").unwrap();
        assert!(path(&r).ends_with("prod.yml"));
        assert!(r.compose(&f.roots).unwrap().file().ends_with("prod.yml"));
    }

    #[test]
    fn stack_dir_open_creates_missing_dirs_only_when_asked() {
        let f = Fixture::new();
        let nested = s(&PathBuf::from(&f.roots[0]).join("a/b/c"));
        assert!(StackDir::open(&nested, &f.roots, false).unwrap().is_none());
        StackDir::open(&nested, &f.roots, true).unwrap().unwrap();
        assert!(Path::new(&nested).is_dir());
    }

    #[test]
    fn read_env_absent_is_none() {
        let f = Fixture::new();
        assert!(f.row().read_env(&f.roots).is_none());
    }

    #[test]
    fn read_env_refuses_a_symlink() {
        let f = Fixture::new();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("secrets"), "TOKEN=abcd\n").unwrap();
        symlink(outside.path().join("secrets"), f.dir().join(".env")).unwrap();
        assert!(f.row().read_env(&f.roots).is_none());
    }

    #[test]
    fn env_values_are_unquoted_and_scrubbed_longest_first() {
        let env = "# c\nDB_PASSWORD=hunter2pw\nexport TOKEN = 'tok en'\nQ=\"quoted val\"\nC=plain # note\nN=1\nLONG=hunter2pw-extended\nbad line\n";
        assert_eq!(
            env_pairs(env),
            [
                ("DB_PASSWORD", "hunter2pw"),
                ("TOKEN", "tok en"),
                ("Q", "quoted val"),
                ("C", "plain"),
                ("N", "1"),
                ("LONG", "hunter2pw-extended"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        let out = redact(
            "volume hunter2pw-extended, pw hunter2pw, tok en, quoted val, plain, 1 replica",
            &env_values(env),
        );
        assert_eq!(out, "volume ***, pw ***, ***, ***, ***, 1 replica");
    }

    fn entries_of(text: &str) -> Vec<(String, String, bool)> {
        parse_env(text)
            .into_iter()
            .map(|e| (e.key, e.value, e.expands))
            .collect()
    }

    fn entry(k: &str, v: &str, expands: bool) -> (String, String, bool) {
        (k.to_string(), v.to_string(), expands)
    }

    #[test]
    fn env_files_parse_keys_comments_and_export_as_compose_does() {
        let text = "# top\n  export A=1\nexport\tB=2\nC: 3\nexporter=4\nno pair here\n=empty key\nD=a#b # comment\nE=\r\n";
        assert_eq!(
            entries_of(text),
            [
                entry("A", "1", false),
                entry("B", "2", false),
                entry("C", "3", false),
                entry("exporter", "4", false),
                entry("D", "a#b", false),
                entry("E", "", false),
            ]
        );
    }

    #[test]
    fn single_quotes_are_literal_and_may_span_lines() {
        let text = "A='x\\ny $B ${C} # not a comment'\nM='one\ntwo' # after\nN=1\n";
        assert_eq!(
            entries_of(text),
            [
                entry("A", "x\\ny $B ${C} # not a comment", false),
                entry("M", "one\ntwo", false),
                entry("N", "1", false),
            ]
        );
    }

    #[test]
    fn double_quotes_take_escapes_and_may_span_lines() {
        let text = "A=\"l1\\nl2\\t\\\"q\\\" back\\\\slash \\$LIT \\x\" # c\nM=\"one\ntwo\"\nN=1\n";
        assert_eq!(
            entries_of(text),
            [
                entry("A", "l1\nl2\t\"q\" back\\slash $LIT \\x", false),
                entry("M", "one\ntwo", false),
                entry("N", "1", false),
            ]
        );
    }

    #[test]
    fn variables_compose_would_expand_are_flagged() {
        let text =
            "A=$HOME\nB=${HOME}/x\nC=\"pre ${X}\"\nD='${X}'\nE=\"\\${X}\"\nF=cost $5\nG=a$\n";
        let flags: Vec<(String, bool)> = parse_env(text)
            .into_iter()
            .map(|e| (e.key, e.expands))
            .collect();
        assert_eq!(
            flags,
            [
                ("A", true),
                ("B", true),
                ("C", true),
                ("D", false),
                ("E", false),
                ("F", false),
                ("G", false),
            ]
            .map(|(k, f)| (k.to_string(), f))
        );
    }

    #[test]
    fn json_escaped_env_values_are_scrubbed_too() {
        let values = env_values("PW='pa\"ss\\word'\n");
        assert_eq!(values, [r#"pa"ss\word"#]);
        let json = plugin_toolkit::serde_json::json!({"error": "bad pa\"ss\\word"}).to_string();
        assert_eq!(redact(&json, &values), r#"{"error":"bad ***"}"#);
    }

    #[test]
    fn stackrow_deserializes_with_defaults() {
        let r: StackRow =
            plugin_toolkit::serde_json::from_str(r#"{"name":"a","dir":"/srv/a"}"#).unwrap();
        assert_eq!(r.file, DEFAULT_COMPOSE_FILE);
        assert!(r.enabled && r.allow.is_empty());
    }

    #[test]
    fn stack_dir_must_resolve_strictly_inside_a_root() {
        let root = tempdir().unwrap();
        let roots = [s(root.path())];
        let inside = root.path().join("web");
        assert_eq!(
            stack_dir_in_roots(&s(&inside), &roots).unwrap(),
            root.path().canonicalize().unwrap().join("web")
        );
        let outside = tempdir().unwrap();
        for bad in [
            s(outside.path()),
            "/etc".to_string(),
            s(root.path()),
            format!("{}/web/../../etc", s(root.path())),
            "relative/web".to_string(),
        ] {
            assert!(stack_dir_in_roots(&bad, &roots).is_err(), "{bad}");
        }
    }

    #[test]
    fn stack_dir_refuses_a_symlink_out_of_the_root() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), root.path().join("escape")).unwrap();
        let roots = [s(root.path())];
        for dir in ["escape", "escape/web"] {
            let err = stack_dir_in_roots(&s(&root.path().join(dir)), &roots).unwrap_err();
            assert!(
                err.to_string().contains("outside the stacks roots"),
                "{err}"
            );
        }
    }

    #[test]
    fn compose_file_is_a_plain_name() {
        check_file_name("docker-compose.yml").unwrap();
        for bad in ["../x.yml", "/etc/x.yml", "sub/x.yml", "..", ""] {
            assert!(check_file_name(bad).is_err(), "{bad}");
        }
    }

    enum Kind {
        File(&'static str),
        Dir,
        Symlink(&'static str),
        Hardlink(&'static str),
        Char,
    }

    fn archive(dir: &Path, entries: &[(&str, Kind)]) -> std::fs::File {
        let path = dir.join("stack.tar.gz");
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::default(),
        );
        let mut builder = tar::Builder::new(gz);
        for (name, kind) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_uid(0);
            h.set_gid(0);
            h.set_mtime(0);
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            let body: &[u8] = match kind {
                Kind::File(b) => {
                    h.set_entry_type(tar::EntryType::Regular);
                    b.as_bytes()
                }
                Kind::Dir => {
                    h.set_mode(0o755);
                    h.set_entry_type(tar::EntryType::Directory);
                    b""
                }
                Kind::Symlink(t) | Kind::Hardlink(t) => {
                    h.set_entry_type(if matches!(kind, Kind::Symlink(_)) {
                        tar::EntryType::Symlink
                    } else {
                        tar::EntryType::Link
                    });
                    h.as_old_mut().linkname[..t.len()].copy_from_slice(t.as_bytes());
                    b""
                }
                Kind::Char => {
                    h.set_entry_type(tar::EntryType::Char);
                    b""
                }
            };
            h.set_size(body.len() as u64);
            h.set_cksum();
            builder.append(&h, body).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        std::fs::File::open(path).unwrap()
    }

    #[test]
    fn a_staged_restore_swaps_in_and_keeps_what_the_archive_lacks() {
        let f = Fixture::new();
        std::fs::write(f.dir().join("compose.yaml"), "old\n").unwrap();
        std::fs::write(f.dir().join("notes"), "kept\n").unwrap();
        let src = tempdir().unwrap();
        let mut file = archive(
            src.path(),
            &[
                ("./", Kind::Dir),
                ("./compose.yaml", Kind::File("new\n")),
                ("./.env", Kind::File("A=1\n")),
                ("./data/", Kind::Dir),
                ("./data/link", Kind::Symlink("../compose.yaml")),
            ],
        );
        let staged = StagedRestore::stage(&f.row(), &mut file, &f.roots);
        let err = staged.err().unwrap().to_string();
        assert!(err.contains("outside"), "a '..' link is refused: {err}");
        let mut file = archive(
            src.path(),
            &[
                ("./", Kind::Dir),
                ("./compose.yaml", Kind::File("new\n")),
                ("./.env", Kind::File("A=1\n")),
                ("./data/", Kind::Dir),
                ("./data/link", Kind::Symlink("x")),
            ],
        );
        let staged = StagedRestore::stage(&f.row(), &mut file, &f.roots).unwrap();
        assert_eq!(staged.env_file(), Some(staged.path().join(".env")));
        let sets = staged.compose_sets(&f.row(), &f.roots).unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].files(), vec![staged.path().join("compose.yaml")]);
        assert_eq!(sets[0].env_files(), [staged.path().join(".env")]);
        assert_eq!(staged.swap().unwrap(), None);
        assert_eq!(
            std::fs::read_to_string(f.dir().join("compose.yaml")).unwrap(),
            "new\n"
        );
        assert_eq!(
            std::fs::read_to_string(f.dir().join("notes")).unwrap(),
            "kept\n"
        );
        assert_eq!(entries(Path::new(&f.roots[0])), vec!["web"]);
    }

    #[test]
    fn an_abandoned_restore_leaves_the_stack_dir_as_it_was() {
        let f = Fixture::new();
        std::fs::write(f.dir().join("compose.yaml"), "old\n").unwrap();
        std::fs::write(f.dir().join("notes"), "kept\n").unwrap();
        let src = tempdir().unwrap();
        let mut file = archive(src.path(), &[("compose.yaml", Kind::File("new\n"))]);
        let staged = StagedRestore::stage(&f.row(), &mut file, &f.roots).unwrap();
        assert!(!f.dir().join("notes").exists(), "carried into staging");
        drop(staged);
        assert_eq!(entries(&f.dir()), vec!["compose.yaml", "notes"]);
        assert_eq!(
            std::fs::read_to_string(f.dir().join("compose.yaml")).unwrap(),
            "old\n"
        );
        assert_eq!(entries(Path::new(&f.roots[0])), vec!["web"]);
    }

    #[test]
    fn restore_refuses_escaping_and_device_entries_from_their_headers() {
        let f = Fixture::new();
        std::fs::write(f.dir().join("compose.yaml"), "old\n").unwrap();
        let src = tempdir().unwrap();
        for (name, kind) in [
            ("/etc/cron.d/x", Kind::File("x")),
            ("../escape", Kind::File("x")),
            ("data/../../escape", Kind::File("x")),
            ("link", Kind::Symlink("/etc")),
            ("link", Kind::Symlink("../../etc")),
            ("hard", Kind::Hardlink("/etc/shadow")),
            ("tty", Kind::Char),
        ] {
            let mut file = archive(
                src.path(),
                &[("compose.yaml", Kind::File("new\n")), (name, kind)],
            );
            assert!(crate::engine_state::validate(&mut file).is_err(), "{name}");
            assert!(
                StagedRestore::stage(&f.row(), &mut file, &f.roots).is_err(),
                "{name}"
            );
            assert_eq!(entries(&f.dir()), vec!["compose.yaml"], "{name}");
            assert_eq!(entries(Path::new(&f.roots[0])), vec!["web"], "{name}");
        }
        assert_eq!(
            std::fs::read_to_string(f.dir().join("compose.yaml")).unwrap(),
            "old\n"
        );
    }

    #[test]
    fn restore_refuses_a_stack_outside_the_roots_or_swapped_for_a_link() {
        let f = Fixture::new();
        let src = tempdir().unwrap();
        let elsewhere = tempdir().unwrap();
        let mut file = archive(src.path(), &[("compose.yaml", Kind::File("x"))]);
        let err = StagedRestore::stage(&row(elsewhere.path()), &mut file, &f.roots)
            .err()
            .unwrap();
        assert!(err.to_string().contains("set stacksRoot"), "{err}");
        std::fs::remove_dir(f.dir()).unwrap();
        symlink(elsewhere.path(), f.dir()).unwrap();
        assert!(StagedRestore::stage(&f.row(), &mut file, &f.roots).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }
}
