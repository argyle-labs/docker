//! Docker [`UnitProvider`] — exposes two kinds on the five-verb surface:
//! Docker `container`s and managed Compose `stack`s.
//!
//! **`container` kind** — each running/stopped Docker container. Verbs map:
//! - [`Verb::List`]   → list containers (with optional search filter)
//! - [`Verb::Detail`] → inspect one container; `query.kind = "logs"` → tail logs
//! - [`Verb::Update`] → action `start` / `stop` / `restart`
//! - [`Verb::Create`] → action `exec` (creates a new process in the container)
//! - [`Verb::Delete`] → not supported (containers are managed by Compose / CLI)
//!
//! **`stack` kind** — a managed `docker compose` project (see [`crate::stacks`]).
//! This is orca's config-manager surface for compose: view / edit / deploy a
//! compose file of your own over cli / api / mcp. Verbs map (mirrors the dockge
//! plugin's `stack` kind so orca sees one unified stack surface):
//! - [`Verb::List`]   → registered stacks + per-service status
//! - [`Verb::Detail`] → **view**: compose YAML + `.env` + status; `query.kind =
//!   "logs"` → tail logs; `query.kind = "audit"` → lint findings (see
//!   [`crate::lint`]); `query.kind = "coverage"` → named-volume backup
//!   coverage (see [`crate::volume_coverage`])
//! - [`Verb::Update`] → **edit** (action `edit`, rewrite YAML/env, no deploy),
//!   **fix** (rewrite lint findings, `dry_run` to plan), **volume_policy**
//!   (declare how a named volume is backed up), **label_volumes** (convert
//!   anonymous volumes into labeled named ones, see [`crate::ownership`]), or
//!   lifecycle (`up` regenerates `compose.orca.yaml` first; `up` /
//!   `down` / `start` / `stop` / `restart` / `build` / `pull`)
//! - [`Verb::Create`] → action `deploy`: register + write + `up` (add-only)
//! - [`Verb::Upsert`] → action `set`: register-or-replace, then deploy
//! - [`Verb::Delete`] → deregister the stack (leaves containers running)

use std::time::Duration;

use plugin_toolkit::anyhow::{self, Result};
use plugin_toolkit::containers::{AdapterError, Container, ListFilter, LogTail, RuntimeAdapter};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::backup::{BackupRef, BackupSpec, BackupStrategy, RestorePayload};
use plugin_toolkit::contract::plan::PlannedChange;
use plugin_toolkit::contract::unit::{
    ACTION_BACKUP, ACTION_RESTORE, ActionDecl, ActionOutcome, CreateArgs, DeleteArgs, DetailArgs,
    ItemOutcome, ItemsOutcome, KindDeclaration, ListArgs, UnitDescriptor, UnitId, UnitProvider,
    UpdateArgs, UpsertArgs, Verb, VerbArgs, VerbDecl, VerbOutcome,
};
use plugin_toolkit::schemars::{JsonSchema, schema_for};
use plugin_toolkit::serde::{Deserialize, Serialize};
use plugin_toolkit::serde_json::{self, Value, json};

use crate::compose::ORCA_FILE;
use crate::compose_config::ComposeConfig;
use crate::engine_state;
use crate::lint::{self, Finding, NotFixed};
use crate::ownership::{self, Migrated, Migrator};
use crate::policy;
use crate::runtime_adapter::DockerAdapter;
use crate::stack_volumes;
use crate::stacks::{self, StackRow, StagedRestore};
use crate::volume_coverage::{self, ArchiveVolumes, Strategy, VolumePolicy};

const KIND: &str = "container";
const STACK_KIND: &str = "stack";

/// Compose lifecycle actions accepted on a `stack`'s [`Verb::Update`]. `edit` is
/// handled separately (it carries a payload); these are argument-free actions
/// forwarded to `docker compose <action>`.
const STACK_LIFECYCLE: &[&str] = &["up", "down", "start", "stop", "restart", "build", "pull"];

/// Stack update actions whose payload carries its own `dry_run` and `items`
/// and plans itself; every other mutating action is gated here.
const SELF_PLANNING: &[&str] = &[
    "fix",
    "volume_policy",
    "label_volumes",
    ACTION_UPDATE,
    ACTION_NORMALIZE,
];

const ACTION_NORMALIZE: &str = "normalize";

/// Tears the stack down and deregisters it: the executable form of `delete`,
/// whose args carry no payload for an opt-in.
const ACTION_REMOVE: &str = "remove";

/// Container update actions; they take only the opt-in.
const CONTAINER_ACTIONS: &[&str] = &["start", "stop", "restart"];

const ACTION_UPDATE: &str = "update";

const CONTAINER_VIA_STACK: &[&str] = &[ACTION_BACKUP, ACTION_RESTORE, ACTION_UPDATE];

const HEALTH_FLOOR: Duration = Duration::from_secs(30);
const HEALTH_CAP: Duration = Duration::from_secs(600);

/// Payload for an action that takes nothing but the opt-in.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde", deny_unknown_fields)]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct DryRunOptIn {
    /// Return the plan and change nothing. Omitted, applies.
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

/// `(dry_run, rest)`: the payload's `dryRun` flag (or its `dry_run` alias),
/// and the payload without it for the action's own parser. A payload that is not a JSON object is
/// passed on untouched, never read as an opt-in.
pub(crate) fn split_dry_run(payload: Option<String>) -> Result<(bool, Option<String>)> {
    let Some(raw) = payload else {
        return Ok((false, None));
    };
    let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&raw) else {
        return Ok((false, Some(raw)));
    };
    let mut dry_run = false;
    for key in ["dryRun", "dry_run"] {
        match map.remove(key) {
            None => {}
            Some(Value::Bool(b)) => dry_run |= b,
            Some(other) => anyhow::bail!("`{key}` must be true or false, got {other}"),
        }
    }
    let rest = if map.is_empty() {
        None
    } else {
        Some(Value::Object(map).to_string())
    };
    Ok((dry_run, rest))
}

/// The payload core's pre-mutation guard sends to `backup`: none, or empty.
fn guard_shaped(payload: Option<&str>) -> bool {
    match payload.map(str::trim) {
        None | Some("") => true,
        Some(raw) => serde_json::from_str::<Value>(raw)
            .is_ok_and(|v| v.as_object().is_some_and(|m| m.is_empty())),
    }
}

/// What a gated verb would do, without doing it.
pub(crate) fn dry_run(id: UnitId, plan: String) -> VerbOutcome {
    let body = json!({
        "dryRun": true,
        "plan": plan,
        "howToExecute": "re-invoke without `dryRun` in the payload",
    });
    VerbOutcome::Item(ItemOutcome::new(id, body.to_string()))
}

/// How a stack update treats a discovered project: a self-planning dry run
/// previews it, anything else is refused.
fn stack_adoption(args: &UpdateArgs) -> stacks::Adoption {
    stacks::Adoption::for_call(
        SELF_PLANNING.contains(&args.action.as_str())
            && split_dry_run(args.payload.clone()).is_ok_and(|(d, _)| d),
    )
}

/// Admin, failing closed: a request with no verified caller is refused.
fn require_admin(
    subject: &str,
    caller: Option<&plugin_toolkit::contract::CallerIdentity>,
) -> Result<()> {
    crate::execute::require_caller_admin(subject, caller)
}

pub struct DockerUnitProvider {
    adapter: &'static DockerAdapter,
    hostname: String,
}

impl DockerUnitProvider {
    pub fn new(adapter: &'static DockerAdapter) -> Self {
        let hostname = plugin_toolkit::containers::local_hostname();
        Self {
            adapter,
            hostname: hostname.to_string(),
        }
    }

    fn unit_id(&self, c: &Container) -> UnitId {
        UnitId {
            manager: format!("docker@{}", self.hostname),
            kind: KIND.into(),
            id: c.id.clone(),
            name: c.name.clone(),
        }
    }

    fn container_payload(c: &Container) -> String {
        serde_json::to_string(c).unwrap_or_default()
    }

    fn stack_unit_id(&self, row: &StackRow) -> UnitId {
        UnitId {
            manager: format!("docker@{}", self.hostname),
            kind: STACK_KIND.into(),
            id: row.name.clone(),
            name: row.name.clone(),
        }
    }

    /// Per-service runtime status for a stack. Absent/unparseable compose file
    /// yields an empty list rather than an error, so a registered-but-not-yet-
    /// written stack still lists.
    pub(crate) async fn stack_services(row: &StackRow) -> Vec<StackService> {
        let Ok(compose) = crate::stacks::allowed_roots()
            .map_err(|e| crate::ComposeError::NoComposeFile(e.to_string().into()))
            .and_then(|roots| row.compose(&roots))
        else {
            return Vec::new();
        };
        compose
            .services()
            .await
            .map(|svcs| svcs.into_iter().map(StackService::from).collect())
            .unwrap_or_default()
    }

    async fn do_list(&self, args: ListArgs) -> Result<VerbOutcome> {
        let want = args.query.kind.as_deref();
        let mut items = Vec::new();

        if want.is_none() || want == Some(KIND) {
            // ListFilter has no name field; search is applied client-side by orca.
            let filter = ListFilter {
                all: true,
                labels: vec![],
            };
            let containers = self.adapter.list(&filter).await.map_err(adapter_err)?;
            items.extend(
                containers
                    .into_iter()
                    .map(|c| ItemOutcome::new(self.unit_id(&c), Self::container_payload(&c))),
            );
        }

        if want.is_none() || want == Some(STACK_KIND) {
            for row in stacks::units(self.adapter.present_client().as_ref()).await? {
                let services = Self::stack_services(&row).await;
                let summary = StackSummary {
                    name: row.name.clone(),
                    dir: row.dir.clone(),
                    file: row.file.clone(),
                    enabled: row.enabled,
                    services,
                };
                items.push(ItemOutcome::new(
                    self.stack_unit_id(&row),
                    serde_json::to_string(&summary).unwrap_or_default(),
                ));
            }
        }

        let total = items.len() as u64;
        Ok(VerbOutcome::Items(ItemsOutcome {
            items,
            total: Some(total),
        }))
    }

    // ── stack kind ────────────────────────────────────────────────────────────

    /// **view** — compose YAML + `.env` + per-service status. `query.kind =
    /// "logs"` tails the project's compose logs instead.
    async fn stack_detail(&self, args: DetailArgs) -> Result<VerbOutcome> {
        let row = stacks::find(&args.id.id, self.adapter.present_client().as_ref()).await?;
        if args.query.kind.as_deref() == Some("coverage") {
            let (project, volumes) = self.stack_volumes(&row).await?;
            let policies = volume_coverage::policies(&row.name)?;
            let raw = ownership::refresh(&row)
                .await?
                .config_json()
                .await
                .map_err(anyhow::Error::from)?;
            let cfg = ComposeConfig::parse(&raw)?;
            let docker = &self.adapter.client().map_err(adapter_err)?;
            let containers = ownership::project_containers(docker, &project).await?;
            let engine = ownership::engine_volumes(docker).await?;
            let report = volume_coverage::coverage(&row.name, &project, volumes, &policies)
                .with_ownership(ownership::anonymous_volumes(&cfg, &containers), &engine);
            return Ok(VerbOutcome::Item(ItemOutcome::new(
                self.stack_unit_id(&row),
                serde_json::to_string(&report).unwrap_or_default(),
            )));
        }
        if args.query.kind.as_deref() == Some("audit") {
            let q: AuditQuery = match args.query.extra.as_deref() {
                Some(raw) => {
                    serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("audit query: {e}"))?
                }
                None => AuditQuery::default(),
            };
            let roots = lint::managed_roots(q.managed_roots.as_deref());
            let findings = stack_findings(&row, &roots).await?;
            return Ok(VerbOutcome::Item(ItemOutcome::new(
                self.stack_unit_id(&row),
                serde_json::to_string(&StackAudit {
                    name: row.name.clone(),
                    managed_roots: roots,
                    findings,
                })
                .unwrap_or_default(),
            )));
        }
        if args.query.kind.as_deref() == Some("logs") {
            let tail = args.query.limit.unwrap_or(200);
            let logs = row
                .compose(&crate::stacks::allowed_roots()?)
                .map_err(anyhow::Error::from)?
                .logs(&[], tail)
                .await
                .map_err(anyhow::Error::from)?;
            return Ok(VerbOutcome::Item(ItemOutcome::new(
                args.id,
                serde_json::to_string(&StackLogs { logs }).unwrap_or_default(),
            )));
        }
        let allowed = crate::stacks::allowed_roots()?;
        let detail = StackDetail {
            compose_yaml: row.read_compose(&allowed).unwrap_or_default(),
            env_keys: env_keys(row.read_env(&allowed).as_deref().unwrap_or("")),
            services: Self::stack_services(&row).await,
            name: row.name.clone(),
            dir: row.emitted_dir(&allowed).unwrap_or_default(),
            file: row.file.clone(),
            enabled: row.enabled,
        };
        Ok(VerbOutcome::Item(ItemOutcome::new(
            self.stack_unit_id(&row),
            serde_json::to_string(&detail).unwrap_or_default(),
        )))
    }

    /// **edit** (rewrite YAML/env, no deploy) or a compose lifecycle action.
    pub(crate) async fn stack_update(&self, args: UpdateArgs) -> Result<VerbOutcome> {
        let row = stacks::require_registered(
            &args.id.id,
            self.adapter.present_client().as_ref(),
            stack_adoption(&args),
        )
        .await?;
        match args.action.as_str() {
            "edit" => {
                let raw = args
                    .payload
                    .ok_or_else(|| anyhow::anyhow!("stack edit requires a payload"))?;
                let p: StackEditPayload =
                    serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("edit payload: {e}"))?;
                if p.compose_yaml.is_none() && p.compose_env.is_none() {
                    return Err(anyhow::anyhow!(
                        "edit payload must set compose_yaml and/or compose_env"
                    ));
                }
                row.write_checked(
                    p.compose_yaml.as_deref(),
                    p.compose_env.as_deref(),
                    &crate::stacks::allowed_roots()?,
                    self.adapter.client().ok().as_ref(),
                )
                .await?;
                stacks::store(&mut row.clone()).await?;
                // A stale orca override naming a removed service breaks every
                // compose command, so regenerate the one that exists.
                let mut message = format!("edited stack '{}'", row.name);
                if std::path::Path::new(&row.dir).join(ORCA_FILE).exists()
                    && let Err(e) = ownership::refresh(&row).await
                {
                    message.push_str(&format!("; {ORCA_FILE} not regenerated: {e}"));
                }
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message,
                }))
            }
            ACTION_REMOVE => Ok(stack_remove(&row).await?),
            "fix" => self.stack_fix(&args.id, &row, args.payload).await,
            "volume_policy" => self.stack_volume_policy(&args.id, &row, args.payload).await,
            ACTION_BACKUP => self.do_stack_backup(&args.id, &row, args.payload).await,
            ACTION_RESTORE => self.do_stack_restore(&args.id, &row, args.payload).await,
            ACTION_UPDATE => self.do_stack_update(&args.id, &row, args.payload).await,
            "label_volumes" => self.stack_label_volumes(&args.id, &row, args.payload).await,
            ACTION_NORMALIZE => self.stack_normalize(&args.id, row, args.payload).await,
            "up" => {
                let out = ownership::up(&row, &[]).await?;
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message: format!("stack '{}' up: {}", row.name, out.trim()),
                }))
            }
            action if STACK_LIFECYCLE.contains(&action) => {
                let compose = row
                    .compose(&crate::stacks::allowed_roots()?)
                    .map_err(anyhow::Error::from)?;
                // Only stopping and removing containers needs no check. Build
                // and pull read the config, so they run from the checked one;
                // start and restart act on containers that already exist.
                let checked = match action {
                    "down" | "stop" => None,
                    _ => Some(
                        policy::gate(self.adapter.client().ok().as_ref(), &row, &compose).await?,
                    ),
                };
                let out = match (action, checked) {
                    ("build", Some(checked)) => checked.build().await?,
                    ("pull", Some(checked)) => checked.pull().await?,
                    _ => compose
                        .run_action(action, None, None)
                        .await
                        .map_err(anyhow::Error::from)?,
                };
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message: format!("stack '{}' {action}: {}", row.name, out.trim()),
                }))
            }
            other => Err(anyhow::anyhow!("unknown stack update action: {other}")),
        }
    }

    async fn normalize_note(&self, payload: Option<&str>) -> String {
        let Some(p) = payload.and_then(|raw| serde_json::from_str::<StackDeployPayload>(raw).ok())
        else {
            return String::new();
        };
        if !p.normalize {
            return String::new();
        }
        let Ok(dir) = crate::tools::stacks_roots()
            .and_then(|roots| stacks::stack_dir_in_roots(&p.dir, &roots))
        else {
            return String::new();
        };
        let docker = self.adapter.client().ok();
        let planned = match &p.compose_yaml {
            Some(yaml) => crate::normalize::plan_inline(&p.name, &dir, yaml, docker.as_ref()).await,
            None => {
                let source = stacks::listed_source(&p.name).await;
                let row = stacks::payload_row(
                    &p.name,
                    &dir,
                    p.file
                        .clone()
                        .unwrap_or_else(|| stacks::DEFAULT_COMPOSE_FILE.to_string()),
                    stacks::get(&p.name)
                        .ok()
                        .flatten()
                        .map(|r| r.allow)
                        .unwrap_or_default(),
                    source.as_ref(),
                    &crate::stacks::allowed_roots().unwrap_or_default(),
                );
                if !crate::stacks::allowed_roots()
                    .and_then(|roots| row.compose_path(&roots))
                    .is_ok_and(|p| p.is_file())
                {
                    return String::new();
                }
                crate::normalize::plan_stack(&row, docker.as_ref(), false).await
            }
        };
        let report = match planned {
            Ok(plan) => plan.report(),
            Err(e) => vec![format!("warning: normalize skipped: {e:#}")],
        };
        if report.is_empty() {
            String::new()
        } else {
            format!(
                "; normalize: {} (names and labels only; TZ and healthcheck repairs run only from the `normalize` action)",
                report.join(", ")
            )
        }
    }

    async fn stack_normalize(
        &self,
        id: &UnitId,
        mut row: StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let p: DryRunOptIn = match payload.as_deref() {
            None => DryRunOptIn::default(),
            Some(raw) => {
                serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("normalize payload: {e}"))?
            }
        };
        let docker = self.adapter.client().ok();
        let plan = crate::normalize::plan_stack(&row, docker.as_ref(), true).await?;
        if p.dry_run {
            let body = json!({
                "dryRun": true,
                "changes": plan.changes,
                "warnings": plan.warnings,
                "unrepaired": plan.unrepaired,
                "contractRepairs": "TZ and healthcheck repairs run only from this action; deploy, set and adopt add names and labels only",
                "diff": lint::diff(&plan.before, &plan.after),
                "howToExecute": "re-invoke without `dryRun` in the payload",
            });
            return Ok(VerbOutcome::Item(ItemOutcome::new(
                id.clone(),
                body.to_string(),
            )));
        }
        if !plan.warnings.is_empty() {
            return Err(anyhow::anyhow!(
                "normalize refused: {}",
                plan.warnings.join("; ")
            ));
        }
        let unrepaired = if plan.unrepaired.is_empty() {
            String::new()
        } else {
            format!("; unrepaired: {}", plan.unrepaired.join("; "))
        };
        if plan.changes.is_empty() {
            return Ok(VerbOutcome::Action(ActionOutcome {
                changed: false,
                message: format!("stack '{}' is already normalized{unrepaired}", row.name),
            }));
        }
        crate::normalize::write(&mut row, &plan, docker.as_ref()).await?;
        let up = ownership::up(&row, &[]).await?;
        let shown: Vec<String> = plan.changes.iter().map(ToString::to_string).collect();
        Ok(VerbOutcome::Action(ActionOutcome {
            changed: true,
            message: format!(
                "normalized stack '{}': {}; up: {}{unrepaired}",
                row.name,
                shown.join(", "),
                up.trim()
            ),
        }))
    }

    /// **fix** — rewrite the fixable lint findings in the compose file through
    /// the edit path. With `dry_run`, returns the changes and the diff.
    /// Execute applies only the confirmed `items` that still apply cleanly to
    /// the file as it is now. Does not deploy; run `up` afterwards.
    async fn stack_fix(
        &self,
        id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let p: StackFixPayload = match payload {
            Some(raw) => {
                serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("fix payload: {e}"))?
            }
            None => StackFixPayload {
                dry_run: true,
                ..Default::default()
            },
        };
        let roots = lint::managed_roots(None);
        let (grants, findings): (Vec<_>, Vec<_>) = stack_findings(row, &roots)
            .await?
            .into_iter()
            .partition(|f| f.kind == lint::FindingKind::DirNotWritable);
        let allowed = crate::stacks::allowed_roots()?;
        let yaml = row.read_compose(&allowed)?;
        let override_yaml = row
            .compose(&allowed)
            .map_err(anyhow::Error::from)?
            .override_file()
            .and_then(|o| o.file_name())
            .map(|o| row.read_file(&o.to_string_lossy(), &allowed))
            .transpose()?;
        let (result, new_yaml) =
            fix_result(&yaml, override_yaml.as_deref(), &findings, &grants, &p)?;
        if !result.dry_run && grants.iter().any(|g| result.applied.contains(&g.id)) {
            crate::stack_dir_access::repair(&row.dir, &row.file).await?;
        }
        if let Some(new_yaml) = new_yaml {
            row.write_compose_if_unchanged(
                &new_yaml,
                &yaml,
                &crate::stacks::allowed_roots()?,
                self.adapter.client().ok().as_ref(),
            )
            .await?;
        }
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&result).unwrap_or_default(),
        )))
    }

    /// The stack's compose project name and its named volumes, from the
    /// resolved config and the engine.
    async fn stack_volumes(
        &self,
        row: &StackRow,
    ) -> Result<(String, Vec<volume_coverage::StackVolume>)> {
        // Converted volumes are declared only in the orca file.
        let raw = ownership::refresh(row)
            .await?
            .config_json()
            .await
            .map_err(anyhow::Error::from)?;
        let cfg = ComposeConfig::parse(&raw)?;
        let docker = &self.adapter.client().map_err(adapter_err)?;
        let engine = volume_coverage::engine_volumes(docker, &cfg.name).await?;
        let mut volumes = volume_coverage::detect(&cfg, &engine);
        volume_coverage::mark_existing(docker, &mut volumes).await?;
        Ok((cfg.name.clone(), volumes))
    }

    /// **label_volumes**: convert the stack's anonymous volumes into labeled
    /// named volumes declared in [`ORCA_FILE`], copying and verifying their
    /// data. `dry_run` returns the plan; execute acts only on confirmed items that
    /// are still convertible.
    async fn stack_label_volumes(
        &self,
        id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let p: LabelVolumesPayload = match payload {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| anyhow::anyhow!("label_volumes payload: {e}"))?,
            None => LabelVolumesPayload {
                dry_run: true,
                ..Default::default()
            },
        };
        let (_, cfg) = ownership::user_config(row).await?;
        let docker = &self.adapter.client().map_err(adapter_err)?;
        let containers = ownership::project_containers(docker, &cfg.name).await?;
        let converted =
            ownership::read_conversions(&row.open_dir(&crate::stacks::allowed_roots()?)?)?;
        let planned = ownership::plan(&cfg, &containers, &converted);
        let warnings = ownership::relabel_warning(&containers)
            .into_iter()
            .collect();
        let migrator = ownership::ComposeMigrator { row, docker };
        let mut result = label_volumes_result(
            docker, &migrator, &cfg.name, &row.name, &planned, &converted, &p,
        )
        .await?;
        result.warnings = warnings;
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&result).unwrap_or_default(),
        )))
    }

    /// **volume_policy**: declare (or with no `strategy`, clear) how one named
    /// volume is backed up. `dry_run` returns the change only.
    async fn stack_volume_policy(
        &self,
        id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let raw = payload.ok_or_else(|| anyhow::anyhow!("volume_policy requires a payload"))?;
        let p: VolumePolicyPayload = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("volume_policy payload: {e}"))?;
        let raw_cfg = row
            .compose(&crate::stacks::allowed_roots()?)
            .map_err(anyhow::Error::from)?
            .config_json()
            .await
            .map_err(anyhow::Error::from)?;
        let cfg = ComposeConfig::parse(&raw_cfg)?;
        let result = volume_policy_result(&row.name, &cfg, &p)?;
        if !result.dry_run {
            match p.strategy {
                Some(strategy) => volume_coverage::put(&VolumePolicy {
                    stack: row.name.clone(),
                    volume: p.volume.clone(),
                    strategy,
                    service: p.service.clone(),
                    command: p.command.clone(),
                })?,
                None => {
                    volume_coverage::remove(&row.name, &p.volume)?;
                }
            }
        }
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&result).unwrap_or_default(),
        )))
    }

    /// Minimal backup of a stack: tar its project directory (compose file, `.env`,
    /// and any bind-mounted config under it) into a `.tar.gz`, plus an export or
    /// dump of each named volume with a policy (under `.orca-volumes/`). Data on
    /// external mounts is out of scope (on network storage). Returns a
    /// [`BackupRef`] whose locator is the archive path — a later `restore`
    /// consumes it directly. Routed to the stack's host over the mesh.
    async fn do_stack_backup(
        &self,
        id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let p: StackBackupPayload = match payload {
            Some(raw) => {
                serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("backup payload: {e}"))?
            }
            None => StackBackupPayload::default(),
        };
        let dir = std::path::Path::new(&row.dir);
        if !dir.is_dir() {
            return Err(anyhow::anyhow!(
                "stack '{}' dir {} does not exist",
                row.name,
                row.dir
            ));
        }
        let dest = match &p.dest {
            Some(d) => crate::lifecycle::in_backup_root(d, &engine_state::backup_roots())?,
            None => default_backup_dir()?,
        };
        std::fs::create_dir_all(&dest)
            .map_err(|e| anyhow::anyhow!("create backup dir {}: {e}", dest.display()))?;
        let policies = volume_coverage::policies(&row.name)?;
        let (project, volumes) = if policies.is_empty() {
            (String::new(), Vec::new())
        } else {
            self.stack_volumes(row).await?
        };
        let docker = &self.adapter.client().map_err(adapter_err)?;
        let root = volume_coverage::staging_root(&dest, &row.name)?;
        let ts = plugin_toolkit::time::now().unix_seconds();
        let archive = dest.join(format!("{}-{ts}.tar.gz", row.name));
        let result = async {
            volume_coverage::stage(docker, &root, &project, &volumes, &policies).await?;
            // The archive holds config and secrets: private from creation, and
            // tar keeps an existing file's mode.
            volume_coverage::create_private(&archive)?;
            let args = tar_args(&archive, &row.dir, &root, !policies.is_empty());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run_tar(&args).await?;
            // Read back what was written, so a backup is only returned once
            // its volume sums check out.
            let mut file = std::fs::File::open(&archive)?;
            volume_coverage::verify_archive(&mut file)?;
            stack_volumes::fd_sha256(&mut file)
        }
        .await;
        // Exports can be large; they live on only inside the archive.
        let cleared = std::fs::remove_dir_all(&root)
            .map_err(|e| anyhow::anyhow!("clear {}: {e}", root.display()));
        if result.is_err() && archive.exists() {
            std::fs::remove_file(&archive)
                .map_err(|e| anyhow::anyhow!("remove {}: {e}", archive.display()))?;
        }
        let sha = result?;
        cleared?;

        let backup = BackupRef {
            locator: archive.to_string_lossy().into_owned(),
            manager: format!("docker@{}", self.hostname),
            timestamp: ts,
            checksum: Some(format!("sha256:{sha}")),
        };
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&backup).unwrap_or_default(),
        )))
    }

    /// Restore a stack in place from a prior [`BackupRef`]: check its sums,
    /// the policy on the restored compose and, read-only, every volume export
    /// it carries (see [`stack_volumes::preflight`]) before anything changes.
    /// Then, with exports, stop and remove the stack's own containers
    /// (volumes kept) and write the exports back through the Engine API, all
    /// or nothing (see [`stack_volumes::restore_stack_volumes`]). The archive
    /// then replaces the project directory and `docker compose up -d`
    /// returns the stack to service; a stack that was stopped before is
    /// stopped again. Any failure puts the volumes and dir back and brings a
    /// previously live stack back up. Dumps are not loaded: the outcome is a
    /// partial restore naming them. The inverse of [`Self::do_stack_backup`].
    async fn do_stack_restore(
        &self,
        _id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let raw = payload.ok_or_else(|| anyhow::anyhow!("restore requires a payload"))?;
        let p: StackRestorePayload =
            serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("restore payload: {e}"))?;
        if let Some(component) = &p.restore.component {
            return Err(anyhow::anyhow!(
                "docker stack restore has no component scope (got '{component}')"
            ));
        }
        let archive = p.restore.from.locator;
        if archive.is_empty() {
            return Err(anyhow::anyhow!("restore backup ref has an empty locator"));
        }
        let mut file = restore_source(&archive, &row.dir, &engine_state::backup_roots())?;
        let volumes = verified_source(
            &mut file,
            p.restore.from.checksum.as_deref(),
            p.allow_unverified,
        )?;
        engine_state::validate(&mut file)?;
        let roots = crate::stacks::allowed_roots()?;
        let mut staged = StagedRestore::stage(row, &mut file, &roots)?;
        let live = stacks::stack_dir_in_roots(&row.dir, &roots)?;
        let staged_secrets = staged
            .read_env()
            .map(|e| stacks::env_values(&e))
            .unwrap_or_default();
        let checked = async {
            let sets = staged.compose_sets(row, &roots)?;
            let Some(plain) = sets.first() else {
                return Ok(());
            };
            // Definition digests come from the user's files alone, the first set.
            let client = self.adapter.client().ok();
            let docker = client.as_ref();
            // Env files are read from the staging dir, where the paths will
            // be once it is swapped in.
            let dir = staged.dir()?;
            let user_raw = stacks::resolved_config(&live, plain).await?;
            let user_cfg = policy::prepare(&user_raw, &live, &dir)?;
            for compose in &sets {
                let raw = stacks::resolved_config(&live, compose).await?;
                let cfg = policy::prepare(&raw, &live, &dir)?;
                policy::check_stack(docker, &cfg, &user_cfg, row, &live, &roots).await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(e) = checked {
            // The staged `.env` is discarded with the staging dir, so the
            // caller's scrub of the live one would miss its values.
            let e = anyhow::anyhow!(stacks::redact(&format!("{e:#}"), &staged_secrets));
            return Err(staged.fail(e.context("restore refused; the stack dir is unchanged")));
        }
        let dumps: Vec<String> = volumes
            .iter()
            .flat_map(|m| &m.artifacts)
            .filter(|a| a.strategy == Strategy::Dump)
            .map(|a| a.artifact.clone())
            .collect();
        let exports: Vec<&volume_coverage::VolumeArtifact> = volumes
            .iter()
            .flat_map(|m| &m.artifacts)
            .filter(|a| a.strategy == Strategy::Export)
            .collect();
        let found = async {
            let (project, members) = self.stack_volumes(row).await?;
            let docker = self.adapter.client().map_err(adapter_err)?;
            let members: Vec<String> = members.into_iter().map(|v| v.engine_name).collect();
            let preflight = if exports.is_empty() {
                None
            } else {
                Some(
                    stack_volumes::preflight(&docker, &project, &members, staged.path(), &exports)
                        .await?,
                )
            };
            Ok::<_, anyhow::Error>((project, docker, preflight))
        }
        .await;
        let (project, docker, preflight) = match found {
            Ok(f) => f,
            Err(e) => {
                return Err(staged.fail(e.context("restore refused; the stack dir is unchanged")));
            }
        };
        let with_volumes = preflight.is_some();
        let mut steps = EngineRestore {
            row,
            docker: &docker,
            project: &project,
            staged: Some(staged),
            preflight,
            written: None,
        };
        let done = run_restore(&mut steps, with_volumes).await?;
        let notes = restore_notes(
            &done.volumes,
            &dumps,
            volumes.is_none() && p.allow_unverified,
        );
        Ok(VerbOutcome::Action(ActionOutcome {
            changed: true,
            message: format!(
                "{}restored stack '{}' from {archive}{}{notes}{}; up: {}",
                if dumps.is_empty() {
                    ""
                } else {
                    "partial restore: "
                },
                row.name,
                done.leftover
                    .map(|p| format!(" (the previous dir is left at {})", p.display()))
                    .unwrap_or_default(),
                done.stopped.map(|s| format!("; {s}")).unwrap_or_default(),
                done.up.trim()
            ),
        }))
    }

    /// Shared create/upsert path: register the stack, (optionally) write its
    /// compose/env files, then deploy. `add_only` rejects an existing name.
    pub(crate) async fn stack_deploy(
        &self,
        payload: Option<String>,
        add_only: bool,
    ) -> Result<VerbOutcome> {
        let raw = payload.ok_or_else(|| anyhow::anyhow!("deploy requires a payload"))?;
        let p: StackDeployPayload =
            serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("deploy payload: {e}"))?;
        let file = p
            .file
            .clone()
            .unwrap_or_else(|| stacks::DEFAULT_COMPOSE_FILE.to_string());
        stacks::check_file_name(&file)?;
        let roots = crate::tools::stacks_roots()?;
        let dir = stacks::stack_dir_in_roots(&p.dir, &roots)?;
        stacks::check_dir_free(&p.name, &dir)?;
        let current = stacks::get(&p.name)?;
        let existed = current.is_some();
        if add_only && existed {
            return Err(anyhow::anyhow!(
                "stack '{}' already exists; use upsert (action=set) to redeploy",
                p.name
            ));
        }
        stacks::require_not_discovered(&p.name, self.adapter.present_client().as_ref()).await?;
        let source = current.clone();
        // Grants are set only through the admin-only `docker.stack_allow`,
        // and stay bound to the services and images they name.
        let row = stacks::payload_row(
            &p.name,
            &dir,
            file,
            current
                .as_ref()
                .map(|r| r.allow.clone())
                .unwrap_or_default(),
            source.as_ref(),
            &crate::stacks::allowed_roots()?,
        );
        row.write_checked(
            p.compose_yaml.as_deref(),
            p.compose_env.as_deref(),
            &roots,
            self.adapter.client().ok().as_ref(),
        )
        .await?;
        let mut row = row;
        stacks::store(&mut row).await?;
        let normalized = if p.normalize && row.compose_path(&roots).is_ok_and(|p| p.is_file()) {
            crate::normalize::normalize(&mut row, self.adapter.client().ok().as_ref()).await
        } else {
            Vec::new()
        };
        if p.deploy {
            ownership::up(&row, &[]).await?;
        }
        Ok(VerbOutcome::Item(ItemOutcome::new(
            self.stack_unit_id(&row),
            serde_json::to_string(&StackDeployResult {
                name: row.name.clone(),
                created: !existed,
                deployed: p.deploy,
                normalized: normalized.iter().map(ToString::to_string).collect(),
            })
            .unwrap_or_default(),
        )))
    }

    async fn do_detail(&self, args: DetailArgs) -> Result<VerbOutcome> {
        if args.id.kind == STACK_KIND {
            let name = args.id.id.clone();
            let secrets = stack_secrets(&name, None);
            return scrub_outcome(&name, secrets, self.stack_detail(args).await);
        }
        let id = &args.id.id;
        if args.query.kind.as_deref() == Some("logs") {
            let tail = args.query.limit.unwrap_or(100);
            let logs = self
                .adapter
                .logs(id, LogTail(tail))
                .await
                .map_err(adapter_err)?;
            return Ok(VerbOutcome::Item(ItemOutcome::new(
                args.id,
                serde_json::to_string(&logs).unwrap_or_default(),
            )));
        }
        let c = self.adapter.inspect(id).await.map_err(adapter_err)?;
        Ok(VerbOutcome::Item(ItemOutcome::new(
            self.unit_id(&c),
            Self::container_payload(&c),
        )))
    }

    async fn do_stack_update(
        &self,
        id: &UnitId,
        row: &StackRow,
        payload: Option<String>,
    ) -> Result<VerbOutcome> {
        let p: StackUpdatePayload = match payload.as_deref() {
            None => StackUpdatePayload::default(),
            Some(raw) => {
                serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("update payload: {e}"))?
            }
        };
        let docker = self.adapter.client().map_err(adapter_err)?;
        let project = row
            .compose(&crate::stacks::allowed_roots()?)
            .map_err(anyhow::Error::from)?
            .project_name()
            .await
            .map_err(anyhow::Error::from)?;
        if p.dry_run {
            return plan_update(id, row, &docker, &project).await;
        }
        let (changed, message) = run_update(
            &mut EngineUpdate {
                provider: self,
                id,
                row,
                docker: &docker,
                project: &project,
            },
            p.timeout_secs,
        )
        .await?;
        Ok(VerbOutcome::Action(ActionOutcome { changed, message }))
    }

    async fn do_update(&self, args: UpdateArgs) -> Result<VerbOutcome> {
        // Backup only adds an archive, and core's pre-mutation guard
        // (`dispatch_guarded`) sends it to a stack with no caller and no
        // payload: it must run for real, never answer with a plan. Remove
        // the no-caller allowance once core forwards the mutation's caller to
        // the guard (orca#704).
        let guard = args.id.kind == STACK_KIND
            && args.action == ACTION_BACKUP
            && args.caller.is_none()
            && guard_shaped(args.payload.as_deref());
        if !guard {
            require_admin(
                &format!("docker {} update", args.id.kind),
                args.caller.as_ref(),
            )?;
        }
        let args = if args.id.kind == KIND && CONTAINER_VIA_STACK.contains(&args.action.as_str()) {
            let docker = self.adapter.client().map_err(adapter_err)?;
            let row = owning_stack(&docker, &args.id.id).await?;
            UpdateArgs {
                id: self.stack_unit_id(&row),
                ..args
            }
        } else {
            args
        };
        let stack = args.id.kind == STACK_KIND;
        let action = args.action.as_str();
        let backup = stack && action == ACTION_BACKUP;
        let args = if backup {
            let (_, payload) = split_dry_run(args.payload.clone())?;
            UpdateArgs { payload, ..args }
        } else if stack && SELF_PLANNING.contains(&action) {
            args
        } else if (stack && (STACK_LIFECYCLE.contains(&action) || action == ACTION_REMOVE))
            || (!stack && CONTAINER_ACTIONS.contains(&action))
        {
            let opt_in: DryRunOptIn = match args.payload.as_deref() {
                None => DryRunOptIn::default(),
                Some(raw) => serde_json::from_str(raw)
                    .map_err(|e| anyhow::anyhow!("{action} payload: {e}"))?,
            };
            if opt_in.dry_run {
                let plan = format!("{} {} {}", args.action, args.id.kind, args.id.id);
                return Ok(dry_run(args.id, plan));
            }
            UpdateArgs {
                payload: None,
                ..args
            }
        } else {
            let (plan_only, payload) = split_dry_run(args.payload.clone())?;
            if plan_only {
                let plan = format!("{} {} {}", args.action, args.id.kind, args.id.id);
                return Ok(dry_run(args.id, plan));
            }
            UpdateArgs { payload, ..args }
        };
        if args.id.kind == STACK_KIND {
            let name = args.id.id.clone();
            let secrets = stack_secrets(&name, args.payload.as_deref());
            return scrub_outcome(&name, secrets, self.stack_update(args).await);
        }
        let id = &args.id.id;
        match args.action.as_str() {
            "start" => {
                self.adapter.start(id).await.map_err(adapter_err)?;
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message: format!("started {id}"),
                }))
            }
            "stop" => {
                self.adapter.stop(id).await.map_err(adapter_err)?;
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message: format!("stopped {id}"),
                }))
            }
            "restart" => {
                self.adapter.restart(id).await.map_err(adapter_err)?;
                Ok(VerbOutcome::Action(ActionOutcome {
                    changed: true,
                    message: format!("restarted {id}"),
                }))
            }
            other => Err(anyhow::anyhow!("unknown container update action: {other}")),
        }
    }

    async fn do_create(&self, args: CreateArgs) -> Result<VerbOutcome> {
        require_admin(&format!("docker {}", args.action), args.caller.as_ref())?;
        let (plan_only, payload) = split_dry_run(args.payload.clone())?;
        if plan_only {
            let target = match args.action.as_str() {
                "deploy" => format!(
                    "stack {}{}",
                    payload_name(payload.as_deref()),
                    self.normalize_note(payload.as_deref()).await
                ),
                _ => payload
                    .as_deref()
                    .and_then(|p| serde_json::from_str::<ExecPayload>(p).ok())
                    // Arguments can hold secrets; the plan names the program only.
                    .map(|e| {
                        let program = e.cmd.first().map_or("", String::as_str);
                        format!(
                            "{program} (+{} args) in {}",
                            e.cmd.len().saturating_sub(1),
                            e.id
                        )
                    })
                    .unwrap_or_default(),
            };
            let id = UnitId {
                manager: format!("docker@{}", self.hostname),
                kind: args.action.clone(),
                id: target.clone(),
                name: target.clone(),
            };
            return Ok(dry_run(id, format!("{} {target}", args.action)));
        }
        let args = CreateArgs { payload, ..args };
        match args.action.as_str() {
            "deploy" => {
                let name = payload_name(args.payload.as_deref());
                let secrets = stack_secrets(&name, args.payload.as_deref());
                scrub_outcome(&name, secrets, self.stack_deploy(args.payload, true).await)
            }
            "exec" => {
                let raw = args.payload.unwrap_or_default();
                let exec: ExecPayload =
                    serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("exec payload: {e}"))?;
                let docker = &self.adapter.client().map_err(adapter_err)?;
                let info = docker
                    .inspect_container(&exec.id, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("inspect {}: {e}", exec.id))?;
                let target = inspected_id(&info, &exec.id)?;
                let resolve = |p: &std::path::Path| Ok(std::fs::canonicalize(p)?);
                let scope = exec_scope(docker, &info)
                    .await
                    .map_err(|b| exec_blocked(&exec.id, b))?;
                if let Some(why) = exec_refusal(&info, &scope, &resolve) {
                    return Err(exec_refused(&exec.id, &why));
                }
                let result = self
                    .adapter
                    .exec(&target, &exec.cmd, exec.stdin)
                    .await
                    .map_err(adapter_err)?;
                Ok(VerbOutcome::Item(ItemOutcome::new(
                    UnitId {
                        manager: format!("docker@{}", self.hostname),
                        kind: "exec".into(),
                        id: target,
                        name: format!("exec:{}", exec.id),
                    },
                    serde_json::to_string(&result).unwrap_or_default(),
                )))
            }
            other => Err(anyhow::anyhow!("unknown container create action: {other}")),
        }
    }

    /// Never acts: delete's args carry no payload for the opt-in, so the plan
    /// names the `remove` update action that does.
    async fn do_delete(&self, args: DeleteArgs) -> Result<VerbOutcome> {
        require_admin(
            &format!("docker {} delete", args.id.kind),
            args.caller.as_ref(),
        )?;
        if args.id.kind == STACK_KIND {
            stacks::require_registered(
                &args.id.id,
                self.adapter.present_client().as_ref(),
                stacks::Adoption::Preview,
            )
            .await?;
            let plan = format!(
                "tear down stack '{}' (`compose down`) and deregister it; apply with update action={ACTION_REMOVE}",
                args.id.id
            );
            return Ok(dry_run(args.id, plan));
        }
        Err(anyhow::anyhow!(
            "container delete is managed by Compose/CLI; use the docker.delete tool"
        ))
    }

    async fn do_upsert(&self, args: UpsertArgs) -> Result<VerbOutcome> {
        require_admin(
            &format!("docker {} upsert", args.id.kind),
            args.caller.as_ref(),
        )?;
        if args.id.kind == STACK_KIND {
            let (plan_only, payload) = split_dry_run(args.payload.clone())?;
            if plan_only {
                let name = payload_name(payload.as_deref());
                let mut plan = format!("{} stack {name}", args.action);
                plan.push_str(&self.normalize_note(payload.as_deref()).await);
                return Ok(dry_run(args.id, plan));
            }
            let args = UpsertArgs { payload, ..args };
            return match args.action.as_str() {
                "set" => {
                    let name = payload_name(args.payload.as_deref());
                    let secrets = stack_secrets(&name, args.payload.as_deref());
                    scrub_outcome(&name, secrets, self.stack_deploy(args.payload, false).await)
                }
                other => Err(anyhow::anyhow!("unknown stack upsert action: {other}")),
            };
        }
        Err(anyhow::anyhow!(
            "containers are not provisioned by the docker plugin (Compose/dockge owns creation); upsert is unsupported for the container kind"
        ))
    }
}

/// `compose down`, then deregister the stack.
pub(crate) async fn stack_remove(row: &StackRow) -> Result<VerbOutcome> {
    let secrets = stack_secrets(&row.name, None);
    let teardown = match row.compose(&crate::stacks::allowed_roots()?) {
        Ok(c) => match c.run_action("down", None, None).await {
            Ok(out) => {
                let out = out.trim();
                if out.is_empty() {
                    "torn down".to_string()
                } else {
                    format!("torn down ({out})")
                }
            }
            Err(e) => format!("teardown warning: {e}"),
        },
        Err(e) => format!("teardown skipped: {e}"),
    };
    let teardown = stacks::redact(&teardown, &secrets);
    stacks::remove(&row.name)?;
    Ok(VerbOutcome::Action(ActionOutcome {
        changed: true,
        message: format!("stack '{}' {teardown}; deregistered", row.name),
    }))
}

/// Typed payload for `Create { action: "exec" }`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ExecPayload {
    /// Container name or ID.
    pub id: String,
    /// Command and arguments to run inside the container.
    pub cmd: Vec<String>,
    /// Optional stdin to pipe into the process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
}

/// Typed response for `Create { action: "exec" }`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ExecResponse {
    pub exit_code: i64,
    pub stdout: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

// ── stack payloads & views ────────────────────────────────────────────────────

/// One service's declaration + runtime status within a stack.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackService {
    pub name: String,
    pub state: String,
    pub running: bool,
    pub health: String,
    pub ports: Vec<String>,
}

impl From<crate::ServiceSummary> for StackService {
    fn from(s: crate::ServiceSummary) -> Self {
        StackService {
            name: s.name,
            state: s.state,
            running: s.running,
            health: s.health,
            ports: s.ports,
        }
    }
}

/// `List` row for a `stack` unit — registry entry + per-service status.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackSummary {
    pub name: String,
    pub dir: String,
    pub file: String,
    pub enabled: bool,
    pub services: Vec<StackService>,
}

/// `Detail` (view) payload — the compose file contents plus status.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackDetail {
    pub name: String,
    pub dir: String,
    pub file: String,
    pub enabled: bool,
    /// Full compose file contents (empty if the file isn't on disk yet).
    pub compose_yaml: String,
    /// The keys `.env` sets. Its values are secrets and are never returned.
    pub env_keys: Vec<String>,
    pub services: Vec<StackService>,
}

/// `Detail` payload when `query.kind = "logs"`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackLogs {
    pub logs: String,
}

/// Payload for `Update{action:"edit"}` — rewrite the compose file and/or `.env`
/// without deploying. At least one field must be set.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackEditPayload {
    /// New compose file contents, checked against the compose policy (see
    /// [`crate::policy`]): settings that reach the host need a grant from
    /// `docker.stack_allow` for their service and image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_yaml: Option<String>,
    /// New `.env` contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_env: Option<String>,
}

/// Payload for `Update{action:"volume_policy"}`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct VolumePolicyPayload {
    /// The compose volume key.
    pub volume: String,
    /// `export` or `dump`; omit to clear the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<Strategy>,
    /// `dump` only: the service to run the command in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// `dump` only: run with `sh -c` in the service; its stdout is the dump
    /// (e.g. `pg_dumpall -U postgres`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Return the plan and change nothing. Omitted, applies.
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

/// Response for `Update{action:"volume_policy"}`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct VolumePolicyResult {
    /// true: nothing was changed.
    #[serde(rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    pub change: PlannedChange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_execute: Option<String>,
}

/// Validate a policy change against the stack's config and describe it.
/// Validation runs on the dry run and again on execute, so a policy that has
/// stopped matching the stack is never written.
fn volume_policy_result(
    stack: &str,
    cfg: &ComposeConfig,
    p: &VolumePolicyPayload,
) -> Result<VolumePolicyResult> {
    let target = format!("volume:{stack}/{}", p.volume);
    let change = match p.strategy {
        Some(strategy) => {
            let declared = cfg.volumes.contains_key(&p.volume)
                || cfg.services.values().any(|s| {
                    s.volumes
                        .iter()
                        .any(|m| m.named_volume() == Some(&p.volume))
                });
            if !declared {
                return Err(anyhow::anyhow!(
                    "stack '{stack}' declares no named volume '{}'",
                    p.volume
                ));
            }
            let policy = VolumePolicy {
                stack: stack.to_string(),
                volume: p.volume.clone(),
                strategy,
                service: p.service.clone(),
                command: p.command.clone(),
            };
            policy.validate(cfg)?;
            let detail = match strategy {
                Strategy::Export => "back up by exporting through a helper container".to_string(),
                Strategy::Dump => format!(
                    "back up by running `{}` in service '{}'",
                    p.command.as_deref().unwrap_or_default(),
                    p.service.as_deref().unwrap_or_default()
                ),
            };
            PlannedChange::new(target, "set-policy").with_detail(detail)
        }
        None => PlannedChange::new(target, "clear-policy"),
    };
    Ok(VolumePolicyResult {
        dry_run: p.dry_run,
        change,
        how_to_execute: (p.dry_run)
            .then(|| "re-invoke action=volume_policy without `dry_run`".to_string()),
    })
}

/// Payload for `Update{action:"label_volumes"}`. No payload is a dry run.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct LabelVolumesPayload {
    /// Return the plan and change nothing. Omitted, applies.
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    /// The dry run's change targets (`<service>:<path>`) to convert.
    #[serde(default)]
    pub items: Vec<String>,
}

/// Response for `Update{action:"label_volumes"}`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct LabelVolumesResult {
    /// true: nothing was changed.
    #[serde(rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    pub changes: Vec<PlannedChange>,
    /// Side effects to expect beyond the changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// What execute did (absent on a dry run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated: Option<Migrated>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_execute: Option<String>,
}

const LABEL_VOLUMES_TOOL: &str = "stack label_volumes";

/// The plan, or on execute the migration of the confirmed items still
/// planned. Confirmed items no longer planned are reported as skipped.
async fn label_volumes_result(
    docker: &bollard::Docker,
    migrator: &dyn Migrator,
    project: &str,
    stack: &str,
    planned: &[ownership::Planned],
    converted: &[ownership::Conversion],
    p: &LabelVolumesPayload,
) -> Result<LabelVolumesResult> {
    let changes: Vec<PlannedChange> = planned.iter().map(ownership::planned_change).collect();
    if p.dry_run {
        return Ok(LabelVolumesResult {
            dry_run: true,
            changes,
            warnings: Vec::new(),
            migrated: None,
            how_to_execute: Some(
                "re-invoke action=label_volumes without `dry_run`, with `items` set to the change targets; only those still convertible are converted".into(),
            ),
        });
    }
    let current: Vec<String> = planned.iter().map(|x| x.conversion.key()).collect();
    crate::execute::require_confirmed(LABEL_VOLUMES_TOOL, &p.items, &current)?;
    let (act, dropped) = crate::execute::intersect(&p.items, &current);
    let mut migrated =
        ownership::migrate(docker, migrator, project, stack, planned, &act, converted).await;
    migrated
        .skipped
        .extend(dropped.into_iter().map(|item| ownership::NotDone {
            item,
            reason: "no longer an unconverted anonymous volume".into(),
        }));
    Ok(LabelVolumesResult {
        dry_run: false,
        changes,
        warnings: Vec::new(),
        migrated: Some(migrated),
        how_to_execute: None,
    })
}

/// `Detail` `query.extra` for `query.kind = "audit"`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct AuditQuery {
    /// Managed mount roots to judge bind sources against. Default: the
    /// daemon's `ORCA_DOCKER_MANAGED_ROOTS`, else `/mnt/data`, `/mnt/backups`,
    /// `/mnt/downloads`, `/opt/appdata`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_roots: Option<Vec<String>>,
}

/// `Detail` payload when `query.kind = "audit"`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackAudit {
    pub name: String,
    pub managed_roots: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Payload for `Update{action:"fix"}`. Every field defaults: no payload is a
/// dry run.
/// Bind proposals use the daemon's configured managed roots only, so a
/// caller cannot steer a rewrite to a path of its choosing: unknown fields
/// (`managed_roots` included) are refused.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde", deny_unknown_fields)]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackFixPayload {
    /// Return the plan and change nothing. Omitted, applies.
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    /// The dry run's change targets (finding ids) to apply.
    #[serde(default)]
    pub items: Vec<String>,
}

/// Response for `Update{action:"fix"}`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackFixResult {
    /// true: nothing was changed.
    #[serde(rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    /// The rewrites (planned on a dry run, made on execute).
    pub changes: Vec<PlannedChange>,
    /// Line diff of the compose file.
    pub diff: String,
    /// Finding ids written (when executing).
    pub applied: Vec<String>,
    /// Findings that could not be rewritten, and why.
    pub not_fixed: Vec<NotFixed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_execute: Option<String>,
}

/// Optional payload for `Update{action:"backup"}`. Every field defaults, so
/// core's pre-mutation guard, which sends no payload, gets a minimal backup of
/// the stack's project directory. Backup is never a dry run: it only adds an
/// archive, and `dry_run` is accepted and ignored.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackBackupPayload {
    /// Directory the archive is written to; must resolve inside the daemon's
    /// backup roots (`ORCA_DOCKER_BACKUP_ROOTS`, else `/mnt/backups`). `None`
    /// → `docker/stack-backups` under orca's state dir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest: Option<String>,
}

/// Payload for `Update{action:"restore"}`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackRestorePayload {
    #[serde(flatten)]
    pub restore: RestorePayload,
    /// Restore a backup whose ref or volume data carries no checksums. Its
    /// stack files are restored unchecked and its volume data is not.
    #[serde(default)]
    pub allow_unverified: bool,
}

/// Payload for `Create{action:"deploy"}` and `Upsert{action:"set"}` — register
/// a stack, optionally (re)write its files, then deploy.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackDeployPayload {
    /// Unique stack name.
    pub name: String,
    /// Project directory on the host holding the compose file. Must resolve
    /// strictly inside a runtime's `stacks_root` (default `/opt/stacks`).
    pub dir: String,
    /// Compose filename within `dir` (default `docker-compose.yml`); a plain
    /// file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Compose file contents to write. Omit to register/redeploy an existing
    /// on-disk file unchanged. Either way the config is checked like `edit`'s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_yaml: Option<String>,
    /// Optional `.env` contents to write alongside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_env: Option<String>,
    /// Run `docker compose up -d` after writing (default `true`).
    #[serde(default = "default_deploy")]
    pub deploy: bool,
    #[serde(default = "default_deploy")]
    pub normalize: bool,
}

fn default_deploy() -> bool {
    true
}

/// Response for a deploy/upsert.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackDeployResult {
    pub name: String,
    /// Whether the stack was newly registered (vs. replacing an existing one).
    pub created: bool,
    /// Whether `docker compose up -d` was run.
    pub deployed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalized: Vec<String>,
}

/// The `stack` [`KindDeclaration`]: view (Detail), edit + lifecycle (Update),
/// deploy (Create), set (Upsert), deregister (Delete).
fn stack_declaration() -> KindDeclaration {
    let mut update_actions = vec![ActionDecl {
        action: "edit".into(),
        payload_schema: Some(schema_for!(StackEditPayload)),
        response_schema: None,
    }];
    update_actions.push(ActionDecl {
        action: "fix".into(),
        payload_schema: Some(schema_for!(StackFixPayload)),
        response_schema: Some(schema_for!(StackFixResult)),
    });
    update_actions.push(ActionDecl {
        action: "label_volumes".into(),
        payload_schema: Some(schema_for!(LabelVolumesPayload)),
        response_schema: Some(schema_for!(LabelVolumesResult)),
    });
    update_actions.push(ActionDecl {
        action: ACTION_NORMALIZE.into(),
        payload_schema: Some(schema_for!(DryRunOptIn)),
        response_schema: None,
    });
    update_actions.push(ActionDecl {
        action: "volume_policy".into(),
        payload_schema: Some(schema_for!(VolumePolicyPayload)),
        response_schema: Some(schema_for!(VolumePolicyResult)),
    });
    update_actions.extend(
        STACK_LIFECYCLE
            .iter()
            .chain([&ACTION_REMOVE])
            .map(|a| ActionDecl {
                action: (*a).into(),
                payload_schema: Some(schema_for!(DryRunOptIn)),
                response_schema: None,
            }),
    );
    // Minimal backup/restore as managed-unit actions (the pre-mutation guard and
    // scheduler reach these), routed to the stack's host over the mesh.
    update_actions.extend(via_stack_actions());

    // A stack's minimal, restore-sufficient state is filesystem paths (its compose
    // project directory). The concrete path is per-instance; the kind declares the
    // strategy. Common caches are excluded.
    let spec = BackupSpec {
        include: Vec::new(),
        exclude: vec![".orca-backups".into()],
        strategies: vec![BackupStrategy::Paths],
    };

    KindDeclaration {
        kind: STACK_KIND.into(),
        backup_spec: Some(spec),
        verbs: vec![
            VerbDecl::list(),
            VerbDecl {
                verb: Verb::Detail,
                query_schema: Some(schema_for!(AuditQuery)),
                actions: vec![],
            },
            VerbDecl {
                verb: Verb::Update,
                query_schema: None,
                actions: update_actions,
            },
            VerbDecl {
                verb: Verb::Create,
                query_schema: None,
                actions: vec![ActionDecl {
                    action: "deploy".into(),
                    payload_schema: Some(schema_for!(StackDeployPayload)),
                    response_schema: Some(schema_for!(StackDeployResult)),
                }],
            },
            VerbDecl {
                verb: Verb::Upsert,
                query_schema: None,
                actions: vec![ActionDecl {
                    action: "set".into(),
                    payload_schema: Some(schema_for!(StackDeployPayload)),
                    response_schema: Some(schema_for!(StackDeployResult)),
                }],
            },
            VerbDecl {
                verb: Verb::Delete,
                query_schema: None,
                actions: vec![],
            },
        ],
    }
}

/// Lint findings for a stack's resolved compose config.
async fn stack_findings(row: &StackRow, roots: &[String]) -> Result<Vec<Finding>> {
    let raw = row
        .compose(&crate::stacks::allowed_roots()?)
        .map_err(anyhow::Error::from)?
        .config_json()
        .await
        .map_err(anyhow::Error::from)?;
    let cfg = ComposeConfig::parse(&raw)?;
    let bound = bound_sources(
        &crate::registration::adapter()
            .client()
            .map_err(adapter_err)?,
    )
    .await?;
    let mut findings = lint::audit(&cfg, &row.dir, roots, &|p| p.exists(), &|p| {
        lint::is_taken(p, &bound)
    });
    findings.extend(lint::ignored_overrides(
        std::path::Path::new(&row.dir),
        &row.files,
    ));
    findings.extend(crate::stack_dir_access::finding(&row.dir));
    Ok(findings)
}

/// Host paths bind-mounted by any container on this engine.
async fn bound_sources(docker: &bollard::Docker) -> Result<Vec<String>> {
    let all = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::new()
                .all(true)
                .build(),
        ))
        .await
        .map_err(|e| anyhow::anyhow!("list containers: {e}"))?;
    Ok(all
        .into_iter()
        .flat_map(|c| c.mounts.unwrap_or_default())
        .filter(|m| m.name.is_none())
        .filter_map(|m| m.source)
        .collect())
}

const FIX_TOOL: &str = "stack fix";

/// The plan (dry run) or the record (execute) of a `fix` over `yaml`, plus the
/// file to write when execute changed anything. Pure, so the plan/intersect
/// contract is testable without a compose CLI.
fn fix_result(
    yaml: &str,
    override_yaml: Option<&str>,
    findings: &[Finding],
    grants: &[Finding],
    p: &StackFixPayload,
) -> Result<(StackFixResult, Option<String>)> {
    let fixable: Vec<String> = findings
        .iter()
        .filter(|f| f.fixable)
        .map(|f| f.id.clone())
        .collect();
    let planned = lint::apply_fixes(yaml, override_yaml, findings, &fixable);
    let change = |id: &String| {
        let f = findings.iter().find(|f| &f.id == id);
        PlannedChange::new(id, "rewrite").with_detail(match f {
            Some(f) => format!(
                "{} → {}",
                f.current,
                f.proposed.as_deref().unwrap_or_default()
            ),
            None => String::new(),
        })
    };
    let grant = |f: &Finding| {
        PlannedChange::new(&f.id, "grant_write").with_detail(f.proposed.clone().unwrap_or_default())
    };
    if p.dry_run {
        let result = StackFixResult {
            dry_run: true,
            changes: planned
                .applied
                .iter()
                .map(change)
                .chain(grants.iter().map(grant))
                .collect(),
            diff: lint::diff(yaml, &planned.yaml),
            applied: Vec::new(),
            not_fixed: planned.not_fixed,
            how_to_execute: Some(
                "re-invoke action=fix without `dry_run`, with `items` set to the change targets; only those still applicable are written".into(),
            ),
        };
        return Ok((result, None));
    }
    let current: Vec<String> = planned
        .applied
        .iter()
        .cloned()
        .chain(grants.iter().map(|g| g.id.clone()))
        .collect();
    crate::execute::require_confirmed(FIX_TOOL, &p.items, &current)?;
    let (act, dropped) = crate::execute::intersect(&p.items, &current);
    let (granted, act): (Vec<_>, Vec<_>) = act
        .into_iter()
        .partition(|id| grants.iter().any(|g| &g.id == id));
    let outcome = lint::apply_fixes(yaml, override_yaml, findings, &act);
    let mut not_fixed = outcome.not_fixed;
    not_fixed.extend(dropped.into_iter().map(|id| NotFixed {
        id,
        reason: "no longer a fixable finding".into(),
    }));
    let write = (!outcome.applied.is_empty()).then(|| outcome.yaml.clone());
    let result = StackFixResult {
        dry_run: false,
        changes: outcome
            .applied
            .iter()
            .map(change)
            .chain(grants.iter().filter(|g| granted.contains(&g.id)).map(grant))
            .collect(),
        diff: lint::diff(yaml, &outcome.yaml),
        applied: outcome.applied.into_iter().chain(granted).collect(),
        not_fixed,
        how_to_execute: None,
    };
    Ok((result, write))
}

/// The side effects of a stack restore past its read-only checks, behind a
/// trait so their order and recovery are testable without an engine.
trait RestoreSteps {
    /// Whether the stack is running now.
    fn live(&mut self) -> BoxFuture<'_, Result<bool>>;
    /// Stop and remove the stack's containers; whether any was live.
    fn take_down(&mut self) -> BoxFuture<'_, Result<bool>>;
    /// Write the volume exports; the volumes written.
    fn write(&mut self) -> BoxFuture<'_, Result<Vec<String>>>;
    /// Undo [`Self::write`]; returns `cause` with how that went.
    fn roll_back(&mut self, cause: anyhow::Error) -> BoxFuture<'_, anyhow::Error>;
    /// Swap the staged dir in; on failure the old dir is in place.
    fn swap(&mut self) -> Result<Option<std::path::PathBuf>>;
    /// Discard the staged dir; returns `e` with anything left behind.
    fn fail(&mut self, e: anyhow::Error) -> anyhow::Error;
    /// `compose up -d` from the stack dir.
    fn up(&mut self) -> BoxFuture<'_, Result<String>>;
    fn stop(&mut self) -> BoxFuture<'_, Result<()>>;
}

struct Restored {
    volumes: Vec<String>,
    leftover: Option<std::path::PathBuf>,
    up: String,
    stopped: Option<String>,
}

async fn bring_back(s: &mut impl RestoreSteps) -> String {
    match s.up().await {
        Ok(_) => "; the previous stack is back up".to_string(),
        Err(up) => format!("; bringing the previous stack back failed: {up:#}"),
    }
}

/// Run a checked restore: take down and write volumes (when `with_volumes`),
/// swap the dir, bring the stack up, and stop it again if it was stopped.
async fn run_restore(s: &mut impl RestoreSteps, with_volumes: bool) -> Result<Restored> {
    let mut volumes = Vec::new();
    let live = if with_volumes {
        let was_live = match s.live().await {
            Ok(live) => live,
            Err(e) => {
                return Err(s.fail(e.context("restore failed before any change")));
            }
        };
        let live = match s.take_down().await {
            Ok(live) => live || was_live,
            Err(e) => {
                // A failed removal may have stopped some containers.
                let back = if was_live {
                    bring_back(s).await
                } else {
                    String::new()
                };
                return Err(s.fail(e.context(format!(
                    "take the stack down for the volume restore; the stack dir is unchanged{back}"
                ))));
            }
        };
        match s.write().await {
            Ok(names) => volumes = names,
            Err(e) => {
                let back = if live {
                    bring_back(s).await
                } else {
                    String::new()
                };
                return Err(s.fail(e.context(format!(
                    "volume restore failed; the stack dir is unchanged{back}"
                ))));
            }
        }
        live
    } else {
        match s.live().await {
            Ok(live) => live,
            Err(e) => {
                return Err(s.fail(e.context("restore failed before any change")));
            }
        }
    };
    let leftover = match s.swap() {
        Ok(l) => l,
        Err(e) => {
            let e = if with_volumes {
                s.roll_back(e).await
            } else {
                e
            };
            let back = if live {
                bring_back(s).await
            } else {
                String::new()
            };
            return Err(e.context(format!(
                "swapping in the restored stack dir failed; the previous dir is in place{back}"
            )));
        }
    };
    let up = s
        .up()
        .await
        .map_err(|e| e.context("the restored stack dir is in place but compose up failed"))?;
    let stopped = if live {
        None
    } else {
        Some(match s.stop().await {
            Ok(()) => "it was stopped before and is stopped again".to_string(),
            Err(e) => format!("it was stopped before but stopping it again failed: {e:#}"),
        })
    };
    Ok(Restored {
        volumes,
        leftover,
        up,
        stopped,
    })
}

struct EngineRestore<'a> {
    row: &'a StackRow,
    docker: &'a bollard::Docker,
    project: &'a str,
    staged: Option<StagedRestore>,
    preflight: Option<stack_volumes::Preflight<'a>>,
    written: Option<stack_volumes::Written>,
}

impl RestoreSteps for EngineRestore<'_> {
    fn live(&mut self) -> BoxFuture<'_, Result<bool>> {
        Box::pin(stack_volumes::project_live(self.docker, self.project))
    }

    fn take_down(&mut self) -> BoxFuture<'_, Result<bool>> {
        Box::pin(stack_volumes::remove_project_containers(
            self.docker,
            self.project,
        ))
    }

    fn write(&mut self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            let preflight = self
                .preflight
                .take()
                .ok_or_else(|| anyhow::anyhow!("no volume restore was prepared"))?;
            let written =
                stack_volumes::restore_stack_volumes(self.docker, self.project, preflight).await?;
            let names = written.names.clone();
            self.written = Some(written);
            Ok(names)
        })
    }

    fn roll_back(&mut self, cause: anyhow::Error) -> BoxFuture<'_, anyhow::Error> {
        Box::pin(async move {
            match &self.written {
                Some(w) => w.roll_back(self.docker, cause).await,
                None => cause,
            }
        })
    }

    fn swap(&mut self) -> Result<Option<std::path::PathBuf>> {
        self.staged
            .take()
            .ok_or_else(|| anyhow::anyhow!("the restore was already swapped"))?
            .swap()
    }

    fn fail(&mut self, e: anyhow::Error) -> anyhow::Error {
        match self.staged.as_mut() {
            Some(s) => s.fail(e),
            None => e,
        }
    }

    fn up(&mut self) -> BoxFuture<'_, Result<String>> {
        Box::pin(ownership::up(self.row, &[]))
    }

    fn stop(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(stack_volumes::stop_project(self.docker, self.project))
    }
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde", deny_unknown_fields)]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StackUpdatePayload {
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
    #[serde(
        default,
        rename = "timeoutSecs",
        alias = "timeout_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "camelCase")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlannedImage {
    pub service: String,
    pub image: String,
    pub local_digests: Vec<String>,
    pub remote_digest: Option<String>,
    pub update_available: Option<bool>,
    pub granted: bool,
    pub needs_reapproval: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapContainer {
    id: String,
    service: String,
    reference: String,
    image_id: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Snapshot {
    containers: Vec<SnapContainer>,
    health: Vec<bollard::models::HealthConfig>,
}

fn health_timeout(checks: &[bollard::models::HealthConfig], requested: Option<u64>) -> Duration {
    if let Some(secs) = requested {
        return Duration::from_secs(secs.max(1)).min(HEALTH_CAP);
    }
    let secs = |ns: Option<i64>, default: u64| {
        ns.filter(|n| *n > 0).map_or(default, |n| {
            u64::try_from(n / 1_000_000_000).unwrap_or(default)
        })
    };
    checks
        .iter()
        .map(|h| {
            let retries = h
                .retries
                .filter(|r| *r > 0)
                .map_or(3, |r| u64::try_from(r).unwrap_or(3));
            Duration::from_secs(
                secs(h.start_period, 0)
                    .saturating_add((secs(h.interval, 30) + secs(h.timeout, 30)) * retries),
            )
        })
        .max()
        .unwrap_or(HEALTH_FLOOR)
        .clamp(HEALTH_FLOOR, HEALTH_CAP)
}

async fn snapshot(docker: &bollard::Docker, project: &str) -> Result<Snapshot> {
    let mut snap = Snapshot::default();
    for id in crate::stack_manifest::containers_of(docker, project)
        .await?
        .iter()
        .filter_map(|c| c.id.clone())
    {
        let Ok(info) = docker.inspect_container(&id, None).await else {
            continue;
        };
        let c = crate::stack_manifest::StackContainer::from_inspect(&info);
        if let Some(h) = info.config.as_ref().and_then(|c| c.healthcheck.clone()) {
            snap.health.push(h);
        }
        snap.containers.push(SnapContainer {
            id,
            service: c.service,
            reference: c.reference,
            image_id: c.image_id,
        });
    }
    snap.containers.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(snap)
}

async fn revert_images(docker: &bollard::Docker, before: &Snapshot) -> Result<()> {
    use bollard::query_parameters::TagImageOptionsBuilder;
    let mut done = std::collections::BTreeSet::new();
    for c in &before.containers {
        if c.image_id.is_empty() || !done.insert((&c.reference, &c.image_id)) {
            continue;
        }
        let Some((repo, tag)) = crate::stack_pull::tag_target(&c.reference) else {
            continue;
        };
        let opts = TagImageOptionsBuilder::new().repo(repo).tag(tag).build();
        docker
            .tag_image(&c.image_id, Some(opts))
            .await
            .map_err(|_| anyhow::anyhow!("re-tag the previous image of service {}", c.service))?;
    }
    Ok(())
}

fn planned_image(
    row: &StackRow,
    c: &SnapContainer,
    local_digests: Vec<String>,
    remote: std::result::Result<String, String>,
) -> PlannedImage {
    let granted = row.allow.iter().any(|g| g.service == c.service);
    let (remote_digest, error) = match remote {
        Ok(d) => (Some(d), None),
        Err(e) => (None, Some(e)),
    };
    let update_available =
        crate::image_update::update_available(&local_digests, remote_digest.as_deref());
    PlannedImage {
        service: c.service.clone(),
        image: c.reference.clone(),
        local_digests,
        remote_digest,
        update_available,
        granted,
        needs_reapproval: granted && update_available == Some(true),
        error,
    }
}

async fn plan_update(
    id: &UnitId,
    row: &StackRow,
    docker: &bollard::Docker,
    project: &str,
) -> Result<VerbOutcome> {
    let compose = row
        .compose(&crate::stacks::allowed_roots()?)
        .map_err(anyhow::Error::from)?;
    policy::gate(Some(docker), row, &compose).await?;
    let backup_dir = default_backup_dir()?;
    let snap = snapshot(docker, project).await?;
    let mut seen = std::collections::BTreeSet::new();
    let mut images = Vec::new();
    for c in &snap.containers {
        if !seen.insert(c.service.clone()) {
            continue;
        }
        let local = crate::image_update::image_repo_digests(docker, &c.image_id, &c.reference)
            .await
            .unwrap_or_default();
        let remote = match crate::image_update::pinned_digest(&c.reference) {
            Some(d) => Ok(d.to_string()),
            None => crate::image_update::remote_digest(
                docker,
                &c.reference,
                crate::image_update::registry_credentials(&c.reference),
            )
            .await
            .map(|r| r.digest)
            .map_err(|e| e.to_string()),
        };
        images.push(planned_image(row, c, local, remote));
    }
    let body = json!({
        "dryRun": true,
        "plan": {
            "backupDir": backup_dir.to_string_lossy(),
            "images": images,
        },
        "howToExecute": "re-invoke without `dryRun` in the payload",
    });
    Ok(VerbOutcome::Item(ItemOutcome::new(
        id.clone(),
        body.to_string(),
    )))
}

trait UpdateSteps {
    fn snapshot(&mut self) -> BoxFuture<'_, Result<Snapshot>>;
    fn backup(&mut self) -> BoxFuture<'_, Result<BackupRef>>;
    fn pull(&mut self) -> BoxFuture<'_, Result<String>>;
    fn up(&mut self) -> BoxFuture<'_, Result<String>>;
    fn healthy(&mut self, timeout: Duration) -> BoxFuture<'_, Result<bool>>;
    fn revert_images(&mut self, before: Snapshot) -> BoxFuture<'_, Result<()>>;
    fn restore(&mut self, from: BackupRef) -> BoxFuture<'_, Result<String>>;
}

async fn run_update(s: &mut impl UpdateSteps, requested: Option<u64>) -> Result<(bool, String)> {
    let before = s
        .snapshot()
        .await
        .map_err(|e| e.context("update refused: reading the stack's containers failed"))?;
    let backup = s
        .backup()
        .await
        .map_err(|e| e.context("update refused: the pre-update backup failed"))?;
    let pulled = s
        .pull()
        .await
        .map_err(|e| e.context("update stopped at pull; the stack is unchanged"))?;
    let (reason, failure) = match s.up().await {
        Ok(up) => match s.healthy(health_timeout(&before.health, requested)).await {
            Ok(true) => {
                let changed = s.snapshot().await.map_or(true, |after| after != before);
                return Ok((
                    changed,
                    format!(
                        "updated from backup {}; pull: {}; up: {}",
                        backup.locator,
                        pulled.trim(),
                        up.trim()
                    ),
                ));
            }
            Ok(false) => (
                "unhealthy",
                anyhow::anyhow!("the stack did not come up healthy"),
            ),
            Err(e) => ("health check failed", e.context("health check failed")),
        },
        Err(e) => ("compose up failed", e.context("compose up failed")),
    };
    let (locator, taken) = (backup.locator.clone(), backup.timestamp);
    let reverted = s.revert_images(before).await;
    match (reverted, s.restore(backup).await) {
        (Ok(()), Ok(restored)) => Err(failure.context(format!(
            "update rolled back to the previous images and backup {locator}: {}",
            restored.trim()
        ))),
        _ => Err(anyhow::anyhow!(
            "update failed ({reason}) and the rollback did not complete; restore the backup taken at {taken} by hand"
        )),
    }
}

struct EngineUpdate<'a> {
    provider: &'a DockerUnitProvider,
    id: &'a UnitId,
    row: &'a StackRow,
    docker: &'a bollard::Docker,
    project: &'a str,
}

impl UpdateSteps for EngineUpdate<'_> {
    fn snapshot(&mut self) -> BoxFuture<'_, Result<Snapshot>> {
        Box::pin(snapshot(self.docker, self.project))
    }

    fn backup(&mut self) -> BoxFuture<'_, Result<BackupRef>> {
        Box::pin(async move {
            match self
                .provider
                .do_stack_backup(self.id, self.row, None)
                .await?
            {
                VerbOutcome::Item(item) => serde_json::from_str(&item.payload)
                    .map_err(|e| anyhow::anyhow!("backup ref: {e}")),
                _ => Err(anyhow::anyhow!("backup returned no backup ref")),
            }
        })
    }

    fn pull(&mut self) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
            let compose = self
                .row
                .compose(&crate::stacks::allowed_roots()?)
                .map_err(anyhow::Error::from)?;
            policy::gate(Some(self.docker), self.row, &compose)
                .await?
                .pull()
                .await
        })
    }

    fn up(&mut self) -> BoxFuture<'_, Result<String>> {
        Box::pin(ownership::up(self.row, &[]))
    }

    fn healthy(&mut self, timeout: Duration) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            Ok(
                crate::stack_health::wait(self.docker, self.project, timeout)
                    .await?
                    .ready,
            )
        })
    }

    fn revert_images(&mut self, before: Snapshot) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { revert_images(self.docker, &before).await })
    }

    fn restore(&mut self, from: BackupRef) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
            let payload = StackRestorePayload {
                restore: RestorePayload {
                    from,
                    component: None,
                },
                allow_unverified: false,
            };
            let raw = serde_json::to_string(&payload)?;
            match self
                .provider
                .do_stack_restore(self.id, self.row, Some(raw))
                .await?
            {
                VerbOutcome::Action(a) => Ok(a.message),
                _ => Ok(String::new()),
            }
        })
    }
}

fn via_stack_actions() -> Vec<ActionDecl> {
    vec![
        ActionDecl {
            action: ACTION_BACKUP.into(),
            payload_schema: Some(schema_for!(StackBackupPayload)),
            response_schema: Some(schema_for!(BackupRef)),
        },
        ActionDecl {
            action: ACTION_RESTORE.into(),
            payload_schema: Some(schema_for!(StackRestorePayload)),
            response_schema: None,
        },
        ActionDecl {
            action: ACTION_UPDATE.into(),
            payload_schema: Some(schema_for!(StackUpdatePayload)),
            response_schema: None,
        },
    ]
}

async fn owning_stack(docker: &bollard::Docker, container: &str) -> Result<StackRow> {
    let not_found = || anyhow::anyhow!("container {container} not found in a managed stack");
    let info = docker
        .inspect_container(container, None)
        .await
        .map_err(|_| not_found())?;
    let id = inspected_id(&info, container).map_err(|_| not_found())?;
    let row = list_stack_members(docker)
        .await
        .map_err(|_| not_found())?
        .remove(&id)
        .ok_or_else(not_found)?;
    let labels = info.config.as_ref().and_then(|c| c.labels.as_ref());
    let label = |k: &str| labels.and_then(|l| l.get(k)).cloned();
    let member = match label(crate::labels::STACK) {
        Some(stack) => stack == row.name,
        None => match (
            label(crate::prune::COMPOSE_PROJECT_LABEL),
            row.compose(&crate::stacks::allowed_roots()?),
        ) {
            (Some(project), Ok(compose)) => compose.project_name().await.ok() == Some(project),
            _ => false,
        },
    };
    if !member {
        return Err(not_found());
    }
    Ok(row)
}

/// Where a stack backup goes when the caller names no destination: orca's
/// own state dir, which the orca user can write whoever owns the stack dir.
fn default_backup_dir() -> Result<std::path::PathBuf> {
    Ok(plugin_toolkit::contract::config::paths::state_dir()?
        .join("docker")
        .join("stack-backups"))
}

/// Where backups without a destination were written before they moved to
/// [`default_backup_dir`]; still read on restore.
fn legacy_backup_dir(dir: &std::path::Path) -> std::path::PathBuf {
    dir.parent().unwrap_or(dir).join(".orca-backups")
}

/// Check a restore archive before anything is written: its sha256 against
/// the backup ref's, and each volume artifact against the archive's manifest.
/// A backup without them is refused unless `allow_unverified`; its volume
/// data is then not restored.
fn verified_source(
    file: &mut std::fs::File,
    checksum: Option<&str>,
    allow_unverified: bool,
) -> Result<Option<volume_coverage::VolumesManifest>> {
    match checksum {
        Some(sum) => stack_volumes::check_sum(
            &stack_volumes::fd_sha256(file)?,
            sum.strip_prefix("sha256:").unwrap_or(sum),
            "backup archive",
        )?,
        None if !allow_unverified => anyhow::bail!(
            "the backup ref carries no checksum, so the archive cannot be verified; \
             pass allow_unverified: true to restore it unchecked"
        ),
        // The inner manifest sits in the same unchecked archive, so its sums
        // prove nothing.
        None => return Ok(None),
    }
    match volume_coverage::verify_archive(file)? {
        ArchiveVolumes::None => Ok(None),
        ArchiveVolumes::Verified(m) => Ok(Some(m)),
        ArchiveVolumes::Unverified if allow_unverified => Ok(None),
        ArchiveVolumes::Unverified => anyhow::bail!(
            "the backup's volume data carries no checksums, so it cannot be verified; \
             pass allow_unverified: true to restore the stack files without it"
        ),
    }
}

/// The volume part of a restore's outcome message. Dumps are not loaded:
/// the app restores those itself.
fn restore_notes(restored: &[String], dumps: &[String], unverified: bool) -> String {
    let mut notes = String::new();
    if !restored.is_empty() {
        notes.push_str(&format!("; volumes restored: {}", restored.join(", ")));
    }
    if !dumps.is_empty() {
        notes.push_str(&format!(
            "; volume data NOT restored from dumps, left in {}/ for the app to load: {}",
            volume_coverage::STAGING_DIR,
            dumps.join(", ")
        ));
    }
    if unverified {
        notes.push_str("; restored unverified, volume data not restored");
    }
    notes
}

/// Open a restore archive, refused outside the backup roots and the default
/// backup dirs, where an un-targeted backup put it.
fn restore_source(archive: &str, stack_dir: &str, roots: &[String]) -> Result<std::fs::File> {
    let mut allowed = roots.to_vec();
    allowed.push(default_backup_dir()?.to_string_lossy().into_owned());
    allowed.push(
        legacy_backup_dir(std::path::Path::new(stack_dir))
            .to_string_lossy()
            .into_owned(),
    );
    crate::lifecycle::open_archive(archive, &allowed)
}

/// The keys an `.env` file sets, in file order.
fn env_keys(env: &str) -> Vec<String> {
    stacks::env_pairs(env).into_iter().map(|(k, _)| k).collect()
}

/// The `.env` values a stack verb could echo: stack `name`'s now, plus a
/// `compose_env` in `payload`.
fn stack_secrets(name: &str, payload: Option<&str>) -> Vec<String> {
    let mut envs: Vec<String> = stacks::get(name)
        .ok()
        .flatten()
        .and_then(|r| r.read_env(&crate::stacks::allowed_roots().ok()?))
        .into_iter()
        .collect();
    envs.extend(
        payload
            .and_then(|p| serde_json::from_str::<serde_json::Value>(p).ok())
            .and_then(|v| v.get("compose_env")?.as_str().map(String::from)),
    );
    envs.iter().flat_map(|e| stacks::env_values(e)).collect()
}

fn redact_json(v: &mut serde_json::Value, secrets: &[String]) {
    match v {
        serde_json::Value::String(s) => *s = stacks::redact(s, secrets),
        serde_json::Value::Array(a) => a.iter_mut().for_each(|v| redact_json(v, secrets)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|v| redact_json(v, secrets)),
        _ => {}
    }
}

/// `out` with `secrets`, and the values of stack `name`'s `.env` as it is
/// afterwards, scrubbed from its message, payload or error.
fn scrub_outcome(
    name: &str,
    mut secrets: Vec<String>,
    out: Result<VerbOutcome>,
) -> Result<VerbOutcome> {
    secrets.extend(stack_secrets(name, None));
    match out {
        Ok(VerbOutcome::Action(mut a)) => {
            a.message = stacks::redact(&a.message, &secrets);
            Ok(VerbOutcome::Action(a))
        }
        Ok(VerbOutcome::Item(mut item)) => {
            item.payload = match serde_json::from_str::<serde_json::Value>(&item.payload) {
                Ok(mut v) => {
                    redact_json(&mut v, &secrets);
                    serde_json::to_string(&v).unwrap_or_default()
                }
                Err(_) => stacks::redact(&item.payload, &secrets),
            };
            Ok(VerbOutcome::Item(item))
        }
        Ok(other) => Ok(other),
        Err(e) => Err(anyhow::anyhow!(stacks::redact(&format!("{e:#}"), &secrets))),
    }
}

/// The stack `name` a deploy payload names.
fn payload_name(payload: Option<&str>) -> String {
    payload
        .and_then(|p| serde_json::from_str::<serde_json::Value>(p).ok())
        .and_then(|v| v.get("name")?.as_str().map(String::from))
        .unwrap_or_default()
}

fn inspected_id(info: &bollard::models::ContainerInspectResponse, asked: &str) -> Result<String> {
    info.id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow::anyhow!("inspect {asked}: no container id"))
}

use crate::stacks_root_drift::WORKING_DIR_LABEL as COMPOSE_WORKING_DIR_LABEL;
const COMPOSE_CONFIG_HASH_LABEL: &str = "com.docker.compose.config-hash";

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclaredBind {
    source: std::path::PathBuf,
    target: String,
    read_only: bool,
}

fn declared_binds(
    cfg: &ComposeConfig,
    service: &str,
    resolve: policy::Resolver<'_>,
) -> Vec<DeclaredBind> {
    cfg.services
        .get(service)
        .into_iter()
        .flat_map(|s| &s.volumes)
        .filter_map(|m| {
            Some(DeclaredBind {
                source: resolve(std::path::Path::new(m.bind_source()?)).ok()?,
                target: m.target.clone(),
                read_only: m.read_only,
            })
        })
        .collect()
}

struct ExecScope {
    stack_ids: std::collections::HashSet<String>,
    stack_dir: std::path::PathBuf,
    declared: std::collections::HashMap<String, Vec<DeclaredBind>>,
    grants: Vec<String>,
    volumes: std::collections::HashMap<String, bollard::models::Volume>,
    peers: std::collections::HashMap<String, bollard::models::ContainerInspectResponse>,
}

fn stack_members(
    rows: &[StackRow],
    containers: Vec<bollard::models::ContainerSummary>,
) -> std::collections::HashMap<String, StackRow> {
    let canonical = |p: &str| {
        let raw = std::path::PathBuf::from(p);
        crate::lifecycle::resolve(&raw).unwrap_or(raw)
    };
    let dirs: Vec<(std::path::PathBuf, &StackRow)> =
        rows.iter().map(|row| (canonical(&row.dir), row)).collect();
    containers
        .into_iter()
        .filter_map(|c| {
            let wd = canonical(c.labels.as_ref()?.get(COMPOSE_WORKING_DIR_LABEL)?);
            let (_, row) = dirs.iter().find(|(d, _)| *d == wd)?;
            Some((c.id?, (*row).clone()))
        })
        .collect()
}

async fn list_stack_members(
    docker: &bollard::Docker,
) -> Result<std::collections::HashMap<String, StackRow>> {
    use bollard::query_parameters::ListContainersOptionsBuilder;
    let rows = stacks::all(Some(docker)).await?;
    let filters =
        std::collections::HashMap::from([("label", vec![COMPOSE_WORKING_DIR_LABEL.to_string()])]);
    let containers = docker
        .list_containers(Some(
            ListContainersOptionsBuilder::new()
                .all(true)
                .filters(&filters)
                .build(),
        ))
        .await
        .map_err(|e| anyhow::anyhow!("list containers: {e}"))?;
    Ok(stack_members(&rows, containers))
}

fn namespace_peers(hc: &bollard::models::HostConfig) -> Vec<String> {
    [&hc.pid_mode, &hc.ipc_mode, &hc.network_mode]
        .into_iter()
        .filter_map(|m| m.as_deref()?.strip_prefix("container:"))
        .map(str::to_string)
        .collect()
}

fn volume_names(info: &bollard::models::ContainerInspectResponse) -> Vec<String> {
    use bollard::models::MountType;
    let hc = info.host_config.clone().unwrap_or_default();
    let mut names: Vec<String> = info
        .mounts
        .iter()
        .flatten()
        .filter(|m| m.typ.as_deref() == Some("volume"))
        .filter_map(|m| m.name.clone())
        .chain(
            hc.mounts
                .iter()
                .flatten()
                .filter(|m| m.typ == Some(MountType::VOLUME))
                .filter_map(|m| m.source.clone()),
        )
        .chain(hc.binds.iter().flatten().filter_map(|b| {
            let source = b.split(':').next().unwrap_or("");
            (!source.is_empty() && !source.starts_with('/')).then(|| source.to_string())
        }))
        .filter(|n| !n.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names
}

enum ExecBlock {
    Refused(String),
    Failed(String),
}

impl From<String> for ExecBlock {
    fn from(why: String) -> Self {
        ExecBlock::Failed(why)
    }
}

fn exec_refused(id: &str, why: &str) -> anyhow::Error {
    plugin_toolkit::contract::OrcaError::forbidden(format!("exec in {id} refused: {why}")).into()
}

fn exec_blocked(id: &str, block: ExecBlock) -> anyhow::Error {
    match block {
        ExecBlock::Refused(why) => exec_refused(id, &why),
        ExecBlock::Failed(why) => plugin_toolkit::contract::OrcaError::unavailable(format!(
            "exec in {id} cannot be vetted: {why}"
        ))
        .into(),
    }
}

async fn exec_scope(
    docker: &bollard::Docker,
    info: &bollard::models::ContainerInspectResponse,
) -> std::result::Result<ExecScope, ExecBlock> {
    let members = list_stack_members(docker)
        .await
        .map_err(|e| format!("cannot list the stacks' containers: {e}"))?;
    let row = info
        .id
        .as_ref()
        .and_then(|id| members.get(id))
        .ok_or_else(|| {
            ExecBlock::Refused("the container is not part of a registered stack".into())
        })?;
    let labels = info
        .config
        .as_ref()
        .and_then(|c| c.labels.clone())
        .unwrap_or_default();
    let service = labels
        .get(crate::image_update::COMPOSE_SERVICE_LABEL)
        .ok_or_else(|| ExecBlock::Refused("the container has no compose service label".into()))?;
    let hash = labels.get(COMPOSE_CONFIG_HASH_LABEL).ok_or_else(|| {
        ExecBlock::Refused("the container has no compose config-hash label".into())
    })?;
    let roots = crate::stacks::allowed_roots().map_err(|e| format!("stack {}: {e}", row.name))?;
    let compose = row
        .compose(&roots)
        .map_err(|e| format!("stack {}: {e}", row.name))?;
    let compose = if std::path::Path::new(&row.dir).join(ORCA_FILE).is_file() {
        compose
            .with_orca(&roots)
            .map_err(|e| format!("stack {}: {e}", row.name))?
    } else {
        compose
    };
    let checked = policy::gate(Some(docker), row, &compose)
        .await
        .map_err(|e| {
            ExecBlock::Refused(format!("stack {} fails its policy check: {e}", row.name))
        })?;
    let expected = checked
        .config_hash(service)
        .await
        .map_err(|e| format!("cannot hash service {service} of stack {}: {e}", row.name))?;
    if &expected != hash {
        return Err(ExecBlock::Refused(format!(
            "its config-hash does not match service {service} of stack {}",
            row.name
        )));
    }
    let stack_dir = std::fs::canonicalize(&row.dir)
        .map_err(|e| format!("cannot resolve stack dir {}: {e}", row.dir))?;
    let grants = row
        .allow
        .iter()
        .filter(|g| &g.service == service)
        .map(|g| g.allow.clone())
        .collect();
    let cfg_value: Value = serde_json::from_str(checked.config())
        .map_err(|e| format!("cannot read the compose config of stack {}: {e}", row.name))?;
    vet_image(docker, &cfg_value, service, info)
        .await
        .map_err(|b| match b {
            ExecBlock::Refused(why) => ExecBlock::Refused(format!("stack {}: {why}", row.name)),
            failed => failed,
        })?;
    let mut peers = std::collections::HashMap::new();
    let hc = info.host_config.clone().unwrap_or_default();
    for peer in namespace_peers(&hc) {
        let peer_info = docker
            .inspect_container(&peer, None)
            .await
            .map_err(|e| format!("cannot inspect namespace peer {peer}: {e}"))?;
        peers.insert(peer, peer_info);
    }
    let mut volumes = std::collections::HashMap::new();
    for container in std::iter::once(info).chain(peers.values()) {
        for name in volume_names(container) {
            if volumes.contains_key(&name) {
                continue;
            }
            let v = docker
                .inspect_volume(&name)
                .await
                .map_err(|e| format!("cannot inspect volume {name}: {e}"))?;
            volumes.insert(name, v);
        }
    }
    let cfg = ComposeConfig::parse(checked.config())
        .map_err(|e| format!("cannot read the compose config of stack {}: {e}", row.name))?;
    let resolve = |p: &std::path::Path| Ok(std::fs::canonicalize(p)?);
    let mut declared = std::collections::HashMap::new();
    if let Some(id) = info.id.clone() {
        declared.insert(id, declared_binds(&cfg, service, &resolve));
    }
    let same_stack: Vec<(&String, &bollard::models::ContainerInspectResponse)> = peers
        .iter()
        .filter(|(_, p)| {
            p.id.as_ref()
                .and_then(|id| members.get(id))
                .is_some_and(|m| m.name == row.name)
        })
        .collect();
    let mut hashes = std::collections::HashMap::new();
    for (_, p) in &same_stack {
        let Some(svc) = compose_label(p, crate::image_update::COMPOSE_SERVICE_LABEL) else {
            continue;
        };
        if hashes.contains_key(svc) {
            continue;
        }
        let h = checked
            .config_hash(svc)
            .await
            .map_err(|e| format!("cannot hash service {svc} of stack {}: {e}", row.name))?;
        hashes.insert(svc.to_string(), h);
    }
    for (name, p) in same_stack {
        let svc = vet_peer(p, &hashes).map_err(|why| {
            ExecBlock::Refused(format!("stack {}: namespace peer {name}: {why}", row.name))
        })?;
        vet_image(docker, &cfg_value, &svc, p)
            .await
            .map_err(|b| match b {
                ExecBlock::Refused(why) => {
                    ExecBlock::Refused(format!("stack {}: namespace peer {name}: {why}", row.name))
                }
                failed => failed,
            })?;
        if let Some(id) = p.id.clone() {
            declared.insert(id, declared_binds(&cfg, &svc, &resolve));
        }
    }
    Ok(ExecScope {
        stack_ids: members.into_keys().collect(),
        stack_dir,
        declared,
        grants,
        volumes,
        peers,
    })
}

fn compose_label<'a>(
    container: &'a bollard::models::ContainerInspectResponse,
    key: &str,
) -> Option<&'a str> {
    container
        .config
        .as_ref()?
        .labels
        .as_ref()?
        .get(key)
        .map(String::as_str)
}

fn vet_peer(
    container: &bollard::models::ContainerInspectResponse,
    hashes: &std::collections::HashMap<String, String>,
) -> std::result::Result<String, String> {
    let service = compose_label(container, crate::image_update::COMPOSE_SERVICE_LABEL)
        .ok_or("it has no compose service label")?;
    let hash = compose_label(container, COMPOSE_CONFIG_HASH_LABEL)
        .ok_or("it has no compose config-hash label")?;
    if hashes.get(service).map(String::as_str) != Some(hash) {
        return Err(format!("its config-hash does not match service {service}"));
    }
    Ok(service.to_string())
}

async fn vet_image(
    docker: &bollard::Docker,
    cfg: &Value,
    service: &str,
    container: &bollard::models::ContainerInspectResponse,
) -> std::result::Result<(), ExecBlock> {
    let declared = cfg
        .pointer(&format!("/services/{service}/image"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if declared.is_empty() {
        return Err(ExecBlock::Refused(format!(
            "service {service} declares no image"
        )));
    }
    let running = container
        .image
        .as_deref()
        .ok_or_else(|| ExecBlock::Refused("the container names no image".into()))?;
    let actual = docker
        .inspect_image(running)
        .await
        .map_err(|e| format!("cannot inspect image {running}: {e}"))?
        .repo_digests
        .unwrap_or_default();
    let expected = match crate::image_update::pinned_digest(declared) {
        Some(_) => Vec::new(),
        None => docker
            .inspect_image(declared)
            .await
            .map_err(|e| format!("cannot inspect image {declared}: {e}"))?
            .repo_digests
            .unwrap_or_default(),
    };
    image_matches(declared, &expected, &actual)
        .map_err(|why| ExecBlock::Refused(format!("{why} for service {service}")))
}

const NO_REGISTRY_DIGEST: &str = "locally built or loaded images cannot be exec-vetted (no registry digest); use a registry image to enable exec";

fn image_matches(
    declared: &str,
    expected: &[String],
    actual: &[String],
) -> std::result::Result<(), String> {
    let want: Vec<String> = match crate::image_update::pinned_digest(declared) {
        Some(d) => vec![d.to_string()],
        None => crate::image_update::local_digests(expected, declared),
    };
    let have = crate::image_update::local_digests(actual, declared);
    if want.is_empty() {
        return Err(NO_REGISTRY_DIGEST.into());
    }
    if have.is_empty() {
        return Err(format!(
            "running container's image digest is unknown; cannot vet it against {declared}"
        ));
    }
    if have.iter().any(|d| want.contains(d)) {
        Ok(())
    } else {
        Err(format!(
            "running image digest does not match {declared}; if expected, recreate the service"
        ))
    }
}

const DENIED_BIND_TREES: &[&str] = &["/proc", "/sys", "/run", "/var/run", "/dev"];

const KNOWN_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/var/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
];

const EXEC_CAPS: &[&str] = &[
    "NET_BIND_SERVICE",
    "CHOWN",
    "SETUID",
    "SETGID",
    "KILL",
    "DAC_OVERRIDE",
    "FOWNER",
    "NET_RAW",
];

const EXEC_RUNTIMES: &[&str] = &["", "runc", "nvidia"];

fn host_tree_refusal(path: &std::path::Path) -> Option<String> {
    let shown = path.display();
    if path == std::path::Path::new("/") {
        return Some("the container mounts the host root".into());
    }
    if path.extension().is_some_and(|e| e == "sock") {
        return Some(format!("the container mounts the socket {shown}"));
    }
    if let Some(tree) = DENIED_BIND_TREES.iter().find(|t| path.starts_with(t)) {
        return Some(format!("the container mounts {shown} (under {tree})"));
    }
    if KNOWN_SOCKETS
        .iter()
        .any(|s| std::path::Path::new(s).starts_with(path))
    {
        return Some(format!(
            "the container mounts {shown}, which holds a runtime socket"
        ));
    }
    None
}

fn bind_refusal(
    source: &str,
    mount: Option<(&str, bool)>,
    allowed: &[std::path::PathBuf],
    declared: &[DeclaredBind],
    resolve: policy::Resolver<'_>,
) -> Option<String> {
    use std::path::{Component, Path, PathBuf};
    let raw = Path::new(source);
    if !raw.is_absolute() {
        return Some(format!(
            "the container mounts {source}, not an absolute path"
        ));
    }
    if raw.components().any(|c| c == Component::ParentDir) {
        return Some(format!("the container mounts {source}, which has '..'"));
    }
    let clean: PathBuf = raw.components().collect();
    if let Some(why) = host_tree_refusal(&clean) {
        return Some(why);
    }
    let canonical = match resolve(&clean) {
        Ok(p) => p,
        Err(e) => {
            return Some(format!(
                "the container mounts {source}, which cannot be resolved: {e}"
            ));
        }
    };
    if let Some(why) = host_tree_refusal(&canonical) {
        return Some(why);
    }
    if allowed.iter().any(|root| canonical.starts_with(root)) {
        return None;
    }
    let same: Vec<&DeclaredBind> = declared
        .iter()
        .filter(|d| {
            mount.is_some_and(|m| {
                Path::new(&d.target)
                    .components()
                    .eq(Path::new(m.0).components())
            }) && d.source == canonical
        })
        .collect();
    let rw = mount.is_some_and(|m| m.1);
    if same.iter().any(|d| !(rw && d.read_only)) {
        return None;
    }
    if !same.is_empty() {
        return Some(format!(
            "the container mounts {source} read-write where its compose service declares it read-only"
        ));
    }
    Some(format!(
        "the container mounts {source} ({}), outside the stack dir and not declared by its compose service",
        canonical.display()
    ))
}

fn security_opt_allowed(opt: &str) -> bool {
    let opt = opt.trim();
    if matches!(
        opt,
        "no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true"
    ) {
        return true;
    }
    opt.strip_prefix("label=")
        .or_else(|| opt.strip_prefix("label:"))
        .is_some_and(|l| {
            ["type:", "level:", "user:", "role:"]
                .iter()
                .any(|p| l.strip_prefix(p).is_some_and(|v| !v.is_empty()))
        })
}

/// Why `exec` into the inspected container is refused, if it is. Even for an
/// admin caller, exec is limited to containers of registered stacks and
/// refused in any that can reach the host.
fn exec_refusal(
    info: &bollard::models::ContainerInspectResponse,
    scope: &ExecScope,
    resolve: policy::Resolver<'_>,
) -> Option<String> {
    refusal(info, scope, resolve, false)
}

fn refusal(
    info: &bollard::models::ContainerInspectResponse,
    scope: &ExecScope,
    resolve: policy::Resolver<'_>,
    peer: bool,
) -> Option<String> {
    use bollard::models::{HostConfigCgroupnsModeEnum, MountType};
    if !info
        .id
        .as_ref()
        .is_some_and(|id| scope.stack_ids.contains(id))
    {
        return Some("the container is not part of a registered stack".into());
    }
    let granted = |g: &str| !peer && scope.grants.iter().any(|a| a == g);
    let hc = info.host_config.clone().unwrap_or_default();
    if hc.privileged == Some(true) {
        return Some("the container is privileged".into());
    }
    let runtime = hc.runtime.as_deref().unwrap_or("").trim();
    if !EXEC_RUNTIMES.contains(&runtime) {
        return Some(format!("the container uses the runtime {runtime}"));
    }
    for (key, mode) in [
        ("pid", &hc.pid_mode),
        ("ipc", &hc.ipc_mode),
        ("network", &hc.network_mode),
        ("userns", &hc.userns_mode),
        ("uts", &hc.uts_mode),
    ] {
        let mode = mode.as_deref().unwrap_or("");
        if mode == "host" {
            return Some(format!("the container uses the host {key} namespace"));
        }
        let Some(target) = mode.strip_prefix("container:") else {
            continue;
        };
        if peer {
            return Some(format!(
                "its {key} namespace peer itself joins container {target}"
            ));
        }
        let Some(other) = scope.peers.get(target) else {
            return Some(format!(
                "the container joins the {key} namespace of {target}, which was not inspected"
            ));
        };
        if let Some(why) = refusal(other, scope, resolve, true) {
            return Some(format!(
                "the container joins the {key} namespace of {target}: {why}"
            ));
        }
    }
    if hc.cgroupns_mode == Some(HostConfigCgroupnsModeEnum::HOST) {
        return Some("the container uses the host cgroup namespace".into());
    }
    if let Some(cap) = hc.cap_add.iter().flatten().find_map(|c| {
        let c = c.trim().to_ascii_uppercase();
        let bare = c.strip_prefix("CAP_").unwrap_or(&c).to_string();
        (!EXEC_CAPS.contains(&bare.as_str())).then_some(bare)
    }) {
        return Some(format!("the container has CAP_{cap}"));
    }
    if !granted(policy::ALLOW_DEVICES) {
        if hc.devices.as_ref().is_some_and(|d| !d.is_empty()) {
            return Some("the container maps host devices".into());
        }
        if hc
            .device_cgroup_rules
            .as_ref()
            .is_some_and(|d| !d.is_empty())
        {
            return Some("the container has device cgroup rules".into());
        }
        if hc.device_requests.as_ref().is_some_and(|d| !d.is_empty()) {
            return Some("the container requests host devices (GPU)".into());
        }
    }
    if let Some(opt) = hc
        .security_opt
        .iter()
        .flatten()
        .find(|o| !security_opt_allowed(o))
    {
        return Some(format!("the container runs with security_opt {opt}"));
    }
    if hc.cgroup_parent.as_ref().is_some_and(|p| !p.is_empty()) {
        return Some("the container sets a custom cgroup parent".into());
    }
    let mut allowed = vec![scope.stack_dir.clone()];
    if !peer {
        allowed.extend(
            scope
                .grants
                .iter()
                .filter_map(|g| g.strip_prefix(policy::ALLOW_BIND))
                .filter_map(|p| resolve(std::path::Path::new(p)).ok()),
        );
    }
    let declared = info
        .id
        .as_ref()
        .and_then(|id| scope.declared.get(id))
        .map(Vec::as_slice)
        .unwrap_or_default();
    let binds = info
        .mounts
        .iter()
        .flatten()
        .filter(|m| m.typ.as_deref() == Some("bind"))
        .filter_map(|m| {
            Some((
                m.source.clone()?,
                m.destination.clone(),
                m.rw != Some(false),
            ))
        })
        .chain(hc.binds.iter().flatten().filter_map(|b| {
            let mut parts = b.split(':');
            let source = parts.next().unwrap_or("");
            let target = parts.next().map(str::to_string);
            let rw = !parts
                .next()
                .is_some_and(|o| o.split(',').any(|o| o.trim() == "ro"));
            source
                .starts_with('/')
                .then(|| (source.to_string(), target, rw))
        }))
        .chain(
            hc.mounts
                .iter()
                .flatten()
                .filter(|m| m.typ == Some(MountType::BIND))
                .filter_map(|m| {
                    Some((
                        m.source.clone()?,
                        m.target.clone(),
                        m.read_only != Some(true),
                    ))
                }),
        );
    for (source, target, rw) in binds {
        let mount = target.as_deref().map(|t| (t, rw));
        if let Some(why) = bind_refusal(&source, mount, &allowed, declared, resolve) {
            return Some(why);
        }
    }
    for name in volume_names(info) {
        let Some(v) = scope.volumes.get(&name) else {
            return Some(format!("volume {name} was not inspected"));
        };
        if v.driver != "local" {
            return Some(format!("volume {name} uses the driver {}", v.driver));
        }
        if v.options
            .get("o")
            .is_some_and(|o| o.split(',').any(|o| matches!(o.trim(), "bind" | "rbind")))
        {
            return Some(format!("volume {name} binds a host path"));
        }
        if let Some(device) = v.options.get("device").filter(|d| d.starts_with('/'))
            && let Some(why) = bind_refusal(device, None, &allowed, &[], resolve)
        {
            return Some(format!("volume {name}: {why}"));
        }
    }
    None
}

/// `tar` arguments for a stack archive: the stack dir (without any stale
/// `.orca-volumes`), plus the staged `.orca-volumes` from `root` when
/// `staged`.
fn tar_args(
    archive: &std::path::Path,
    dir: &str,
    root: &std::path::Path,
    staged: bool,
) -> Vec<String> {
    let mut args = vec![
        "czf".to_string(),
        archive.to_string_lossy().into_owned(),
        format!("--exclude=./{}", volume_coverage::STAGING_DIR),
        "-C".to_string(),
        dir.to_string(),
        ".".to_string(),
    ];
    if staged {
        args.extend([
            "-C".to_string(),
            root.to_string_lossy().into_owned(),
            volume_coverage::STAGING_DIR.to_string(),
        ]);
    }
    args
}

/// Run `tar` through the orca process seam (no runtime named). Used for stack
/// backup/restore; errors carry tar's stderr.
async fn run_tar(args: &[&str]) -> Result<String> {
    use plugin_toolkit::process::Command;
    let out = Command::new("tar").args(args).output().await?;
    if !out.status.success {
        return Err(anyhow::anyhow!(
            "tar {}: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn adapter_err(e: AdapterError) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

impl UnitProvider for DockerUnitProvider {
    fn name(&self) -> &str {
        "docker"
    }

    fn declarations(&self) -> Vec<KindDeclaration> {
        vec![
            KindDeclaration {
                kind: KIND.into(),
                // A container is ephemeral; the stack is the unit of state.
                backup_spec: None,
                verbs: vec![
                    VerbDecl::list(),
                    VerbDecl::detail(),
                    VerbDecl {
                        verb: Verb::Update,
                        query_schema: None,
                        actions: vec![
                            ActionDecl {
                                action: "start".into(),
                                payload_schema: None,
                                response_schema: None,
                            },
                            ActionDecl {
                                action: "stop".into(),
                                payload_schema: None,
                                response_schema: None,
                            },
                            ActionDecl {
                                action: "restart".into(),
                                payload_schema: None,
                                response_schema: None,
                            },
                        ]
                        .into_iter()
                        .chain(via_stack_actions())
                        .collect(),
                    },
                    VerbDecl {
                        verb: Verb::Create,
                        query_schema: None,
                        actions: vec![ActionDecl {
                            action: "exec".into(),
                            payload_schema: Some(schema_for!(ExecPayload)),
                            response_schema: Some(schema_for!(ExecResponse)),
                        }],
                    },
                ],
            },
            stack_declaration(),
        ]
    }

    fn units(&self) -> BoxFuture<'_, Result<Vec<UnitDescriptor>>> {
        Box::pin(async move {
            let containers = self
                .adapter
                .list(&ListFilter::default())
                .await
                .map_err(adapter_err)?;
            let mut units: Vec<UnitDescriptor> = containers
                .into_iter()
                .map(|c| UnitDescriptor {
                    id: self.unit_id(&c),
                    verbs: vec![Verb::List, Verb::Detail, Verb::Update, Verb::Create],
                    parent: None,
                })
                .collect();
            for row in stacks::units(self.adapter.present_client().as_ref()).await? {
                units.push(UnitDescriptor {
                    id: self.stack_unit_id(&row),
                    verbs: vec![
                        Verb::List,
                        Verb::Detail,
                        Verb::Update,
                        Verb::Create,
                        Verb::Upsert,
                        Verb::Delete,
                    ],
                    parent: None,
                });
            }
            Ok(units)
        })
    }

    fn invoke(&self, args: VerbArgs) -> BoxFuture<'_, Result<VerbOutcome>> {
        Box::pin(async move {
            match args {
                VerbArgs::List(a) => self.do_list(a).await,
                VerbArgs::Detail(a) => self.do_detail(a).await,
                VerbArgs::Update(a) => self.do_update(a).await,
                VerbArgs::Create(a) => self.do_create(a).await,
                VerbArgs::Delete(a) => self.do_delete(a).await,
                VerbArgs::Upsert(a) => self.do_upsert(a).await,
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<ExecPayload, anyhow::Error> {
        serde_json::from_str(json).map_err(|e| anyhow::anyhow!("exec payload: {e}"))
    }

    #[test]
    fn exec_payload_happy_path() {
        let p = parse(r#"{"id":"web","cmd":["ls","-la"],"stdin":"hello"}"#).unwrap();
        assert_eq!(p.id, "web");
        assert_eq!(p.cmd, vec!["ls", "-la"]);
        assert_eq!(p.stdin.as_deref(), Some("hello"));
    }

    #[test]
    fn exec_payload_stdin_optional() {
        let p = parse(r#"{"id":"db","cmd":["psql","-c","\\l"]}"#).unwrap();
        assert_eq!(p.id, "db");
        assert_eq!(p.cmd, vec!["psql", "-c", "\\l"]);
        assert!(p.stdin.is_none());
    }

    #[test]
    fn exec_payload_missing_id() {
        let err = parse(r#"{"cmd":["ls"]}"#).unwrap_err();
        assert!(
            err.to_string().contains("id"),
            "expected id error, got: {err}"
        );
    }

    #[test]
    fn exec_payload_missing_cmd() {
        let err = parse(r#"{"id":"web"}"#).unwrap_err();
        assert!(
            err.to_string().contains("cmd"),
            "expected cmd error, got: {err}"
        );
    }

    #[test]
    fn exec_payload_bad_json() {
        let err = parse("not json at all").unwrap_err();
        assert!(err.to_string().contains("exec payload"), "got: {err}");
    }

    #[test]
    fn exec_payload_cmd_wrong_type() {
        let err = parse(r#"{"id":"web","cmd":"ls"}"#).unwrap_err();
        assert!(
            err.to_string().contains("sequence") || err.to_string().contains("cmd"),
            "expected sequence/cmd type error, got: {err}"
        );
    }

    #[test]
    fn declarations_exec_action_has_typed_schemas() {
        let provider = DockerUnitProvider {
            adapter: {
                static A: std::sync::OnceLock<DockerAdapter> = std::sync::OnceLock::new();
                A.get_or_init(DockerAdapter::new)
            },
            hostname: "test".into(),
        };
        let decls = provider.declarations();
        let container = decls.iter().find(|d| d.kind == "container").unwrap();
        let create_decl = container
            .verbs
            .iter()
            .find(|v| v.verb == Verb::Create)
            .unwrap();
        let exec = create_decl
            .actions
            .iter()
            .find(|a| a.action == "exec")
            .unwrap();
        assert!(
            exec.payload_schema.is_some(),
            "exec must declare payload schema"
        );
        assert!(
            exec.response_schema.is_some(),
            "exec must declare response schema"
        );
        let schema_json = serde_json::to_string(exec.payload_schema.as_ref().unwrap()).unwrap();
        assert!(
            schema_json.contains("cmd"),
            "schema must reference cmd field"
        );
        assert!(schema_json.contains("id"), "schema must reference id field");
    }

    // ── stack kind ────────────────────────────────────────────────────────────

    #[test]
    fn deploy_payload_defaults_deploy_true_and_no_file() {
        let p: StackDeployPayload =
            serde_json::from_str(r#"{"name":"web","dir":"/srv/web"}"#).unwrap();
        assert_eq!(p.name, "web");
        assert!(p.deploy, "deploy defaults to true");
        assert!(p.file.is_none());
        assert!(p.compose_yaml.is_none(), "yaml omitted = import existing");
    }

    #[test]
    fn deploy_payload_respects_explicit_deploy_false() {
        let p: StackDeployPayload = serde_json::from_str(
            r#"{"name":"web","dir":"/srv/web","compose_yaml":"services: {}","deploy":false}"#,
        )
        .unwrap();
        assert!(!p.deploy);
        assert_eq!(p.compose_yaml.as_deref(), Some("services: {}"));
    }

    #[test]
    fn edit_payload_allows_partial_fields() {
        let p: StackEditPayload =
            serde_json::from_str(r#"{"compose_yaml":"services: {}"}"#).unwrap();
        assert!(p.compose_yaml.is_some());
        assert!(p.compose_env.is_none());
    }

    #[test]
    fn stack_declaration_advertises_typed_actions() {
        let d = stack_declaration();
        assert_eq!(d.kind, STACK_KIND);

        let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
        let edit = update.actions.iter().find(|a| a.action == "edit").unwrap();
        assert!(edit.payload_schema.is_some(), "edit must declare a payload");
        for lifecycle in STACK_LIFECYCLE {
            assert!(
                update.actions.iter().any(|a| &a.action == lifecycle),
                "missing lifecycle action {lifecycle}"
            );
        }

        let create = d.verbs.iter().find(|v| v.verb == Verb::Create).unwrap();
        let deploy = create
            .actions
            .iter()
            .find(|a| a.action == "deploy")
            .unwrap();
        assert!(deploy.payload_schema.is_some());
        assert!(deploy.response_schema.is_some());

        let upsert = d.verbs.iter().find(|v| v.verb == Verb::Upsert).unwrap();
        assert!(upsert.actions.iter().any(|a| a.action == "set"));

        assert!(d.verbs.iter().any(|v| v.verb == Verb::Delete));
    }

    #[test]
    fn declarations_expose_both_container_and_stack_kinds() {
        let provider = DockerUnitProvider {
            adapter: {
                static A: std::sync::OnceLock<DockerAdapter> = std::sync::OnceLock::new();
                A.get_or_init(DockerAdapter::new)
            },
            hostname: "test".into(),
        };
        let kinds: Vec<_> = provider
            .declarations()
            .into_iter()
            .map(|d| d.kind)
            .collect();
        assert!(kinds.iter().any(|k| k == "container"));
        assert!(kinds.iter().any(|k| k == STACK_KIND));
    }

    #[test]
    fn stack_declares_backup_restore_actions_and_spec() {
        let stack = stack_declaration();
        // The stack kind declares a paths BackupSpec; container declares none.
        let spec = stack.backup_spec.expect("stack has a backup_spec");
        assert_eq!(spec.strategies, vec![BackupStrategy::Paths]);
        assert!(spec.exclude.iter().any(|e| e == ".orca-backups"));

        let update = stack
            .verbs
            .iter()
            .find(|v| v.verb == Verb::Update)
            .expect("stack has Update verb");
        let backup = update
            .actions
            .iter()
            .find(|a| a.action == ACTION_BACKUP)
            .expect("backup action");
        assert!(backup.payload_schema.is_some() && backup.response_schema.is_some());
        assert!(
            update.actions.iter().any(|a| a.action == ACTION_RESTORE),
            "restore action declared"
        );
    }

    const FIX_YAML: &str =
        "services:\n  app:\n    image: x\n    restart: \"no\"\n  worker:\n    image: y\n";

    fn fix_findings() -> Vec<Finding> {
        let cfg = ComposeConfig::parse(
            r#"{"name":"s","services":{"app":{"restart":"no","volumes":[{"type":"volume","source":"data","target":"/data"}]},"worker":{}}}"#,
        )
        .unwrap();
        lint::audit(&cfg, "/srv/s", &[], &|_| true, &|_| false)
    }

    #[test]
    fn fix_dry_run_returns_changes_and_diff_and_writes_nothing() {
        let (result, write) = fix_result(
            FIX_YAML,
            None,
            &fix_findings(),
            &[],
            &StackFixPayload {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(result.dry_run && write.is_none());
        let targets: Vec<_> = result.changes.iter().map(|c| c.target.as_str()).collect();
        assert_eq!(targets, vec!["restart:app", "restart:worker"]);
        assert!(
            result.diff.contains("-    restart: \"no\""),
            "{}",
            result.diff
        );
        assert!(result.diff.contains("+    restart: unless-stopped"));
        // The named volume is a finding but not a rewrite.
        assert!(!targets.contains(&"volume:app:data"));
    }

    fn dir_grant() -> Finding {
        Finding {
            id: "dir_write:/srv/s".into(),
            kind: lint::FindingKind::DirNotWritable,
            service: String::new(),
            detail: String::new(),
            current: "/srv/s".into(),
            proposed: Some("grant uid 999 write on /srv/s only".into()),
            fixable: true,
        }
    }

    #[test]
    fn fix_plans_a_dir_write_grant_beside_the_rewrites() {
        let p = StackFixPayload {
            dry_run: true,
            ..Default::default()
        };
        let (result, _) = fix_result(FIX_YAML, None, &fix_findings(), &[dir_grant()], &p).unwrap();
        let grant = result
            .changes
            .iter()
            .find(|c| c.target == "dir_write:/srv/s")
            .expect("a grant change");
        assert_eq!(grant.action, "grant_write");
    }

    #[test]
    fn fix_executes_a_confirmed_dir_grant_alone() {
        let p = StackFixPayload {
            dry_run: false,
            items: vec!["dir_write:/srv/s".into()],
        };
        let (result, write) =
            fix_result(FIX_YAML, None, &fix_findings(), &[dir_grant()], &p).unwrap();
        assert_eq!(result.applied, vec!["dir_write:/srv/s"]);
        assert!(result.not_fixed.is_empty(), "{:?}", result.not_fixed);
        assert!(write.is_none());
        let p = StackFixPayload {
            dry_run: false,
            ..Default::default()
        };
        assert!(fix_result(FIX_YAML, None, &[], &[dir_grant()], &p).is_err());
    }

    #[test]
    fn fix_execute_writes_only_confirmed_items_still_applicable() {
        let p = StackFixPayload {
            dry_run: false,
            items: vec!["restart:app".into(), "restart:gone".into()],
        };
        let (result, write) = fix_result(FIX_YAML, None, &fix_findings(), &[], &p).unwrap();
        assert!(!result.dry_run);
        assert_eq!(result.applied, vec!["restart:app"]);
        assert_eq!(result.not_fixed[0].id, "restart:gone");
        let written = write.expect("a rewrite");
        assert!(written.contains("restart: unless-stopped"));
        // worker was fixable but not confirmed.
        assert!(!written.contains("worker:\n    restart"), "{written}");
    }

    #[test]
    fn fix_refuses_caller_supplied_roots() {
        let err = serde_json::from_str::<StackFixPayload>(
            r#"{"items":["bind:app:/x"],"managed_roots":["/"]}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("managed_roots"), "{err}");
    }

    #[test]
    fn stack_detail_returns_env_keys_never_values() {
        let env = "# comment\nDB_PASSWORD=hunter2\n\nexport TOKEN = abc\nnot a pair\n";
        assert_eq!(env_keys(env), vec!["DB_PASSWORD", "TOKEN"]);
        let schema = serde_json::to_string(&schema_for!(StackDetail)).unwrap();
        assert!(
            schema.contains("env_keys") && !schema.contains("compose_env"),
            "{schema}"
        );
    }

    fn inspected(
        dir: &str,
        host_config: serde_json::Value,
    ) -> bollard::models::ContainerInspectResponse {
        serde_json::from_value(serde_json::json!({
            "Id": "c1",
            "Config": {"Labels": {COMPOSE_WORKING_DIR_LABEL: dir}},
            "HostConfig": host_config,
            "Mounts": []
        }))
        .unwrap()
    }

    fn scope(dir: &std::path::Path) -> ExecScope {
        ExecScope {
            stack_ids: ["c1".to_string(), "c3".to_string()].into(),
            stack_dir: std::fs::canonicalize(dir).unwrap(),
            declared: Default::default(),
            grants: Vec::new(),
            volumes: Default::default(),
            peers: Default::default(),
        }
    }

    fn canon(p: &std::path::Path) -> Result<std::path::PathBuf> {
        Ok(std::fs::canonicalize(p)?)
    }

    fn refused(info: &bollard::models::ContainerInspectResponse, s: &ExecScope) -> String {
        exec_refusal(info, s, &canon).unwrap_or_else(|| panic!("{info:?} was allowed"))
    }

    #[test]
    fn exec_targets_the_inspected_id_not_the_requested_name() {
        let mut info = inspected("/opt/stacks/web", serde_json::json!({}));
        info.id = None;
        assert!(inspected_id(&info, "web").is_err());
        info.id = Some(String::new());
        assert!(inspected_id(&info, "web").is_err());
        info.id = Some("abc123".into());
        assert_eq!(inspected_id(&info, "web").unwrap(), "abc123");
    }

    fn refusal_kind(e: &anyhow::Error) -> plugin_toolkit::contract::ErrorKind {
        e.downcast_ref::<plugin_toolkit::contract::OrcaError>()
            .unwrap_or_else(|| panic!("{e} is untyped"))
            .kind
    }

    #[test]
    fn exec_outside_a_registered_stack_is_a_typed_forbidden() {
        let dir = tempfile::tempdir().unwrap();
        let mut forged = inspected("/opt/stacks/web", serde_json::json!({}));
        forged.id = Some("c2".into());
        let err = exec_refused("web", &refused(&forged, &scope(dir.path())));
        assert_eq!(
            refusal_kind(&err),
            plugin_toolkit::contract::ErrorKind::Forbidden
        );
        assert!(
            err.to_string().contains("not part of a registered stack"),
            "{err}"
        );
    }

    #[test]
    fn exec_image_must_carry_the_declared_digest() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:{}", "b".repeat(64));
        let at = |d: &str| vec![format!("nginx@{d}")];
        assert!(image_matches("nginx:1", &at(&a), &at(&a)).is_ok());
        assert!(image_matches("nginx:1", &at(&a), &at(&b)).is_err());
        assert!(image_matches("nginx:1", &[], &at(&a)).is_err());
        assert!(image_matches("nginx:1", &at(&a), &[format!("evil@{a}")]).is_err());
        assert!(image_matches(&format!("nginx@{a}"), &[], &at(&a)).is_ok());
        assert!(image_matches(&format!("nginx@{a}"), &[], &at(&b)).is_err());
        assert_eq!(
            image_matches("nginx:1", &at(&a), &at(&b)).unwrap_err(),
            "running image digest does not match nginx:1; if expected, recreate the service"
        );
        assert_eq!(
            image_matches("nginx:1", &[], &at(&a)).unwrap_err(),
            NO_REGISTRY_DIGEST
        );
        assert_eq!(
            image_matches("nginx:1", &at(&a), &[]).unwrap_err(),
            "running container's image digest is unknown; cannot vet it against nginx:1"
        );
    }

    #[test]
    fn exec_that_cannot_be_vetted_is_unavailable_not_forbidden() {
        let err = exec_blocked(
            "web",
            ExecBlock::Failed("cannot list the stacks' containers".into()),
        );
        assert_eq!(
            refusal_kind(&err),
            plugin_toolkit::contract::ErrorKind::Unavailable
        );
        let err = exec_blocked("web", ExecBlock::Refused("not ours".into()));
        assert_eq!(
            refusal_kind(&err),
            plugin_toolkit::contract::ErrorKind::Forbidden
        );
    }

    #[test]
    fn exec_with_a_config_hash_mismatch_is_a_typed_forbidden() {
        let err = exec_refused(
            "web",
            "its config-hash does not match service web of stack site",
        );
        assert_eq!(
            refusal_kind(&err),
            plugin_toolkit::contract::ErrorKind::Forbidden
        );
        assert!(
            err.to_string().contains("config-hash does not match"),
            "{err}"
        );
    }

    #[test]
    fn exec_membership_is_by_container_id_not_label() {
        let dir = tempfile::tempdir().unwrap();
        let s = scope(dir.path());
        assert_eq!(
            exec_refusal(&inspected("/anything", serde_json::json!({})), &s, &canon),
            None
        );
        let mut forged = inspected("/opt/stacks/web", serde_json::json!({}));
        forged.id = Some("c2".into());
        assert!(refused(&forged, &s).contains("not part of a registered stack"));
        let mut no_id = inspected("/opt/stacks/web", serde_json::json!({}));
        no_id.id = None;
        assert!(exec_refusal(&no_id, &s, &canon).is_some());
    }

    #[test]
    fn stack_members_match_working_dir_labels_in_memory() {
        let row = |name: &str, dir: &str| StackRow {
            name: name.into(),
            dir: dir.into(),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        let summary = |id: &str, wd: Option<&str>| bollard::models::ContainerSummary {
            id: Some(id.into()),
            labels: wd.map(|wd| [(COMPOSE_WORKING_DIR_LABEL.to_string(), wd.to_string())].into()),
            ..Default::default()
        };
        let members = stack_members(
            &[row("web", "/opt/stacks/web"), row("db", "/opt/stacks/db")],
            vec![
                summary("a", Some("/opt/stacks/web")),
                summary("b", Some("/opt/stacks/db")),
                summary("c", Some("/opt/stacks/other")),
                summary("d", None),
            ],
        );
        assert_eq!(members.len(), 2);
        assert_eq!(members["a"].name, "web");
        assert_eq!(members["b"].name, "db");
    }

    #[test]
    fn stack_members_match_symlinked_working_dir_labels_by_canonical_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let canonical = root.join("compose/mylar3");
        let other = root.join("compose/other");
        std::fs::create_dir_all(&canonical).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(root.join("stacks")).unwrap();
        let link = root.join("stacks/mylar3");
        let stray = root.join("stacks/other");
        std::os::unix::fs::symlink(&canonical, &link).unwrap();
        std::os::unix::fs::symlink(&other, &stray).unwrap();
        let row = |name: &str, dir: &std::path::Path| StackRow {
            name: name.into(),
            dir: dir.to_string_lossy().into_owned(),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        let summary = |id: &str, wd: &std::path::Path| bollard::models::ContainerSummary {
            id: Some(id.into()),
            labels: Some(
                [(
                    COMPOSE_WORKING_DIR_LABEL.to_string(),
                    wd.to_string_lossy().into_owned(),
                )]
                .into(),
            ),
            ..Default::default()
        };
        let members = stack_members(
            &[row("mylar3", &canonical)],
            vec![
                summary("a", &link),
                summary("b", &canonical),
                summary("c", &stray),
                summary("d", &other),
            ],
        );
        assert_eq!(members.len(), 2);
        assert_eq!(members["a"].name, "mylar3");
        assert_eq!(members["b"].name, "mylar3");

        let members = stack_members(&[row("mylar3", &link)], vec![summary("a", &canonical)]);
        assert_eq!(members["a"].name, "mylar3");
    }

    #[test]
    fn exec_is_refused_in_containers_that_reach_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let s = scope(dir.path());
        let cases = vec![
            (serde_json::json!({"Privileged": true}), "privileged"),
            (serde_json::json!({"PidMode": "host"}), "host pid"),
            (serde_json::json!({"IpcMode": "host"}), "host ipc"),
            (serde_json::json!({"NetworkMode": "host"}), "host network"),
            (serde_json::json!({"UsernsMode": "host"}), "host userns"),
            (serde_json::json!({"UTSMode": "host"}), "host uts"),
            (serde_json::json!({"CgroupnsMode": "host"}), "host cgroup"),
            (
                serde_json::json!({"Devices": [{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda", "CgroupPermissions": "rwm"}]}),
                "devices",
            ),
            (
                serde_json::json!({"CgroupParent": "/host"}),
                "cgroup parent",
            ),
            (serde_json::json!({"Runtime": "kata"}), "runtime kata"),
        ];
        for (hc, want) in cases {
            let why = refused(&inspected("/opt/stacks/web", hc.clone()), &s);
            assert!(why.contains(want), "{hc}: {why}");
        }
        for runtime in ["runc", "nvidia", ""] {
            let ok = inspected("/opt/stacks/web", serde_json::json!({"Runtime": runtime}));
            assert_eq!(exec_refusal(&ok, &s, &canon), None, "{runtime}");
        }
    }

    #[test]
    fn exec_binds_are_an_allowlist_of_the_stack_dir_and_granted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("data")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        let mut s = scope(dir.path());
        let d = dir.path().display();
        let o = outside.path().display();
        let bind =
            |src: String| inspected("/x", serde_json::json!({"Binds": [format!("{src}:/m")]}));
        assert_eq!(exec_refusal(&bind(format!("{d}/data")), &s, &canon), None);
        assert_eq!(
            exec_refusal(&bind(format!("{d}//./data")), &s, &canon),
            None
        );
        for (src, want) in [
            (format!("{o}"), "outside the stack dir"),
            (format!("{d}/escape"), "outside the stack dir"),
            (format!("{d}/missing"), "cannot be resolved"),
            (format!("{d}/data/../.."), "'..'"),
            ("/".into(), "host root"),
            ("/proc".into(), "under /proc"),
            ("/sys/fs/cgroup".into(), "under /sys"),
            ("/var/run".into(), "under /var/run"),
            ("/dev".into(), "under /dev"),
            ("/srv/podman.sock".into(), "socket"),
            ("/var/run/docker.sock".into(), "socket"),
            ("/run/containerd".into(), "under /run"),
            ("/var".into(), "runtime socket"),
            ("/etc".into(), "outside the stack dir"),
        ] {
            let why = refused(&bind(src.clone()), &s);
            assert!(why.contains(want), "{src}: {why}");
        }
        let mut mount = inspected("/x", serde_json::json!({}));
        mount.mounts = Some(vec![bollard::models::MountPoint {
            typ: Some("bind".into()),
            source: Some("/run/docker.sock".into()),
            ..Default::default()
        }]);
        assert!(refused(&mount, &s).contains("socket"));
        s.grants = vec![format!("{}{o}", policy::ALLOW_BIND)];
        assert_eq!(exec_refusal(&bind(format!("{o}")), &s, &canon), None);
        assert_eq!(exec_refusal(&bind(format!("{d}/escape")), &s, &canon), None);
        s.grants = vec![format!("{}/run", policy::ALLOW_BIND)];
        assert!(refused(&bind("/run".into()), &s).contains("under /run"));
    }

    #[test]
    fn exec_binds_outside_the_stack_dir_must_match_the_services_declared_binds() {
        let dir = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("media")).unwrap();
        std::fs::create_dir(root.path().join("other")).unwrap();
        let media = std::fs::canonicalize(root.path().join("media")).unwrap();
        let shown = root.path().join("media").display().to_string();
        let other = root.path().join("other").display().to_string();
        let mut s = scope(dir.path());
        let bind = |b: String| inspected("/x", serde_json::json!({"Binds": [b]}));
        assert!(
            refused(&bind(format!("{shown}:/media:ro")), &s)
                .contains("not declared by its compose service")
        );
        s.declared = [(
            "c1".to_string(),
            vec![DeclaredBind {
                source: media.clone(),
                target: "/media".into(),
                read_only: true,
            }],
        )]
        .into();
        assert_eq!(
            exec_refusal(&bind(format!("{shown}:/media:ro")), &s, &canon),
            None
        );
        assert_eq!(
            exec_refusal(&bind(format!("{shown}:/media:ro,z")), &s, &canon),
            None
        );
        assert!(refused(&bind(format!("{shown}:/media")), &s).contains("read-write where"));
        assert_eq!(
            exec_refusal(&bind(format!("{shown}:/media/:ro")), &s, &canon),
            None
        );
        assert_eq!(
            exec_refusal(&bind(format!("{shown}://./media:ro")), &s, &canon),
            None
        );
        assert!(refused(&bind(format!("{shown}:/elsewhere:ro")), &s).contains("not declared"));
        assert!(refused(&bind(format!("{other}:/media:ro")), &s).contains("not declared"));
        let mut mounted = inspected("/x", serde_json::json!({}));
        mounted.mounts = Some(vec![bollard::models::MountPoint {
            typ: Some("bind".into()),
            source: Some(shown.clone()),
            destination: Some("/media".into()),
            rw: Some(true),
            ..Default::default()
        }]);
        assert!(refused(&mounted, &s).contains("read-write where"));
        s.declared.get_mut("c1").unwrap()[0].read_only = false;
        assert_eq!(
            exec_refusal(&bind(format!("{shown}:/media")), &s, &canon),
            None
        );
        assert_eq!(exec_refusal(&mounted, &s, &canon), None);
        let mut peer_scope = scope(dir.path());
        peer_scope.declared = [("c9".to_string(), s.declared["c1"].clone())].into();
        assert!(refused(&bind(format!("{shown}:/media")), &peer_scope).contains("not declared"));
        s.declared.insert(
            "c1".into(),
            vec![DeclaredBind {
                source: "/var/run/docker.sock".into(),
                target: "/var/run/docker.sock".into(),
                read_only: false,
            }],
        );
        assert!(
            refused(
                &bind("/var/run/docker.sock:/var/run/docker.sock".into()),
                &s
            )
            .contains("socket")
        );
    }

    #[test]
    fn declared_binds_are_read_from_the_service_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let cfg = ComposeConfig::parse(&format!(
            r#"{{"name":"m","services":{{"app":{{"volumes":[
                {{"type":"bind","source":"{d}","target":"/a","read_only":true}},
                {{"type":"bind","source":"{d}/missing","target":"/b"}},
                {{"type":"volume","source":"data","target":"/c"}}
            ]}},"db":{{"volumes":[{{"type":"bind","source":"{d}","target":"/db"}}]}}}}}}"#
        ))
        .unwrap();
        assert_eq!(
            declared_binds(&cfg, "app", &canon),
            vec![DeclaredBind {
                source: std::fs::canonicalize(dir.path()).unwrap(),
                target: "/a".into(),
                read_only: true,
            }]
        );
        assert!(declared_binds(&cfg, "nope", &canon).is_empty());
    }

    fn volume(driver: &str, opts: &[(&str, &str)]) -> bollard::models::Volume {
        bollard::models::Volume {
            name: "v".into(),
            driver: driver.into(),
            options: opts
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn exec_volumes_are_inspected_for_host_paths_and_drivers() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = scope(dir.path());
        let mut info = inspected("/x", serde_json::json!({}));
        info.mounts = Some(vec![bollard::models::MountPoint {
            typ: Some("volume".into()),
            name: Some("v".into()),
            source: Some("/var/lib/docker/volumes/v/_data".into()),
            ..Default::default()
        }]);
        assert!(refused(&info, &s).contains("not inspected"));
        let d = dir.path().display().to_string();
        for (v, want) in [
            (volume("rexray", &[]), "driver rexray"),
            (
                volume("local", &[("o", "bind"), ("device", "/etc")]),
                "binds a host path",
            ),
            (
                volume("local", &[("o", "ro,rbind"), ("device", &d)]),
                "binds a host path",
            ),
            (
                volume("local", &[("type", "ext4"), ("device", "/dev/sdb")]),
                "under /dev",
            ),
        ] {
            s.volumes = [("v".to_string(), v)].into();
            let why = refused(&info, &s);
            assert!(why.contains(want), "{why}");
        }
        for v in [
            volume("local", &[]),
            volume(
                "local",
                &[("type", "nfs"), ("device", ":/export"), ("o", "addr=nas")],
            ),
            volume("local", &[("type", "tmpfs"), ("device", "tmpfs")]),
        ] {
            s.volumes = [("v".to_string(), v)].into();
            assert_eq!(exec_refusal(&info, &s, &canon), None);
        }
        let named = inspected("/x", serde_json::json!({"Binds": ["data:/data"]}));
        s.volumes = Default::default();
        assert!(refused(&named, &s).contains("volume data was not inspected"));
    }

    #[test]
    fn exec_device_rules_and_requests_need_a_devices_grant() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = scope(dir.path());
        let rules = inspected("/x", serde_json::json!({"DeviceCgroupRules": ["c 1:3 mr"]}));
        let gpus = inspected(
            "/x",
            serde_json::json!({"DeviceRequests": [{"Driver": "nvidia", "Count": -1, "Capabilities": [["gpu"]]}]}),
        );
        assert!(refused(&rules, &s).contains("device cgroup rules"));
        assert!(refused(&gpus, &s).contains("GPU"));
        assert_eq!(
            exec_refusal(
                &inspected("/x", serde_json::json!({"DeviceCgroupRules": []})),
                &s,
                &canon
            ),
            None
        );
        s.grants = vec![policy::ALLOW_DEVICES.into()];
        assert_eq!(exec_refusal(&rules, &s, &canon), None);
        assert_eq!(exec_refusal(&gpus, &s, &canon), None);
    }

    #[test]
    fn exec_security_opts_are_an_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let s = scope(dir.path());
        for opt in [
            "no-new-privileges",
            "no-new-privileges:true",
            "no-new-privileges=true",
            "label=type:svirt_apache_t",
            "label:level:s0:c100,c200",
            "label=user:USER",
            "label=role:ROLE",
        ] {
            let ok = inspected("/x", serde_json::json!({"SecurityOpt": [opt]}));
            assert_eq!(exec_refusal(&ok, &s, &canon), None, "{opt}");
        }
        for opt in [
            "systempaths=unconfined",
            "label=disable",
            "label:disable",
            "seccomp=unconfined",
            "seccomp=/tmp/profile.json",
            "apparmor=unconfined",
            "apparmor=custom",
            "no-new-privileges:false",
            "label=type:",
        ] {
            let why = refused(
                &inspected("/x", serde_json::json!({"SecurityOpt": [opt]})),
                &s,
            );
            assert!(why.contains(opt), "{opt}: {why}");
        }
    }

    #[test]
    fn exec_added_caps_are_an_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let s = scope(dir.path());
        for cap in EXEC_CAPS {
            for name in [
                cap.to_string(),
                format!("CAP_{cap}"),
                format!(" {} ", cap.to_ascii_lowercase()),
            ] {
                let ok = inspected("/x", serde_json::json!({"CapAdd": [name]}));
                assert_eq!(exec_refusal(&ok, &s, &canon), None, "{name}");
            }
        }
        for cap in [
            "SYS_ADMIN",
            "ALL",
            "NET_ADMIN",
            "SYS_PTRACE",
            "MKNOD",
            "SYS_TIME",
            "BPF",
        ] {
            let why = refused(
                &inspected(
                    "/x",
                    serde_json::json!({"CapAdd": [format!(" cap_{cap} ")]}),
                ),
                &s,
            );
            assert!(why.contains(&format!("CAP_{cap}")), "{why}");
        }
    }

    #[test]
    fn namespace_peer_service_is_trusted_only_when_its_config_hash_matches() {
        let peer = |labels: serde_json::Value| -> bollard::models::ContainerInspectResponse {
            serde_json::from_value(serde_json::json!({"Id": "c3", "Config": {"Labels": labels}}))
                .unwrap()
        };
        let hashes = [("db".to_string(), "h1".to_string())].into();
        let ok = peer(serde_json::json!({
            crate::image_update::COMPOSE_SERVICE_LABEL: "db",
            COMPOSE_CONFIG_HASH_LABEL: "h1",
        }));
        assert_eq!(vet_peer(&ok, &hashes).as_deref(), Ok("db"));
        let stale = peer(serde_json::json!({
            crate::image_update::COMPOSE_SERVICE_LABEL: "db",
            COMPOSE_CONFIG_HASH_LABEL: "h2",
        }));
        assert!(
            vet_peer(&stale, &hashes)
                .unwrap_err()
                .contains("does not match")
        );
        let unknown = peer(serde_json::json!({
            crate::image_update::COMPOSE_SERVICE_LABEL: "web",
            COMPOSE_CONFIG_HASH_LABEL: "h1",
        }));
        assert!(vet_peer(&unknown, &hashes).is_err());
        let unhashed = peer(serde_json::json!({crate::image_update::COMPOSE_SERVICE_LABEL: "db"}));
        assert!(
            vet_peer(&unhashed, &hashes)
                .unwrap_err()
                .contains("config-hash label")
        );
    }

    #[test]
    fn exec_container_namespaces_need_a_vetted_stack_peer() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = scope(dir.path());
        let joins = |target: &str| {
            inspected(
                "/x",
                serde_json::json!({"NetworkMode": format!("container:{target}")}),
            )
        };
        assert!(refused(&joins("c3"), &s).contains("not inspected"));
        let peer = |id: &str, hc: serde_json::Value| {
            let mut p = inspected("/x", hc);
            p.id = Some(id.into());
            p
        };
        s.peers = [("c3".to_string(), peer("c3", serde_json::json!({})))].into();
        assert_eq!(exec_refusal(&joins("c3"), &s, &canon), None);
        s.peers = [("c9".to_string(), peer("c9", serde_json::json!({})))].into();
        assert!(refused(&joins("c9"), &s).contains("not part of a registered stack"));
        s.peers = [(
            "c3".to_string(),
            peer("c3", serde_json::json!({"Privileged": true})),
        )]
        .into();
        assert!(refused(&joins("c3"), &s).contains("privileged"));
        s.peers = [(
            "c3".to_string(),
            peer("c3", serde_json::json!({"PidMode": "container:c1"})),
        )]
        .into();
        assert!(refused(&joins("c3"), &s).contains("peer itself joins"));
        s.grants = vec![policy::ALLOW_DEVICES.into()];
        s.peers = [(
            "c3".to_string(),
            peer("c3", serde_json::json!({"DeviceCgroupRules": ["c 1:3 mr"]})),
        )]
        .into();
        assert!(refused(&joins("c3"), &s).contains("device cgroup rules"));
    }

    #[test]
    fn fix_execute_without_items_is_refused() {
        let p = StackFixPayload {
            dry_run: false,
            ..Default::default()
        };
        let err = fix_result(FIX_YAML, None, &fix_findings(), &[], &p).unwrap_err();
        assert!(err.to_string().contains("items from the dry run"), "{err}");
    }

    #[test]
    fn stack_declares_fix_and_an_audit_query() {
        let d = stack_declaration();
        let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
        let fix = update.actions.iter().find(|a| a.action == "fix").unwrap();
        assert!(fix.payload_schema.is_some() && fix.response_schema.is_some());
        let detail = d.verbs.iter().find(|v| v.verb == Verb::Detail).unwrap();
        let q = serde_json::to_string(detail.query_schema.as_ref().unwrap()).unwrap();
        assert!(q.contains("managed_roots"));
    }

    fn vp(volume: &str, strategy: Option<Strategy>, execute: bool) -> VolumePolicyPayload {
        VolumePolicyPayload {
            volume: volume.into(),
            strategy,
            service: (strategy == Some(Strategy::Dump)).then(|| "db".into()),
            command: (strategy == Some(Strategy::Dump)).then(|| "pg_dumpall -U postgres".into()),
            dry_run: !execute,
        }
    }

    #[test]
    fn volume_policy_dry_run_describes_and_execute_flags_write() {
        let cfg = ComposeConfig::parse(crate::compose_config::FIXTURE).unwrap();
        let r =
            volume_policy_result("media", &cfg, &vp("pg", Some(Strategy::Dump), false)).unwrap();
        assert!(r.dry_run && r.how_to_execute.is_some());
        assert_eq!(r.change.target, "volume:media/pg");
        assert!(r.change.detail.as_deref().unwrap().contains("pg_dumpall"));
        let r =
            volume_policy_result("media", &cfg, &vp("data", Some(Strategy::Export), true)).unwrap();
        assert!(!r.dry_run);
        let r = volume_policy_result("media", &cfg, &vp("data", None, false)).unwrap();
        assert_eq!(r.change.action, "clear-policy");
    }

    #[test]
    fn volume_policy_rejects_unknown_volumes_and_bad_dumps() {
        let cfg = ComposeConfig::parse(crate::compose_config::FIXTURE).unwrap();
        let err = volume_policy_result("media", &cfg, &vp("nope", Some(Strategy::Export), false))
            .unwrap_err();
        assert!(err.to_string().contains("no named volume"), "{err}");
        let mut p = vp("pg", Some(Strategy::Dump), true);
        p.command = None;
        assert!(volume_policy_result("media", &cfg, &p).is_err());
    }

    #[test]
    fn stack_declares_volume_policy_action() {
        let d = stack_declaration();
        let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
        let a = update
            .actions
            .iter()
            .find(|a| a.action == "volume_policy")
            .unwrap();
        assert!(a.payload_schema.is_some() && a.response_schema.is_some());
    }

    #[test]
    fn the_archive_takes_staged_volumes_from_the_run_root_and_never_a_stale_copy() {
        let root = std::path::Path::new("/b/.orca-staging-x");
        let a = tar_args(std::path::Path::new("/b/x.tar.gz"), "/srv/x", root, true);
        assert_eq!(
            a,
            vec![
                "czf",
                "/b/x.tar.gz",
                "--exclude=./.orca-volumes",
                "-C",
                "/srv/x",
                ".",
                "-C",
                "/b/.orca-staging-x",
                ".orca-volumes"
            ]
        );
        assert_eq!(
            tar_args(std::path::Path::new("/b/x.tar.gz"), "/srv/x", root, false).len(),
            6
        );
    }

    #[test]
    fn a_backup_archive_is_private_and_tar_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let stack = dir.path().join("stack");
        std::fs::create_dir_all(&stack).unwrap();
        std::fs::write(stack.join("compose.yaml"), "services: {}\n").unwrap();
        let archive = dir.path().join("x.tar.gz");
        volume_coverage::create_private(&archive).unwrap();
        let args = tar_args(&archive, &stack.to_string_lossy(), dir.path(), false);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        plugin_toolkit::reactor::block_on(run_tar(&args)).unwrap();
        let meta = std::fs::metadata(&archive).unwrap();
        assert!(meta.len() > 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn stack_backup_payload_defaults_and_parses_empty() {
        assert!(StackBackupPayload::default().dest.is_none());
        let p: StackBackupPayload = serde_json::from_str("{}").unwrap();
        assert!(p.dest.is_none());
    }

    struct NoopMigrator;

    impl Migrator for NoopMigrator {
        fn stop<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn start<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn copy<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn manifest<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<String>> {
            Box::pin(async { Ok("x".to_string()) })
        }
        fn current_override(&self) -> Result<Option<String>> {
            Ok(None)
        }
        fn write_override<'a>(
            &'a self,
            _: &'a [ownership::Conversion],
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn restore_override(&self, _: Option<&str>) -> Result<()> {
            Ok(())
        }
        fn up<'a>(&'a self, _: &'a str, _: bool) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn label_plan() -> Vec<ownership::Planned> {
        vec![ownership::Planned {
            conversion: ownership::Conversion::new("media", "app", "/cache"),
            old: None,
            running: false,
            blocked: None,
        }]
    }

    fn label_run(
        e: &crate::test_engine::FakeEngine,
        p: LabelVolumesPayload,
    ) -> Result<LabelVolumesResult> {
        plugin_toolkit::reactor::block_on(label_volumes_result(
            &e.client(),
            &NoopMigrator,
            "media",
            "media",
            &label_plan(),
            &[],
            &p,
        ))
    }

    #[test]
    fn label_volumes_dry_run_plans_and_touches_nothing() {
        let e = crate::test_engine::FakeEngine::routed(vec![]);
        let r = label_run(
            &e,
            LabelVolumesPayload {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(r.dry_run && r.migrated.is_none() && r.how_to_execute.is_some());
        assert_eq!(r.changes[0].target, "app:/cache");
        assert!(e.requests().is_empty());
    }

    #[test]
    fn label_volumes_execute_needs_items_and_skips_stale_ones() {
        let e = crate::test_engine::FakeEngine::routed(vec![]);
        let err = label_run(
            &e,
            LabelVolumesPayload {
                dry_run: false,
                items: vec![],
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("items from the dry run"), "{err}");
        let r = label_run(
            &e,
            LabelVolumesPayload {
                dry_run: false,
                items: vec!["app:/gone".into()],
            },
        )
        .unwrap();
        let m = r.migrated.unwrap();
        assert!(m.converted.is_empty());
        assert_eq!(m.skipped[0].item, "app:/gone");
        assert!(e.requests().is_empty());
    }

    #[test]
    fn stack_declares_label_volumes_action() {
        let d = stack_declaration();
        let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
        let a = update
            .actions
            .iter()
            .find(|a| a.action == "label_volumes")
            .unwrap();
        assert!(a.payload_schema.is_some() && a.response_schema.is_some());
    }

    fn path(p: &std::path::Path) -> String {
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn default_backups_go_under_orcas_state_dir_not_the_stack_dir() {
        let dir = default_backup_dir().unwrap();
        let state = plugin_toolkit::contract::config::paths::state_dir().unwrap();
        assert!(dir.starts_with(&state), "{}", dir.display());
        assert!(!dir.starts_with("/opt"), "{}", dir.display());
        std::fs::create_dir_all(&dir).unwrap();
        let own = dir.join("web-default-backup-test.tar.gz");
        std::fs::write(&own, b"x").unwrap();
        restore_source(&path(&own), "/opt/halvor/compose/web", &[]).unwrap();
        std::fs::remove_file(&own).unwrap();
    }

    #[test]
    fn restore_reads_only_from_the_backup_roots_or_the_stacks_own_backups() {
        let roots_dir = tempfile::tempdir().unwrap();
        let stacks = tempfile::tempdir().unwrap();
        let stack = stacks.path().join("web");
        std::fs::create_dir_all(stacks.path().join(".orca-backups")).unwrap();
        let roots = [path(roots_dir.path())];
        let own = stacks.path().join(".orca-backups/web-1.tar.gz");
        let rooted = roots_dir.path().join("web.tar.gz");
        for archive in [&own, &rooted] {
            std::fs::write(archive, b"x").unwrap();
            restore_source(&path(archive), &path(&stack), &roots).unwrap();
        }
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("web.tar.gz"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), roots_dir.path().join("escape")).unwrap();
        for bad in [
            path(&outside.path().join("web.tar.gz")),
            format!("{}/../x.tar.gz", path(roots_dir.path())),
            path(&roots_dir.path().join("escape/web.tar.gz")),
            "web.tar.gz".to_string(),
        ] {
            assert!(
                restore_source(&bad, &path(&stack), &roots).is_err(),
                "{bad}"
            );
        }
    }

    fn register_root(root: &std::path::Path) {
        // Canonicalize: on macOS a raw tempdir path resolves through
        // /var -> /private/var, which the real validation refuses.
        let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let args = crate::tools::DockerCreateArgs {
            name: "local".into(),
            socket_path: None,
            host: None,
            url: None,
            stacks_root: Some(path(&root)),
            data_roots: Vec::new(),
            discovery_roots: Vec::new(),
            registries: Vec::new(),
            routes: Vec::new(),
            dry_run: false,
        };
        plugin_toolkit::reactor::block_on(crate::tools::docker_create(
            args,
            &crate::test_support::admin(),
        ))
        .unwrap();
    }

    /// The stack `web` registered at `dir`, with `yaml` and `env` on disk.
    fn registered_stack(dir: &std::path::Path, yaml: &str, env: Option<&str>) -> StackRow {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("compose.yaml"), yaml).unwrap();
        if let Some(env) = env {
            std::fs::write(dir.join(".env"), env).unwrap();
        }
        let row = StackRow {
            name: "web".into(),
            dir: path(dir),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        stacks::put(&row).unwrap();
        row
    }

    fn stack_update(action: &str, payload: Option<serde_json::Value>) -> Result<VerbOutcome> {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
            id: UnitId {
                manager: "docker@test".into(),
                kind: STACK_KIND.into(),
                id: "web".into(),
                name: "web".into(),
            },
            action: action.into(),
            payload: payload.map(|p| p.to_string()),
            caller: Some(crate::test_support::caller("admin")),
        }))
    }

    #[test]
    fn stack_updates_never_adopt() {
        let args = |action: &str, payload: Option<&str>, role: Option<&str>| UpdateArgs {
            id: UnitId {
                manager: "docker@test".into(),
                kind: STACK_KIND.into(),
                id: "web".into(),
                name: "web".into(),
            },
            action: action.into(),
            payload: payload.map(String::from),
            caller: role.map(crate::test_support::caller),
        };
        let dry = Some(r#"{"dryRun":true}"#);
        assert_eq!(
            stack_adoption(&args(ACTION_UPDATE, dry, Some("admin"))),
            stacks::Adoption::Preview
        );
        for a in [
            args(ACTION_UPDATE, None, Some("admin")),
            args(ACTION_NORMALIZE, None, Some("admin")),
            args("edit", None, Some("admin")),
            args("restart", None, Some("admin")),
            args("restart", dry, Some("admin")),
            args(ACTION_BACKUP, None, Some("admin")),
            args(ACTION_BACKUP, None, None),
        ] {
            assert_eq!(stack_adoption(&a), stacks::Adoption::Refuse, "{}", a.action);
        }
    }

    #[test]
    fn a_dry_run_lifecycle_action_on_an_unregistered_stack_registers_nothing() {
        crate::test_support::with_db(|| {
            let out = stack_update("restart", Some(serde_json::json!({"dryRun": true}))).unwrap();
            assert!(matches!(out, VerbOutcome::Item(_)), "{out:?}");
            assert!(stacks::get("web").unwrap().is_none());
        });
    }

    /// A stack archive in `<dir>/.orca-backups`, where a backup without
    /// `dest` puts it, holding `files`.
    fn stack_archive(dir: &std::path::Path, files: &[(&str, &str)]) -> serde_json::Value {
        let backups = dir.join(".orca-backups");
        std::fs::create_dir_all(&backups).unwrap();
        let archive = backups.join("web-1.tar.gz");
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::default(),
        );
        let mut b = tar::Builder::new(gz);
        for (name, body) in files {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_size(body.len() as u64);
            h.set_cksum();
            b.append_data(&mut h, name, body.as_bytes()).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap();
        let sum = plugin_toolkit::hash::sha256_file(&archive).unwrap();
        serde_json::json!({"from": {
            "locator": path(&archive),
            "manager": "docker@test",
            "timestamp": 0,
            "checksum": format!("sha256:{sum}"),
        }})
    }

    fn gz_tar(files: &[(&str, &str)]) -> std::fs::File {
        let mut file = tempfile::tempfile().unwrap();
        let gz = flate2::write::GzEncoder::new(&mut file, flate2::Compression::default());
        let mut b = tar::Builder::new(gz);
        for (name, body) in files {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_size(body.len() as u64);
            b.append_data(&mut h, name, body.as_bytes()).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap();
        file
    }

    #[test]
    fn restore_checks_the_ref_sum_and_refuses_unsummed_backups_without_the_override() {
        let mut f = gz_tar(&[("./compose.yaml", "services: {}\n")]);
        let sum = stack_volumes::fd_sha256(&mut f).unwrap();
        assert_eq!(
            verified_source(&mut f, Some(&format!("sha256:{sum}")), false).unwrap(),
            None
        );
        let err = verified_source(&mut f, Some(&"0".repeat(64)), true).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        let err = verified_source(&mut f, None, false).unwrap_err();
        assert!(err.to_string().contains("allow_unverified"), "{err}");
        assert_eq!(verified_source(&mut f, None, true).unwrap(), None);

        let mut legacy = gz_tar(&[(".orca-volumes/data.tar.gz", "old")]);
        let sum = stack_volumes::fd_sha256(&mut legacy).unwrap();
        let err = verified_source(&mut legacy, Some(&sum), false).unwrap_err();
        assert!(
            err.to_string().contains("volume data carries no checksums"),
            "{err}"
        );
        assert_eq!(
            verified_source(&mut legacy, Some(&sum), true).unwrap(),
            None
        );
    }

    fn err_of(r: Result<VerbOutcome>) -> String {
        match r {
            Ok(_) => panic!("expected a refusal"),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn a_non_admin_or_missing_caller_is_refused_on_every_mutating_verb() {
        use crate::test_support::caller;
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let id = |kind: &str| UnitId {
            manager: "docker@test".into(),
            kind: kind.into(),
            id: "web".into(),
            name: "web".into(),
        };
        let ((), _) = crate::test_support::with_db(|| {
            for who in [None, Some(caller("member")), Some(caller("user"))] {
                for (kind, action) in [
                    (STACK_KIND, "restart"),
                    (STACK_KIND, "volume_policy"),
                    (STACK_KIND, ACTION_RESTORE),
                    (KIND, "start"),
                ] {
                    let err = err_of(plugin_toolkit::reactor::block_on(provider.do_update(
                        UpdateArgs {
                            id: id(kind),
                            action: action.into(),
                            payload: None,
                            caller: who.clone(),
                        },
                    )));
                    crate::test_support::assert_admin_refusal(&err);
                }
                let err = err_of(plugin_toolkit::reactor::block_on(provider.do_delete(
                    DeleteArgs {
                        id: id(STACK_KIND),
                        caller: who.clone(),
                    },
                )));
                crate::test_support::assert_admin_refusal(&err);
                let err = err_of(plugin_toolkit::reactor::block_on(provider.do_upsert(
                    UpsertArgs {
                        id: id(STACK_KIND),
                        action: "set".into(),
                        payload: None,
                        caller: who.clone(),
                    },
                )));
                crate::test_support::assert_admin_refusal(&err);
            }
            let err = err_of(plugin_toolkit::reactor::block_on(provider.do_update(
                UpdateArgs {
                    id: id(STACK_KIND),
                    action: "restart".into(),
                    payload: None,
                    caller: Some(caller("admin")),
                },
            )));
            assert!(err.contains("no managed stack named 'web'"), "{err}");
        });
    }

    #[test]
    fn up_lifecycle_edit_and_restore_refuse_a_stack_outside_the_stacks_and_discovery_roots() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let yaml = "services:\n  app:\n    image: x:1\n";
        let dir = outside.path().join("web");
        let ((), _) = crate::test_support::with_db(|| {
            register_root(root.path());
            let row = registered_stack(&dir, yaml, None);
            let compose = crate::Compose::at(&dir.join("compose.yaml")).unwrap();
            let docker = crate::test_engine::FakeEngine::routed(Vec::new()).client();
            let err =
                plugin_toolkit::reactor::block_on(policy::gate(Some(&docker), &row, &compose))
                    .unwrap_err()
                    .to_string();
            assert!(err.contains("outside the stacks roots"), "gate: {err}");
            for action in ["start", "restart", "build", "pull"] {
                let err = err_of(stack_update(action, None));
                assert!(err.contains("outside the stacks roots"), "{action}: {err}");
            }
            let edit = serde_json::json!({"compose_yaml": "services: {}\n"});
            let err = err_of(stack_update("edit", Some(edit)));
            assert!(err.contains("outside the stacks roots"), "edit: {err}");
            let restore = stack_archive(outside.path(), &[("compose.yaml", "services: {}\n")]);
            let err = err_of(stack_update(ACTION_RESTORE, Some(restore)));
            assert!(err.contains("outside the stacks roots"), "restore: {err}");
            assert!(stack_update("up", None).is_err());
        });
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            ["compose.yaml"],
            "nothing was written in the stack dir"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("compose.yaml")).unwrap(),
            yaml
        );
    }

    #[test]
    fn restore_checks_every_listed_file() {
        if !crate::test_support::have_compose() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let yaml = "services:\n  app:\n    image: x:1\n";
        let dir = root.join("web");
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            let mut row = registered_stack(&dir, yaml, None);
            std::fs::write(dir.join("extra.yaml"), "services: {}\n").unwrap();
            row.files = vec![
                path(&dir.join("compose.yaml")),
                path(&dir.join("extra.yaml")),
            ];
            stacks::put(&row).unwrap();
            for (extra, want) in [
                (
                    "services:\n  sidecar:\n    image: y:1\n    privileged: true\n",
                    "privileged: true",
                ),
                (
                    "services:\n  sidecar:\n    image: y:1\n    volumes: [\"/etc:/host-etc\"]\n",
                    "/etc",
                ),
            ] {
                let restore =
                    stack_archive(&root, &[("compose.yaml", yaml), ("extra.yaml", extra)]);
                let err = err_of(stack_update(ACTION_RESTORE, Some(restore)));
                assert!(
                    err.contains("restore refused") && err.contains(want),
                    "{err}"
                );
            }
        });
        assert_eq!(
            std::fs::read_to_string(dir.join("extra.yaml")).unwrap(),
            "services: {}\n"
        );
    }

    #[test]
    fn restore_refuses_an_archive_the_policy_refuses_and_scrubs_its_env_values() {
        if !crate::test_support::have_compose() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let yaml = "services:\n  app:\n    image: x:1\n";
        let dir = root.join("web");
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            registered_stack(&dir, yaml, None);
            let restore = stack_archive(
                &root,
                &[
                    (
                        "compose.yaml",
                        "services:\n  app:\n    image: x:1\n    privileged: true\n    volumes: [\"${V}:/x\"]\n",
                    ),
                    (".env", "V=/nonexistent/s3cr3tvalue\n"),
                ],
            );
            let err = err_of(stack_update(ACTION_RESTORE, Some(restore)));
            assert!(
                err.contains("restore refused") && err.contains("privileged: true"),
                "{err}"
            );
            assert!(!err.contains("s3cr3tvalue") && err.contains("***"), "{err}");
        });
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["compose.yaml"]);
        assert_eq!(
            std::fs::read_to_string(dir.join("compose.yaml")).unwrap(),
            yaml
        );
        let mut siblings: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        siblings.sort();
        assert_eq!(siblings, [".orca-backups", "web"], "no staging dir is left");
    }

    #[test]
    fn stack_verb_errors_never_carry_env_values() {
        if !crate::test_support::have_compose() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dir = root.join("web");
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            // Compose names the undefined volume, interpolated from `.env`,
            // in its error.
            registered_stack(
                &dir,
                "services:\n  app:\n    image: x:1\n    volumes: [\"${VOL}:/x\"]\n",
                Some("VOL=hunter2vol\n"),
            );
            let err = err_of(stack_update("restart", None));
            assert!(!err.contains("hunter2vol") && err.contains("***"), "{err}");

            let edit = serde_json::json!({
                "compose_yaml": "services:\n  app:\n    image: x:1\n    volumes: [\"${DIR}:/x\"]\n",
                "compose_env": "DIR=/nonexistent/hunter2dir\n",
            });
            let err = err_of(stack_update("edit", Some(edit)));
            assert!(err.contains("binds host path"), "{err}");
            assert!(!err.contains("hunter2dir") && err.contains("***"), "{err}");
        });
        assert_eq!(
            std::fs::read_to_string(dir.join(".env")).unwrap(),
            "VOL=hunter2vol\n",
            "a refused edit writes nothing"
        );
    }

    fn deploy(payload: plugin_toolkit::serde_json::Value) -> String {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        plugin_toolkit::reactor::block_on(provider.stack_deploy(Some(payload.to_string()), true))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn deploy_refuses_a_dir_overlapping_another_stack_or_its_bind_grants() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            for dir in crate::test_support::overlapping_dirs(&root) {
                let err = deploy(serde_json::json!({
                    "name": "other", "dir": path(&dir), "file": "compose.yaml", "deploy": false
                }));
                assert!(err.contains("overlaps"), "{}: {err}", dir.display());
            }
            assert!(stacks::get("other").unwrap().is_none());
            let free = root.join("free");
            std::fs::create_dir(&free).unwrap();
            let provider = DockerUnitProvider::new(crate::registration::adapter());
            let payload = serde_json::json!({"name": "other", "dir": path(&free), "deploy": false});
            plugin_toolkit::reactor::block_on(
                provider.stack_deploy(Some(payload.to_string()), true),
            )
            .unwrap();
            assert!(stacks::get("other").unwrap().is_some());
        });
    }

    #[test]
    fn deploy_refuses_dirs_and_files_outside_the_stacks_root_before_writing() {
        use crate::test_support::{admin, with_db};
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
        let root_s = path(&root.path().canonicalize().unwrap());
        let ((), tables) = with_db(|| {
            let args = crate::tools::DockerCreateArgs {
                name: "local".into(),
                socket_path: None,
                host: None,
                url: None,
                stacks_root: Some(root_s.clone()),
                data_roots: Vec::new(),
                discovery_roots: Vec::new(),
                registries: Vec::new(),
                routes: Vec::new(),
                dry_run: false,
            };
            plugin_toolkit::reactor::block_on(crate::tools::docker_create(args, &admin())).unwrap();
            let yaml = "services: {}\n";
            for dir in [
                path(outside.path()),
                format!("{root_s}/web/../../x"),
                path(&root.path().join("escape/web")),
                root_s.clone(),
            ] {
                let err = deploy(plugin_toolkit::serde_json::json!({
                    "name": "web", "dir": dir, "compose_yaml": yaml
                }));
                assert!(
                    err.contains("outside the stacks roots") || err.contains("contains '..'"),
                    "{dir}: {err}"
                );
            }
            let err = deploy(plugin_toolkit::serde_json::json!({
                "name": "web", "dir": format!("{root_s}/web"), "file": "../x.yml",
                "compose_yaml": yaml
            }));
            assert!(err.contains("plain file name"), "{err}");
        });
        assert!(tables.contains_key(&("docker".into(), "runtime_settings".into())));
        assert!(!tables.contains_key(&("docker".into(), "stacks".into())));
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        assert!(!root.path().join("web").exists());
    }

    #[test]
    fn split_dry_run_reads_and_strips_the_opt_in() {
        assert_eq!(split_dry_run(None).unwrap(), (false, None));
        assert_eq!(split_dry_run(Some("{}".into())).unwrap(), (false, None));
        assert_eq!(
            split_dry_run(Some(r#"{"dryRun":true}"#.into())).unwrap(),
            (true, None)
        );
        let (plan_only, rest) =
            split_dry_run(Some(r#"{"dryRun":true,"dest":"/x"}"#.into())).unwrap();
        assert!(plan_only);
        assert_eq!(rest.as_deref(), Some(r#"{"dest":"/x"}"#));
        assert_eq!(
            split_dry_run(Some(r#"{"dry_run":true}"#.into())).unwrap(),
            (true, None)
        );
        assert!(split_dry_run(Some(r#"{"dryRun":"yes"}"#.into())).is_err());
        assert_eq!(
            split_dry_run(Some("[1]".into())).unwrap(),
            (false, Some("[1]".into()))
        );
    }

    fn dry_run_body(out: VerbOutcome) -> serde_json::Value {
        let VerbOutcome::Item(item) = out else {
            panic!("a dry run returns an item");
        };
        serde_json::from_str(&item.payload).unwrap()
    }

    #[test]
    fn every_mutating_verb_is_a_dry_run_with_the_opt_in() {
        use crate::test_support::caller;
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let id = |kind: &str| UnitId {
            manager: "docker@test".into(),
            kind: kind.into(),
            id: "web".into(),
            name: "web".into(),
        };
        let admin = Some(caller("admin"));
        let ((), _) = crate::test_support::with_db(|| {
            // Nothing named `web` exists: acting would fail, planning does not.
            for (kind, action) in [
                (STACK_KIND, "restart"),
                (STACK_KIND, "edit"),
                (STACK_KIND, ACTION_REMOVE),
                (KIND, "stop"),
            ] {
                let out = plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
                    id: id(kind),
                    action: action.into(),
                    payload: Some(r#"{"dryRun":true}"#.into()),
                    caller: admin.clone(),
                }))
                .unwrap();
                assert_eq!(dry_run_body(out)["dryRun"], true, "{kind} {action}");
            }
            let out = plugin_toolkit::reactor::block_on(provider.do_upsert(UpsertArgs {
                id: id(STACK_KIND),
                action: "set".into(),
                payload: Some(r#"{"name":"web","dir":"/nowhere","dryRun":true}"#.into()),
                caller: admin.clone(),
            }))
            .unwrap();
            assert_eq!(dry_run_body(out)["dryRun"], true);
            for (action, payload) in [
                ("deploy", r#"{"name":"web","dir":"/nowhere","dryRun":true}"#),
                (
                    "exec",
                    r#"{"id":"c1","cmd":["rm","-rf","/"],"dryRun":true}"#,
                ),
            ] {
                let out = plugin_toolkit::reactor::block_on(provider.do_create(CreateArgs {
                    action: action.into(),
                    payload: Some(payload.into()),
                    caller: admin.clone(),
                }))
                .unwrap();
                assert_eq!(dry_run_body(out)["dryRun"], true, "{action}");
            }
        });
    }

    #[test]
    fn delete_only_plans_and_names_the_remove_action() {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let root = tempfile::tempdir().unwrap();
        let ((), _) = crate::test_support::with_db(|| {
            register_root(root.path());
            registered_stack(
                &root.path().join("web"),
                "services:\n  app:\n    image: x:1\n",
                None,
            );
            let out = plugin_toolkit::reactor::block_on(provider.do_delete(DeleteArgs {
                id: UnitId {
                    manager: "docker@test".into(),
                    kind: STACK_KIND.into(),
                    id: "web".into(),
                    name: "web".into(),
                },
                caller: Some(crate::test_support::caller("admin")),
            }))
            .unwrap();
            let body = dry_run_body(out);
            assert!(
                body["plan"].as_str().unwrap().contains("action=remove"),
                "{body}"
            );
            assert!(stacks::get("web").unwrap().is_some(), "still registered");
        });
    }

    fn web(kind: &str) -> UnitId {
        UnitId {
            manager: "docker@test".into(),
            kind: kind.into(),
            id: "web".into(),
            name: "web".into(),
        }
    }

    #[test]
    fn a_guard_shaped_backup_runs_for_real_and_returns_a_backup_ref() {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            registered_stack(
                &root.join("web"),
                "services:\n  app:\n    image: x:1\n",
                None,
            );
            // Exactly what `dispatch_guarded` sends: no caller, no payload.
            let out = plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
                id: web(STACK_KIND),
                action: ACTION_BACKUP.into(),
                payload: None,
                caller: None,
            }));
            // The backup itself needs an engine (volume exports); without one
            // it fails there. Either way it ran: not refused, not a plan.
            match out {
                Ok(VerbOutcome::Item(item)) => {
                    let r: BackupRef = serde_json::from_str(&item.payload).unwrap();
                    assert!(std::path::Path::new(&r.locator).is_file(), "{}", r.locator);
                }
                Ok(other) => panic!("backup must return its BackupRef, got {other:?}"),
                Err(e) => {
                    let e = format!("{e:#}");
                    assert!(
                        !e.contains("caller identity") && !e.contains("requires role"),
                        "{e}"
                    );
                }
            }
            let not_admin = plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
                id: web(STACK_KIND),
                action: ACTION_BACKUP.into(),
                payload: None,
                caller: Some(crate::test_support::caller("member")),
            }));
            crate::test_support::assert_admin_refusal(&err_of(not_admin));
            let steered = plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
                id: web(STACK_KIND),
                action: ACTION_BACKUP.into(),
                payload: Some(r#"{"dest":"/tmp/elsewhere"}"#.into()),
                caller: None,
            }));
            crate::test_support::assert_admin_refusal(&err_of(steered));
        });
    }

    #[test]
    fn only_an_empty_payload_is_guard_shaped() {
        assert!(guard_shaped(None));
        assert!(guard_shaped(Some("")));
        assert!(guard_shaped(Some(" {} ")));
        assert!(!guard_shaped(Some(r#"{"dest":"/x"}"#)));
        assert!(!guard_shaped(Some(r#"{"dryRun":true}"#)));
        assert!(!guard_shaped(Some("null")));
    }

    #[test]
    fn restore_needs_an_admin_caller_and_honors_dry_run() {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let restore = |caller, payload: serde_json::Value| {
            plugin_toolkit::reactor::block_on(provider.do_update(UpdateArgs {
                id: web(STACK_KIND),
                action: ACTION_RESTORE.into(),
                payload: Some(payload.to_string()),
                caller,
            }))
        };
        let from = serde_json::json!({"from": {"locator": "/x.tar.gz", "manager": "docker@test", "timestamp": 0}, "dryRun": true});
        let ((), _) = crate::test_support::with_db(|| {
            crate::test_support::assert_admin_refusal(&err_of(restore(None, from.clone())));
            let out = restore(Some(crate::test_support::caller("admin")), from.clone()).unwrap();
            assert_eq!(dry_run_body(out)["dryRun"], true);
        });
    }

    #[test]
    fn opt_in_only_actions_refuse_other_payload_fields() {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        for (kind, action) in [
            (STACK_KIND, "restart"),
            (STACK_KIND, ACTION_REMOVE),
            (KIND, "start"),
        ] {
            let err = err_of(plugin_toolkit::reactor::block_on(provider.do_update(
                UpdateArgs {
                    id: web(kind),
                    action: action.into(),
                    payload: Some(r#"{"dryRun":true,"force":true}"#.into()),
                    caller: Some(crate::test_support::caller("admin")),
                },
            )));
            assert!(err.contains("unknown field"), "{action}: {err}");
        }
    }

    #[test]
    fn create_needs_an_admin_caller() {
        use crate::test_support::caller;
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        for (action, payload) in [
            ("deploy", r#"{"name":"web","dir":"/nowhere","dryRun":true}"#),
            ("exec", r#"{"id":"c1","cmd":["true"],"dryRun":true}"#),
        ] {
            for who in [None, Some(caller("member"))] {
                let err = plugin_toolkit::reactor::block_on(provider.do_create(CreateArgs {
                    action: action.into(),
                    payload: Some(payload.into()),
                    caller: who.clone(),
                }))
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains("caller identity") || err.contains("requires role"),
                    "{action} {who:?}: {err}"
                );
            }
            let out = plugin_toolkit::reactor::block_on(provider.do_create(CreateArgs {
                action: action.into(),
                payload: Some(payload.into()),
                caller: Some(caller("admin")),
            }))
            .unwrap();
            assert_eq!(dry_run_body(out)["dryRun"], true, "{action}");
        }
    }

    #[test]
    fn an_exec_plan_names_the_program_only() {
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        let out = plugin_toolkit::reactor::block_on(provider.do_create(CreateArgs {
            action: "exec".into(),
            payload: Some(
                r#"{"id":"c1","cmd":["psql","-c","ALTER USER x PASSWORD 's3cr3t'"],"dryRun":true}"#
                    .into(),
            ),
            caller: Some(crate::test_support::caller("admin")),
        }))
        .unwrap();
        let body = dry_run_body(out).to_string();
        assert!(body.contains("psql (+2 args) in c1"), "{body}");
        assert!(!body.contains("s3cr3t"), "{body}");
    }

    #[test]
    fn a_dump_only_restore_is_reported_partial() {
        let notes = restore_notes(&[], &["pg.sql".into()], false);
        assert!(
            notes.contains("NOT restored from dumps") && notes.contains("pg.sql"),
            "{notes}"
        );
        assert!(restore_notes(&["s_data".into()], &[], false).contains("volumes restored: s_data"));
    }

    #[test]
    fn an_unsummed_ref_never_restores_volume_data_whatever_its_manifest_says() {
        let manifest = volume_coverage::VolumesManifest {
            artifacts: vec![volume_coverage::VolumeArtifact {
                volume: "data".into(),
                engine_name: "web_data".into(),
                strategy: Strategy::Export,
                artifact: "data.tar.gz".into(),
                sha256: plugin_toolkit::hash::sha256_hex(b"vol"),
                size: 3,
                driver: "local".into(),
                labels: Default::default(),
                options: Default::default(),
            }],
            skipped: Vec::new(),
        };
        let json = serde_json::to_string(&manifest).unwrap();
        let mut f = gz_tar(&[
            (".orca-volumes/manifest.json", &json),
            (".orca-volumes/data.tar.gz", "vol"),
        ]);
        let sum = stack_volumes::fd_sha256(&mut f).unwrap();
        assert_eq!(
            verified_source(&mut f, Some(&sum), false).unwrap(),
            Some(manifest)
        );
        assert_eq!(verified_source(&mut f, None, true).unwrap(), None);
    }

    #[derive(Default)]
    struct FakeSteps {
        calls: Vec<&'static str>,
        live: bool,
        fail_take_down: bool,
        fail_write: bool,
        fail_swap: bool,
        /// `up` calls that fail, by order.
        fail_up: Vec<usize>,
        ups: usize,
    }

    impl RestoreSteps for FakeSteps {
        fn live(&mut self) -> BoxFuture<'_, Result<bool>> {
            self.calls.push("live");
            Box::pin(async move { Ok(self.live) })
        }
        fn take_down(&mut self) -> BoxFuture<'_, Result<bool>> {
            self.calls.push("take_down");
            Box::pin(async move {
                if self.fail_take_down {
                    anyhow::bail!("take down broke")
                }
                Ok(self.live)
            })
        }
        fn write(&mut self) -> BoxFuture<'_, Result<Vec<String>>> {
            self.calls.push("write");
            Box::pin(async move {
                if self.fail_write {
                    anyhow::bail!("write broke")
                }
                Ok(vec!["s_data".to_string()])
            })
        }
        fn roll_back(&mut self, cause: anyhow::Error) -> BoxFuture<'_, anyhow::Error> {
            self.calls.push("roll_back");
            Box::pin(async move { cause.context("rolled back") })
        }
        fn swap(&mut self) -> Result<Option<std::path::PathBuf>> {
            self.calls.push("swap");
            if self.fail_swap {
                anyhow::bail!("swap broke")
            }
            Ok(None)
        }
        fn fail(&mut self, e: anyhow::Error) -> anyhow::Error {
            self.calls.push("fail");
            e
        }
        fn up(&mut self) -> BoxFuture<'_, Result<String>> {
            self.calls.push("up");
            self.ups += 1;
            let n = self.ups;
            Box::pin(async move {
                if self.fail_up.contains(&n) {
                    anyhow::bail!("up broke")
                }
                Ok("started".to_string())
            })
        }
        fn stop(&mut self) -> BoxFuture<'_, Result<()>> {
            self.calls.push("stop");
            Box::pin(async { Ok(()) })
        }
    }

    fn run(s: &mut FakeSteps, with_volumes: bool) -> Result<Restored> {
        plugin_toolkit::reactor::block_on(run_restore(s, with_volumes))
    }

    #[test]
    fn a_restore_writes_volumes_while_down_then_swaps_and_comes_up() {
        let mut s = FakeSteps {
            live: true,
            ..Default::default()
        };
        let done = run(&mut s, true).unwrap();
        assert_eq!(s.calls, ["live", "take_down", "write", "swap", "up"]);
        assert_eq!(done.volumes, ["s_data"]);
        assert!(done.stopped.is_none());
    }

    #[test]
    fn a_stopped_stack_is_stopped_again_after_its_restore() {
        let mut s = FakeSteps::default();
        let done = run(&mut s, true).unwrap();
        assert_eq!(
            s.calls,
            ["live", "take_down", "write", "swap", "up", "stop"]
        );
        assert!(done.stopped.unwrap().contains("stopped again"));
        let mut s = FakeSteps::default();
        run(&mut s, false).unwrap();
        assert_eq!(s.calls, ["live", "swap", "up", "stop"]);
    }

    #[test]
    fn a_failed_take_down_brings_the_stack_back_and_discards_the_staging() {
        let mut s = FakeSteps {
            live: true,
            fail_take_down: true,
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert_eq!(s.calls, ["live", "take_down", "up", "fail"]);
        assert!(err.contains("the previous stack is back up"), "{err}");
    }

    #[test]
    fn a_failed_take_down_leaves_a_stopped_stack_stopped() {
        let mut s = FakeSteps {
            fail_take_down: true,
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert_eq!(s.calls, ["live", "take_down", "fail"]);
        assert!(!err.contains("back up"), "{err}");
    }

    #[test]
    fn a_failed_volume_write_brings_only_a_live_stack_back() {
        let mut s = FakeSteps {
            live: true,
            fail_write: true,
            ..Default::default()
        };
        run(&mut s, true).err().unwrap();
        assert_eq!(s.calls, ["live", "take_down", "write", "up", "fail"]);
        let mut s = FakeSteps {
            fail_write: true,
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert_eq!(s.calls, ["live", "take_down", "write", "fail"]);
        assert!(err.contains("stack dir is unchanged"), "{err}");
    }

    #[test]
    fn a_failed_swap_rolls_the_volumes_back_and_brings_the_old_stack_up() {
        let mut s = FakeSteps {
            live: true,
            fail_swap: true,
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert_eq!(
            s.calls,
            ["live", "take_down", "write", "swap", "roll_back", "up"]
        );
        assert!(err.contains("rolled back"), "{err}");
        assert!(err.contains("the previous stack is back up"), "{err}");

        let mut s = FakeSteps {
            live: true,
            fail_swap: true,
            fail_up: vec![1],
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert!(
            err.contains("bringing the previous stack back failed: up broke"),
            "{err}"
        );
    }

    #[test]
    fn a_failed_final_up_is_reported_after_the_swap() {
        let mut s = FakeSteps {
            live: true,
            fail_up: vec![1],
            ..Default::default()
        };
        let err = format!("{:#}", run(&mut s, true).err().unwrap());
        assert_eq!(s.calls, ["live", "take_down", "write", "swap", "up"]);
        assert!(err.contains("compose up failed: up broke"), "{err}");
    }

    struct FakeUpdate {
        calls: Vec<String>,
        up_fails: bool,
        healthy: bool,
        restore_fails: bool,
        recreated: bool,
    }

    fn snap(image: &str) -> Snapshot {
        Snapshot {
            containers: vec![SnapContainer {
                id: "c1".into(),
                service: "app".into(),
                reference: "app:1".into(),
                image_id: image.into(),
            }],
            health: Vec::new(),
        }
    }

    impl UpdateSteps for FakeUpdate {
        fn snapshot(&mut self) -> BoxFuture<'_, Result<Snapshot>> {
            let first = !self.calls.iter().any(|c| c == "snapshot");
            self.calls.push("snapshot".into());
            let image = if first || !self.recreated {
                "sha256:old"
            } else {
                "sha256:new"
            };
            Box::pin(async move { Ok(snap(image)) })
        }
        fn backup(&mut self) -> BoxFuture<'_, Result<BackupRef>> {
            self.calls.push("backup".into());
            Box::pin(async {
                Ok(BackupRef {
                    locator: "/b/web-1.tar.gz".into(),
                    manager: "docker@test".into(),
                    timestamp: 1,
                    checksum: Some("sha256:00".into()),
                })
            })
        }
        fn pull(&mut self) -> BoxFuture<'_, Result<String>> {
            self.calls.push("pull".into());
            Box::pin(async { Ok("pulled".into()) })
        }
        fn up(&mut self) -> BoxFuture<'_, Result<String>> {
            self.calls.push("up".into());
            let fails = self.up_fails;
            Box::pin(async move {
                if fails {
                    anyhow::bail!("up broke")
                }
                Ok("recreated".into())
            })
        }
        fn healthy(&mut self, timeout: Duration) -> BoxFuture<'_, Result<bool>> {
            self.calls.push(format!("healthy {}", timeout.as_secs()));
            let ok = self.healthy;
            Box::pin(async move { Ok(ok) })
        }
        fn revert_images(&mut self, before: Snapshot) -> BoxFuture<'_, Result<()>> {
            self.calls
                .push(format!("revert {}", before.containers[0].image_id));
            Box::pin(async { Ok(()) })
        }
        fn restore(&mut self, from: BackupRef) -> BoxFuture<'_, Result<String>> {
            self.calls.push(format!("restore {}", from.locator));
            let fails = self.restore_fails;
            Box::pin(async move {
                if fails {
                    anyhow::bail!("tar: /srv/secret/path: engine said no")
                }
                Ok("restored".into())
            })
        }
    }

    fn update_run(
        up_fails: bool,
        healthy: bool,
        restore_fails: bool,
        recreated: bool,
    ) -> (Vec<String>, Result<(bool, String)>) {
        let mut s = FakeUpdate {
            calls: Vec::new(),
            up_fails,
            healthy,
            restore_fails,
            recreated,
        };
        let r = plugin_toolkit::reactor::block_on(run_update(&mut s, Some(90)));
        (s.calls, r)
    }

    #[test]
    fn update_backs_up_pulls_ups_and_waits_healthy() {
        let (calls, r) = update_run(false, true, false, true);
        assert_eq!(
            calls,
            ["snapshot", "backup", "pull", "up", "healthy 90", "snapshot"]
        );
        let (changed, msg) = r.unwrap();
        assert!(changed);
        assert!(msg.contains("/b/web-1.tar.gz"), "{msg}");
        let (_, r) = update_run(false, true, false, false);
        assert!(!r.unwrap().0, "nothing recreated is no change");
    }

    #[test]
    fn an_unhealthy_update_reverts_images_and_restores_the_backup() {
        let (calls, r) = update_run(false, false, false, true);
        assert_eq!(
            calls,
            [
                "snapshot",
                "backup",
                "pull",
                "up",
                "healthy 90",
                "revert sha256:old",
                "restore /b/web-1.tar.gz"
            ]
        );
        let err = format!("{:#}", r.unwrap_err());
        assert!(err.contains("rolled back to the previous images"), "{err}");
        assert!(err.contains("did not come up healthy"), "{err}");
    }

    #[test]
    fn a_failed_up_reverts_images_and_restores_the_backup() {
        let (calls, r) = update_run(true, true, false, true);
        assert_eq!(
            calls[3..],
            ["up", "revert sha256:old", "restore /b/web-1.tar.gz"]
        );
        let err = format!("{:#}", r.unwrap_err());
        assert!(err.contains("compose up failed"), "{err}");
    }

    #[test]
    fn a_failed_rollback_reports_no_paths_or_engine_text() {
        let (_, r) = update_run(false, false, true, true);
        let err = format!("{:#}", r.unwrap_err());
        assert!(err.contains("rollback did not complete"), "{err}");
        assert!(!err.contains('/'), "{err}");
        assert!(!err.contains("engine said"), "{err}");
    }

    #[test]
    fn health_timeout_follows_the_healthchecks_within_bounds() {
        use bollard::models::HealthConfig;
        let s = 1_000_000_000;
        let hc = |start: i64, interval: i64, retries: i64| HealthConfig {
            start_period: Some(start * s),
            interval: Some(interval * s),
            timeout: Some(5 * s),
            retries: Some(retries),
            ..Default::default()
        };
        assert_eq!(health_timeout(&[], None), HEALTH_FLOOR);
        assert_eq!(
            health_timeout(&[hc(60, 10, 5), hc(0, 5, 3)], None),
            Duration::from_secs(60 + 15 * 5)
        );
        assert_eq!(health_timeout(&[hc(3600, 10, 5)], None), HEALTH_CAP);
        assert_eq!(health_timeout(&[], Some(120)), Duration::from_secs(120));
        assert_eq!(health_timeout(&[], Some(99_999)), HEALTH_CAP);
    }

    #[test]
    fn revert_images_tags_the_previous_image_back() {
        use crate::test_engine::{FakeEngine, Route};
        let engine = FakeEngine::routed(vec![Route::new("POST", "/tag", 201, "")]);
        let docker = engine.client();
        plugin_toolkit::reactor::block_on(revert_images(&docker, &snap("sha256:old"))).unwrap();
        let tags = engine.targets("POST");
        assert_eq!(tags.len(), 1, "{tags:?}");
        assert!(tags[0].contains("/images/sha256:old/tag"), "{tags:?}");
        assert!(
            tags[0].contains("repo=app") && tags[0].contains("tag=1"),
            "{tags:?}"
        );
    }

    #[test]
    fn the_update_plan_flags_granted_services_whose_upstream_changed() {
        let mut row = StackRow {
            name: "web".into(),
            dir: "/s/web".into(),
            file: "compose.yaml".into(),
            enabled: true,
            allow: Vec::new(),
            files: Vec::new(),
            env_files: Vec::new(),
            project: None,
        };
        let c = &snap("sha256:old").containers[0];
        let plain = planned_image(&row, c, vec!["sha256:a".into()], Ok("sha256:b".into()));
        assert_eq!(plain.update_available, Some(true));
        assert!(!plain.needs_reapproval);
        row.allow.push(policy::Grant {
            service: "app".into(),
            image: "app:1".into(),
            definition: String::new(),
            image_digest: "sha256:a".into(),
            allow: "privileged".into(),
        });
        let granted = planned_image(&row, c, vec!["sha256:a".into()], Ok("sha256:b".into()));
        assert!(granted.granted && granted.needs_reapproval);
        let same = planned_image(&row, c, vec!["sha256:b".into()], Ok("sha256:b".into()));
        assert!(!same.needs_reapproval);
        let unknown = planned_image(&row, c, Vec::new(), Err("denied".into()));
        assert_eq!(unknown.update_available, None);
        assert_eq!(unknown.error.as_deref(), Some("denied"));
    }

    #[test]
    fn container_routing_checks_admin_first_and_never_exempts_a_container_backup() {
        use crate::test_support::caller;
        let provider = DockerUnitProvider::new(crate::registration::adapter());
        for (action, who) in [
            (ACTION_UPDATE, Some(caller("user"))),
            (ACTION_RESTORE, None),
            (ACTION_BACKUP, None),
        ] {
            let err = err_of(plugin_toolkit::reactor::block_on(provider.do_update(
                UpdateArgs {
                    id: UnitId {
                        manager: "docker@test".into(),
                        kind: KIND.into(),
                        id: "app".into(),
                        name: "app".into(),
                    },
                    action: action.into(),
                    payload: None,
                    caller: who,
                },
            )));
            crate::test_support::assert_admin_refusal(&err);
        }
    }

    #[test]
    fn container_actions_resolve_to_the_owning_stack() {
        use crate::test_engine::{FakeEngine, Route};
        let ((), _) = crate::test_support::with_db(|| {
            let root = tempfile::tempdir().unwrap();
            register_root(root.path());
            let dir = root.path().join("web");
            let row = registered_stack(&dir, "services: {}\n", None);
            let labels = json!({ COMPOSE_WORKING_DIR_LABEL: row.dir, "orca.stack": "web" });
            let stray = json!({ COMPOSE_WORKING_DIR_LABEL: row.dir, "orca.stack": "db" });
            let engine = FakeEngine::routed(vec![
                Route::new("GET", "/containers/app/json", 200,
                    json!({"Id": "c1", "Config": {"Labels": labels}}).to_string()),
                Route::new("GET", "/containers/stray/json", 200,
                    json!({"Id": "c3", "Config": {"Labels": stray}}).to_string()),
                Route::new("GET", "/containers/json", 200,
                    json!([{"Id": "c1", "Labels": labels}, {"Id": "c2", "Labels": {}}, {"Id": "c3", "Labels": stray}]).to_string()),
            ]);
            let docker = engine.client();
            let found = plugin_toolkit::reactor::block_on(owning_stack(&docker, "app")).unwrap();
            assert_eq!(found.name, "web");
            for other in ["other", "stray"] {
                let err = plugin_toolkit::reactor::block_on(owning_stack(&docker, other))
                    .unwrap_err()
                    .to_string();
                assert_eq!(
                    err,
                    format!("container {other} not found in a managed stack")
                );
            }
        });
        let decls = DockerUnitProvider::new(crate::registration::adapter()).declarations();
        let container = decls.iter().find(|d| d.kind == KIND).unwrap();
        let update = container
            .verbs
            .iter()
            .find(|v| v.verb == Verb::Update)
            .unwrap();
        for action in CONTAINER_VIA_STACK {
            assert!(
                update.actions.iter().any(|a| a.action == *action),
                "{action}"
            );
        }
    }

    #[test]
    fn normalize_without_an_engine_warns_on_set_and_fails_hard_on_its_own() {
        if !crate::test_support::have_compose() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dir = root.join("web");
        let yaml = "services:\n  app:\n    image: x:1\n    environment:\n      TZ: UTC\n  db:\n    image: y:1\n    environment:\n      TZ: UTC\n";
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            registered_stack(&dir, yaml, None);
            let out = stack_update(ACTION_NORMALIZE, Some(json!({"dryRun": true}))).unwrap();
            let body = dry_run_body(out);
            assert!(body["changes"].as_array().unwrap().is_empty(), "{body}");
            assert_eq!(body["warnings"].as_array().unwrap().len(), 2, "{body}");
            let err = err_of(stack_update(ACTION_NORMALIZE, None));
            assert!(
                err.contains("normalize refused") && err.contains("no engine connection"),
                "{err}"
            );

            let provider = DockerUnitProvider::new(crate::registration::adapter());
            let set = |extra: serde_json::Value| {
                let mut payload = json!({
                    "name": "web",
                    "dir": dir.to_string_lossy(),
                    "file": "compose.yaml",
                    "deploy": false
                });
                payload
                    .as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                plugin_toolkit::reactor::block_on(provider.do_upsert(UpsertArgs {
                    id: UnitId {
                        manager: "docker@test".into(),
                        kind: STACK_KIND.into(),
                        id: "web".into(),
                        name: "web".into(),
                    },
                    action: "set".into(),
                    payload: Some(payload.to_string()),
                    caller: Some(crate::test_support::caller("admin")),
                }))
                .unwrap()
            };
            let plan = dry_run_body(set(json!({"dryRun": true})));
            assert!(
                plan["plan"]
                    .as_str()
                    .unwrap()
                    .contains("normalize: warning:"),
                "{plan}"
            );
            let VerbOutcome::Item(item) = set(json!({})) else {
                panic!("expected a deploy result");
            };
            assert!(
                item.payload
                    .contains("warning: app: container_name not set"),
                "{}",
                item.payload
            );
            assert!(
                stacks::get("web").unwrap().is_some(),
                "the stack stays registered"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("compose.yaml")).unwrap(),
                yaml
            );
            let VerbOutcome::Item(item) = set(json!({"normalize": false})) else {
                panic!("expected a deploy result");
            };
            assert!(!item.payload.contains("normalized"), "{}", item.payload);
        });
    }

    #[test]
    fn deploy_dry_run_plans_inline_compose_and_ignores_dirs_outside_the_roots() {
        if !crate::test_support::have_compose() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let ((), _) = crate::test_support::with_db(|| {
            register_root(&root);
            let provider = DockerUnitProvider::new(crate::registration::adapter());
            let plan = |dir: &std::path::Path| {
                let payload = json!({
                    "name": "web",
                    "dir": dir.to_string_lossy(),
                    "compose_yaml": "services:\n  app:\n    image: x:1\n    environment:\n      TZ: UTC\n",
                    "dryRun": true
                });
                let out = plugin_toolkit::reactor::block_on(provider.do_create(CreateArgs {
                    action: "deploy".into(),
                    payload: Some(payload.to_string()),
                    caller: Some(crate::test_support::caller("admin")),
                }))
                .unwrap();
                dry_run_body(out)["plan"].as_str().unwrap().to_string()
            };
            let inside = plan(&root.join("web"));
            assert!(
                inside.contains("normalize: warning: app: container_name not set"),
                "{inside}"
            );
            let out = plan(&outside.path().join("web"));
            assert!(!out.contains("normalize"), "{out}");
        });
    }
}
