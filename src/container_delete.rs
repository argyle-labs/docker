//! `docker.container_delete` — remove one container by engine id. A running
//! container is refused unless `force`; the dry run inspects and reports the
//! exact container that would be removed.

use bollard::Docker;
use bollard::models::ContainerInspectResponse;
use bollard::query_parameters::{InspectContainerOptionsBuilder, RemoveContainerOptionsBuilder};
use plugin_toolkit::prelude::*;

const TOOL: &str = "docker.container_delete";

#[orca_struct(args)]
pub struct DockerContainerDeleteArgs {
    #[orca(
        description = "Container id: the full 64-hex id or a unique prefix of at least 12 hex."
    )]
    #[arg(long)]
    pub id: String,
    #[orca(description = "Stop and remove a running container.")]
    #[arg(long)]
    #[serde(default)]
    pub force: bool,
    #[orca(description = "Return what would be removed and change nothing. Omitted, applies.")]
    #[arg(long)]
    #[serde(default, rename = "dryRun")]
    pub dry_run: bool,
}

#[orca_struct]
#[serde(rename_all = "camelCase")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerDeleteOutput {
    pub executed: bool,
    pub id: String,
    pub name: String,
    pub image: String,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    pub force: bool,
}

pub fn parse_id(raw: &str) -> Result<String> {
    let id = raw.trim().to_ascii_lowercase();
    if !(12..=64).contains(&id.len()) || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("'{raw}' is not a container id (12 to 64 hex characters)");
    }
    Ok(id)
}

pub fn describe(c: &ContainerInspectResponse, force: bool) -> ContainerDeleteOutput {
    let config = c.config.as_ref();
    ContainerDeleteOutput {
        executed: false,
        id: c.id.clone().unwrap_or_default(),
        name: c
            .name
            .as_deref()
            .map(|n| n.trim_start_matches('/').to_owned())
            .unwrap_or_default(),
        image: config.and_then(|c| c.image.clone()).unwrap_or_default(),
        running: c.state.as_ref().and_then(|s| s.running).unwrap_or(false),
        stack: config
            .and_then(|c| c.labels.as_ref())
            .and_then(|l| l.get("com.docker.compose.project").cloned()),
        force,
    }
}

pub async fn plan(
    docker: &Docker,
    args: &DockerContainerDeleteArgs,
) -> Result<ContainerDeleteOutput> {
    let id = parse_id(&args.id)?;
    let opts = InspectContainerOptionsBuilder::new().build();
    let c = match docker.inspect_container(&id, Some(opts)).await {
        Ok(c) => c,
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => bail!("no container with id '{id}'"),
        Err(e) => bail!("inspect container {id}: {e}"),
    };
    let out = describe(&c, args.force);
    if !out.id.starts_with(&id) {
        bail!(
            "'{id}' resolves to container {} ('{}'); pass its id",
            out.id,
            out.name
        );
    }
    if out.running && !args.force {
        bail!(
            "container '{}' ({}) is running; stop it first or pass force",
            out.name,
            out.id
        );
    }
    Ok(out)
}

pub async fn apply(
    docker: &Docker,
    args: &DockerContainerDeleteArgs,
) -> Result<ContainerDeleteOutput> {
    let mut out = plan(docker, args).await?;
    if args.dry_run {
        return Ok(out);
    }
    let opts = RemoveContainerOptionsBuilder::new()
        .force(args.force)
        .v(false)
        .build();
    docker
        .remove_container(&out.id, Some(opts))
        .await
        .map_err(|e| anyhow!("remove container {}: {e}", out.name))?;
    out.executed = true;
    Ok(out)
}

#[orca_tool(
    id = "01a263f2-a829-72df-aa94-14749a0b7a44",
    description = "**Remove a container** by id. Refuses a running container unless `force`; anonymous volumes are kept. `dryRun` reports the container that would be removed.",
    domain = "docker",
    verb = "container_delete",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true
)]
async fn docker_container_delete(
    args: DockerContainerDeleteArgs,
    ctx: &ToolCtx,
) -> Result<ContainerDeleteOutput> {
    let args = DockerContainerDeleteArgs {
        dry_run: args.dry_run || ctx.dry_run(),
        ..args
    };
    crate::execute::require_admin(TOOL, ctx)?;
    let docker = &crate::registration::adapter()
        .client()
        .map_err(|e| anyhow!("{e}"))?;
    apply(docker, &args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_engine::{FakeEngine, Route};
    use plugin_toolkit::serde_json::json;

    fn args(id: &str, force: bool, dry_run: bool) -> DockerContainerDeleteArgs {
        DockerContainerDeleteArgs {
            id: id.into(),
            force,
            dry_run,
        }
    }

    const ID: &str = "abc123def4567890abc123def4567890abc123def4567890abc123def4567890";
    const PREFIX: &str = "abc123def456";

    fn engine(running: bool) -> FakeEngine {
        engine_returning(PREFIX, ID, running)
    }

    fn engine_returning(asked: &str, full: &str, running: bool) -> FakeEngine {
        FakeEngine::routed(vec![
            Route::new(
                "GET",
                format!("/containers/{asked}/json"),
                200,
                json!({
                    "Id": full,
                    "Name": "/web-1",
                    "State": { "Running": running },
                    "Config": {
                        "Image": "nginx:1",
                        "Labels": { "com.docker.compose.project": "site" },
                    },
                })
                .to_string(),
            ),
            Route::new("DELETE", format!("/containers/{full}"), 204, ""),
        ])
    }

    fn run(e: &FakeEngine, a: DockerContainerDeleteArgs) -> Result<ContainerDeleteOutput> {
        plugin_toolkit::reactor::block_on(apply(&e.client(), &a))
    }

    #[test]
    fn ids_are_validated_the_same_for_dry_run_and_execute() {
        assert_eq!(parse_id(" ABC123DEF456 ").unwrap(), PREFIX);
        assert_eq!(parse_id(ID).unwrap(), ID);
        for bad in [
            "",
            "abc123def45",
            "web-1",
            "abc123def45z",
            &format!("{ID}0"),
        ] {
            assert!(parse_id(bad).is_err(), "{bad}");
        }
        let e = FakeEngine::routed(vec![]);
        for dry in [true, false] {
            assert!(run(&e, args("web-1", false, dry)).is_err());
        }
        assert!(e.requests().is_empty());
    }

    #[test]
    fn a_prefix_resolves_to_the_full_id_and_removes_by_it() {
        let e = engine(false);
        let out = run(&e, args(PREFIX, false, false)).unwrap();
        assert!(out.executed);
        assert_eq!(out.id, ID);
        assert_eq!(out.name, "web-1");
        let deletes = e.targets("DELETE");
        assert_eq!(deletes.len(), 1);
        assert!(
            deletes[0].contains(&format!("/containers/{ID}")),
            "{deletes:?}"
        );
    }

    #[test]
    fn an_id_resolving_to_a_different_container_is_refused() {
        let other = "fff123def4567890abc123def4567890abc123def4567890abc123def4567890";
        for dry in [true, false] {
            let e = engine_returning(PREFIX, other, false);
            let err = run(&e, args(PREFIX, false, dry)).unwrap_err();
            assert!(err.to_string().contains("pass its id"), "{err}");
            assert!(e.paths("DELETE").is_empty());
        }
    }

    #[test]
    fn a_dry_run_reports_the_container_and_removes_nothing() {
        let e = engine(false);
        let out = run(&e, args(PREFIX, false, true)).unwrap();
        assert!(!out.executed);
        assert_eq!(out.id, ID);
        assert_eq!(out.image, "nginx:1");
        assert_eq!(out.stack.as_deref(), Some("site"));
        assert!(e.paths("DELETE").is_empty());
    }

    #[test]
    fn a_running_container_is_refused_without_force_in_both_modes() {
        for dry in [true, false] {
            let e = engine(true);
            let err = run(&e, args(PREFIX, false, dry)).unwrap_err();
            assert!(err.to_string().contains("is running"), "{err}");
            assert!(e.paths("DELETE").is_empty());
        }
    }

    #[test]
    fn execute_removes_by_id_and_force_is_passed() {
        let e = engine(true);
        let out = run(&e, args(PREFIX, true, false)).unwrap();
        assert!(out.executed && out.running && out.force);
        let deletes = e.targets("DELETE");
        assert_eq!(deletes.len(), 1);
        assert!(
            deletes[0].contains(&format!("/containers/{ID}")),
            "{deletes:?}"
        );
        assert!(deletes[0].contains("force=true"), "{deletes:?}");
    }

    #[test]
    fn a_missing_container_is_an_error() {
        let e = FakeEngine::routed(vec![]);
        let err = run(&e, args(PREFIX, false, true)).unwrap_err();
        assert!(err.to_string().contains("no container with id"), "{err}");
    }

    #[test]
    fn refuses_a_non_admin_caller() {
        for ctx in crate::test_support::non_admins() {
            let err = plugin_toolkit::reactor::block_on(docker_container_delete(
                args(PREFIX, false, true),
                &ctx,
            ))
            .unwrap_err();
            crate::test_support::assert_admin_refusal(&err.to_string());
        }
    }
}
