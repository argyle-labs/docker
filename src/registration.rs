//! Domain-backend wrappers for the hybrid export.
//!
//! docker contributes four typed facets to orca's `contract` registries,
//! wired up via the toolkit's `Plugin` builder in `main.rs`:
//!
//! - `topology` ([`DockerTopology`]) — one [`TopologyClaim`] per container with
//!   its network MACs, for fleet parent-host nesting.
//! - `container_runtime` ([`DockerAdapter`]) — the bollard-backed
//!   [`RuntimeAdapter`] that drives orca's self-healing reconciler. This is the
//!   seam that keeps bollard in the plugin and out of orca core.
//! - `unit` ([`DockerUnitProvider`]) — the declarative container/stack unit
//!   surface.
//! - `subprocess_env` ([`DockerEnv`]) — exposes `DOCKER_HOST` for the active
//!   runtime to every subprocess orca spawns (MCP servers).
//! - `diagnostics` ([`DockerDiagnostics`]) — the data-root disk and buildx
//!   builder checks of [`crate::buildkit_guard`], report-only.

use std::sync::OnceLock;

use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, RepairArgs, RepairOutcome,
};
use plugin_toolkit::contract::subprocess_env::{EnvProvider, EnvVar};
use plugin_toolkit::contract::topology::{TopologyClaim, TopologyCollector};

use crate::runtime_adapter::DockerAdapter;
use crate::unit_provider::DockerUnitProvider;

/// Process-wide docker adapter used to back the [`DockerUnitProvider`], which
/// borrows a `'static` adapter. The `container_runtime` facet gets its own
/// owned adapter (construction does no I/O; the bollard client is lazy).
pub(crate) fn adapter() -> &'static DockerAdapter {
    static ADAPTER: OnceLock<DockerAdapter> = OnceLock::new();
    ADAPTER.get_or_init(DockerAdapter::new)
}

/// Build the `unit` facet provider, borrowing the process-wide adapter.
pub fn unit_provider() -> DockerUnitProvider {
    DockerUnitProvider::new(adapter())
}

/// `topology` facet: wraps the free [`crate::topology::collect_claims`].
pub struct DockerTopology;

#[plugin_toolkit::async_trait::async_trait]
impl TopologyCollector for DockerTopology {
    fn name(&self) -> &str {
        "docker"
    }
    async fn collect_claims(&self) -> plugin_toolkit::anyhow::Result<Vec<TopologyClaim>> {
        crate::topology::collect_claims().await
    }
}

/// `subprocess_env` facet: expose `DOCKER_HOST`, resolved through the full
/// fallback chain (registered runtime → colima → well-known socket). This is
/// what lets an unconfigured Unraid host — where no runtime is registered but
/// the engine listens on the standard socket — still inject a concrete
/// `DOCKER_HOST` into a docker-based MCP subprocess. Returns an empty set only
/// when nothing is discoverable (the subprocess then uses its default).
pub struct DockerEnv;

impl EnvProvider for DockerEnv {
    fn name(&self) -> &str {
        "docker"
    }
    fn env(&self) -> plugin_toolkit::anyhow::Result<Vec<EnvVar>> {
        Ok(match crate::tools::resolve_docker_host()? {
            Some(host) => vec![EnvVar {
                key: "DOCKER_HOST".to_string(),
                value: host,
            }],
            None => Vec::new(),
        })
    }
}

/// `diagnostics` facet: [`crate::buildkit_guard`] detection with its default
/// limits. Cleanup runs only through the admin-gated `docker.buildkit_guard`:
/// a facet repair carries no caller to check.
pub struct DockerDiagnostics;

impl DiagnosticsProvider for DockerDiagnostics {
    fn name(&self) -> &str {
        crate::buildkit_guard::PROVIDER
    }

    fn diagnose(
        &self,
        _args: DiagnoseArgs,
    ) -> BoxFuture<'_, plugin_toolkit::anyhow::Result<Vec<Finding>>> {
        Box::pin(crate::buildkit_guard::run(
            &crate::buildkit_guard::Limits::DEFAULT,
            false,
            crate::buildkit_guard::deadline(),
        ))
    }

    fn repair(
        &self,
        args: RepairArgs,
    ) -> BoxFuture<'_, plugin_toolkit::anyhow::Result<RepairOutcome>> {
        Box::pin(async move {
            Ok(RepairOutcome {
                id: args.repair_id,
                provider: self.name().to_string(),
                ok: false,
                message: "run docker.buildkit_guard as an admin to clean up".to_string(),
            })
        })
    }
}

/// The plugin-scoped SQL schema orca declares in the Hello handshake: the
/// `docker.stacks` table (physical `plug__docker__stacks`), mirroring
/// [`crate::stacks::StackRow`] with `name` as the natural key,
/// `docker.volume_policies`, mirroring
/// [`crate::volume_coverage::VolumePolicy`] keyed `<stack>/<volume>`, and
/// `docker.runtime_settings`, each runtime's socket, host, url,
/// `stacks_root` and `data_roots` keyed by runtime name.
pub fn schema_json() -> String {
    r#"{"namespace":"docker","tables":[{"table":"stacks","columns":[{"name":"name","sql_type":"TEXT","not_null":true,"primary_key":true},{"name":"dir","sql_type":"TEXT","not_null":true},{"name":"file","sql_type":"TEXT","not_null":true},{"name":"enabled","sql_type":"INTEGER","not_null":true,"default":"1"},{"name":"allow","sql_type":"TEXT"},{"name":"files","sql_type":"TEXT"},{"name":"env_files","sql_type":"TEXT"},{"name":"project","sql_type":"TEXT"}]},{"table":"volume_policies","columns":[{"name":"id","sql_type":"TEXT","not_null":true,"primary_key":true},{"name":"stack","sql_type":"TEXT","not_null":true},{"name":"volume","sql_type":"TEXT","not_null":true},{"name":"strategy","sql_type":"TEXT","not_null":true},{"name":"service","sql_type":"TEXT"},{"name":"command","sql_type":"TEXT"}]},{"table":"runtime_settings","columns":[{"name":"name","sql_type":"TEXT","not_null":true,"primary_key":true},{"name":"socket_path","sql_type":"TEXT"},{"name":"host","sql_type":"TEXT"},{"name":"url","sql_type":"TEXT"},{"name":"stacks_root","sql_type":"TEXT"},{"name":"data_roots","sql_type":"TEXT"},{"name":"discovery_roots","sql_type":"TEXT"},{"name":"registries","sql_type":"TEXT"}]}]}"#.to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn schema_declares_every_table() {
        let v: plugin_toolkit::serde_json::Value =
            plugin_toolkit::serde_json::from_str(&super::schema_json()).unwrap();
        let tables: Vec<_> = v["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["table"].as_str().unwrap())
            .collect();
        assert_eq!(
            tables,
            vec!["stacks", "volume_policies", "runtime_settings"]
        );
    }

    #[test]
    fn host_update_is_not_a_tool() {
        let manifest = plugin_toolkit::tool_manifest::manifest_for("docker.");
        assert!(manifest.contains("docker.stack_wait_healthy"), "{manifest}");
        assert!(!manifest.contains("host_update"), "{manifest}");
    }
}
