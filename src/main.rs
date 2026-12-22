//! docker — orca's Docker Engine + Compose plugin.
//!
//! An out-of-process orca plugin: orca's boot-time scan finds this executable
//! in its install dir, spawns it, and speaks the UDS wire protocol to it. The
//! plugin owns the `docker.` tool namespace plus four typed domain facets
//! (topology / container_runtime / unit / subprocess_env), wired through the
//! toolkit's `Plugin` builder.

plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::plugin::Plugin;

// Force-link the lib's `#[orca_tool]` inventory so its registrations survive
// into the final binary (crate-level ref; a submodule `use` trips unused-import).
use docker as _;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    if plugin_toolkit::privileged::requested() {
        docker::daemon_config::privileged_ops().serve_stdin();
    }
    let mut plugin = Plugin::named("docker")
        .version(env!("CARGO_PKG_VERSION"))
        .tools(["docker."])
        .schema_json(docker::registration::schema_json())
        .container_runtime(docker::runtime_adapter::DockerAdapter::new())
        .unit(docker::registration::unit_provider())
        .topology(docker::registration::DockerTopology)
        .subprocess_env(docker::registration::DockerEnv)
        .diagnostics(docker::registration::DockerDiagnostics);
    for def in docker::deploy::backend_defs() {
        plugin = plugin.backend(def, Box::new(docker::deploy::dispatch));
    }
    plugin.serve(&plugin_toolkit::tool_registry::INVENTORY_DISPATCHER)
}
