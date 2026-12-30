//! docker — orca's Docker Engine + Compose plugin.
//!
//! An out-of-process orca plugin: orca's boot-time scan finds this executable
//! in its install dir, spawns it, and speaks the UDS wire protocol to it. The
//! plugin registers no tools: it serves typed seams only (container_runtime,
//! unit, topology, subprocess_env, host_reclaim, the `docker-engine` backup
//! kind and the deploy target), wired through the toolkit's `Plugin` builder.

plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    if plugin_toolkit::privileged::requested() {
        docker::daemon_config::privileged_ops().serve_stdin();
    }
    let mut plugin = Plugin::named("docker")
        .schema_json(docker::registration::schema_json())
        .container_runtime(docker::runtime_adapter::DockerAdapter::new())
        .unit(docker::registration::unit_provider())
        .topology(docker::registration::DockerTopology)
        .subprocess_env(docker::registration::DockerEnv)
        .host_reclaim(docker::host_reclaim::DockerReclaim::default())
        .backend(
            docker::lifecycle::backup_backend_def(),
            Box::new(docker::lifecycle::backup_dispatcher),
        );
    for def in docker::deploy::backend_defs() {
        plugin = plugin.backend(def, Box::new(docker::deploy::dispatch));
    }
    plugin.serve()
}
