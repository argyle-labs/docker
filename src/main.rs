plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::plugin::PluginServer;

use docker as _;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    if plugin_toolkit::privileged::requested() {
        docker::daemon_config::privileged_ops().serve_stdin();
    }
    let mut plugin = PluginServer::named("docker", plugin_toolkit::plugin_version!())
        .tools(["docker."])
        .instance_config::<docker::tools::DockerInstance>()
        .container_runtime(docker::runtime_adapter::DockerAdapter::new())
        .unit(docker::registration::unit_provider())
        .topology(docker::registration::DockerTopology)
        .subprocess_env(docker::registration::DockerEnv)
        .host_reclaim(docker::host_reclaim::DockerReclaim::default())
        .backend(
            docker::engine_state::backup_kind_def(),
            Box::new(docker::engine_state::dispatch_backup),
        );
    for def in docker::deploy::backend_defs() {
        plugin = plugin.backend(def, Box::new(docker::deploy::dispatch));
    }
    plugin.serve()
}
