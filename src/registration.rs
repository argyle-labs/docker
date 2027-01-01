use std::sync::OnceLock;

use plugin_toolkit::contract::subprocess_env::{EnvProvider, EnvVar};
use plugin_toolkit::contract::topology::{TopologyClaim, TopologyCollector};

use crate::runtime_adapter::DockerAdapter;
use crate::unit_provider::DockerUnitProvider;

pub(crate) fn adapter() -> &'static DockerAdapter {
    static ADAPTER: OnceLock<DockerAdapter> = OnceLock::new();
    ADAPTER.get_or_init(DockerAdapter::new)
}

pub fn unit_provider() -> DockerUnitProvider {
    DockerUnitProvider::new(adapter())
}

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
