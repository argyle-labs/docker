use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value};

use crate::execute;

const TOOL: &str = "docker.daemon_config";
const UPDATE_TOOL: &str = "docker.daemon_config_update";
const MIRRORS: &str = "registry-mirrors";
const INSECURE: &str = "insecure-registries";
const LOOPBACK_CIDRS: [&str; 2] = ["127.0.0.0/8", "::1/128"];
const DOCKER_HUB: &str = "docker.io";
const UNAVAILABLE: [&str; 2] = [
    "daemon.json keys other than registry-mirrors and insecure-registries: the Docker Engine API does not expose the daemon config file",
    "Unraid's persisted DOCKER_OPTS in /boot/config/docker.cfg: the Unraid GraphQL API has no docker daemon settings",
];
const NO_API: &str = "no official API can change the docker daemon config: the Docker Engine API has no endpoint that writes daemon settings, and the Unraid GraphQL API exposes no docker daemon settings";

pub fn running_flags(info: &bollard::models::SystemInfo) -> Map<String, Value> {
    let mut m = Map::new();
    let Some(reg) = &info.registry_config else {
        return m;
    };
    let mirrors: Vec<String> = reg
        .mirrors
        .iter()
        .flatten()
        .map(|u| u.trim_end_matches('/').to_owned())
        .collect();
    let mut insecure: Vec<String> = reg
        .insecure_registry_cidrs
        .iter()
        .flatten()
        .filter(|c| !LOOPBACK_CIDRS.contains(&c.as_str()))
        .cloned()
        .collect();
    let mut hosts: Vec<String> = reg
        .index_configs
        .iter()
        .flatten()
        .filter(|(name, i)| i.secure == Some(false) && name.as_str() != DOCKER_HUB)
        .map(|(name, _)| name.clone())
        .collect();
    hosts.sort();
    insecure.extend(hosts);
    if !mirrors.is_empty() {
        m.insert(MIRRORS.into(), mirrors.into());
    }
    if !insecure.is_empty() {
        m.insert(INSECURE.into(), insecure.into());
    }
    m
}

pub fn detail(info: &bollard::models::SystemInfo) -> DaemonConfigDetail {
    DaemonConfigDetail {
        source: "docker engine /info".into(),
        effective: plugin_toolkit::scrub::redact_json(Value::Object(running_flags(info))),
        unavailable: UNAVAILABLE.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[orca_struct(args)]
pub struct DockerDaemonConfigArgs {}

#[orca_struct]
#[serde(rename_all = "camelCase")]
#[derive(Debug)]
pub struct DaemonConfigDetail {
    pub source: String,
    /// `registry-mirrors` / `insecure-registries` as dockerd runs with them.
    pub effective: Value,
    /// Daemon settings no official API exposes.
    pub unavailable: Vec<String>,
}

/// **Read the Docker daemon config** dockerd runs with, from the Docker
/// Engine API (`/info`): `registry-mirrors` and `insecure-registries`.
/// `unavailable` lists the settings no official API exposes.
#[orca_tool(
    domain = "docker",
    verb = "daemon_config",
    local_only = true,
    role = "admin",
    execute_gated = false
)]
async fn docker_daemon_config(
    _args: DockerDaemonConfigArgs,
    ctx: &ToolCtx,
) -> Result<DaemonConfigDetail> {
    execute::require_admin(TOOL, ctx)?;
    let docker = crate::registration::adapter()
        .client()
        .map_err(|e| anyhow!("{TOOL}: {e}"))?;
    let info = docker
        .info()
        .await
        .with_context(|| format!("{TOOL}: docker engine /info"))?;
    Ok(detail(&info))
}

#[orca_struct(args)]
pub struct DockerDaemonConfigUpdateArgs {
    /// Replaces `registry-mirrors`. Comma-separated on the CLI.
    #[arg(long, value_delimiter = ',')]
    #[serde(default)]
    pub registry_mirrors: Option<Vec<String>>,
    /// Replaces `insecure-registries`. Comma-separated on the CLI.
    #[arg(long, value_delimiter = ',')]
    #[serde(default)]
    pub insecure_registries: Option<Vec<String>>,
    #[arg(long)]
    #[serde(default)]
    pub restart: bool,
    #[arg(long)]
    #[serde(default, rename = "dryRun", alias = "dry_run")]
    pub dry_run: bool,
}

#[orca_struct]
#[serde(rename_all = "camelCase")]
#[derive(Debug)]
pub struct DaemonConfigUpdateOutput {}

/// **Update the Docker daemon config**: always refused. No official API can
/// change it (the Docker Engine API has no daemon-settings write; the Unraid
/// GraphQL API has no docker daemon settings), and orca edits no host files.
#[orca_tool(
    domain = "docker",
    verb = "daemon_config_update",
    local_only = true,
    role = "admin",
    execute_gated = false
)]
async fn docker_daemon_config_update(
    _args: DockerDaemonConfigUpdateArgs,
    ctx: &ToolCtx,
) -> Result<DaemonConfigUpdateOutput> {
    execute::require_admin(UPDATE_TOOL, ctx)?;
    bail!("{UPDATE_TOOL}: {NO_API}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{admin, assert_admin_refusal, non_admins};
    use plugin_toolkit::reactor::block_on;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn running_flags_come_from_the_engine_registry_config() {
        let info: bollard::models::SystemInfo = plugin_toolkit::serde_json::from_value(json!({
            "RegistryConfig": {
                "Mirrors": ["http://10.0.0.10:5000/"],
                "InsecureRegistryCIDRs": ["127.0.0.0/8", "::1/128", "10.0.0.0/8"],
                "IndexConfigs": {
                    "docker.io": {"Name": "docker.io", "Secure": false, "Official": true},
                    "10.0.0.10:5000": {"Name": "10.0.0.10:5000", "Secure": false},
                    "a:1": {"Name": "a:1", "Secure": false},
                    "secure:1": {"Name": "secure:1", "Secure": true}
                }
            }
        }))
        .unwrap();
        assert_eq!(
            Value::Object(running_flags(&info)),
            json!({
                MIRRORS: ["http://10.0.0.10:5000"],
                INSECURE: ["10.0.0.0/8", "10.0.0.10:5000", "a:1"],
            })
        );
        let d = detail(&info);
        assert_eq!(d.source, "docker engine /info");
        assert_eq!(d.effective[MIRRORS], json!(["http://10.0.0.10:5000"]));
        assert_eq!(d.unavailable.len(), UNAVAILABLE.len());
    }

    #[test]
    fn defaults_alone_report_no_flags() {
        assert!(running_flags(&bollard::models::SystemInfo::default()).is_empty());
        let info: bollard::models::SystemInfo = plugin_toolkit::serde_json::from_value(json!({
            "RegistryConfig": {
                "InsecureRegistryCIDRs": ["127.0.0.0/8", "::1/128"],
                "IndexConfigs": {"docker.io": {"Name": "docker.io", "Secure": true}}
            }
        }))
        .unwrap();
        assert!(running_flags(&info).is_empty());
    }

    #[test]
    fn detail_round_trips() {
        let d = detail(&bollard::models::SystemInfo::default());
        let text = plugin_toolkit::serde_json::to_string(&d).unwrap();
        let back: DaemonConfigDetail = plugin_toolkit::serde_json::from_str(&text).unwrap();
        assert_eq!(back.effective, json!({}));
        assert_eq!(back.unavailable, d.unavailable);
    }

    #[test]
    fn update_is_refused_with_the_api_gap() {
        let args: DockerDaemonConfigUpdateArgs =
            plugin_toolkit::serde_json::from_value(json!({"registry_mirrors": ["https://m"]}))
                .unwrap();
        let err = block_on(docker_daemon_config_update(args, &admin()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no official API"), "{err}");
    }

    #[test]
    fn non_admins_are_refused() {
        for ctx in non_admins() {
            let err = block_on(docker_daemon_config(DockerDaemonConfigArgs {}, &ctx)).unwrap_err();
            assert_admin_refusal(&err.to_string());
            let args: DockerDaemonConfigUpdateArgs =
                plugin_toolkit::serde_json::from_value(json!({"dryRun": true})).unwrap();
            let err = block_on(docker_daemon_config_update(args, &ctx)).unwrap_err();
            assert_admin_refusal(&err.to_string());
        }
    }
}
