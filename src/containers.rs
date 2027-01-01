#![allow(clippy::disallowed_types)]

use plugin_toolkit::anyhow;
use plugin_toolkit::serde::{Deserialize, Serialize};
use plugin_toolkit::serde_json::{self, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "plugin_toolkit::serde")]
pub struct ContainerSummary {
    #[serde(default, rename = "ID", alias = "Id")]
    pub id: String,
    #[serde(default, rename = "Names")]
    pub names: String,
    #[serde(default, rename = "Image")]
    pub image: String,
    #[serde(default, rename = "Status")]
    pub status: String,
    #[serde(default, rename = "State")]
    pub state: String,
    #[serde(default, rename = "Ports")]
    pub ports: String,
}

pub async fn list(all: bool) -> anyhow::Result<Vec<ContainerSummary>> {
    let mut args: Vec<&str> = vec!["ps", "--format", "{{json .}}"];
    if all {
        args.push("--all");
    }
    let out = super::run(&args).await?;
    let mut result = Vec::new();
    for line in out.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str::<ContainerSummary>(line) {
            Ok(c) => result.push(c),
            Err(_) => continue,
        }
    }
    Ok(result)
}

pub async fn inspect(container: &str) -> anyhow::Result<Value> {
    if container.is_empty() {
        anyhow::bail!("missing 'container'");
    }
    let out = super::run(&["inspect", "--type", "container", container]).await?;
    Ok(serde_json::from_str(&out)?)
}

pub fn is_not_found(err: &anyhow::Error) -> bool {
    err.to_string().to_lowercase().contains("no such container")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vanished_container_is_not_found() {
        for msg in [
            "Error response from daemon: No such container: 0123abcd",
            "Error: inspecting object: no such container 0123abcd",
        ] {
            assert!(is_not_found(&anyhow::anyhow!("{msg}")), "{msg}");
        }
    }

    #[test]
    fn other_errors_are_not_not_found() {
        for msg in [
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
            "permission denied while trying to connect to the Docker daemon socket",
            "Error: No such image: 0123abcd",
        ] {
            assert!(!is_not_found(&anyhow::anyhow!("{msg}")), "{msg}");
        }
    }
}
