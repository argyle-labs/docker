#![allow(clippy::disallowed_types)]

use std::collections::HashMap;

use bollard::Docker;
use bollard::models::{ContainerInspectResponse, ContainerSummary};
use bollard::query_parameters::{InspectContainerOptionsBuilder, ListContainersOptionsBuilder};
use plugin_toolkit::prelude::*;

use crate::image_ref::{repository, written_repository};
use crate::labels::COMPOSE_PROJECT_LABEL;

const COMPOSE_SERVICE_LABEL: &str = "com.docker.compose.service";

pub fn pin(reference: &str, repo_digests: &[String]) -> std::result::Result<String, String> {
    if reference.contains("@sha256:") {
        return Ok(reference.to_owned());
    }
    let repo = repository(reference);
    let found = repo_digests
        .iter()
        .find(|d| repository(d) == repo)
        .and_then(|d| d.split_once('@'));
    match found {
        Some((_, digest)) => Ok(format!("{}@{digest}", written_repository(reference))),
        None if repo_digests.is_empty() => {
            Err("no registry digest: built locally or never pulled".into())
        }
        None => Err(format!(
            "no digest for '{repo}' among {}",
            repo_digests.join(", ")
        )),
    }
}

#[orca::object(rename_all = "camelCase", eq)]
pub struct PinnedImage {
    pub service: String,
    pub container: String,

    pub image: String,

    #[orca(default)]
    pub pinned: Option<String>,
    #[orca(default)]
    pub problem: Option<String>,
}

#[orca::object(rename_all = "camelCase", eq, default)]
pub struct StackManifest {
    pub stack: String,
    pub images: Vec<PinnedImage>,

    pub complete: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StackContainer {
    pub name: String,
    pub service: String,
    pub reference: String,
    pub image_id: String,
}

impl StackContainer {
    pub fn from_inspect(c: &ContainerInspectResponse) -> Self {
        let config = c.config.as_ref();
        StackContainer {
            name: c
                .name
                .as_deref()
                .unwrap_or_default()
                .trim_start_matches('/')
                .to_owned(),
            service: config
                .and_then(|cfg| cfg.labels.as_ref())
                .and_then(|l| l.get(COMPOSE_SERVICE_LABEL))
                .cloned()
                .unwrap_or_default(),
            reference: config.and_then(|cfg| cfg.image.clone()).unwrap_or_default(),
            image_id: c.image.clone().unwrap_or_default(),
        }
    }
}

pub fn images(
    containers: &[StackContainer],
    digests: &HashMap<String, std::result::Result<Vec<String>, String>>,
) -> Vec<PinnedImage> {
    let mut out: Vec<PinnedImage> = containers
        .iter()
        .map(|c| {
            let pinned = match digests.get(&c.image_id) {
                Some(Err(e)) => Err(e.clone()),
                found => pin(
                    &c.reference,
                    found
                        .and_then(|d| d.as_ref().ok())
                        .map_or(&[][..], Vec::as_slice),
                ),
            };
            let (pinned, problem) = match pinned {
                Ok(p) => (Some(p), None),
                Err(e) => (None, Some(e)),
            };
            PinnedImage {
                service: c.service.clone(),
                container: c.name.clone(),
                image: c.reference.clone(),
                pinned,
                problem,
            }
        })
        .collect();
    out.sort_by(|a, b| (&a.service, &a.container).cmp(&(&b.service, &b.container)));
    out
}

pub(crate) async fn containers_of(docker: &Docker, stack: &str) -> Result<Vec<ContainerSummary>> {
    let filters = HashMap::from([(
        "label".to_string(),
        vec![format!("{COMPOSE_PROJECT_LABEL}={stack}")],
    )]);
    docker
        .list_containers(Some(
            ListContainersOptionsBuilder::new()
                .all(true)
                .filters(&filters)
                .build(),
        ))
        .await
        .map_err(|e| anyhow!("list containers: {e}"))
}

pub async fn collect(docker: &Docker, stack: &str) -> Result<StackManifest> {
    let summaries = containers_of(docker, stack).await?;
    if summaries.is_empty() {
        bail!("no containers carry {COMPOSE_PROJECT_LABEL}={stack}");
    }
    let mut containers = Vec::new();
    for id in summaries.iter().filter_map(|c| c.id.as_deref()) {
        let opts = InspectContainerOptionsBuilder::new().build();
        match docker.inspect_container(id, Some(opts)).await {
            Ok(c) => containers.push(StackContainer::from_inspect(&c)),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(e) => bail!("inspect container {id}: {e}"),
        }
    }
    let mut digests = HashMap::new();
    for c in &containers {
        if digests.contains_key(&c.image_id) {
            continue;
        }
        let found = docker
            .inspect_image(&c.image_id)
            .await
            .map(|i| i.repo_digests.unwrap_or_default())
            .map_err(|e| format!("inspect image {}: {e}", c.image_id));
        digests.insert(c.image_id.clone(), found);
    }
    let images = images(&containers, &digests);
    Ok(StackManifest {
        stack: stack.to_owned(),
        complete: images.iter().all(|i| i.pinned.is_some()),
        images,
    })
}

#[orca::object(args)]
pub struct DockerStackManifestArgs {
    #[arg(long)]
    pub stack: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_by_the_matching_repository_digest() {
        let d = vec![
            "docker.io/library/redis@sha256:aaa".to_string(),
            "mirror.local/redis@sha256:bbb".to_string(),
        ];
        assert_eq!(pin("redis:latest", &d).unwrap(), "redis@sha256:aaa");
        assert_eq!(
            pin("mirror.local/redis:7", &d).unwrap(),
            "mirror.local/redis@sha256:bbb"
        );
        assert_eq!(pin("app@sha256:ccc", &[]).unwrap(), "app@sha256:ccc");
    }

    #[test]
    fn a_local_build_cannot_be_pinned() {
        assert!(pin("myapp:dev", &[]).unwrap_err().contains("built locally"));
        assert!(pin("other:1", &["redis@sha256:a".into()]).is_err());
    }

    fn container(name: &str, service: &str, reference: &str, id: &str) -> StackContainer {
        StackContainer {
            name: name.into(),
            service: service.into(),
            reference: reference.into(),
            image_id: id.into(),
        }
    }

    #[test]
    fn every_replica_gets_an_entry() {
        let cs = [
            container("web-2", "web", "nginx:latest", "sha256:1"),
            container("web-1", "web", "nginx:latest", "sha256:1"),
            container("app-1", "app", "app:dev", "sha256:2"),
            container("db-1", "db", "postgres:16", "sha256:3"),
        ];
        let digests = HashMap::from([
            (
                "sha256:1".to_string(),
                Ok(vec!["nginx@sha256:n".to_string()]),
            ),
            (
                "sha256:3".to_string(),
                Err("inspect image sha256:3: gone".to_string()),
            ),
        ]);
        let got = images(&cs, &digests);
        let names: Vec<&str> = got.iter().map(|i| i.container.as_str()).collect();
        assert_eq!(names, ["app-1", "db-1", "web-1", "web-2"]);
        assert!(got[0].problem.as_deref().unwrap().contains("built locally"));
        assert_eq!(
            got[1].problem.as_deref(),
            Some("inspect image sha256:3: gone"),
            "one failed image does not abort the rest"
        );
        assert_eq!(got[3].pinned.as_deref(), Some("nginx@sha256:n"));
    }

    #[test]
    fn the_reference_comes_from_config_image_not_the_resolved_id() {
        use bollard::models::ContainerConfig;
        let c = ContainerInspectResponse {
            name: Some("/media-web-1".into()),
            image: Some("sha256:abc".into()),
            config: Some(ContainerConfig {
                image: Some("nginx:1.27".into()),
                labels: Some(HashMap::from([(
                    COMPOSE_SERVICE_LABEL.to_string(),
                    "web".to_string(),
                )])),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            StackContainer::from_inspect(&c),
            container("media-web-1", "web", "nginx:1.27", "sha256:abc")
        );
    }

    #[test]
    fn index_docker_io_names_the_hub() {
        let d = vec!["index.docker.io/library/redis@sha256:a".to_string()];
        assert_eq!(pin("redis:7", &d).unwrap(), "redis@sha256:a");
        assert_eq!(
            pin("docker.io/library/redis:7", &d).unwrap(),
            "docker.io/library/redis@sha256:a"
        );
    }
}
