use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::models::DistributionInspect;
use plugin_toolkit::prelude::*;

use crate::image_ref::repository;

pub const COMPOSE_SERVICE_LABEL: &str = "com.docker.compose.service";

pub fn registry_host(reference: &str) -> String {
    let repo = repository(reference);
    repo.split('/').next().unwrap_or_default().to_string()
}

pub fn auth_secret_name(host: &str) -> String {
    format!("registry.{host}.auth")
}

pub fn parse_credentials(value: &str) -> Option<DockerCredentials> {
    let (username, password) = value.trim().split_once(':')?;
    if username.is_empty() || password.is_empty() {
        return None;
    }
    Some(DockerCredentials {
        username: Some(username.to_string()),
        password: Some(password.to_string()),
        ..Default::default()
    })
}

pub(crate) fn registry_credentials(reference: &str) -> Option<DockerCredentials> {
    let name = auth_secret_name(&registry_host(reference));
    let value = plugin_toolkit::secrets::get(&name).ok().flatten()?;
    parse_credentials(value.expose_secret())
}

pub fn pinned_digest(reference: &str) -> Option<&str> {
    reference.split_once('@').map(|(_, d)| d)
}

pub fn local_digests(repo_digests: &[String], reference: &str) -> Vec<String> {
    let repo = repository(reference);
    repo_digests
        .iter()
        .filter_map(|rd| rd.split_once('@'))
        .filter(|(name, _)| repository(name) == repo)
        .map(|(_, d)| d.to_string())
        .collect()
}

pub fn update_available(local: &[String], remote: Option<&str>) -> Option<bool> {
    let remote = remote?;
    if local.is_empty() {
        return None;
    }
    Some(!local.iter().any(|d| d == remote))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    Index,
    Platform,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDigest {
    pub digest: String,
    pub basis: Basis,
}

pub fn parse_distribution(inspect: &DistributionInspect) -> Result<RemoteDigest> {
    let digest = inspect
        .descriptor
        .digest
        .as_deref()
        .ok_or_else(|| anyhow!("registry returned no digest"))?;
    if !crate::policy::is_digest(digest) {
        bail!("registry returned malformed digest '{digest}'");
    }
    let basis = match inspect.descriptor.media_type.as_deref() {
        Some(
            "application/vnd.oci.image.manifest.v1+json"
            | "application/vnd.docker.distribution.manifest.v2+json"
            | "application/vnd.docker.distribution.manifest.v1+prettyjws",
        ) => Basis::Platform,
        _ => Basis::Index,
    };
    Ok(RemoteDigest {
        digest: digest.to_string(),
        basis,
    })
}

fn remote_err(reference: &str, e: bollard::errors::Error) -> plugin_toolkit::anyhow::Error {
    match e {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 401 | 403,
            message,
        } => anyhow!(
            "{reference}: registry denied access (set secret '{}' for a private image): {message}",
            auth_secret_name(&registry_host(reference))
        ),
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message,
        } => anyhow!("{reference}: not found in registry: {message}"),
        e => anyhow!("{reference}: registry lookup failed: {e}"),
    }
}

pub async fn remote_digest(
    docker: &Docker,
    reference: &str,
    credentials: Option<DockerCredentials>,
) -> Result<RemoteDigest> {
    let inspect = docker
        .inspect_registry_image(reference, credentials)
        .await
        .map_err(|e| remote_err(reference, e))?;
    parse_distribution(&inspect)
}

pub async fn image_repo_digests(
    docker: &Docker,
    image_id: &str,
    reference: &str,
) -> Result<Vec<String>> {
    let image = docker
        .inspect_image(image_id)
        .await
        .map_err(|e| anyhow!("inspect image {image_id}: {e}"))?;
    Ok(local_digests(
        &image.repo_digests.unwrap_or_default(),
        reference,
    ))
}

#[orca::object(args)]
pub struct DockerImageStatusArgs {
    #[arg(long)]
    #[orca(default)]
    pub stack: Option<String>,

    #[arg(long)]
    #[orca(default, rename = "skipStandalone", alias = "skip_standalone")]
    pub skip_standalone: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_engine::{FakeEngine, Route};

    const INDEX: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const OLD: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const AMD64: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

    fn index_body(digest: &str) -> String {
        format!(
            r#"{{"Descriptor":{{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"{digest}","size":1609}},"Platforms":[{{"architecture":"amd64","os":"linux"}},{{"architecture":"arm64","os":"linux"}}]}}"#
        )
    }

    fn manifest_body(digest: &str) -> String {
        format!(
            r#"{{"Descriptor":{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{digest}","size":1000}},"Platforms":[{{"architecture":"amd64","os":"linux"}}]}}"#
        )
    }

    #[test]
    fn repository_puts_explicit_hub_single_names_under_library() {
        assert_eq!(repository("docker.io/nginx"), "docker.io/library/nginx");
        assert_eq!(
            repository("index.docker.io/redis:7"),
            "docker.io/library/redis"
        );
        assert_eq!(
            repository("registry-1.docker.io/redis"),
            "docker.io/library/redis"
        );
        assert_eq!(
            local_digests(&[format!("nginx@{OLD}")], "docker.io/nginx:latest"),
            vec![OLD.to_string()]
        );
    }

    #[test]
    fn credentials_come_from_the_registry_host_secret() {
        assert_eq!(registry_host("nginx"), "docker.io");
        assert_eq!(registry_host("ghcr.io/org/app:1"), "ghcr.io");
        assert_eq!(auth_secret_name("ghcr.io"), "registry.ghcr.io.auth");
        let c = parse_credentials("bot:tok:en\n").unwrap();
        assert_eq!(c.username.as_deref(), Some("bot"));
        assert_eq!(c.password.as_deref(), Some("tok:en"));
        assert!(parse_credentials("nopassword").is_none());
        assert!(parse_credentials(":x").is_none());
    }

    #[test]
    fn local_digests_pick_the_reference_repository() {
        let rd = vec![
            format!("nginx@{OLD}"),
            format!("mirror.example/library/nginx@{AMD64}"),
        ];
        assert_eq!(local_digests(&rd, "nginx:latest"), vec![OLD.to_string()]);
        assert_eq!(
            local_digests(&rd, "docker.io/library/nginx"),
            vec![OLD.to_string()]
        );
        assert!(local_digests(&rd, "ghcr.io/x/nginx").is_empty());
    }

    #[test]
    fn comparison_treats_unknown_as_unknown() {
        let local = vec![INDEX.to_string()];
        assert_eq!(update_available(&local, Some(INDEX)), Some(false));
        assert_eq!(update_available(&local, Some(OLD)), Some(true));
        assert_eq!(update_available(&local, None), None);
        assert_eq!(update_available(&[], Some(INDEX)), None);
        assert_eq!(
            update_available(&[OLD.to_string(), INDEX.to_string()], Some(INDEX)),
            Some(false)
        );
    }

    #[test]
    fn parses_index_and_rejects_missing_or_malformed_digest() {
        let ok: DistributionInspect =
            plugin_toolkit::serde_json::from_str(&index_body(INDEX)).unwrap();
        assert_eq!(
            parse_distribution(&ok).unwrap(),
            RemoteDigest {
                digest: INDEX.to_string(),
                basis: Basis::Index
            }
        );
        let none: DistributionInspect = plugin_toolkit::serde_json::from_str(
            r#"{"Descriptor":{"mediaType":"application/vnd.docker.distribution.manifest.v2+json"},"Platforms":[]}"#,
        )
        .unwrap();
        assert!(parse_distribution(&none).is_err());
        let bad: DistributionInspect =
            plugin_toolkit::serde_json::from_str(&index_body("sha256:zz")).unwrap();
        assert!(parse_distribution(&bad).is_err());
    }

    #[test]
    fn single_manifest_is_platform_basis() {
        let list: DistributionInspect = plugin_toolkit::serde_json::from_str(&format!(
            r#"{{"Descriptor":{{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","digest":"{INDEX}"}},"Platforms":[]}}"#
        ))
        .unwrap();
        assert_eq!(parse_distribution(&list).unwrap().basis, Basis::Index);
        let single: DistributionInspect =
            plugin_toolkit::serde_json::from_str(&manifest_body(AMD64)).unwrap();
        assert_eq!(
            parse_distribution(&single).unwrap(),
            RemoteDigest {
                digest: AMD64.to_string(),
                basis: Basis::Platform
            }
        );
    }

    fn remote(routes: Vec<Route>, reference: &str) -> Result<RemoteDigest> {
        let e = FakeEngine::routed(routes);
        plugin_toolkit::reactor::block_on(remote_digest(&e.client(), reference, None))
    }

    #[test]
    fn remote_digest_is_the_index_digest() {
        let d = remote(
            vec![Route::new(
                "GET",
                "/distribution/lscr.io/linuxserver/sonarr:latest/json",
                200,
                index_body(INDEX),
            )],
            "lscr.io/linuxserver/sonarr:latest",
        )
        .unwrap();
        assert_eq!(d.digest, INDEX);
    }

    #[test]
    fn remote_denied_and_missing_are_errors() {
        let denied = remote(
            vec![Route::new(
                "GET",
                "/distribution/ghcr.io/org/private:1/json",
                401,
                r#"{"message":"unauthorized: authentication required"}"#,
            )],
            "ghcr.io/org/private:1",
        )
        .unwrap_err()
        .to_string();
        assert!(denied.contains("denied access"), "{denied}");
        assert!(denied.contains("registry.ghcr.io.auth"), "{denied}");
        let missing = remote(vec![], "nginx:nope").unwrap_err().to_string();
        assert!(missing.contains("not found"), "{missing}");
    }
}
