use std::collections::BTreeMap;

pub const MANAGED: &str = "orca.managed";
pub const OWNER: &str = "orca.owner";
pub const STACK: &str = "orca.stack";
pub const SERVICE: &str = "orca.service";
pub const UNIT: &str = "orca.unit";
pub const MOUNT: &str = "orca.mount";

pub const ROLE: &str = "orca.role";

pub const ANONYMOUS_VOLUME_LABEL: &str = "com.docker.volume.anonymous";
pub const COMPOSE_PROJECT_LABEL: &str = "com.docker.compose.project";
pub const COMPOSE_VOLUME_LABEL: &str = "com.docker.compose.volume";

pub const OWNER_DOCKER: &str = "docker";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
    pub owner: String,
    pub stack: String,
    pub service: Option<String>,
    pub unit: Option<String>,
    pub mount: Option<String>,
}

impl Labels {
    pub fn for_(owner: &str, stack: &str, service: Option<&str>, unit: Option<&str>) -> Self {
        Self {
            owner: owner.to_string(),
            stack: stack.to_string(),
            service: service.map(str::to_string),
            unit: unit.map(str::to_string),
            mount: None,
        }
    }

    pub fn with_mount(mut self, path: &str) -> Self {
        self.mount = Some(path.to_string());
        self
    }

    pub fn to_map(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::from([
            (MANAGED.to_string(), "true".to_string()),
            (OWNER.to_string(), self.owner.clone()),
            (STACK.to_string(), self.stack.clone()),
        ]);
        for (key, value) in [
            (SERVICE, &self.service),
            (UNIT, &self.unit),
            (MOUNT, &self.mount),
        ] {
            if let Some(v) = value {
                m.insert(key.to_string(), v.clone());
            }
        }
        m
    }
}

pub fn is_managed<'a>(mut labels: impl Iterator<Item = (&'a String, &'a String)>) -> bool {
    labels.any(|(k, v)| k == MANAGED && v == "true")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_carry_the_contract_keys_and_omit_unknown_ones() {
        let m = Labels::for_(OWNER_DOCKER, "media", Some("app"), None)
            .with_mount("/data")
            .to_map();
        assert_eq!(m[MANAGED], "true");
        assert_eq!(m[OWNER], "docker");
        assert_eq!(m[STACK], "media");
        assert_eq!(m[SERVICE], "app");
        assert_eq!(m[MOUNT], "/data");
        assert!(!m.contains_key(UNIT));
        assert!(is_managed(m.iter()));
    }
}
