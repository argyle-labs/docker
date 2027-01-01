use plugin_toolkit::serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(crate = "plugin_toolkit::serde")]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Colima,
    Desktop,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "plugin_toolkit::serde")]
pub struct EngineStatus {
    pub engine: Engine,
    pub running: bool,
}
