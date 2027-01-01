#![allow(clippy::disallowed_types)]

use plugin_toolkit::prelude::*;

#[orca::object(args)]
pub struct DockerManageabilityAuditArgs {
    #[arg(long)]
    #[orca(default)]
    pub exec_probe: bool,
}
