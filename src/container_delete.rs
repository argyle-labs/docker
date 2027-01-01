use plugin_toolkit::prelude::*;

#[orca::object(args)]
pub struct DockerContainerDeleteArgs {
    #[arg(long)]
    pub id: String,

    #[arg(long)]
    #[orca(default)]
    pub force: bool,

    #[arg(long)]
    #[orca(default, rename = "dryRun")]
    pub dry_run: bool,
}
