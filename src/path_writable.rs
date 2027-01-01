use plugin_toolkit::prelude::*;

#[orca::object(args)]
pub struct DockerPathWritableArgs {
    #[arg(long)]
    pub path: String,
}
