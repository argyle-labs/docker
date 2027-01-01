use plugin_toolkit::prelude::*;

pub const RUNTIME_SOCKETS: [&str; 8] = [
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/var/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/var/run/crio/crio.sock",
];

#[orca::object(args)]
pub struct DockerContainerInspectArgs {
    #[arg(long)]
    pub container: String,
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_raw_inspect_gate_ranks_roles_instead_of_matching_admin_exactly() {
        use crate::test_support::{caller, test_ctx};
        let gate = |role: &str| {
            crate::execute::require_admin(
                "docker.container_inspect_raw",
                &test_ctx().with_auth(caller(role)),
            )
        };
        gate("admin").unwrap();
        gate("super-admin").unwrap();
        for role in ["read", "superadmin", "root"] {
            crate::test_support::assert_admin_refusal(&gate(role).unwrap_err().to_string());
        }
    }
}
