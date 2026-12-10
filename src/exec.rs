//! Waiting on an Engine API exec for its exit status.

use bollard::Docker;
use plugin_toolkit::prelude::*;

const POLL: std::time::Duration = std::time::Duration::from_millis(100);

pub(crate) async fn wait_exit(docker: &Docker, id: &str, polls: u32) -> Result<Option<i64>> {
    for _ in 0..polls.max(1) {
        if let Some(code) = exited(docker, id).await? {
            return Ok(Some(code));
        }
        plugin_toolkit::time::sleep(POLL).await;
    }
    Ok(None)
}

pub(crate) async fn wait_exit_until(
    docker: &Docker,
    id: &str,
    deadline: std::time::Instant,
) -> Result<Option<i64>> {
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match plugin_toolkit::time::timeout(left.max(POLL), exited(docker, id)).await {
            Some(Ok(Some(code))) => return Ok(Some(code)),
            Some(Err(e)) => return Err(e),
            None => return Ok(None),
            Some(Ok(None)) if left.is_zero() => return Ok(None),
            Some(Ok(None)) => plugin_toolkit::time::sleep(POLL.min(left)).await,
        }
    }
}

async fn exited(docker: &Docker, id: &str) -> Result<Option<i64>> {
    let inspected = docker
        .inspect_exec(id)
        .await
        .map_err(|e| anyhow!("inspect exec {id}: {e}"))?;
    if inspected.running != Some(false) {
        return Ok(None);
    }
    inspected
        .exit_code
        .map(Some)
        .ok_or_else(|| anyhow!("exec {id} finished without an exit code"))
}
