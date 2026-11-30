//! Fence the optional firmware fast path before publishing a policy mutation.
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::PathBuf, time::Duration};

pub(in crate::control) async fn fence(reason: &str) -> Result<Option<File>> {
    let Some(directory) = std::env::var_os("HONK_MERLIN_GATE").map(PathBuf::from) else {
        return Ok(None);
    };
    let file = File::open(directory.join("lock"))?;
    file.try_lock().context("firmware policy lock busy")?;
    let mut helper = tokio::process::Command::new(directory.join("fence"));
    helper
        .arg(reason)
        .arg(std::process::id().to_string())
        .kill_on_drop(true);
    let status = tokio::time::timeout(Duration::from_secs(15), helper.status())
        .await
        .context("firmware forwarding fence timeout")??;
    ensure!(status.success(), "firmware forwarding fence failed");
    Ok(Some(file))
}
