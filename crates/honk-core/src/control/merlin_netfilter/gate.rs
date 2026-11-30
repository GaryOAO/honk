//! Fence the optional firmware fast path before publishing a policy mutation.
use crate::control::ControlCommand;
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::PathBuf, time::Duration};

pub(in crate::control) async fn fence(command: &ControlCommand) -> Result<Option<File>> {
    let Some(directory) = std::env::var_os("HONK_MERLIN_GATE").map(PathBuf::from) else {
        return Ok(None);
    };
    let reason = match command {
        ControlCommand::SetSelector { .. } => "selection",
        #[cfg(feature = "clash-api")]
        ControlCommand::SetRuntimeMode { .. } => "mode",
        ControlCommand::ReloadConfig { .. } | ControlCommand::MergeSubscription { .. } => "config",
        ControlCommand::NetworkChanged | ControlCommand::Shutdown => return Ok(None),
    };
    let file = File::open(directory.join("lock"))?;
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(()),
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
            }
        }
    })
    .await
    .context("firmware policy lock timeout")??;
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
