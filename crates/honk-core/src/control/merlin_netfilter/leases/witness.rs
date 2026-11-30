//! An independently stored, authenticated prefix of the committed lease rows.
use anyhow::{Context, Result, ensure};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Prefix {
    count: u32,
    digest: [u8; 32],
}

impl Prefix {
    pub(super) fn append(&mut self, slot: u16, sealed: &[u8]) {
        let mut hash = Sha256::new();
        hash.update(self.digest);
        hash.update(slot.to_be_bytes());
        hash.update((sealed.len() as u16).to_be_bytes());
        hash.update(sealed);
        self.digest = hash.finalize().into();
        self.count += 1;
    }
}

pub(super) struct Witness {
    _identity_lock: File,
    directory: File,
    path: PathBuf,
    mac: Hmac<Sha256>,
    first: u16,
    published: Prefix,
}

fn read_exact_file<const N: usize>(file: &mut File) -> Result<[u8; N]> {
    ensure!(
        file.metadata()?.len() == N as u64,
        "invalid witness file size"
    );
    let mut bytes = [0; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn open_private(path: &Path) -> Result<File> {
    super::private(path, false)?;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}

impl Witness {
    pub(super) fn open(
        path: &Path,
        lease_dir: &Path,
        key: &[u8],
        first: u16,
    ) -> Result<(Self, Prefix)> {
        super::private(path, true)?;
        let path = path.canonicalize()?;
        let lease_dir = lease_dir.canonicalize()?;
        ensure!(
            !path.starts_with(&lease_dir) && !lease_dir.starts_with(&path),
            "witness and lease directories must be separate"
        );
        let directory = File::open(&path)?;
        let mut identity_lock = open_private(&path.join("identity"))?;
        identity_lock
            .try_lock()
            .context("another HONK owns the lease witness")?;
        let identity = read_exact_file::<40>(&mut identity_lock)?;
        ensure!(
            &identity[..8] == b"HONKWIT1",
            "invalid lease witness identity"
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
        mac.update(b"HONK-merlin-lease-checkpoint-v1\0");
        mac.update(&identity);
        let mut seed = Sha256::new();
        seed.update(b"HONK-merlin-lease-chain-v1\0");
        seed.update(identity);
        seed.update(first.to_be_bytes());
        let empty = Prefix {
            count: 0,
            digest: seed.finalize().into(),
        };
        let mut witness = Self {
            _identity_lock: identity_lock,
            directory,
            path,
            mac,
            first,
            published: empty,
        };
        witness.published = witness.read_checkpoint()?;
        witness.check_prefix(empty)?;
        // An earlier process can die after rename and before the directory sync.
        // Make the checkpoint we just opened durable before any existing hit.
        witness.directory.sync_all()?;
        Ok((witness, empty))
    }

    fn read_checkpoint(&self) -> Result<Prefix> {
        let bytes = read_exact_file::<70>(&mut open_private(&self.path.join("checkpoint"))?)?;
        let mut mac = self.mac.clone();
        mac.update(&bytes[..38]);
        mac.verify_slice(&bytes[38..])
            .map_err(|_| anyhow::anyhow!("lease witness authentication failed"))?;
        ensure!(
            bytes[..2] == self.first.to_be_bytes(),
            "witness belongs to another lease range"
        );
        let count = u32::from_be_bytes(bytes[2..6].try_into()?);
        ensure!(
            count <= u32::from(super::LAST - self.first) + 1,
            "invalid witnessed lease count"
        );
        Ok(Prefix {
            count,
            digest: bytes[6..38].try_into()?,
        })
    }

    pub(super) fn check_prefix(&self, prefix: Prefix) -> Result<()> {
        ensure!(
            prefix.count != self.published.count || prefix == self.published,
            "published lease history diverges from witness"
        );
        Ok(())
    }

    pub(super) fn published(&self) -> Prefix {
        self.published
    }

    pub(super) fn advance(&mut self, next: Prefix) -> Result<()> {
        ensure!(
            next.count >= self.published.count,
            "lease database predates its witness"
        );
        self.check_prefix(next)?;
        if next == self.published {
            return Ok(());
        }
        let stored = self.read_checkpoint()?;
        if stored == next {
            // A retry after rename must finish the failed directory fsync.
            self.directory.sync_all()?;
            self.published = next;
            return Ok(());
        }
        ensure!(
            stored == self.published,
            "lease witness changed while locked"
        );
        let mut bytes = [0u8; 70];
        bytes[..2].copy_from_slice(&self.first.to_be_bytes());
        bytes[2..6].copy_from_slice(&next.count.to_be_bytes());
        bytes[6..38].copy_from_slice(&next.digest);
        let mut mac = self.mac.clone();
        mac.update(&bytes[..38]);
        bytes[38..].copy_from_slice(&mac.finalize().into_bytes());
        // The exclusive identity lock owns this filename, including any unpublished
        // temporary file left behind by an interrupted previous checkpoint.
        let pending = self.path.join("checkpoint.next");
        match std::fs::remove_file(&pending) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(pending, self.path.join("checkpoint"))?;
        self.directory.sync_all()?;
        self.published = next;
        Ok(())
    }

    pub(super) fn publish_committed(&mut self, next: Prefix) -> Result<()> {
        let mut waiting = false;
        loop {
            match self.advance(next) {
                Err(error)
                    if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                        matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
                    }) =>
                {
                    if !waiting {
                        tracing::warn!(
                            "lease checkpoint waiting for storage; holding unpublished DNS answers"
                        );
                        waiting = true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                result => return result,
            }
        }
    }
}
