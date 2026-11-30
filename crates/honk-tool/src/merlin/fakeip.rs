//! Names live in RAM. The durable ledger only counts allocated blocks and contains no names.
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

const V4: u32 = u32::from_be_bytes([198, 19, 0, 0]);
const V6: u128 = 0xfd53_484f_4e4b_0000_0000_0000_0000_0000;
const BLOCK: usize = 256;
const MAX_NAMES: usize = 4096;

pub(super) fn slot(ip: IpAddr) -> Option<u16> {
    match ip {
        IpAddr::V4(ip) if u32::from(ip) >> 16 == V4 >> 16 => Some(u32::from(ip) as u16),
        IpAddr::V6(ip) if u128::from(ip) >> 16 == V6 >> 16 => Some(u128::from(ip) as u16),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().and_then(|v4| slot(v4.into())),
        _ => None,
    }
}

pub(super) struct Ledger {
    file: File,
    blocks: usize,
    failed: bool,
}

pub(super) struct Names {
    next: usize,
    end: usize,
    by_name: HashMap<Arc<str>, u16>,
    by_slot: HashMap<u16, Arc<str>>,
}

impl Ledger {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut ledger = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .context("open pre-created Merlin allocation ledger")?;
        let meta = ledger.metadata()?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "ledger must be a private regular file"
        );
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        ledger.try_lock().context("lock Merlin allocation ledger")?;
        let mut raw = Vec::new();
        (&mut ledger).take(257).read_to_end(&mut raw)?;
        ensure!(
            raw.len() <= 256 && raw.iter().all(|&b| b == b'+'),
            "invalid allocation ledger"
        );
        let blocks = raw.len();
        Ok(Self {
            file: ledger,
            blocks,
            failed: false,
        })
    }

    pub(super) fn reserve(&mut self) -> Result<std::ops::Range<usize>> {
        ensure!(
            !self.failed && self.blocks < 256,
            "allocation ledger exhausted or unavailable"
        );
        if let Err(e) = self
            .file
            .write_all(b"+")
            .and_then(|()| self.file.sync_all())
        {
            self.failed = true;
            bail!("could not commit address block: {e}");
        }
        let start = self.blocks * BLOCK;
        self.blocks += 1;
        Ok(start.max(1)..(self.blocks * BLOCK).min(u16::MAX as usize))
    }
}

impl Names {
    pub(super) fn new() -> Self {
        Self {
            next: 0,
            end: 0,
            by_name: HashMap::new(),
            by_slot: HashMap::new(),
        }
    }
    pub(super) fn publish(&mut self, range: std::ops::Range<usize>) {
        self.next = range.start;
        self.end = range.end;
    }
    pub(super) fn lookup(&self, id: u16) -> Option<&str> {
        self.by_slot.get(&id).map(AsRef::as_ref)
    }
    pub(super) fn address(&mut self, name: &str, ipv6: bool) -> Result<Option<IpAddr>> {
        let id = if let Some(&existing) = self.by_name.get(name) {
            existing
        } else {
            ensure!(self.by_name.len() < MAX_NAMES, "name table is full");
            if self.next == self.end {
                return Ok(None);
            }
            let id = self.next as u16;
            self.next += 1;
            let name: Arc<str> = Arc::from(name);
            self.by_name.insert(name.clone(), id);
            self.by_slot.insert(id, name);
            id
        };
        Ok(Some(if ipv6 {
            Ipv6Addr::from(V6 | u128::from(id)).into()
        } else {
            Ipv4Addr::from(V4 | u32::from(id)).into()
        }))
    }
}
