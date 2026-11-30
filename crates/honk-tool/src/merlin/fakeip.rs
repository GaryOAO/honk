//! Names live in RAM. The durable ledger only counts allocated blocks and contains no names.
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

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

pub(super) struct Names {
    ledger: File,
    blocks: usize,
    next: usize,
    by_name: HashMap<String, u16>,
    by_slot: HashMap<u16, String>,
    failed: bool,
}

impl Names {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut ledger = OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
            .context("open pre-created Merlin allocation ledger")?;
        ledger.try_lock().context("lock Merlin allocation ledger")?;
        let mut raw = Vec::new();
        (&mut ledger).take(257).read_to_end(&mut raw)?;
        ensure!(
            raw.len() <= 256 && raw.iter().all(|&b| b == b'+'),
            "invalid allocation ledger"
        );
        let blocks = raw.len();
        Ok(Self {
            ledger,
            blocks,
            next: blocks * BLOCK,
            by_name: HashMap::new(),
            by_slot: HashMap::new(),
            failed: false,
        })
    }

    pub(super) fn lookup(&self, id: u16) -> Option<&str> {
        self.by_slot.get(&id).map(String::as_str)
    }

    pub(super) fn address(&mut self, name: &str, ipv6: bool) -> Result<IpAddr> {
        let id = if let Some(&existing) = self.by_name.get(name) {
            existing
        } else {
            ensure!(self.by_name.len() < MAX_NAMES, "name table is full");
            if self.next == self.blocks * BLOCK {
                ensure!(
                    !self.failed && self.blocks < 256,
                    "allocation ledger exhausted or unavailable"
                );
                // Never reuse even an abandoned block after a crash, upgrade, or restart.
                if let Err(e) = self
                    .ledger
                    .write_all(b"+")
                    .and_then(|()| self.ledger.sync_all())
                {
                    self.failed = true;
                    bail!("could not commit address block: {e}");
                }
                self.blocks += 1;
            }
            if self.next == 0 {
                self.next = 1;
            }
            ensure!(self.next < u16::MAX as usize, "address pool exhausted");
            let id = self.next as u16;
            self.next += 1;
            self.by_name.insert(name.to_owned(), id);
            self.by_slot.insert(id, name.to_owned());
            id
        };
        Ok(if ipv6 {
            Ipv6Addr::from(V6 | u128::from(id)).into()
        } else {
            Ipv4Addr::from(V4 | u32::from(id)).into()
        })
    }
}
