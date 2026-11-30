//! Permanent paired addresses, published only after SQLite commits the encrypted names.
mod witness;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, ensure};
use parking_lot::RwLock;
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, OnceLock},
};
use tokio::sync::{mpsc, oneshot};

const FIRST: u16 = 8192;
const LAST: u16 = 65534;
const V4: u32 = u32::from_be_bytes([198, 19, 0, 0]);
const V6: u128 = 0xfd53_484f_4e4b_0001_0000_0000_0000_0000;
static STORE: OnceLock<Leases> = OnceLock::new();

pub(crate) fn store() -> Option<&'static Leases> {
    STORE.get()
}

pub(crate) fn slot(ip: IpAddr) -> Option<u16> {
    let id = match ip {
        IpAddr::V4(v) if u32::from(v) >> 16 == V4 >> 16 => u32::from(v) as u16,
        IpAddr::V6(v) if u128::from(v) >> 16 == V6 >> 16 => u128::from(v) as u16,
        _ => return None,
    };
    (FIRST..=LAST).contains(&id).then_some(id)
}

fn address(id: u16, v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::from(V6 | u128::from(id)).into()
    } else {
        Ipv4Addr::from(V4 | u32::from(id)).into()
    }
}

#[derive(Default)]
struct Names {
    first: u16,
    by_id: Vec<Arc<str>>,
    by_name: HashMap<Arc<str>, u16>,
}

impl Names {
    fn insert(&mut self, id: u16, name: Arc<str>) -> Result<()> {
        ensure!(
            usize::from(id) == usize::from(self.first) + self.by_id.len() && id <= LAST,
            "invalid lease sequence"
        );
        ensure!(!self.by_name.contains_key(&name), "duplicate lease name");
        self.by_name.insert(name.clone(), id);
        self.by_id.push(name);
        Ok(())
    }
}

struct Request {
    name: Arc<str>,
    reply: oneshot::Sender<u16>,
}
pub(crate) struct Leases {
    _locks: (std::fs::File, Option<std::fs::File>),
    names: Arc<RwLock<Names>>,
    requests: mpsc::Sender<Request>,
    trusted: HashSet<String>,
    pub(super) direct_group: Option<String>,
}

impl Leases {
    pub(crate) fn trusts(&self, name: &str) -> bool {
        self.trusted.contains(name)
    }
    pub(crate) fn lookup(&self, id: u16) -> Option<String> {
        let names = self.names.read();
        names
            .by_id
            .get(usize::from(id.checked_sub(names.first)?))
            .map(ToString::to_string)
    }
    pub(crate) async fn assign(&self, name: String, v6: bool) -> Result<IpAddr> {
        if let Some(id) = self.names.read().by_name.get(name.as_str()).copied() {
            return Ok(address(id, v6));
        }
        let (reply, rx) = oneshot::channel();
        self.requests
            .try_send(Request {
                name: name.into(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("lease writer busy or unavailable"))?;
        Ok(address(
            rx.await.context("lease could not be committed")?,
            v6,
        ))
    }
}

fn private(path: &Path, dir: bool) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        (if dir { meta.is_dir() } else { meta.is_file() })
            && meta.permissions().mode() & 0o077 == 0,
        "unsafe lease path"
    );
    Ok(())
}

pub(crate) fn initialize() -> Result<()> {
    let Some(path) = std::env::var_os("HONK_MERLIN_LEASE_DIR") else {
        ensure!(
            std::env::var_os("HONK_MERLIN_LEASE_WITNESS_DIR").is_none(),
            "lease witness requires a lease directory"
        );
        return Ok(());
    };
    let dir = Path::new(&path);
    private(dir, true)?;
    for name in ["key", "names.db", "trusted"] {
        private(&dir.join(name), false)?;
    }
    let lock = std::fs::File::open(dir.join("key"))?;
    lock.try_lock()
        .context("another HONK owns this lease directory")?;
    let key = std::fs::read(dir.join("key"))?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow::anyhow!("invalid lease key"))?;
    let mut db = Connection::open_with_flags(
        dir.join("names.db"),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-192;")?;
    let check: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    ensure!(check == "ok", "invalid lease database");
    let fingerprint: Vec<u8> =
        db.query_row("SELECT key_sha256 FROM identity WHERE version=1", [], |r| {
            r.get(0)
        })?;
    ensure!(
        Sha256::digest(&key)[..] == fingerprint[..],
        "lease key mismatch"
    );
    let first: u16 = db.query_row("SELECT first_slot FROM identity WHERE version=1", [], |r| {
        r.get(0)
    })?;
    ensure!((FIRST..=LAST).contains(&first), "invalid reserved range");
    let legacy = if let Some(path) = std::env::var_os("HONK_MERLIN_LEGACY_LEDGER") {
        let path = Path::new(&path);
        private(path, false)?;
        let owner = std::fs::File::open(path)?;
        owner
            .try_lock()
            .context("legacy HONK allocator is active")?;
        let reserved = std::fs::read(path)?;
        ensure!(
            reserved.iter().all(|b| *b == b'+') && reserved.len() * 256 <= usize::from(first),
            "legacy addresses overlap the new lease range"
        );
        Some(owner)
    } else {
        None
    };
    let witness_dir = std::env::var_os("HONK_MERLIN_LEASE_WITNESS_DIR")
        .context("an independent witness directory is required for the lease store")?;
    let (mut witness, mut prefix) =
        witness::Witness::open(Path::new(&witness_dir), dir, &key, first)?;
    let mut names = Names {
        first,
        ..Names::default()
    };
    {
        let mut stmt = db.prepare("SELECT slot,sealed FROM leases ORDER BY slot")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: u16 = row.get(0)?;
            let sealed: Vec<u8> = row.get(1)?;
            ensure!(
                (29..=281).contains(&sealed.len()),
                "invalid sealed name length"
            );
            let nonce: [u8; 12] = sealed[..12].try_into()?;
            let plain = cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &sealed[12..],
                        aad: &id.to_be_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("lease authentication failed"))?;
            names.insert(id, std::str::from_utf8(&plain)?.into())?;
            prefix.append(id, &sealed);
            witness.check_prefix(prefix)?;
        }
    }
    // A crash can leave committed, unpublished rows beyond the witnessed prefix.
    witness.advance(prefix)?;
    let direct_group = match std::fs::read_to_string(dir.join("direct-group")) {
        Ok(value) => Some(value.trim().to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let trusted = std::fs::read_to_string(dir.join("trusted"))?
        .lines()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let names = Arc::new(RwLock::new(names));
    let writer_names = names.clone();
    let (tx, mut rx) = mpsc::channel::<Request>(128);
    std::thread::Builder::new()
        .name("merlin-leases".into())
        .spawn(move || {
            while let Some(first) = rx.blocking_recv() {
                let mut batch = vec![first];
                while batch.len() < 64 {
                    let Ok(next) = rx.try_recv() else { break };
                    batch.push(next);
                }
                if let Err(e) = commit(&mut db, &cipher, &writer_names, &mut witness, batch) {
                    if e.downcast_ref::<rusqlite::Error>()
                        .and_then(|error| error.sqlite_error_code())
                        .is_some_and(|code| {
                            matches!(
                                code,
                                rusqlite::ErrorCode::DatabaseBusy
                                    | rusqlite::ErrorCode::DatabaseLocked
                                    | rusqlite::ErrorCode::DiskFull
                            )
                        })
                    {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        continue;
                    }
                    tracing::error!(error=%e, "lease writer failed; stopping HONK for supervised recovery");
                    std::process::exit(1);
                }
            }
        })?;
    STORE
        .set(Leases {
            names,
            requests: tx,
            _locks: (lock, legacy),
            trusted,
            direct_group,
        })
        .map_err(|_| anyhow::anyhow!("lease store initialized twice"))
}

fn commit(
    db: &mut Connection,
    cipher: &Aes256Gcm,
    names: &RwLock<Names>,
    witness: &mut witness::Witness,
    batch: Vec<Request>,
) -> Result<()> {
    let mut next_prefix = witness.published();
    let mut inserted: Vec<(u16, Arc<str>)> = Vec::new();
    let mut responses = Vec::with_capacity(batch.len());
    let txn = db.transaction()?;
    {
        let current = names.read();
        for request in batch {
            let previous = current.by_name.get(&request.name).copied().or_else(|| {
                inserted
                    .iter()
                    .find(|(_, n)| *n == request.name)
                    .map(|(id, _)| *id)
            });
            let id = if let Some(id) = previous {
                id
            } else {
                let next = usize::from(current.first) + current.by_id.len() + inserted.len();
                if next > usize::from(LAST) {
                    continue;
                }
                let id = next as u16;
                let nonce: [u8; 12] = rand::random();
                let encrypted = cipher
                    .encrypt(
                        &Nonce::from(nonce),
                        Payload {
                            msg: request.name.as_bytes(),
                            aad: &id.to_be_bytes(),
                        },
                    )
                    .map_err(|_| anyhow::anyhow!("lease encryption failed"))?;
                let mut sealed = Vec::from(nonce);
                sealed.extend(encrypted);
                txn.execute(
                    "INSERT INTO leases(slot,sealed) VALUES(?1,?2)",
                    params![id, sealed],
                )?;
                next_prefix.append(id, &sealed);
                inserted.push((id, request.name));
                id
            };
            responses.push((request.reply, id));
        }
    }
    txn.commit()?;
    witness.publish_committed(next_prefix)?;
    let mut current = names.write();
    for (id, name) in inserted {
        current.insert(id, name)?;
    }
    drop(current);
    for (reply, id) in responses {
        let _ = reply.send(id);
    }
    Ok(())
}
