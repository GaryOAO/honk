//! Loopback DNS for the isolated Merlin listener. Only explicit trusted questions leave by DoH.
use super::*;
use honk_config::types::DnsProtocol;
use honk_core::dns::{
    endpoint::DnsEndpoint,
    query::QueryContext,
    transport::{DialContext, DnsSocketBudget, DohClient},
};
use std::{collections::HashSet, sync::Mutex};
use tokio::net::UdpSocket;

#[derive(clap::Args)]
pub(super) struct Options {
    /// Enable a dedicated loopback TCP/UDP DNS port.
    #[arg(long, requires = "fakeip_ledger")]
    pub(super) fakeip_dns_port: Option<u16>,
    /// Existing private, append-only block counter shared across upgrades.
    #[arg(long, requires = "fakeip_dns_port")]
    fakeip_ledger: Option<PathBuf>,
    /// Exact trusted hostname allowed to use the direct encrypted resolver (repeatable).
    #[arg(long, requires_all = ["direct_doh", "fakeip_dns_port"])]
    direct_name: Vec<String>,
    /// DoH resolver IP with a matching trusted certificate; path is /dns-query.
    #[arg(long, requires = "direct_name")]
    direct_doh: Option<IpAddr>,
}

pub(super) struct Resolver {
    ledger: Mutex<fakeip::Ledger>,
    names: Mutex<fakeip::Names>,
    direct: Option<Arc<DohClient>>,
    trusted: HashSet<String>,
}

pub(super) fn local_name(name: &str) -> bool {
    !name.contains('.')
        || [
            ".local",
            ".localhost",
            ".lan",
            ".home.arpa",
            ".internal",
            ".arpa",
        ]
        .iter()
        .any(|s| name.ends_with(s))
}

impl Resolver {
    pub(super) fn create(opts: &Options) -> Result<Option<Arc<Self>>> {
        let Some(path) = opts.fakeip_ledger.as_deref() else {
            return Ok(None);
        };
        let mut trusted = HashSet::new();
        for input in &opts.direct_name {
            let name = input.trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                !local_name(&name)
                    && name.split('.').all(|l| !l.is_empty()
                        && l.len() <= 63
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
                "invalid trusted hostname"
            );
            trusted.insert(name);
        }
        let direct = opts
            .direct_doh
            .map(|ip| -> Result<_> {
                let endpoint = DnsEndpoint::parse(&ip.to_string(), DnsProtocol::Https, None)?;
                DohClient::new(DialContext {
                    endpoint,
                    query_timeout: DIAL,
                    dial_timeout: DIAL,
                    socket_budget: DnsSocketBudget::new(4),
                    proxy: None,
                })
            })
            .transpose()?;
        Ok(Some(Arc::new(Self {
            ledger: Mutex::new(fakeip::Ledger::open(path)?),
            names: Mutex::new(fakeip::Names::new()),
            direct,
            trusted,
        })))
    }

    pub(super) fn name(&self, id: u16) -> Result<String> {
        self.names
            .lock()
            .map_err(|_| anyhow::anyhow!("name table unavailable"))?
            .lookup(id)
            .map(str::to_owned)
            .context("unknown or expired synthetic address")
    }

    async fn address(self: &Arc<Self>, name: String, ipv6: bool) -> Result<IpAddr> {
        let table = || {
            self.names
                .lock()
                .map_err(|_| anyhow::anyhow!("name table unavailable"))
        };
        if let Some(ip) = table()?.address(&name, ipv6)? {
            return Ok(ip);
        }
        let resolver = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut ledger = resolver
                .ledger
                .lock()
                .map_err(|_| anyhow::anyhow!("ledger unavailable"))?;
            let table = || {
                resolver
                    .names
                    .lock()
                    .map_err(|_| anyhow::anyhow!("name table unavailable"))
            };
            if let Some(ip) = table()?.address(&name, ipv6)? {
                return Ok(ip);
            }
            // Existing mappings remain available while flash commits the next address range.
            let range = ledger.reserve()?;
            let mut names = table()?;
            names.publish(range);
            names.address(&name, ipv6)?.context("empty address block")
        })
        .await?
    }

    async fn answer(self: &Arc<Self>, raw: &[u8], udp: bool) -> Vec<u8> {
        let id = raw.get(..2).unwrap_or(&[0, 0]);
        let make = |rcode: u8| {
            let h = vec![
                id[0],
                id[1],
                0x80 | (raw.get(2).copied().unwrap_or(0) & 1),
                0x80 | rcode,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            h
        };
        if raw.len() < 12 || raw[2] & 0xf8 != 0 || raw[4..10] != [0, 1, 0, 0, 0, 0] {
            return make(1);
        }
        let Ok(q) = QueryContext::parse(raw) else {
            return make(1);
        };
        let Some(name) = q.qname() else {
            return make(1);
        };
        let wire = name.as_wire();
        // Accept ordinary uncompressed host questions; reject dots embedded in a label.
        let mut i = 0;
        while i < wire.len() && wire[i] != 0 {
            let n = wire[i] as usize;
            if n > 63
                || i + n + 1 >= wire.len()
                || raw.get(12 + i) != Some(&wire[i])
                || !wire[i + 1..i + 1 + n]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            {
                return make(1);
            }
            i += n + 1;
        }
        let Some(question) = raw.get(12..12 + wire.len() + 4) else {
            return make(1);
        };
        let Some(name) = name.to_domain_name() else {
            return make(1);
        };
        let reply = |code| {
            let mut h = make(code);
            h[5] = 1;
            h.extend_from_slice(question);
            h
        };
        if q.qclass().is_none_or(|c| c.get() != 1) || local_name(&name) {
            return reply(5);
        }
        let kind = q.qtype().unwrap().get();
        if matches!(kind, 64 | 65) {
            return reply(0);
        }
        if !matches!(kind, 1 | 28) {
            return reply(5);
        }
        if self.trusted.contains(&name) {
            // Forward only the exact question, stripping ECS and other customer metadata.
            let mut clean = reply(0);
            clean[2] = 1;
            clean[3] = 0;
            let Some(doh) = &self.direct else {
                return reply(2);
            };
            return match timeout(DIAL, doh.exchange(&clean, None)).await {
                Ok(Ok(mut answer)) if answer.len() >= 12 && answer[..2] == clean[..2] => {
                    if udp && answer.len() > 512 {
                        let mut h = reply(0);
                        h[2] |= 2;
                        h
                    } else {
                        answer[2] = (answer[2] & !1) | (raw[2] & 1);
                        answer
                    }
                }
                _ => reply(2),
            };
        }
        let Ok(ip) = self.address(name, kind == 28).await else {
            return reply(2);
        };
        let mut h = reply(0);
        h[7] = 1;
        h.extend_from_slice(&[0xc0, 12, 0, kind as u8, 0, 1, 0, 0, 0, 30]);
        match ip {
            IpAddr::V4(a) => {
                h.extend_from_slice(&[0, 4]);
                h.extend_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                h.extend_from_slice(&[0, 16]);
                h.extend_from_slice(&a.octets());
            }
        }
        h
    }

    pub(super) async fn serve(self: Arc<Self>, tcp: TcpListener, udp: UdpSocket) -> Result<()> {
        let udp = Arc::new(udp);
        let workers = Arc::new(Semaphore::new(24));
        let mut buf = [0u8; 4097];
        loop {
            tokio::select! {
                packet=udp.recv_from(&mut buf)=>{
                    let (n,peer)=packet?;
                    if n>4096 {continue;}
                    let Ok(permit)=workers.clone().try_acquire_owned() else {continue};
                    let (resolver,udp,q)=(self.clone(),udp.clone(),buf[..n].to_vec());
                    tokio::spawn(async move {let _permit=permit;let ans=resolver.answer(&q,true).await;let _=udp.send_to(&ans,peer).await;});
                }
                client=accept_client(&tcp)=>{
                    let (mut stream,_)=client?;
                    let Ok(permit)=workers.clone().try_acquire_owned() else {continue};
                    let resolver=self.clone();
                    tokio::spawn(async move {let _permit=permit;
                        let _=timeout(Duration::from_secs(20),async {
                            let n=usize::from(stream.read_u16().await?);
                            ensure!((12..=4096).contains(&n),"invalid DNS length");
                            let mut q=vec![0;n];stream.read_exact(&mut q).await?;
                            let ans=resolver.answer(&q,false).await;
                            stream.write_u16(ans.len().try_into()?).await?;
                            stream.write_all(&ans).await?;
                            Ok::<(),anyhow::Error>(())
                        }).await;
                    });
                }
            }
        }
    }
}
