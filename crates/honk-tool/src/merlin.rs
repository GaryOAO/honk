//! Local userspace ingress for a Merlin router. No routes, sysctls or netfilter rules are changed.
use anyhow::{Context, Result, bail, ensure};
use honk_config::subscription::Subscription;
use honk_outbound::{ProxyRegistry, runtime::OutboundRuntimeRegistry};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

mod dns;
mod fakeip;
#[cfg(target_os = "linux")]
mod pinned;
mod udp;

const DIAL: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 96;

#[derive(clap::Args)]
pub struct Args {
    /// Local Clash subscription file. Credentials stay on the router.
    #[arg(long)]
    source: PathBuf,
    #[command(flatten)]
    dns: dns::Options,
    /// Receive TCP/UDP for one original destination using Linux transparent sockets.
    #[arg(long, requires_all = ["pinned_peer", "fakeip_dns_port"], conflicts_with = "redirect_target")]
    pinned_target: Option<SocketAddr>,
    /// Exact source IP and port admitted by the optional transparent sockets.
    #[arg(long, requires = "pinned_target")]
    pinned_peer: Option<SocketAddr>,
    /// Index of the chosen outbound in the parsed subscription (starting at zero).
    #[arg(long)]
    node_index: usize,
    /// Local listener port.
    #[arg(long, default_value_t = 17890)]
    port: u16,
    /// Accept a netfilter-redirected IPv4 TCP connection to this exact public destination.
    #[arg(long)]
    redirect_target: Option<std::net::SocketAddrV4>,
    /// Router LAN address for a single-client REDIRECT test (loopback by default).
    #[arg(long, requires_all = ["redirect_target", "redirect_from"])]
    redirect_bind: Option<Ipv4Addr>,
    /// Accept only this LAN client on the REDIRECT test socket.
    #[arg(long, requires = "redirect_bind")]
    redirect_from: Option<Ipv4Addr>,
}

struct Engine {
    registry: ProxyRegistry,
    udp_flows: Arc<Semaphore>,
    generation: Arc<OutboundRuntimeRegistry>,
    node_id: uuid::Uuid,
    resolver: Option<Arc<dns::Resolver>>,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Target {
    addr: SocketAddr,
    name: Option<String>,
}

impl Engine {
    fn outbound_target(&self, target: &Target) -> Result<Target> {
        let Some(resolver) = &self.resolver else {
            return Ok(target.clone());
        };
        let ip = match &target.name {
            Some(name) => match name.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => {
                    ensure!(
                        !dns::local_name(&name.trim_end_matches('.').to_ascii_lowercase()),
                        "local hostname refused"
                    );
                    return Ok(target.clone());
                }
            },
            None => target.addr.ip(),
        };
        if let Some(id) = fakeip::slot(ip) {
            return Ok(Target {
                addr: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), target.addr.port()),
                name: Some(resolver.name(id)?),
            });
        }
        ensure!(eligible(ip), "reserved destination refused");
        Ok(Target {
            addr: SocketAddr::new(ip, target.addr.port()),
            name: None,
        })
    }
    async fn dial(&self, target: &Target) -> Result<honk_outbound::proxy::ProxyStream> {
        let out = self.outbound_target(target)?;
        timeout(
            DIAL,
            self.registry.dial_runtime(
                self.generation.clone(),
                self.node_id,
                out.addr,
                out.name.as_deref(),
                DIAL,
            ),
        )
        .await?
    }
}
fn eligible(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_unicast(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_unicast(v4),
            None => {
                v6.segments()[0] & 0xe000 == 0x2000
                    && !(v6.segments()[0] == 0x2001 && v6.segments()[1] == 0xdb8)
            }
        },
    }
}

impl Target {
    fn decode(buf: &[u8]) -> io::Result<(Self, usize)> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 address");
        let (ip, name, n) = match buf.first() {
            Some(1) if buf.len() >= 7 => (
                Ipv4Addr::from(<[u8; 4]>::try_from(&buf[1..5]).unwrap()).into(),
                None,
                5,
            ),
            Some(4) if buf.len() >= 19 => (
                Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap()).into(),
                None,
                17,
            ),
            Some(3) if buf.len() >= 2 => {
                let n = 2 + usize::from(buf[1]);
                if n == 2 || buf.len() < n + 2 {
                    return Err(invalid());
                }
                let name = std::str::from_utf8(&buf[2..n]).map_err(|_| invalid())?;
                if !name.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(invalid());
                }
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some(name.to_owned()), n)
            }
            _ => return Err(invalid()),
        };
        let port = u16::from_be_bytes([buf[n], buf[n + 1]]);
        Ok((
            Self {
                addr: SocketAddr::new(ip, port),
                name,
            },
            n + 2,
        ))
    }

    async fn read(stream: &mut TcpStream) -> Result<Self> {
        let mut buf = [0u8; 259];
        buf[0] = stream.read_u8().await?;
        let (offset, end) = match buf[0] {
            1 => (1, 7),
            4 => (1, 19),
            3 => {
                buf[1] = stream.read_u8().await?;
                (2, 4 + usize::from(buf[1]))
            }
            _ => bail!("unsupported address type"),
        };
        stream.read_exact(&mut buf[offset..end]).await?;
        Ok(Self::decode(&buf[..end])?.0)
    }
}

async fn request(stream: &mut TcpStream) -> Result<(u8, Target)> {
    ensure!(stream.read_u8().await? == 5, "SOCKS5 required");
    let count = usize::from(stream.read_u8().await?);
    let mut methods = [0u8; 255];
    stream.read_exact(&mut methods[..count]).await?;
    if !methods[..count].contains(&0) {
        stream.write_all(&[5, 255]).await?;
        bail!("no compatible authentication");
    }
    stream.write_all(&[5, 0]).await?;
    let mut head = [0; 3];
    stream.read_exact(&mut head).await?;
    ensure!(head[0] == 5 && head[2] == 0, "invalid request");
    Ok((head[1], Target::read(stream).await?))
}

async fn reply(stream: &mut TcpStream, code: u8, port: u16) -> io::Result<()> {
    let [hi, lo] = port.to_be_bytes();
    stream
        .write_all(&[5, code, 0, 1, 127, 0, 0, 1, hi, lo])
        .await
}

async fn serve(mut client: TcpStream, engine: Arc<Engine>) -> Result<()> {
    let (cmd, target) = timeout(DIAL, request(&mut client)).await??;
    match cmd {
        1 => {
            let Ok(mut out) = engine.dial(&target).await else {
                reply(&mut client, 1, 0).await?;
                bail!("outbound dial failed");
            };
            reply(&mut client, 0, 0).await?;
            tokio::io::copy_bidirectional(&mut client, &mut out.stream).await?;
        }
        3 => udp::associate(client, engine, target).await?,
        _ => reply(&mut client, 7, 0).await?,
    }
    Ok(())
}

fn public_unicast(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
}

async fn relay_redirect(
    mut client: TcpStream,
    engine: Arc<Engine>,
    expected: SocketAddr,
) -> Result<()> {
    let dest = honk_core::control::get_original_dst(&client)?;
    ensure!(
        dest == expected && dest != client.local_addr()?,
        "unexpected original destination"
    );
    let mut out = engine
        .dial(&Target {
            addr: dest,
            name: None,
        })
        .await?;
    tokio::io::copy_bidirectional(&mut client, &mut out.stream).await?;
    Ok(())
}

pub async fn run(args: Args) -> Result<()> {
    let contents = std::fs::read_to_string(&args.source).context("read router subscription")?;
    let nodes =
        honk_core::subscription::parse_subscription_content(&Subscription::default(), &contents)
            .map_err(|_| anyhow::anyhow!("invalid router subscription"))?;
    let node = nodes
        .into_iter()
        .nth(args.node_index)
        .context("node index outside subscription")?;
    let protocol = node.protocol();
    if args.dns.fakeip_dns_port.is_some() {
        ensure!(
            !matches!(
                protocol,
                honk_config::types::NodeProtocol::Direct
                    | honk_config::types::NodeProtocol::Block
                    | honk_config::types::NodeProtocol::Chain
            ),
            "a concrete proxy node is required for selective DNS"
        );
    }
    let engine = Arc::new(Engine {
        registry: ProxyRegistry::default_resolver()?,
        udp_flows: Arc::new(Semaphore::new(48)),
        generation: Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node))?),
        node_id: node.id,
        resolver: dns::Resolver::create(&args.dns)?,
    });
    ensure!(
        engine.registry.find(protocol).is_some(),
        "node protocol unavailable in build"
    );
    let bind = args.redirect_bind.unwrap_or(Ipv4Addr::LOCALHOST);
    let allowed_peer = args.redirect_from.unwrap_or(Ipv4Addr::LOCALHOST);
    if let Some(target) = args.redirect_target {
        ensure!(
            target.port() != 0
                && (public_unicast(*target.ip())
                    || (engine.resolver.is_some()
                        && fakeip::slot((*target.ip()).into()).is_some())),
            "public IPv4 target required"
        );
        ensure!(
            bind.is_loopback() || bind.is_private(),
            "loopback or private LAN bind required"
        );
        ensure!(
            allowed_peer.is_loopback() || allowed_peer.is_private(),
            "loopback or private LAN peer required"
        );
    }
    let listener = TcpListener::bind((bind, args.port)).await?;
    let dns_sockets = if let Some(port) = args.dns.fakeip_dns_port {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let udp = tokio::net::UdpSocket::bind(tcp.local_addr()?).await?;
        Some((tcp, udp))
    } else {
        None
    };
    let services = async {
        let dns = async {
            if let (Some((tcp, udp)), Some(resolver)) = (dns_sockets, engine.resolver.clone()) {
                resolver.serve(tcp, udp).await
            } else {
                std::future::pending().await
            }
        };
        let fixed = async {
            if let (Some(target), Some(peer)) = (args.pinned_target, args.pinned_peer) {
                #[cfg(target_os = "linux")]
                {
                    pinned::serve(engine.clone(), target, peer).await
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (target, peer);
                    bail!("transparent sockets require Linux")
                }
            } else {
                std::future::pending().await
            }
        };
        tokio::try_join!(dns, fixed).map(|_| ())
    };
    eprintln!(
        "Merlin {} {} node index {} protocol {}",
        if args.redirect_target.is_some() {
            "REDIRECT"
        } else {
            "SOCKS5"
        },
        listener.local_addr()?,
        args.node_index,
        protocol.as_str()
    );
    tokio::select! {
        result=services => result,
        result=accept(listener,engine.clone(),args.redirect_target,allowed_peer) => result
    }
}

async fn accept_client(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(accepted) => return Ok(accepted),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            Err(error) => return Err(error),
        };
    }
}

async fn accept(
    listener: TcpListener,
    engine: Arc<Engine>,
    redirect: Option<std::net::SocketAddrV4>,
    allowed_peer: Ipv4Addr,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let permit = permits.clone().acquire_owned().await?;
        let (client, peer) = accept_client(&listener).await?;
        if redirect.is_some() && peer.ip() != IpAddr::V4(allowed_peer) {
            continue;
        }
        let engine = engine.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(target) = redirect {
                let _ = relay_redirect(client, engine, target.into()).await;
            } else {
                let _ = serve(client, engine).await;
            }
        });
    }
}
