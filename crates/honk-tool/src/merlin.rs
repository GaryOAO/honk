//! Local userspace ingress for a Merlin router. No routes, sysctls or netfilter rules are changed.
use anyhow::{Context, Result, bail, ensure};
use honk_config::{node::Node, subscription::Subscription};
use honk_outbound::ProxyRegistry;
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

mod udp;

const DIAL: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 96;

#[derive(clap::Args)]
pub struct Args {
    /// Local Clash subscription file. Credentials stay on the router.
    #[arg(long)]
    source: PathBuf,
    /// Index of the chosen outbound in the parsed subscription (starting at zero).
    #[arg(long)]
    node_index: usize,
    /// Local SOCKS5 port.
    #[arg(long, default_value_t = 17890)]
    port: u16,
}

struct Engine {
    registry: ProxyRegistry,
    udp_flows: Arc<Semaphore>,
    node: Node,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Target {
    addr: SocketAddr,
    name: Option<String>,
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
            let out = timeout(
                DIAL,
                engine
                    .registry
                    .dial(&engine.node, target.addr, target.name.as_deref(), DIAL),
            )
            .await;
            let Ok(Ok(mut out)) = out else {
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

pub async fn run(args: Args) -> Result<()> {
    let contents = std::fs::read_to_string(&args.source).context("read router subscription")?;
    let nodes =
        honk_core::subscription::parse_subscription_content(&Subscription::default(), &contents)
            .map_err(|_| anyhow::anyhow!("invalid router subscription"))?;
    let node = nodes
        .into_iter()
        .nth(args.node_index)
        .context("node index outside subscription")?;
    let engine = Arc::new(Engine {
        registry: ProxyRegistry::default_resolver()?,
        udp_flows: Arc::new(Semaphore::new(48)),
        node,
    });
    ensure!(
        engine.registry.find(engine.node.protocol()).is_some(),
        "node protocol unavailable in build"
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port)).await?;
    eprintln!(
        "Merlin SOCKS5 {} node index {} protocol {}",
        listener.local_addr()?,
        args.node_index,
        engine.node.protocol().as_str()
    );
    let permits = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let permit = permits.clone().acquire_owned().await?;
        let (client, _) = match listener.accept().await {
            Ok(accepted) => accepted,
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
            Err(error) => return Err(error.into()),
        };
        let engine = engine.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = serve(client, engine).await;
        });
    }
}
