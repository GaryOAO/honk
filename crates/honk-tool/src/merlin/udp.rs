use super::*;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep_until},
};

const IDLE: Duration = Duration::from_secs(90);
const MAX_TARGETS: usize = 16;

// Coarse monotonic timestamps let both traffic directions renew a lease without a timer per packet.
pub(super) struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}
impl Activity {
    pub(super) fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }
    pub(super) fn touch(&self) {
        self.last_ms
            .fetch_max(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    pub(super) async fn expired(&self, idle: Duration) {
        loop {
            let last = self.last_ms.load(Ordering::Relaxed);
            let end = self.start + Duration::from_millis(last) + idle;
            if end <= Instant::now() {
                return;
            }
            sleep_until(end).await;
        }
    }
}

// Replies are addressed with the peer reported by the real upstream transport.
fn header(peer: SocketAddr) -> Vec<u8> {
    let mut v = vec![0, 0, 0];
    match peer.ip() {
        IpAddr::V4(ip) => {
            v.push(1);
            v.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            v.push(4);
            v.extend(ip.octets());
        }
    }
    v.extend(peer.port().to_be_bytes());
    v
}

async fn flow(
    engine: Arc<Engine>,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    target: Target,
    mut input: mpsc::Receiver<Vec<u8>>,
    association: Arc<Activity>,
) -> Result<()> {
    let recovered = engine.outbound_target(&target)?;
    let synthetic = if engine.resolver.is_some() {
        target
            .name
            .as_deref()
            .map_or(Some(target.addr.ip()), |name| name.parse::<IpAddr>().ok())
            .filter(|ip| fakeip::slot(*ip).is_some())
            .map(|ip| SocketAddr::new(ip, target.addr.port()))
    } else {
        None
    };
    let upstream = timeout(
        DIAL,
        engine.registry.dial_udp_transport_runtime(
            engine.generation.clone(),
            engine.node_id,
            recovered.addr,
            recovered.name.as_deref(),
            DIAL,
        ),
    )
    .await??;
    let activity = Activity::new();
    let send = async {
        while let Some(body) = input.recv().await {
            timeout(DIAL, upstream.send_packet_confirmed(&body)).await??;
            activity.touch();
        }
        Ok::<(), anyhow::Error>(())
    };
    let receive = async {
        let mut buf = vec![0; 65535];
        loop {
            let (n, peer) = upstream.recv_packet(&mut buf).await?;
            let reply_peer = if let Some(addr) = synthetic {
                if peer.port() != target.addr.port() {
                    continue;
                }
                addr
            } else {
                peer
            };
            let mut msg = header(reply_peer);
            msg.extend_from_slice(&buf[..n]);
            socket.send_to(&msg, client).await?;
            activity.touch();
            association.touch();
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {v=send=>v,v=receive=>v,_=activity.expired(Duration::from_secs(45))=>Ok(())}
}

pub(super) async fn associate(
    mut control: TcpStream,
    engine: Arc<Engine>,
    endpoint: Target,
) -> Result<()> {
    let ip = control.peer_addr()?.ip();
    ensure!(
        endpoint.name.is_none()
            && (endpoint.addr.ip().is_unspecified() || endpoint.addr.ip() == ip),
        "invalid client address"
    );
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    reply(&mut control, 0, socket.local_addr()?.port()).await?;
    let mut client_port = endpoint.addr.port();
    let mut targets: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut buf = vec![0; 65535];
    let mut end = [0u8; 1];
    let activity = Arc::new(Activity::new());
    loop {
        tokio::select! {
            _=control.read(&mut end)=>return Ok(()),
            _=activity.expired(IDLE)=>return Ok(()),
            Some(_)=tasks.join_next(), if !tasks.is_empty()=>{targets.retain(|_,tx| !tx.is_closed());}
            recv=socket.recv_from(&mut buf)=>{
                let (n,src)=recv?;
                if src.ip()!=ip || (client_port!=0&&src.port()!=client_port) || n<4 || buf[..3]!=[0,0,0] {continue;}
                let Ok((target,used))=Target::decode(&buf[3..n]) else {continue;};
                if target.addr.port()==0 {continue;}
                client_port=src.port(); activity.touch();
                if !targets.contains_key(&target) {
                    targets.retain(|_,tx| !tx.is_closed());
                    if targets.len()>=MAX_TARGETS {continue;}
                    let Ok(permit)=engine.udp_flows.clone().try_acquire_owned() else {continue;};
                    let (tx,rx)=mpsc::channel(2);
                    let work=flow(engine.clone(),socket.clone(),src,target.clone(),rx,activity.clone());
                    tasks.spawn(async move {let _permit=permit; work.await});
                    targets.insert(target.clone(),tx);
                }
                if let Ok(permit)=targets[&target].try_reserve() {
                    permit.send(buf[3+used..n].to_vec());
                }
            }
        }
    }
}
