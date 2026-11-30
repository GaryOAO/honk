//! A single opt-in client/peer tuple used to verify native LAN delivery on legacy Linux.
//! The operator routes only this tuple here; both sockets retain the original destination.
use super::*;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

fn socket(target: SocketAddr, typ: Type, protocol: Protocol) -> Result<Socket> {
    let s = Socket::new(Domain::for_address(target), typ, Some(protocol))?;
    if target.is_ipv4() {
        s.set_ip_transparent_v4(true)?;
    } else {
        s.set_only_v6(true)?;
        s.set_ip_transparent_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.set_reuse_address(true)?;
    s.bind(&target.into())?;
    Ok(s)
}

pub(super) async fn serve(engine: Arc<Engine>, addr: SocketAddr, peer: SocketAddr) -> Result<()> {
    ensure!(
        addr.port() != 0
            && peer.port() != 0
            && addr.is_ipv4() == peer.is_ipv4()
            && !peer.ip().is_multicast()
            && !peer.ip().is_unspecified()
            && (fakeip::slot(addr.ip()).is_some() || eligible(addr.ip())),
        "invalid transparent test tuple"
    );
    let listener = socket(addr, Type::STREAM, Protocol::TCP)?;
    listener.listen(4)?;
    let listener = TcpListener::from_std(listener.into())?;
    let udp = UdpSocket::from_std(socket(addr, Type::DGRAM, Protocol::UDP)?.into())?;
    udp.connect(peer).await?;
    let target = Target { addr, name: None };
    let tcp = async {
        loop {
            let (mut client, src) = accept_client(&listener).await?;
            if src != peer {
                continue;
            }
            if let Ok(mut out) = engine.dial(&target).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut out.stream).await;
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let packets = async {
        let mut outgoing = vec![0; 65535];
        let mut incoming = vec![0; 65535];
        loop {
            let n = match udp.recv(&mut outgoing).await {
                Ok(n) => n,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(dest) = engine.outbound_target(&target) else {
                continue;
            };
            let dial = engine.registry.dial_udp_transport_runtime(
                engine.generation.clone(),
                engine.node_id,
                dest.addr,
                dest.name.as_deref(),
                DIAL,
            );
            let Ok(Ok(upstream)) = timeout(DIAL, dial).await else {
                continue;
            };
            let activity = udp::Activity::new();
            let send = async {
                let mut length = n;
                loop {
                    timeout(DIAL, upstream.send_packet_confirmed(&outgoing[..length])).await??;
                    activity.touch();
                    length = udp.recv(&mut outgoing).await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            };
            let receive = async {
                loop {
                    let (length, from) = upstream.recv_packet(&mut incoming).await?;
                    if from.port() == addr.port() && (dest.name.is_some() || from == addr) {
                        udp.send(&incoming[..length]).await?;
                        activity.touch();
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            };
            // Preserve partial protocol frames while the client sends in the other direction.
            // Peer errors end this flow; the DNS and SOCKS listeners stay live.
            tokio::select! {_=send=>{},_=receive=>{},_=activity.expired(Duration::from_secs(45))=>{}}
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::try_join!(tcp, packets).map(|_| ())
}
