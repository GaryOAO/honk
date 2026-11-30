//! Host-namespace TPROXY on Merlin. Rules and policy routes are owned by the installer.
use std::net::{IpAddr, SocketAddr};

pub(super) const MERLIN_NETFILTER: bool = cfg!(all(
    target_os = "linux",
    feature = "merlin-netfilter",
    not(feature = "ebpf")
));

/// Only Internet destinations can reach the router's upstream dialer. The ingress
/// chain also excludes addresses owned by this router, including its global IPv6.
pub(super) fn internet_destination(addr: SocketAddr) -> bool {
    addr.port() != 0
        && (synthetic(addr.ip())
            || match addr.ip() {
                IpAddr::V4(ip) => {
                    let [a, b, _, _] = ip.octets();
                    !ip.is_private()
                        && !ip.is_loopback()
                        && !ip.is_link_local()
                        && a != 0
                        && a < 224
                        && !(a == 100 && (64..128).contains(&b))
                        && !(a == 198 && matches!(b, 18 | 19))
                }
                IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
            })
}

#[cfg(feature = "merlin-netfilter")]
pub(crate) mod dns;
#[cfg(feature = "merlin-netfilter")]
pub(crate) mod leases;

pub(in crate::control) fn mapped_name(ip: IpAddr) -> anyhow::Result<Option<String>> {
    #[cfg(feature = "merlin-netfilter")]
    if MERLIN_NETFILTER && let Some(id) = leases::slot(ip) {
        return leases::store()
            .and_then(|s| s.lookup(id))
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("unknown synthetic destination"));
    }
    let _ = ip;
    Ok(None)
}

pub(in crate::control) fn synthetic(ip: IpAddr) -> bool {
    #[cfg(feature = "merlin-netfilter")]
    if MERLIN_NETFILTER {
        return leases::slot(ip).is_some();
    }
    let _ = ip;
    false
}
