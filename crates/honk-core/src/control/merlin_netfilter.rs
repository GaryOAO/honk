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
        && match addr.ip() {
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
        }
}
