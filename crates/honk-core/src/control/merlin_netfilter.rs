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
pub(in crate::control) mod gate;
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

pub(in crate::control) fn lease_routing_enabled() -> bool {
    #[cfg(feature = "merlin-netfilter")]
    {
        MERLIN_NETFILTER && leases::store().is_some()
    }
    #[cfg(not(feature = "merlin-netfilter"))]
    {
        false
    }
}

pub(in crate::control) fn synthetic(ip: IpAddr) -> bool {
    #[cfg(feature = "merlin-netfilter")]
    if MERLIN_NETFILTER {
        return leases::slot(ip).is_some();
    }
    let _ = ip;
    false
}

// Keep the original client tuple for replies and identify the numeric peer we
// evaluated in the policy. Reuse this decision for every dial attempt.
#[derive(Clone, Copy)]
pub(in crate::control) struct ForwardTarget {
    pub(in crate::control) client: SocketAddr,
    pub(in crate::control) peer: SocketAddr,
    pub(in crate::control) proxy_only: bool,
}

impl From<SocketAddr> for ForwardTarget {
    fn from(client: SocketAddr) -> Self {
        Self {
            client,
            peer: client,
            proxy_only: false,
        }
    }
}

impl ForwardTarget {
    pub(in crate::control) async fn resolve(
        client: SocketAddr,
        source: SocketAddr,
        name: Option<&str>,
        controller: &crate::control::dns_control::DnsController,
    ) -> anyhow::Result<Self> {
        let mut target = Self::from(client);
        #[cfg(feature = "merlin-netfilter")]
        if let Some(name) = name {
            use crate::dns::{
                forwarder::build_dns_query,
                query::{DnsRequestMeta, IngressProfile},
            };
            let kind = if client.is_ipv4() { 1 } else { 28 };
            let query = build_dns_query(name, kind);
            let wire = controller
                .dns_service()
                .resolve_with_context(
                    &query,
                    DnsRequestMeta::new(Some(source.ip()), None),
                    IngressProfile::Internal,
                )
                .await?;
            anyhow::ensure!(
                wire.len() >= 12 && wire[2] & 0x82 == 0x80 && wire[3] & 15 == 0,
                "invalid response for leased peer"
            );
            let ip = dns::addresses(&wire, name, kind)?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no public peer for leased address"))?;
            target.peer.set_ip(ip);
        }
        let _ = (source, name, controller, &mut target);
        Ok(target)
    }

    pub(in crate::control) fn direct_rule(
        rule: &str,
        name: Option<&str>,
        verification: &str,
    ) -> Option<&'static str> {
        #[cfg(feature = "merlin-netfilter")]
        if let Some(store) = leases::store() {
            if name.is_some() && !matches!(verification, "synthetic_lease" | "matched") {
                return None;
            }
            return if rule == "direct" {
                Some("direct")
            } else {
                store.direct_group.as_deref().filter(|group| *group == rule)
            };
        }
        let _ = (rule, name, verification);
        None
    }

    pub(in crate::control) fn authorize(&mut self, rule: Option<&str>, final_outbound: &str) {
        #[cfg(feature = "merlin-netfilter")]
        if leases::store().is_some() {
            self.proxy_only = rule != Some(final_outbound);
        }
        let _ = (rule, final_outbound);
    }

    pub(in crate::control) fn check_direct(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.proxy_only,
            "direct leaf denied by original routing policy"
        );
        #[cfg(all(target_os = "linux", feature = "merlin-netfilter"))]
        if self.peer != self.client {
            let ip = self.peer.ip();
            let local = nix::ifaddrs::getifaddrs()?.any(|interface| {
                interface.address.is_some_and(|address| {
                    address
                        .as_sockaddr_in()
                        .is_some_and(|a| IpAddr::from(a.ip()) == ip)
                        || address
                            .as_sockaddr_in6()
                            .is_some_and(|a| IpAddr::from(a.ip()) == ip)
                })
            });
            anyhow::ensure!(!local, "leased direct peer belongs to this router");
        }
        Ok(())
    }
}
