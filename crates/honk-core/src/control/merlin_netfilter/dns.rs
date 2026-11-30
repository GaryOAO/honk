//! Project the admitted client answer only. The upstream cache keeps real records.
use super::leases::Leases;
use crate::dns::{
    forwarder::{make_address_response, make_empty_response},
    query::{QueryContext, parse_name},
};
use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn host(wire: &[u8]) -> Option<String> {
    let mut input = wire;
    let mut labels = Vec::new();
    while let Some((&size, rest)) = input.split_first() {
        if size == 0 {
            return (rest.is_empty() && !labels.is_empty())
                .then(|| labels.join(".").to_ascii_lowercase());
        }
        let (label, rest) = rest.split_at_checked(usize::from(size))?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        input = rest;
    }
    None
}

fn field(packet: &[u8], offset: usize) -> Result<u16> {
    let v = packet
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow::anyhow!("short DNS record"))?;
    Ok(u16::from_be_bytes(v.try_into()?))
}

pub(super) fn addresses(packet: &[u8], name: &str, kind: u16) -> Result<Vec<IpAddr>> {
    let count = field(packet, 6)?;
    ensure!(
        field(packet, 4)? == 1 && count <= 1024,
        "invalid answer counts"
    );
    let (question, end) = parse_name(packet, 12)?;
    ensure!(
        host(question.as_wire()).as_deref() == Some(name)
            && field(packet, end)? == kind
            && field(packet, end + 2)? == 1,
        "DNS question mismatch"
    );
    let mut cursor = end + 4;
    let mut owners = HashMap::<String, Vec<IpAddr>>::new();
    let mut aliases = HashMap::new();
    for _ in 0..count {
        let (owner, rr) = parse_name(packet, cursor)?;
        let ty = field(packet, rr)?;
        let class = field(packet, rr + 2)?;
        let length = usize::from(field(packet, rr + 8)?);
        let data = rr + 10;
        cursor = data + length;
        ensure!(cursor <= packet.len(), "invalid DNS record length");
        let Some(owner) = host(owner.as_wire()) else {
            continue;
        };
        if class != 1 {
            continue;
        }
        if ty == kind && length == if kind == 1 { 4 } else { 16 } {
            let ip = if kind == 1 {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[data..cursor])?))
            } else {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[data..cursor])?))
            };
            if super::synthetic(ip) || !super::internet_destination(SocketAddr::new(ip, 1)) {
                return Ok(Vec::new());
            }
            owners.entry(owner).or_default().push(ip);
        } else if ty == 5 {
            let (alias, end) = parse_name(packet, data)?;
            ensure!(end == cursor, "invalid CNAME");
            if let Some(alias) = host(alias.as_wire()) {
                ensure!(aliases.insert(owner, alias).is_none(), "duplicate CNAME");
            }
        }
    }
    let mut current = name;
    for _ in 0..=aliases.len() {
        if let Some(next) = aliases.get(current) {
            current = next
        } else {
            return Ok(owners.remove(current).unwrap_or_default());
        }
    }
    anyhow::bail!("cyclic DNS alias")
}

pub(crate) async fn rewrite(
    leases: &Leases,
    router: &crate::routing::Router,
    source: Option<IpAddr>,
    raw: &[u8],
    reply: &[u8],
) -> Result<Option<Vec<u8>>> {
    let query = QueryContext::parse(raw)?;
    ensure!(
        field(raw, 4)? == 1 && query.qclass().is_some_and(|x| x.get() == 1),
        "invalid client question"
    );
    let name = query
        .qname()
        .and_then(|n| host(n.as_wire()))
        .ok_or_else(|| anyhow::anyhow!("invalid public DNS name"))?;
    if leases.direct_group.is_none() && leases.trusts(&name) {
        return Ok(None);
    }
    let kind = query.qtype().context("missing query type")?.get();
    let mut empty = make_empty_response(raw, &query);
    empty[3] &= !0x20;
    ensure!(reply.len() >= 12, "short DNS response");
    if reply[2] & 2 != 0 {
        empty[2] |= 2;
        return Ok(Some(empty));
    }
    if reply[3] & 15 != 0 {
        empty[3] = (empty[3] & 0xf0) | (reply[3] & 15);
        return Ok(Some(empty));
    }
    if matches!(kind, 64 | 65 | 255) {
        return Ok(Some(empty));
    }
    if !matches!(kind, 1 | 28) {
        // Preserve the requested RRset and its aliases. Drop additional glue,
        // and never expose an embedded address or HTTPS hint from another RRset.
        ensure!(field(reply, 4)? == 1, "invalid DNS question count");
        let (_, end) = parse_name(reply, 12)?;
        let mut cursor = end + 4;
        let count = field(reply, 6)?;
        ensure!(count <= 1024, "oversize DNS answer");
        for _ in 0..count {
            let (_, rr) = parse_name(reply, cursor)?;
            let ty = field(reply, rr)?;
            if ty != kind && !matches!(ty, 5 | 46) {
                return Ok(Some(empty));
            }
            cursor = rr + 10 + usize::from(field(reply, rr + 8)?);
            ensure!(cursor <= reply.len(), "invalid RR length");
        }
        let mut wire = reply[..cursor].to_vec();
        wire[8..12].fill(0);
        wire[3] &= !0x20;
        return Ok(Some(wire));
    }
    let ips = addresses(reply, &name, kind)?;
    if ips.is_empty() {
        return Ok(Some(empty));
    }
    if let Some(direct) = &leases.direct_group
        && router
            .domain_bitmap(&name)
            .is_none_or(|facts| facts.bitmap.iter().all(|word| *word == 0))
        && ips.iter().all(|ip| {
            let input = crate::routing::ConnectionInfo {
                domain: Some(name.clone()),
                dst_ip: *ip,
                dst_port: 443,
                src_ip: source.unwrap_or(Ipv4Addr::LOCALHOST.into()),
                src_port: 0,
                protocol: "tcp",
                process_name: None,
                mac: None,
                dscp: None,
            };
            let action = router
                .route_full(&input)
                .map_or_else(|| router.fallback(), |hit| hit.action);
            action.outbound == *direct || action.outbound == "direct"
        })
    {
        let mut wire = make_address_response(
            raw,
            &query,
            &ips,
            crate::dns::forwarder::extract_min_ttl_including_zero(reply),
        );
        wire[3] &= !0x20;
        return Ok(Some(wire));
    }
    let ip = leases.assign(name, kind == 28).await?;
    let mut wire = make_address_response(raw, &query, &[ip], 60);
    wire[3] &= !0x20;
    Ok(Some(wire))
}
use anyhow::Context;
