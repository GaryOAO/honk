//! Project the admitted client answer only. The upstream cache keeps real records.
use super::leases::Leases;
use crate::dns::{
    forwarder::{make_address_response, make_empty_response},
    query::{QueryContext, parse_name},
};
use anyhow::{Result, ensure};
use std::collections::{HashMap, HashSet};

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

fn positive(packet: &[u8], name: &str, kind: u16) -> Result<bool> {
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
    let mut owners = HashSet::new();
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
            owners.insert(owner);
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
            return Ok(owners.contains(current));
        }
    }
    anyhow::bail!("cyclic DNS alias")
}

pub(crate) async fn rewrite(leases: &Leases, raw: &[u8], reply: &[u8]) -> Result<Option<Vec<u8>>> {
    let query = QueryContext::parse(raw)?;
    ensure!(
        field(raw, 4)? == 1 && query.qclass().is_some_and(|x| x.get() == 1),
        "invalid client question"
    );
    let name = query
        .qname()
        .and_then(|n| host(n.as_wire()))
        .ok_or_else(|| anyhow::anyhow!("invalid public DNS name"))?;
    if leases.trusts(&name) {
        return Ok(None);
    }
    let kind = query.qtype().context("missing query type")?.get();
    if !matches!(kind, 1 | 28 | 64 | 65) {
        return Ok(None);
    }
    if reply.get(3).is_none_or(|flags| flags & 15 != 0) {
        return Ok(None);
    }
    let mut empty = make_empty_response(raw, &query);
    if reply[2] & 2 != 0 {
        empty[2] |= 2;
        return Ok(Some(empty));
    }
    if matches!(kind, 64 | 65) || !positive(reply, &name, kind)? {
        return Ok(Some(empty));
    }
    let ip = leases.assign(name, kind == 28).await?;
    Ok(Some(make_address_response(raw, &query, &[ip], 60)))
}
use anyhow::Context;
