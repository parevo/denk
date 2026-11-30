use std::collections::{BTreeMap, BTreeSet};

use denk_capture::Protocol;
use serde::Serialize;

use crate::Percentiles;
use crate::tracker::{Analysis, Connection, RoleBasis};

/// What identifies "the same service" in two captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    /// Protocol and responder port. Survives different hosts and server pools.
    Port,
    /// Protocol, responder address, and responder port.
    Endpoint,
    /// Protocol, server name, and responder port; the address if unnamed.
    Name,
}

/// Aggregate over all connections to one service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupStats {
    /// Connection count.
    pub connections: u64,
    /// Connections whose roles are assumed rather than observed.
    pub assumed_roles: u64,
    /// Packets in both directions.
    pub packets: u64,
    /// Payload bytes sent by initiators.
    pub outbound_bytes: u64,
    /// Payload bytes sent by responders.
    pub inbound_bytes: u64,
    /// Sizes of non-empty payloads.
    pub payload_len: Option<Percentiles>,
    /// Gaps between consecutive packets of a connection, in nanoseconds.
    pub gap_ns: Option<Percentiles>,
    /// Percentiles cover only the timeline events that were kept.
    pub sampled: bool,
}

/// One service in both captures. `None` means absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupReport {
    /// Service, such as `udp/9999` or `tcp/192.0.2.1:443`.
    pub service: String,
    /// First capture.
    pub a: Option<GroupStats>,
    /// Second capture.
    pub b: Option<GroupStats>,
}

/// Result of comparing two captures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Comparison {
    /// Always `denk.comparison/1`.
    pub schema: &'static str,
    /// Services from either capture, sorted by name.
    pub groups: Vec<GroupReport>,
}

/// Compares two captures service by service.
///
/// This reports observed differences; it does not establish protocol compatibility.
pub fn compare(a: &Analysis, b: &Analysis, by: GroupBy) -> Comparison {
    let (a, b) = (group(a, by), group(b, by));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    Comparison {
        schema: "denk.comparison/1",
        groups: names
            .into_iter()
            .map(|n| GroupReport {
                service: n.clone(),
                a: a.get(n).map(|c| summarize(c)),
                b: b.get(n).map(|c| summarize(c)),
            })
            .collect(),
    }
}

fn group(analysis: &Analysis, by: GroupBy) -> BTreeMap<String, Vec<&Connection>> {
    let mut groups: BTreeMap<String, Vec<&Connection>> = BTreeMap::new();
    for c in &analysis.connections {
        let protocol = match c.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let name = match by {
            GroupBy::Port => format!("{protocol}/{}", c.responder.port()),
            GroupBy::Endpoint => format!("{protocol}/{}", c.responder),
            GroupBy::Name => {
                let (name, _) = crate::servers::name_of(analysis, c);
                format!("{protocol}/{name}:{}", c.responder.port())
            }
        };
        groups.entry(name).or_default().push(c);
    }
    groups
}

fn summarize(connections: &[&Connection]) -> GroupStats {
    let sum = |f: fn(&Connection) -> u64| connections.iter().map(|c| f(c)).sum();
    let sizes = connections
        .iter()
        .flat_map(|c| &c.events)
        .map(|e| u64::from(e.payload_len))
        .filter(|&n| n > 0)
        .collect();
    let gaps = connections
        .iter()
        .flat_map(|c| c.events.windows(2))
        .map(|w| w[1].timestamp_ns.saturating_sub(w[0].timestamp_ns))
        .collect();
    GroupStats {
        connections: connections.len() as u64,
        assumed_roles: sum(|c| u64::from(c.role_basis == RoleBasis::FirstSeen)),
        packets: sum(|c| c.outbound.packets + c.inbound.packets),
        outbound_bytes: sum(|c| c.outbound.payload_bytes),
        inbound_bytes: sum(|c| c.inbound.payload_bytes),
        payload_len: Percentiles::of(sizes),
        gap_ns: Percentiles::of(gaps),
        sampled: connections.iter().any(|c| c.events_omitted > 0),
    }
}
