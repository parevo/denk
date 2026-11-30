use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Serialize;

use crate::tracker::{Analysis, Counters, Direction, RoleBasis, State, Totals};

/// Schema identifier; changes whenever the structure changes incompatibly.
pub const SCHEMA: &str = "denk.analysis/1";

/// Structured research export.
#[derive(Debug, Serialize)]
pub struct Export {
    /// Always [`SCHEMA`].
    pub schema: &'static str,
    /// Addresses are pseudonyms and absolute time is omitted.
    pub anonymized: bool,
    /// The source capture was cut off.
    pub truncated: bool,
    /// Earliest packet since the Unix epoch; omitted when anonymized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    /// Capture duration.
    pub duration_ns: u64,
    /// Packet accounting.
    pub totals: Totals,
    /// Connections in order of first appearance.
    pub connections: Vec<ExportConnection>,
}

/// An exported connection.
#[derive(Debug, Serialize)]
pub struct ExportConnection {
    /// Index as shown by the CLI.
    pub id: usize,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// Opening side, as `address:port`.
    pub initiator: String,
    /// Other side.
    pub responder: String,
    /// Server name from the TLS handshake; omitted when anonymized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Confidence in the roles.
    pub role_basis: RoleBasis,
    /// Observed state.
    pub state: State,
    /// First packet, relative to the start of the capture.
    pub start_offset_ns: u64,
    /// Time between first and last packets.
    pub duration_ns: u64,
    /// Initiator to responder.
    pub outbound: Counters,
    /// Responder to initiator.
    pub inbound: Counters,
    /// Timeline events that were not kept.
    pub events_omitted: u64,
    /// Timeline.
    pub events: Vec<ExportEvent>,
}

/// An exported timeline event.
#[derive(Debug, Serialize)]
pub struct ExportEvent {
    /// Relative to the start of the capture.
    pub offset_ns: u64,
    /// Sender.
    pub direction: Direction,
    /// Length on the wire.
    pub wire_len: u32,
    /// Payload length.
    pub payload_len: u32,
    /// TCP flags as letters from `SAFR`; omitted for UDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
}

/// Builds an export.
///
/// Anonymizing replaces each address with `host-N` and drops absolute time
/// and server names.
/// Ports, sizes, and relative timing remain, and may still be identifying.
pub fn export(analysis: &Analysis, anonymize: bool) -> Export {
    let start = analysis.first_ns.unwrap_or(0);
    let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
    let mut name = |a: SocketAddr| {
        if anonymize {
            let next = hosts.len() + 1;
            let n = *hosts.entry(a.ip()).or_insert(next);
            format!("host-{n}:{}", a.port())
        } else {
            a.to_string()
        }
    };
    let connections = analysis
        .connections
        .iter()
        .enumerate()
        .map(|(id, c)| ExportConnection {
            id,
            protocol: match c.protocol {
                denk_capture::Protocol::Tcp => "tcp",
                denk_capture::Protocol::Udp => "udp",
            },
            initiator: name(c.initiator),
            responder: name(c.responder),
            server_name: c.server_name.clone().filter(|_| !anonymize),
            role_basis: c.role_basis,
            state: c.state,
            start_offset_ns: c.first_ns - start,
            duration_ns: c.duration_ns(),
            outbound: c.outbound,
            inbound: c.inbound,
            events_omitted: c.events_omitted,
            events: c
                .events
                .iter()
                .map(|e| ExportEvent {
                    offset_ns: e.timestamp_ns - start,
                    direction: e.direction,
                    wire_len: e.wire_len,
                    payload_len: e.payload_len,
                    tcp_flags: e.tcp.map(|t| {
                        [(t.syn, 'S'), (t.ack, 'A'), (t.fin, 'F'), (t.rst, 'R')]
                            .iter()
                            .filter_map(|&(set, letter)| set.then_some(letter))
                            .collect()
                    }),
                })
                .collect(),
        })
        .collect();
    Export {
        schema: SCHEMA,
        anonymized: anonymize,
        truncated: analysis.truncated,
        start_ns: (!anonymize).then_some(analysis.first_ns).flatten(),
        duration_ns: analysis.last_ns.unwrap_or(0) - start,
        totals: analysis.totals,
        connections,
    }
}
