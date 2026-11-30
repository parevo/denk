use std::collections::BTreeMap;

use denk_capture::Protocol;
use serde::Serialize;

use crate::tracker::{Analysis, Connection};

/// How a server's name was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// Requested by the client in its TLS handshake.
    Tls,
    /// A DNS answer pointed to this address. Shared addresses make this weaker.
    Dns,
    /// Unknown; the name is the address.
    Address,
}

/// Totals for one named service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Server {
    /// Host name, or address if unknown.
    pub name: String,
    /// How the name was learned.
    pub source: NameSource,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// Responder port.
    pub port: u16,
    /// Connection count.
    pub connections: u64,
    /// Payload bytes sent by initiators.
    pub outbound_bytes: u64,
    /// Payload bytes sent by responders.
    pub inbound_bytes: u64,
}

/// Best known name of a connection's responder.
pub(crate) fn name_of(a: &Analysis, c: &Connection) -> (String, NameSource) {
    if let Some(name) = &c.server_name {
        return (name.clone(), NameSource::Tls);
    }
    match a.dns.get(&c.responder.ip()) {
        Some(names) => {
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            (names.join("|"), NameSource::Dns)
        }
        None => (c.responder.ip().to_string(), NameSource::Address),
    }
}

/// Lists the servers contacted, by name.
pub fn servers(a: &Analysis) -> Vec<Server> {
    let mut all: BTreeMap<(String, NameSource, &'static str, u16), Server> = BTreeMap::new();
    for c in &a.connections {
        let (name, source) = name_of(a, c);
        let protocol = match c.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let port = c.responder.port();
        let s = all
            .entry((name.clone(), source, protocol, port))
            .or_insert(Server {
                name,
                source,
                protocol,
                port,
                connections: 0,
                outbound_bytes: 0,
                inbound_bytes: 0,
            });
        s.connections += 1;
        s.outbound_bytes += c.outbound.payload_bytes;
        s.inbound_bytes += c.inbound.payload_bytes;
    }
    all.into_values().collect()
}

#[cfg(test)]
mod tests {
    use denk_capture::{LinkType, RawPacket};
    use etherparse::PacketBuilder;

    use super::{NameSource, servers};
    use crate::names::tests::{dns, hello};
    use crate::{Analysis, GroupBy, Limits, Tracker, compare, export};

    fn run(packets: &[Vec<u8>]) -> Analysis {
        let mut t = Tracker::new(Limits::default());
        for (i, data) in packets.iter().enumerate() {
            t.push(&RawPacket {
                timestamp_ns: i as u64,
                wire_len: data.len() as u32,
                link_type: LinkType::RAW,
                data,
            });
        }
        t.finish()
    }

    fn tcp(syn: bool, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = PacketBuilder::ipv4([10, 0, 0, 1], [192, 0, 2, 7], 64).tcp(5, 443, seq, 9);
        if syn {
            b = b.syn();
        }
        let mut v = Vec::new();
        b.write(&mut v, payload).unwrap();
        v
    }

    fn udp(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        PacketBuilder::ipv4(src.0, dst.0, 64)
            .udp(src.1, dst.1)
            .write(&mut v, payload)
            .unwrap();
        v
    }

    #[test]
    fn name_from_segmented_hello_with_retransmission() {
        let h = hello(b"lobby.example.com");
        // The sequence number wraps between the SYN and the data.
        let a = run(&[
            tcp(true, u32::MAX, b""),
            tcp(false, 0, &h[..30]),
            tcp(false, 0, &h[..30]),
            tcp(false, 20, &h[20..]),
        ]);
        let s = &servers(&a)[0];
        assert_eq!(
            (s.name.as_str(), s.source, s.port),
            ("lobby.example.com", NameSource::Tls, 443)
        );
        assert!(
            serde_json::to_string(&export(&a, false))
                .unwrap()
                .contains("lobby.example.com")
        );
        assert!(
            !serde_json::to_string(&export(&a, true))
                .unwrap()
                .contains("lobby.example.com")
        );
        let c = compare(&a, &a, GroupBy::Name);
        assert_eq!(c.groups[0].service, "tcp/lobby.example.com:443");
    }

    #[test]
    fn no_guessing_across_gaps_or_without_handshake() {
        let h = hello(b"lobby.example.com");
        let gap = run(&[
            tcp(true, 0, b""),
            tcp(false, 31, &h[30..]),
            tcp(false, 1, &h[..30]),
        ]);
        assert_eq!(servers(&gap)[0].source, NameSource::Address);
        let midstream = run(&[tcp(false, 1, &h)]);
        assert_eq!(servers(&midstream)[0].source, NameSource::Address);
    }

    #[test]
    fn dns_names_later_connections_only_from_port_53() {
        let (me, resolver, server) = ([10, 0, 0, 1], [10, 0, 0, 53], [192, 0, 2, 7]);
        let run = |port| {
            run(&[
                udp((resolver, port), (me, 6_000), &dns()),
                udp((me, 7_000), (server, 3_478), b"x"),
            ])
        };
        let a = run(53);
        let s = servers(&a).into_iter().find(|s| s.port == 3_478).unwrap();
        assert_eq!(
            (s.name.as_str(), s.source),
            ("lobby.example", NameSource::Dns)
        );
        let b = run(54);
        assert!(b.dns.is_empty());
    }
}
