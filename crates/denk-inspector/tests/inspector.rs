//! Tracking, export, and comparison over synthetic packets.

use denk_capture::{LinkType, PcapWriter, RawPacket};
use denk_inspector::{
    Analysis, GroupBy, Limits, RoleBasis, State, Tracker, analyze, compare, export,
};
use etherparse::PacketBuilder;

const MS: u64 = 1_000_000;
/// Client port, server port.
const CS: (u16, u16) = (50_000, 443);

struct Net(Tracker);

impl Net {
    fn new() -> Self {
        Self(Tracker::new(Limits::default()))
    }
    fn push(&mut self, t: u64, data: &[u8]) {
        self.0.push(&RawPacket {
            timestamp_ns: t * MS,
            wire_len: data.len() as u32,
            link_type: LinkType::RAW,
            data,
        });
    }
    /// `from_client` picks the direction between 10.0.0.1 and 10.0.0.2.
    fn tcp(&mut self, t: u64, from_client: bool, flags: &str, seq: u32, len: usize) {
        let (s, d, sp, dp) = if from_client {
            (1, 2, CS.0, CS.1)
        } else {
            (2, 1, CS.1, CS.0)
        };
        let mut b = PacketBuilder::ipv4([10, 0, 0, s], [10, 0, 0, d], 64).tcp(sp, dp, seq, 1024);
        for f in flags.chars() {
            b = match f {
                'S' => b.syn(),
                'A' => b.ack(1),
                'F' => b.fin(),
                _ => b.rst(),
            };
        }
        let mut v = Vec::new();
        b.write(&mut v, &vec![0; len]).unwrap();
        self.push(t, &v);
    }
    fn udp(&mut self, t: u64, src: (u8, u16), dst: (u8, u16), len: usize) {
        self.push(t, &udp(src, dst, len));
    }
    fn done(self) -> Analysis {
        self.0.finish()
    }
}

fn udp(src: (u8, u16), dst: (u8, u16), len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, src.0], [10, 0, 0, dst.0], 64)
        .udp(src.1, dst.1)
        .write(&mut v, &vec![0; len])
        .unwrap();
    v
}

#[test]
fn full_tcp_lifecycle() {
    let mut n = Net::new();
    n.tcp(0, true, "S", 100, 0);
    n.tcp(1, true, "S", 100, 0); // retransmission, same connection
    n.tcp(2, false, "SA", 900, 0);
    n.tcp(3, true, "A", 101, 10);
    n.tcp(4, false, "A", 901, 20);
    n.tcp(5, true, "FA", 111, 0);
    n.tcp(6, false, "FA", 921, 0);
    n.tcp(7, true, "A", 112, 0); // final ACK stays with the closed connection
    let a = n.done();
    assert_eq!(a.connections.len(), 1);
    let c = &a.connections[0];
    assert_eq!(
        (c.state, c.role_basis),
        (State::Closed, RoleBasis::Handshake)
    );
    assert_eq!(c.initiator.to_string(), "10.0.0.1:50000");
    assert_eq!((c.outbound.packets, c.inbound.packets), (5, 3));
    assert_eq!(
        (c.outbound.payload_bytes, c.inbound.payload_bytes),
        (10, 20)
    );
    assert_eq!(c.duration_ns(), 7 * MS);
}

#[test]
fn tcp_states() {
    let run = |steps: &[(bool, &str)]| {
        let mut n = Net::new();
        for (i, (client, flags)) in steps.iter().enumerate() {
            n.tcp(i as u64, *client, flags, 5, 0);
        }
        let c = n.done().connections.remove(0);
        (c.state, c.role_basis, c.initiator.port())
    };
    use RoleBasis::{FirstSeen, Handshake};
    assert_eq!(run(&[(true, "S")]), (State::Opening, Handshake, CS.0));
    assert_eq!(
        run(&[(true, "S"), (false, "SA")]),
        (State::Established, Handshake, CS.0)
    );
    // A lone SYN+ACK still reveals who the server is.
    assert_eq!(run(&[(false, "SA")]), (State::Opening, Handshake, CS.0));
    assert_eq!(run(&[(false, "A")]), (State::Midstream, FirstSeen, CS.1));
    assert_eq!(
        run(&[(true, "S"), (false, "RA")]),
        (State::Reset, Handshake, CS.0)
    );
    assert_eq!(run(&[(true, "A"), (true, "FA")]).0, State::Midstream);
}

#[test]
fn reused_tcp_ports_are_separate_connections() {
    let mut n = Net::new();
    n.tcp(0, true, "S", 100, 0);
    n.tcp(1, false, "RA", 0, 0);
    n.tcp(2, true, "S", 7777, 0);
    let states: Vec<_> = n.done().connections.iter().map(|c| c.state).collect();
    assert_eq!(states, [State::Reset, State::Opening]);
}

#[test]
fn udp_is_bidirectional_and_splits_on_idle() {
    let mut n = Net::new();
    let (x, y) = ((1, 40_000), (2, 9_999));
    n.udp(0, x, y, 56);
    n.udp(120_000, y, x, 8); // exactly at the limit: same flow
    n.udp(240_001, x, y, 56); // beyond it: new flow
    let a = n.done();
    assert_eq!(a.connections.len(), 2);
    assert_eq!(a.connections[0].inbound.payload_bytes, 8);
    assert_eq!(a.connections[0].state, State::Stateless);
}

#[test]
fn out_of_order_timestamps_do_not_underflow() {
    let mut n = Net::new();
    n.udp(10, (1, 1), (2, 2), 1);
    n.udp(5, (2, 2), (1, 1), 1);
    let a = n.done();
    assert_eq!(a.connections[0].duration_ns(), 5 * MS);
    assert_eq!(export(&a, false).connections[0].events[0].offset_ns, 5 * MS);
    let _ = compare(&a, &a, GroupBy::Port);
}

#[test]
fn limits_bound_memory_but_not_totals() {
    let mut t = Tracker::new(Limits {
        max_connections: 1,
        max_events: 2,
        ..Limits::default()
    });
    for (i, port) in [1, 1, 1, 2].into_iter().enumerate() {
        let data = udp((1, port), (2, 9), 4);
        t.push(&RawPacket {
            timestamp_ns: i as u64,
            wire_len: data.len() as u32,
            link_type: LinkType::RAW,
            data: &data,
        });
    }
    let a = t.finish();
    assert_eq!(
        (
            a.totals.packets,
            a.totals.tracked,
            a.totals.over_connection_limit
        ),
        (4, 3, 1)
    );
    let c = &a.connections[0];
    assert_eq!(
        (c.events.len(), c.events_omitted, c.outbound.packets),
        (2, 1, 3)
    );
    assert!(
        compare(&a, &a, GroupBy::Port).groups[0]
            .a
            .as_ref()
            .unwrap()
            .sampled
    );
}

#[test]
fn truncated_file_keeps_complete_packets() {
    let data = udp((1, 1), (2, 2), 4);
    let mut w = PcapWriter::new(Vec::new(), LinkType::RAW).unwrap();
    w.write(1, data.len() as u32, &data).unwrap();
    w.write(2, data.len() as u32, &data).unwrap();
    let f = w.finish().unwrap();
    let a = analyze(&f[..f.len() - 1], Limits::default()).unwrap();
    assert!(a.truncated);
    assert_eq!(a.totals.packets, 1);
    assert!(!analyze(f.as_slice(), Limits::default()).unwrap().truncated);
}

#[test]
fn anonymized_export_contains_no_address_or_absolute_time() {
    let mut n = Net::new();
    n.udp(1_700_000_000_000, (1, 40_000), (2, 9_999), 56);
    n.udp(1_700_000_000_010, (2, 9_999), (1, 40_000), 8);
    n.udp(1_700_000_000_020, (1, 40_001), (3, 9_999), 8);
    let a = n.done();
    let json = serde_json::to_string(&export(&a, true)).unwrap();
    assert!(
        !json.contains("10.0.0.") && !json.contains("17000000000") && !json.contains("start_ns")
    );
    assert!(
        json.contains("host-1:40000")
            && json.contains("host-1:40001")
            && json.contains("host-3:9999")
    );
    let plain = serde_json::to_value(export(&a, false)).unwrap();
    assert_eq!(plain["schema"], "denk.analysis/1");
    assert_eq!(plain["start_ns"], 1_700_000_000_000_000_000_u64);
    assert_eq!(plain["connections"][0]["events"][1]["direction"], "inbound");
    assert_eq!(plain["connections"][0]["events"][1]["offset_ns"], 10 * MS);
}

#[test]
fn comparison_groups_across_hosts() {
    let mut a = Net::new();
    a.udp(0, (1, 40_000), (2, 9_999), 56);
    a.udp(10, (1, 40_000), (2, 9_999), 56);
    a.udp(0, (1, 40_000), (2, 7), 1);
    let mut b = Net::new();
    b.udp(0, (8, 41_111), (9, 9_999), 60);
    let (a, b) = (a.done(), b.done());

    let by_port = compare(&a, &b, GroupBy::Port);
    let names: Vec<_> = by_port.groups.iter().map(|g| g.service.as_str()).collect();
    assert_eq!(names, ["udp/7", "udp/9999"]);
    assert!(by_port.groups[0].b.is_none());
    let (x, y) = (
        by_port.groups[1].a.as_ref().unwrap(),
        by_port.groups[1].b.as_ref().unwrap(),
    );
    assert_eq!(
        (x.packets, x.outbound_bytes, x.gap_ns.unwrap().p50),
        (2, 112, 10 * MS)
    );
    assert_eq!(
        (y.payload_len.unwrap().p50, y.gap_ns, y.assumed_roles),
        (60, None, 1)
    );

    assert_eq!(compare(&a, &b, GroupBy::Endpoint).groups.len(), 3);
}
