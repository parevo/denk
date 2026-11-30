use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};

use denk_capture::{CaptureError, CaptureReader, Protocol, RawPacket, SkipReason, TcpInfo, decode};
use serde::Serialize;

use crate::names::{Hello, MAX_HELLO, client_hello, dns_answers};

/// Addresses for which DNS names are kept.
const MAX_DNS_ADDRESSES: usize = 100_000;
/// Names kept per address.
const MAX_DNS_NAMES: usize = 16;

/// Memory bounds and flow-splitting rules.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections beyond this are counted but not tracked.
    pub max_connections: usize,
    /// Timeline events kept per connection. Totals are unaffected.
    pub max_events: usize,
    /// UDP silence after which the same address pair counts as a new flow.
    pub udp_idle_ns: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1_000_000,
            max_events: 100_000,
            udp_idle_ns: 120_000_000_000,
        }
    }
}

/// Who sent a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From initiator to responder.
    Outbound,
    /// From responder to initiator.
    Inbound,
}

/// How initiator and responder were told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleBasis {
    /// Observed in the TCP handshake.
    Handshake,
    /// Assumed from the first packet seen; may be wrong.
    FirstSeen,
}

/// Observed connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// UDP has no connection state.
    Stateless,
    /// Handshake started but its completion was not seen.
    Opening,
    /// Both handshake SYNs were seen.
    Established,
    /// The capture began after the handshake.
    Midstream,
    /// Both sides sent FIN.
    Closed,
    /// A reset was seen.
    Reset,
}

/// Packets and bytes in one direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    /// Packet count.
    pub packets: u64,
    /// Bytes on the wire, including headers.
    pub wire_bytes: u64,
    /// Transport payload bytes, including any TCP retransmissions.
    pub payload_bytes: u64,
}

/// One packet on a connection's timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// Nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Sender.
    pub direction: Direction,
    /// Length on the wire.
    pub wire_len: u32,
    /// Transport payload length.
    pub payload_len: u32,
    /// TCP fields; `None` for UDP.
    pub tcp: Option<TcpInfo>,
}

/// A TCP connection or UDP flow.
#[derive(Debug, Clone)]
pub struct Connection {
    /// Transport protocol.
    pub protocol: Protocol,
    /// Side that opened the connection.
    pub initiator: SocketAddr,
    /// Other side.
    pub responder: SocketAddr,
    /// Confidence in the two roles.
    pub role_basis: RoleBasis,
    /// Observed state.
    pub state: State,
    /// Earliest packet timestamp.
    pub first_ns: u64,
    /// Latest packet timestamp.
    pub last_ns: u64,
    /// Initiator to responder.
    pub outbound: Counters,
    /// Responder to initiator.
    pub inbound: Counters,
    /// Timeline in capture order.
    pub events: Vec<Event>,
    /// Events not kept because of [`Limits::max_events`].
    pub events_omitted: u64,
    /// Server name requested in the TLS handshake, if seen.
    pub server_name: Option<String>,
    initial_seq: Option<u32>,
    /// Start of the client's stream, dropped once examined.
    hello: Option<Vec<u8>>,
    fin: [bool; 2],
}

impl Connection {
    /// Collects the client's first bytes in order until they can be examined.
    fn examine_hello(&mut self, seq: u32, payload: &[u8], payload_len: u32) {
        let (Some(start), Some(buf)) = (self.initial_seq, &mut self.hello) else {
            return;
        };
        let offset = seq.wrapping_sub(start.wrapping_add(1)) as usize;
        // A gap, or a packet cut short by the snap length, cannot be repaired.
        if offset > buf.len() || payload.len() != payload_len as usize {
            self.hello = None;
            return;
        }
        let Some(new) = payload.get(buf.len() - offset..) else {
            return; // Retransmission of bytes already held.
        };
        let room = MAX_HELLO - buf.len();
        buf.extend_from_slice(&new[..new.len().min(room)]);
        match client_hello(buf) {
            Hello::Incomplete if buf.len() < MAX_HELLO => {}
            Hello::Name(name) => {
                self.server_name = Some(name);
                self.hello = None;
            }
            _ => self.hello = None,
        }
    }

    /// Time between the first and last packets.
    pub fn duration_ns(&self) -> u64 {
        self.last_ns - self.first_ns
    }
}

/// Capture-wide packet accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Packets read.
    pub packets: u64,
    /// Packets attributed to a connection.
    pub tracked: u64,
    /// Packets that were not TCP or UDP over IP.
    pub not_tcp_or_udp: u64,
    /// IP fragments, which are not reassembled.
    pub fragments: u64,
    /// Packets with malformed or cut-off headers.
    pub malformed: u64,
    /// Packets with an unsupported link type.
    pub unsupported_link: u64,
    /// Packets dropped by [`Limits::max_connections`].
    pub over_connection_limit: u64,
    /// PCAPNG packets without a timestamp.
    pub untimed: u64,
}

/// Everything learned from one capture.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    /// Connections in order of first appearance.
    pub connections: Vec<Connection>,
    /// Packet accounting.
    pub totals: Totals,
    /// Earliest packet timestamp, including packets that were not tracked.
    pub first_ns: Option<u64>,
    /// Latest packet timestamp.
    pub last_ns: Option<u64>,
    /// Names that DNS answers in the capture gave each address.
    pub dns: BTreeMap<IpAddr, BTreeSet<String>>,
    /// The file ended mid-record, so the capture's tail is missing.
    pub truncated: bool,
}

type Key = (Protocol, SocketAddr, SocketAddr);

/// Groups packets into connections.
pub struct Tracker {
    limits: Limits,
    current: HashMap<Key, usize>,
    analysis: Analysis,
}

impl Tracker {
    /// Creates an empty tracker.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            current: HashMap::new(),
            analysis: Analysis::default(),
        }
    }

    /// Accounts for one packet.
    pub fn push(&mut self, packet: &RawPacket<'_>) {
        let a = &mut self.analysis;
        let ts = packet.timestamp_ns;
        a.totals.packets += 1;
        a.first_ns = Some(a.first_ns.map_or(ts, |t| t.min(ts)));
        a.last_ns = Some(a.last_ns.map_or(ts, |t| t.max(ts)));
        let d = match decode(packet) {
            Ok(d) => d,
            Err(reason) => {
                *match reason {
                    SkipReason::UnsupportedLink => &mut a.totals.unsupported_link,
                    SkipReason::NotTcpOrUdp => &mut a.totals.not_tcp_or_udp,
                    SkipReason::Fragment => &mut a.totals.fragments,
                    SkipReason::Malformed => &mut a.totals.malformed,
                } += 1;
                return;
            }
        };
        let key = (d.protocol, d.src.min(d.dst), d.src.max(d.dst));
        let existing = self
            .current
            .get(&key)
            .copied()
            .filter(|&i| !starts_new(&a.connections[i], d.tcp, ts, self.limits.udp_idle_ns));
        let index = match existing {
            Some(i) => i,
            None if a.connections.len() >= self.limits.max_connections => {
                a.totals.over_connection_limit += 1;
                return;
            }
            None => {
                let (initiator, responder, role_basis, state) = match d.tcp {
                    Some(t) if t.syn && !t.ack => {
                        (d.src, d.dst, RoleBasis::Handshake, State::Opening)
                    }
                    Some(t) if t.syn => (d.dst, d.src, RoleBasis::Handshake, State::Opening),
                    Some(_) => (d.src, d.dst, RoleBasis::FirstSeen, State::Midstream),
                    None => (d.src, d.dst, RoleBasis::FirstSeen, State::Stateless),
                };
                a.connections.push(Connection {
                    protocol: d.protocol,
                    initiator,
                    responder,
                    role_basis,
                    state,
                    first_ns: ts,
                    last_ns: ts,
                    outbound: Counters::default(),
                    inbound: Counters::default(),
                    events: Vec::new(),
                    events_omitted: 0,
                    server_name: None,
                    hello: d.tcp.filter(|t| t.syn && !t.ack).map(|_| Vec::new()),
                    initial_seq: d.tcp.filter(|t| t.syn && !t.ack).map(|t| t.seq),
                    fin: [false; 2],
                });
                let i = a.connections.len() - 1;
                self.current.insert(key, i);
                i
            }
        };
        a.totals.tracked += 1;
        if d.protocol == Protocol::Udp && d.src.port() == 53 {
            for (address, name) in dns_answers(d.payload) {
                if a.dns.len() < MAX_DNS_ADDRESSES || a.dns.contains_key(&address) {
                    let names = a.dns.entry(address).or_default();
                    if names.len() < MAX_DNS_NAMES {
                        names.insert(name);
                    }
                }
            }
        }

        let c = &mut a.connections[index];
        c.first_ns = c.first_ns.min(ts);
        c.last_ns = c.last_ns.max(ts);
        let (direction, counters) = if d.src == c.initiator {
            (Direction::Outbound, &mut c.outbound)
        } else {
            (Direction::Inbound, &mut c.inbound)
        };
        counters.packets += 1;
        counters.wire_bytes += u64::from(packet.wire_len);
        counters.payload_bytes += u64::from(d.payload_len);
        if let Some(t) = d.tcp {
            if direction == Direction::Outbound && !t.syn && !d.payload.is_empty() {
                c.examine_hello(t.seq, d.payload, d.payload_len);
            }
            if t.rst {
                c.state = State::Reset;
            } else if t.syn && t.ack && c.state == State::Opening && c.initial_seq.is_some() {
                c.state = State::Established;
            }
            if t.fin {
                c.fin[usize::from(direction == Direction::Inbound)] = true;
                if c.fin == [true; 2] && c.state != State::Reset {
                    c.state = State::Closed;
                }
            }
        }
        if c.events.len() < self.limits.max_events {
            c.events.push(Event {
                timestamp_ns: ts,
                direction,
                wire_len: packet.wire_len,
                payload_len: d.payload_len,
                tcp: d.tcp,
            });
        } else {
            c.events_omitted += 1;
        }
    }

    /// Finishes tracking.
    pub fn finish(self) -> Analysis {
        self.analysis
    }
}

fn starts_new(c: &Connection, tcp: Option<TcpInfo>, ts: u64, udp_idle_ns: u64) -> bool {
    match tcp {
        // A retransmitted SYN repeats the initial sequence number.
        Some(t) => t.syn && !t.ack && c.initial_seq != Some(t.seq),
        None => ts.saturating_sub(c.last_ns) > udp_idle_ns,
    }
}

/// Reads and analyzes a whole capture.
///
/// A capture cut off mid-record is analyzed up to that point and flagged.
///
/// # Errors
/// Fails on I/O errors and malformed files.
pub fn analyze<R: Read>(input: R, limits: Limits) -> Result<Analysis, CaptureError> {
    let mut reader = CaptureReader::new(input)?;
    let mut tracker = Tracker::new(limits);
    let truncated = loop {
        match reader.next_packet() {
            Ok(Some(p)) => tracker.push(&p),
            Ok(None) => break false,
            Err(CaptureError::Truncated) => break true,
            Err(e) => return Err(e),
        }
    };
    let mut analysis = tracker.finish();
    analysis.totals.untimed = reader.untimed_packets();
    analysis.truncated = truncated;
    Ok(analysis)
}
