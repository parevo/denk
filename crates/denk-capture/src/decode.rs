//! Allocation-free link, IP, and transport header decoding.

use std::net::{IpAddr, SocketAddr};

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};

use crate::{LinkType, RawPacket};

/// Transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
}

/// TCP header fields used for connection tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    /// Sequence number.
    pub seq: u32,
    /// SYN flag.
    pub syn: bool,
    /// ACK flag.
    pub ack: bool,
    /// FIN flag.
    pub fin: bool,
    /// RST flag.
    pub rst: bool,
}

/// Metadata of one TCP or UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded<'a> {
    /// Transport protocol.
    pub protocol: Protocol,
    /// Sender.
    pub src: SocketAddr,
    /// Receiver.
    pub dst: SocketAddr,
    /// Payload length on the wire, even if the capture was cut short.
    pub payload_len: u32,
    /// TCP fields; `None` for UDP.
    pub tcp: Option<TcpInfo>,
    /// Captured payload, shorter than `payload_len` if the capture was cut short.
    pub payload: &'a [u8],
}

/// Why a packet produced no [`Decoded`] value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The link-layer header type is not supported.
    UnsupportedLink,
    /// Not IP, or an IP protocol other than TCP and UDP.
    NotTcpOrUdp,
    /// An IP fragment. Denk does not reassemble fragments.
    Fragment,
    /// Headers are malformed or cut off.
    Malformed,
}

/// Decodes headers without copying the packet.
///
/// # Errors
/// Returns why the packet cannot be attributed to a TCP or UDP connection.
pub fn decode<'a>(packet: &RawPacket<'a>) -> Result<Decoded<'a>, SkipReason> {
    let ip = ip_bytes(packet)?;
    let sliced = LaxSlicedPacket::from_ip(ip).map_err(|_| SkipReason::Malformed)?;
    let net = sliced.net.as_ref().ok_or(SkipReason::Malformed)?;
    let (src, dst, declared_len, payload) = match net {
        LaxNetSlice::Ipv4(v4) => {
            let h = v4.header();
            (
                IpAddr::V4(h.source_addr()),
                IpAddr::V4(h.destination_addr()),
                usize::from(h.total_len()),
                v4.payload(),
            )
        }
        LaxNetSlice::Ipv6(v6) => {
            let h = v6.header();
            (
                IpAddr::V6(h.source_addr()),
                IpAddr::V6(h.destination_addr()),
                40 + usize::from(h.payload_length()),
                v6.payload(),
            )
        }
        LaxNetSlice::Arp(_) => return Err(SkipReason::NotTcpOrUdp),
    };
    if payload.fragmented {
        return Err(SkipReason::Fragment);
    }
    // An incomplete payload runs to the end of the capture, so whatever precedes
    // it is headers and the remainder of the declared length is the true payload.
    let transport_len = if payload.incomplete {
        declared_len.saturating_sub(ip.len() - payload.payload.len())
    } else {
        payload.payload.len()
    };
    let (protocol, sport, dport, payload_len, tcp, data) = match &sliced.transport {
        Some(TransportSlice::Tcp(t)) => (
            Protocol::Tcp,
            t.source_port(),
            t.destination_port(),
            transport_len.saturating_sub(t.header_len()),
            Some(TcpInfo {
                seq: t.sequence_number(),
                syn: t.syn(),
                ack: t.ack(),
                fin: t.fin(),
                rst: t.rst(),
            }),
            t.payload(),
        ),
        Some(TransportSlice::Udp(u)) => {
            let len = match usize::from(u.length()) {
                n if n >= 8 && n <= transport_len => n,
                _ => transport_len,
            };
            (
                Protocol::Udp,
                u.source_port(),
                u.destination_port(),
                len.saturating_sub(8),
                None,
                u.payload(),
            )
        }
        Some(_) => return Err(SkipReason::NotTcpOrUdp),
        None if matches!(payload.ip_number.0, 6 | 17) => return Err(SkipReason::Malformed),
        None if sliced.stop_err.is_some() => return Err(SkipReason::Malformed),
        None => return Err(SkipReason::NotTcpOrUdp),
    };
    Ok(Decoded {
        protocol,
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        payload_len: payload_len as u32,
        tcp,
        payload: &data[..data.len().min(payload_len)],
    })
}

/// Strips the link layer, including up to three VLAN tags.
fn ip_bytes<'a>(packet: &RawPacket<'a>) -> Result<&'a [u8], SkipReason> {
    let data = packet.data;
    let (mut ether_type, mut rest) = match packet.link_type {
        LinkType::ETHERNET => (be16(data, 12)?, tail(data, 14)?),
        LinkType::LINUX_SLL => (be16(data, 14)?, tail(data, 16)?),
        LinkType::LINUX_SLL2 => (be16(data, 0)?, tail(data, 20)?),
        // Address-family values vary by OS and byte order; the IP version
        // nibble is authoritative and is checked by `from_ip`.
        LinkType::NULL | LinkType::LOOP => return by_version(tail(data, 4)?),
        LinkType::RAW | LinkType(12 | 14) => return by_version(data),
        _ => return Err(SkipReason::UnsupportedLink),
    };
    for _ in 0..3 {
        if !matches!(ether_type, 0x8100 | 0x88A8 | 0x9100) {
            break;
        }
        ether_type = be16(rest, 2)?;
        rest = tail(rest, 4)?;
    }
    match ether_type {
        0x0800 | 0x86DD => by_version(rest),
        _ => Err(SkipReason::NotTcpOrUdp),
    }
}

fn by_version(ip: &[u8]) -> Result<&[u8], SkipReason> {
    match ip.first().map(|b| b >> 4) {
        Some(4 | 6) => Ok(ip),
        Some(_) => Err(SkipReason::NotTcpOrUdp),
        None => Err(SkipReason::Malformed),
    }
}

fn be16(b: &[u8], at: usize) -> Result<u16, SkipReason> {
    match b.get(at..at + 2) {
        Some(s) => Ok(u16::from_be_bytes([s[0], s[1]])),
        None => Err(SkipReason::Malformed),
    }
}

fn tail(b: &[u8], at: usize) -> Result<&[u8], SkipReason> {
    b.get(at..).ok_or(SkipReason::Malformed)
}
