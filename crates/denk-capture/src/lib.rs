//! Packet acquisition for Denk: file import, live capture, and header decoding.
//!
//! Capture files are untrusted input. Nothing in this crate allocates more than
//! a fixed bound in response to a length field read from a file.

mod decode;
#[cfg(all(unix, feature = "live"))]
pub mod live;
mod reader;
mod writer;

pub use decode::{Decoded, Protocol, SkipReason, TcpInfo, decode};
pub use reader::CaptureReader;
pub use writer::PcapWriter;

/// Largest accepted packet, matching libpcap's `MAXIMUM_SNAPLEN`.
pub const MAX_PACKET_LEN: usize = 262_144;

/// A link-layer header type, as registered by the tcpdump project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkType(pub u32);

impl LinkType {
    /// BSD loopback (4-byte host-order address family).
    pub const NULL: Self = Self(0);
    /// Ethernet II.
    pub const ETHERNET: Self = Self(1);
    /// Raw IP.
    pub const RAW: Self = Self(101);
    /// OpenBSD loopback (4-byte big-endian address family).
    pub const LOOP: Self = Self(108);
    /// Linux "cooked" capture v1.
    pub const LINUX_SLL: Self = Self(113);
    /// Linux "cooked" capture v2.
    pub const LINUX_SLL2: Self = Self(276);
}

/// One captured packet, borrowing its bytes from the source's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawPacket<'a> {
    /// Nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Length on the wire, which exceeds `data.len()` when the snap length cut it.
    pub wire_len: u32,
    /// How to interpret the start of `data`.
    pub link_type: LinkType,
    /// Captured bytes.
    pub data: &'a [u8],
}

/// Failure while reading or writing a capture.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The file is neither PCAP nor PCAPNG.
    #[error("not a PCAP or PCAPNG file (magic 0x{0:08x})")]
    UnknownFormat(u32),
    /// The file ends in the middle of a record. Earlier packets remain valid.
    #[error("capture ends in the middle of a record")]
    Truncated,
    /// The file violates its format or a Denk safety limit.
    #[error("malformed capture: {0}")]
    Malformed(&'static str),
    /// libpcap reported an error.
    #[error("libpcap: {0}")]
    Live(String),
}
