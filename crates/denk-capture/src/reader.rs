//! Streaming PCAP and PCAPNG reader.

use std::io::{ErrorKind, Read};

use crate::{CaptureError, LinkType, MAX_PACKET_LEN, RawPacket};

const SHB: u32 = 0x0A0D_0D0A;
const IDB: u32 = 1;
const SPB: u32 = 3;
const EPB: u32 = 6;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
/// Block body limit for the block types that are buffered.
const MAX_BLOCK_BODY: usize = MAX_PACKET_LEN + 65_536;
const MAX_INTERFACES: usize = 4_096;

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    }
    fn u64(self, b: &[u8]) -> u64 {
        let (first, second) = (u64::from(self.u32(b)), u64::from(self.u32(&b[4..])));
        if self.big {
            first << 32 | second
        } else {
            second << 32 | first
        }
    }
}

struct Interface {
    link_type: LinkType,
    units_per_sec: u128,
    offset_ns: i128,
}

enum Format {
    Classic {
        nanos: bool,
        link_type: LinkType,
    },
    /// Interfaces of the current section.
    Ng(Vec<Interface>),
}

/// Reads packets one at a time, reusing a single buffer.
pub struct CaptureReader<R> {
    input: R,
    endian: Endian,
    format: Format,
    buf: Vec<u8>,
    untimed: u64,
}

impl<R: Read> CaptureReader<R> {
    /// Reads the file header and detects the format.
    ///
    /// # Errors
    /// Fails if the header is missing, truncated, or not a known format.
    pub fn new(mut input: R) -> Result<Self, CaptureError> {
        let mut m = [0; 4];
        fill(&mut input, &mut m)?;
        let magic = u32::from_le_bytes(m);
        let (big, nanos) = match magic {
            0xA1B2_C3D4 => (false, false),
            0xA1B2_3C4D => (false, true),
            0xD4C3_B2A1 => (true, false),
            0x4D3C_B2A1 => (true, true),
            SHB => {
                let mut reader = Self {
                    input,
                    endian: Endian { big: false },
                    format: Format::Ng(Vec::new()),
                    buf: Vec::new(),
                    untimed: 0,
                };
                reader.section_header()?;
                return Ok(reader);
            }
            other => return Err(CaptureError::UnknownFormat(other)),
        };
        let endian = Endian { big };
        let mut h = [0; 20];
        fill(&mut input, &mut h)?;
        if endian.u16(&h) != 2 {
            return Err(CaptureError::Malformed("unsupported PCAP major version"));
        }
        // The upper bits of this field carry FCS information, not the link type.
        let link_type = LinkType(endian.u32(&h[16..]) & 0xFFFF);
        Ok(Self {
            input,
            endian,
            format: Format::Classic { nanos, link_type },
            buf: Vec::new(),
            untimed: 0,
        })
    }

    /// PCAPNG Simple Packet Blocks skipped because they carry no timestamp.
    pub fn untimed_packets(&self) -> u64 {
        self.untimed
    }

    /// Returns the next packet, or `None` at a clean end of file.
    ///
    /// # Errors
    /// [`CaptureError::Truncated`] if the file ends mid-record. After any error
    /// the reader has lost its position and must not be used again.
    pub fn next_packet(&mut self) -> Result<Option<RawPacket<'_>>, CaptureError> {
        if let Format::Classic { nanos, link_type } = self.format {
            return self.next_classic(nanos, link_type);
        }
        loop {
            let mut h = [0; 4];
            if !fill_or_eof(&mut self.input, &mut h)? {
                return Ok(None);
            }
            let kind = self.endian.u32(&h);
            // The SHB type is a palindrome, so this works before byte order is known.
            if kind == SHB {
                self.section_header()?;
                continue;
            }
            fill(&mut self.input, &mut h)?;
            let total = self.endian.u32(&h);
            if total < 12 || !total.is_multiple_of(4) {
                return Err(CaptureError::Malformed("invalid block length"));
            }
            let body_len = total - 12;
            match kind {
                IDB => {
                    self.read_body(body_len)?;
                    self.interface()?;
                }
                EPB => {
                    self.read_body(body_len)?;
                    return self.enhanced_packet().map(Some);
                }
                _ => {
                    if kind == SPB {
                        self.untimed += 1;
                    }
                    self.skip(body_len)?;
                    self.trailer(total)?;
                }
            }
        }
    }

    fn next_classic(
        &mut self,
        nanos: bool,
        link_type: LinkType,
    ) -> Result<Option<RawPacket<'_>>, CaptureError> {
        let mut h = [0; 16];
        if !fill_or_eof(&mut self.input, &mut h)? {
            return Ok(None);
        }
        let e = self.endian;
        let fraction = u64::from(e.u32(&h[4..]));
        let timestamp_ns =
            u64::from(e.u32(&h)) * 1_000_000_000 + fraction * if nanos { 1 } else { 1_000 };
        let len = e.u32(&h[8..]) as usize;
        if len > MAX_PACKET_LEN {
            return Err(CaptureError::Malformed("packet exceeds maximum length"));
        }
        self.buf.resize(len, 0);
        fill(&mut self.input, &mut self.buf)?;
        Ok(Some(RawPacket {
            timestamp_ns,
            wire_len: e.u32(&h[12..]),
            link_type,
            data: &self.buf,
        }))
    }

    /// Parses a section header whose block type has already been consumed.
    fn section_header(&mut self) -> Result<(), CaptureError> {
        let mut h = [0; 8];
        fill(&mut self.input, &mut h)?;
        self.endian = match u32::from_le_bytes([h[4], h[5], h[6], h[7]]) {
            BYTE_ORDER_MAGIC => Endian { big: false },
            m if m.swap_bytes() == BYTE_ORDER_MAGIC => Endian { big: true },
            _ => return Err(CaptureError::Malformed("invalid byte-order magic")),
        };
        let total = self.endian.u32(&h);
        if total < 28 || !total.is_multiple_of(4) {
            return Err(CaptureError::Malformed("invalid section header length"));
        }
        let mut version = [0; 4];
        fill(&mut self.input, &mut version)?;
        if self.endian.u16(&version) != 1 {
            return Err(CaptureError::Malformed("unsupported PCAPNG major version"));
        }
        self.skip(total - 20)?;
        self.trailer(total)?;
        self.format = Format::Ng(Vec::new());
        Ok(())
    }

    fn interface(&mut self) -> Result<(), CaptureError> {
        let e = self.endian;
        if self.buf.len() < 8 {
            return Err(CaptureError::Malformed("short interface block"));
        }
        let mut iface = Interface {
            link_type: LinkType(u32::from(e.u16(&self.buf))),
            units_per_sec: 1_000_000,
            offset_ns: 0,
        };
        let mut opts = &self.buf[8..];
        while opts.len() >= 4 {
            let (code, len) = (e.u16(opts), usize::from(e.u16(&opts[2..])));
            if code == 0 {
                break;
            }
            let padded = 4 + len.next_multiple_of(4);
            if opts.len() < padded {
                return Err(CaptureError::Malformed("option exceeds block"));
            }
            match (code, len) {
                (9, 1) => {
                    let exp = u32::from(opts[4] & 0x7F);
                    let base: u128 = if opts[4] & 0x80 != 0 { 2 } else { 10 };
                    iface.units_per_sec = base
                        .checked_pow(exp)
                        .ok_or(CaptureError::Malformed("unsupported timestamp resolution"))?;
                }
                (14, 8) => {
                    iface.offset_ns = i128::from(e.u64(&opts[4..]).cast_signed()) * 1_000_000_000;
                }
                _ => {}
            }
            opts = &opts[padded..];
        }
        let Format::Ng(interfaces) = &mut self.format else {
            return Err(CaptureError::Malformed("interface block outside PCAPNG"));
        };
        if interfaces.len() >= MAX_INTERFACES {
            return Err(CaptureError::Malformed("too many interfaces"));
        }
        interfaces.push(iface);
        Ok(())
    }

    fn enhanced_packet(&self) -> Result<RawPacket<'_>, CaptureError> {
        let e = self.endian;
        let b = self.buf.as_slice();
        if b.len() < 20 {
            return Err(CaptureError::Malformed("short packet block"));
        }
        let Format::Ng(interfaces) = &self.format else {
            return Err(CaptureError::Malformed("packet block outside PCAPNG"));
        };
        let iface = interfaces
            .get(e.u32(b) as usize)
            .ok_or(CaptureError::Malformed("packet names an unknown interface"))?;
        let ticks = u128::from(e.u32(&b[4..])) << 32 | u128::from(e.u32(&b[8..]));
        let ns = (ticks * 1_000_000_000 / iface.units_per_sec).cast_signed() + iface.offset_ns;
        let len = e.u32(&b[12..]) as usize;
        if len > MAX_PACKET_LEN || len > b.len() - 20 {
            return Err(CaptureError::Malformed("packet exceeds its block"));
        }
        Ok(RawPacket {
            timestamp_ns: u64::try_from(ns.max(0)).unwrap_or(u64::MAX),
            wire_len: e.u32(&b[16..]),
            link_type: iface.link_type,
            data: &b[20..20 + len],
        })
    }

    /// Buffers a block body and checks its trailer.
    fn read_body(&mut self, len: u32) -> Result<(), CaptureError> {
        if len as usize > MAX_BLOCK_BODY {
            return Err(CaptureError::Malformed("block exceeds maximum length"));
        }
        self.buf.resize(len as usize, 0);
        fill(&mut self.input, &mut self.buf)?;
        self.trailer(len + 12)
    }

    fn trailer(&mut self, expected: u32) -> Result<(), CaptureError> {
        let mut t = [0; 4];
        fill(&mut self.input, &mut t)?;
        if self.endian.u32(&t) == expected {
            Ok(())
        } else {
            Err(CaptureError::Malformed("block length trailer mismatch"))
        }
    }

    /// Discards bytes without buffering them, so skipped blocks may be any size.
    fn skip(&mut self, len: u32) -> Result<(), CaptureError> {
        let len = u64::from(len);
        let n = std::io::copy(&mut self.input.by_ref().take(len), &mut std::io::sink())?;
        if n == len {
            Ok(())
        } else {
            Err(CaptureError::Truncated)
        }
    }
}

fn fill(input: &mut impl Read, buf: &mut [u8]) -> Result<(), CaptureError> {
    input.read_exact(buf).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => CaptureError::Truncated,
        _ => CaptureError::Io(e),
    })
}

/// Like [`fill`], but returns `false` if the input was already exhausted.
fn fill_or_eof(input: &mut impl Read, buf: &mut [u8]) -> Result<bool, CaptureError> {
    loop {
        match input.read(buf) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                fill(input, &mut buf[n..])?;
                return Ok(true);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}
