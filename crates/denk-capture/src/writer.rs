//! Nanosecond-resolution PCAP writer.

use std::io::Write;

use crate::{CaptureError, LinkType, MAX_PACKET_LEN};

/// Writes packets in classic PCAP format.
pub struct PcapWriter<W: Write> {
    out: W,
}

impl<W: Write> PcapWriter<W> {
    /// Writes the file header.
    ///
    /// # Errors
    /// Propagates I/O failures.
    pub fn new(mut out: W, link_type: LinkType) -> Result<Self, CaptureError> {
        let mut h = [0; 24];
        h[0..4].copy_from_slice(&0xA1B2_3C4D_u32.to_le_bytes());
        h[4..6].copy_from_slice(&2_u16.to_le_bytes());
        h[6..8].copy_from_slice(&4_u16.to_le_bytes());
        h[16..20].copy_from_slice(&(MAX_PACKET_LEN as u32).to_le_bytes());
        h[20..24].copy_from_slice(&link_type.0.to_le_bytes());
        out.write_all(&h)?;
        Ok(Self { out })
    }

    /// Appends one packet.
    ///
    /// # Errors
    /// Fails on I/O errors, oversized packets, or timestamps after the year 2106.
    pub fn write(
        &mut self,
        timestamp_ns: u64,
        wire_len: u32,
        data: &[u8],
    ) -> Result<(), CaptureError> {
        if data.len() > MAX_PACKET_LEN {
            return Err(CaptureError::Malformed("packet exceeds maximum length"));
        }
        let secs = u32::try_from(timestamp_ns / 1_000_000_000)
            .map_err(|_| CaptureError::Malformed("timestamp out of range"))?;
        let nanos = (timestamp_ns % 1_000_000_000) as u32;
        let mut h = [0; 16];
        h[0..4].copy_from_slice(&secs.to_le_bytes());
        h[4..8].copy_from_slice(&nanos.to_le_bytes());
        h[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        h[12..16].copy_from_slice(&wire_len.to_le_bytes());
        self.out.write_all(&h)?;
        self.out.write_all(data)?;
        Ok(())
    }

    /// Flushes and returns the underlying writer.
    ///
    /// # Errors
    /// Propagates the flush failure.
    pub fn finish(mut self) -> Result<W, CaptureError> {
        self.out.flush()?;
        Ok(self.out)
    }
}
