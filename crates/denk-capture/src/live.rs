//! Live capture through libpcap.
//!
//! Capture only traffic you are authorized to observe.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::{CaptureError, LinkType, RawPacket};

/// A capture-capable network interface.
#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    /// Name to pass to [`Options::interface`].
    pub name: String,
    /// Whether the interface is up.
    pub up: bool,
    /// Whether it is a loopback interface.
    pub loopback: bool,
    /// Assigned IP addresses.
    pub addresses: Vec<IpAddr>,
}

/// Live capture settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// Interface name.
    pub interface: String,
    /// BPF filter expression.
    pub filter: Option<String>,
    /// Maximum bytes kept per packet.
    pub snaplen: u32,
    /// Stop after this long.
    pub duration: Option<Duration>,
    /// Stop after this many packets.
    pub max_packets: Option<u64>,
}

/// Outcome of a finished capture.
#[derive(Debug, Clone, Copy)]
pub struct Stats {
    /// Packets handed to the sink.
    pub captured: u64,
    /// Packets the kernel or interface dropped.
    pub dropped: u64,
}

/// An opened interface.
pub struct LiveCapture {
    inner: pcap::Capture<pcap::Active>,
    link_type: LinkType,
    options: Options,
}

/// Lists interfaces known to libpcap.
///
/// # Errors
/// Propagates libpcap failures.
pub fn interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
    Ok(pcap::Device::list()
        .map_err(live)?
        .into_iter()
        .map(|d| InterfaceInfo {
            up: d.flags.is_up(),
            loopback: d.flags.is_loopback(),
            addresses: d.addresses.iter().map(|a| a.addr).collect(),
            name: d.name,
        })
        .collect())
}

impl LiveCapture {
    /// Opens the interface without promiscuous mode.
    ///
    /// # Errors
    /// Fails without capture permission, or on an invalid interface or filter.
    pub fn open(options: Options) -> Result<Self, CaptureError> {
        let snaplen = i32::try_from(options.snaplen)
            .map_err(|_| CaptureError::Live("snap length is too large".into()))?;
        let mut inner = pcap::Capture::from_device(options.interface.as_str())
            .map_err(live)?
            .promisc(false)
            .immediate_mode(true)
            .snaplen(snaplen)
            .buffer_size(8 << 20)
            .open()
            .map_err(live)?
            .setnonblock()
            .map_err(live)?;
        if let Some(f) = &options.filter {
            inner.filter(f, true).map_err(live)?;
        }
        // Raw IP is DLT 12 or 14 depending on the OS, but 101 in capture files.
        let link_type = match inner.get_datalink().0 {
            12 | 14 => LinkType::RAW,
            n => LinkType(n.cast_unsigned()),
        };
        Ok(Self {
            inner,
            link_type,
            options,
        })
    }

    /// Link type of every packet this capture yields.
    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Captures until a limit is reached or `stop` returns true.
    ///
    /// # Errors
    /// Propagates libpcap and sink failures.
    pub fn run(
        &mut self,
        stop: impl Fn() -> bool,
        mut sink: impl FnMut(RawPacket<'_>) -> Result<(), CaptureError>,
    ) -> Result<Stats, CaptureError> {
        let started = Instant::now();
        let mut captured = 0;
        while !stop()
            && self.options.duration.is_none_or(|d| started.elapsed() < d)
            && self.options.max_packets.is_none_or(|m| captured < m)
        {
            match self.inner.next_packet() {
                Ok(p) => {
                    captured += 1;
                    let secs = u64::try_from(p.header.ts.tv_sec).unwrap_or(0);
                    let micros = u64::try_from(p.header.ts.tv_usec).unwrap_or(0);
                    sink(RawPacket {
                        timestamp_ns: secs * 1_000_000_000 + micros * 1_000,
                        wire_len: p.header.len,
                        link_type: self.link_type,
                        data: p.data,
                    })?;
                }
                // Polling keeps stop and duration responsive on an idle link:
                // libpcap's read timeout is not a wakeup guarantee on every OS.
                Err(pcap::Error::TimeoutExpired) => std::thread::sleep(Duration::from_millis(2)),
                Err(e) => return Err(live(e)),
            }
        }
        let s = self.inner.stats().map_err(live)?;
        Ok(Stats {
            captured,
            dropped: u64::from(s.dropped) + u64::from(s.if_dropped),
        })
    }
}

fn live(e: pcap::Error) -> CaptureError {
    CaptureError::Live(e.to_string())
}
