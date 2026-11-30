//! Live capture commands.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Args;

#[derive(Args)]
#[cfg_attr(not(all(unix, feature = "live")), allow(dead_code))]
pub struct CaptureArgs {
    /// Interface name, from `denk interfaces`.
    #[arg(short, long)]
    interface: String,
    /// New PCAP file to create. Existing files are never overwritten.
    #[arg(short, long)]
    write: PathBuf,
    /// BPF filter, such as "udp port 9999".
    #[arg(short, long)]
    filter: Option<String>,
    /// Bytes kept per packet. Lower values keep less payload.
    #[arg(long, default_value_t = 262_144, value_parser = clap::value_parser!(u32).range(64..=262_144))]
    snaplen: u32,
    /// Stop after this many seconds.
    #[arg(long)]
    duration: Option<u64>,
    /// Stop after this many packets.
    #[arg(long)]
    count: Option<u64>,
}

#[cfg(all(unix, feature = "live"))]
pub fn interfaces(out: &mut impl Write) -> Result<()> {
    for i in denk_capture::live::interfaces()? {
        let state = if i.up { "up" } else { "down" };
        let kind = if i.loopback { " loopback" } else { "" };
        writeln!(out, "{:<16} {state}{kind}", i.name)?;
    }
    Ok(())
}

#[cfg(all(unix, feature = "live"))]
pub fn capture(args: CaptureArgs) -> Result<()> {
    use std::io::BufWriter;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::Context;
    use denk_capture::PcapWriter;
    use denk_capture::live::{LiveCapture, Options};

    let mut live = LiveCapture::open(Options {
        interface: args.interface,
        filter: args.filter,
        snaplen: args.snaplen,
        duration: args.duration.map(std::time::Duration::from_secs),
        max_packets: args.count,
    })
    .context("cannot start capture (it usually requires root or BPF access)")?;
    // Created only after the interface opened, so a failure leaves no empty file.
    let file = crate::create_private(&args.write)?;
    let mut writer = PcapWriter::new(BufWriter::new(file), live.link_type())?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))?;
    eprintln!("Capturing. Record only traffic you are authorized to observe. Ctrl-C stops.");
    let result = live.run(
        || stop.load(Ordering::Relaxed),
        |p| writer.write(p.timestamp_ns, p.wire_len, p.data),
    );
    // Keep what was captured even if the capture itself failed.
    let flushed = writer.finish();
    let stats = result?;
    flushed?;
    eprintln!(
        "Captured {} packets ({} dropped) to {}",
        stats.captured,
        stats.dropped,
        args.write.display()
    );
    Ok(())
}

#[cfg(not(all(unix, feature = "live")))]
pub fn interfaces(_out: &mut impl Write) -> Result<()> {
    unsupported()
}

#[cfg(not(all(unix, feature = "live")))]
pub fn capture(_args: CaptureArgs) -> Result<()> {
    unsupported()
}

#[cfg(not(all(unix, feature = "live")))]
fn unsupported() -> Result<()> {
    anyhow::bail!(
        "this build has no live capture; record with Wireshark or dumpcap and inspect the file"
    )
}
