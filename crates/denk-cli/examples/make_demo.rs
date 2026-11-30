//! Writes two small synthetic captures for trying out the CLI.
//!
//! Usage: `cargo run --example make_demo -- <directory>`
//! The traffic is invented and resembles no particular game.

use std::fs::File;
use std::path::Path;

use denk_capture::{LinkType, PcapWriter};
use etherparse::PacketBuilder;

const START: u64 = 1_700_000_000_000_000_000;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args()
        .nth(1)
        .ok_or("usage: make_demo <directory>")?;
    demo(&Path::new(&dir).join("demo-a.pcap"), 40, true)?;
    demo(&Path::new(&dir).join("demo-b.pcap"), 64, false)?;
    Ok(())
}

fn demo(path: &Path, size: usize, with_tcp: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut w = PcapWriter::new(File::create_new(path)?, LinkType::RAW)?;
    let (client, server) = ([192, 0, 2, 10], [198, 51, 100, 20]);
    let mut at = START;
    let mut emit = |gap_ms: u64, data: Vec<u8>| {
        at += gap_ms * 1_000_000;
        w.write(at, data.len() as u32, &data)
    };
    if with_tcp {
        let there = || PacketBuilder::ipv4(client, server, 64).tcp(50_000, 8_080, 1, 1024);
        let back = || PacketBuilder::ipv4(server, client, 64).tcp(8_080, 50_000, 1, 1024);
        for (builder, len) in [
            (there().syn(), 0),
            (back().syn().ack(2), 0),
            (there().ack(2), 120),
            (back().ack(122), 300),
            (there().fin().ack(302), 0),
            (back().fin().ack(123), 0),
        ] {
            let mut data = Vec::new();
            builder.write(&mut data, &vec![0; len])?;
            emit(15, data)?;
        }
    }
    for i in 0..6 {
        let mut data = Vec::new();
        let builder = if i % 2 == 0 {
            PacketBuilder::ipv4(client, server, 64).udp(50_001, 7_777)
        } else {
            PacketBuilder::ipv4(server, client, 64).udp(7_777, 50_001)
        };
        builder.write(&mut data, &vec![0; size])?;
        emit(50, data)?;
    }
    w.finish()?;
    Ok(())
}
