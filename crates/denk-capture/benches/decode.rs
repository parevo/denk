//! Baseline for capture import and header decoding.
#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use denk_capture::{CaptureReader, LinkType, PcapWriter, RawPacket, decode};
use etherparse::PacketBuilder;

fn packet(payload: usize) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .udp(40_000, 9_999)
        .write(&mut v, &vec![0; payload])
        .unwrap();
    v
}

fn bench(c: &mut Criterion) {
    let data = packet(200);
    let raw = RawPacket {
        timestamp_ns: 0,
        wire_len: data.len() as u32,
        link_type: LinkType::ETHERNET,
        data: &data,
    };
    c.bench_function("decode_udp_ipv4", |b| b.iter(|| decode(black_box(&raw))));

    let mut w = PcapWriter::new(Vec::new(), LinkType::ETHERNET).unwrap();
    for i in 0..10_000 {
        w.write(i, data.len() as u32, &data).unwrap();
    }
    let file = w.finish().unwrap();
    let mut g = c.benchmark_group("import");
    g.throughput(Throughput::Elements(10_000));
    g.bench_function("read_and_decode_10k", |b| {
        b.iter(|| {
            let mut r = CaptureReader::new(black_box(file.as_slice())).unwrap();
            let mut n = 0_u64;
            while let Some(p) = r.next_packet().unwrap() {
                n += u64::from(decode(&p).unwrap().payload_len);
            }
            n
        });
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
