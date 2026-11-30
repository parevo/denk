#![no_main]

use denk_capture::{LinkType, RawPacket, decode};
use libfuzzer_sys::fuzz_target;

const LINKS: [u32; 6] = [0, 1, 101, 108, 113, 276];

fuzz_target!(|data: &[u8]| {
    if let Some((&link, data)) = data.split_first() {
        let _ = decode(&RawPacket {
            timestamp_ns: 0,
            wire_len: data.len() as u32,
            link_type: LinkType(LINKS[usize::from(link) % LINKS.len()]),
            data,
        });
    }
});
