//! Format and decoder tests over synthetic packets only.

use denk_capture::{
    CaptureError, CaptureReader, Decoded, LinkType, PcapWriter, Protocol, RawPacket, SkipReason,
    decode,
};
use etherparse::PacketBuilder;

fn udp(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .udp(40_000, 9_999)
        .write(&mut v, payload)
        .unwrap();
    v
}

fn dec(link_type: LinkType, data: &[u8]) -> Result<Decoded<'_>, SkipReason> {
    decode(&RawPacket {
        timestamp_ns: 0,
        wire_len: data.len() as u32,
        link_type,
        data,
    })
}

type Owned = (u64, u32, u32, Vec<u8>);

fn read_all(bytes: &[u8]) -> Result<Vec<Owned>, CaptureError> {
    let mut r = CaptureReader::new(bytes)?;
    let mut out = Vec::new();
    while let Some(p) = r.next_packet()? {
        out.push((p.timestamp_ns, p.wire_len, p.link_type.0, p.data.to_vec()));
    }
    Ok(out)
}

fn u32b(v: u32, big: bool) -> [u8; 4] {
    if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    }
}
fn u16b(v: u16, big: bool) -> [u8; 2] {
    if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    }
}

fn block(kind: u32, body: &[u8], big: bool) -> Vec<u8> {
    let mut body = body.to_vec();
    body.resize(body.len().next_multiple_of(4), 0);
    let len = u32b(body.len() as u32 + 12, big);
    [&u32b(kind, big)[..], &len, &body, &len].concat()
}

fn shb(big: bool) -> Vec<u8> {
    let mut b = u32b(0x1A2B_3C4D, big).to_vec();
    b.extend(u16b(1, big));
    b.extend(u16b(0, big));
    b.extend([0xFF; 8]);
    block(0x0A0D_0D0A, &b, big)
}

fn idb(link: u16, tsresol: Option<u8>, big: bool) -> Vec<u8> {
    let mut b = u16b(link, big).to_vec();
    b.extend([0; 6]);
    if let Some(r) = tsresol {
        b.extend(u16b(9, big));
        b.extend(u16b(1, big));
        b.extend([r, 0, 0, 0]);
    }
    block(1, &b, big)
}

fn epb(iface: u32, ticks: u64, data: &[u8], big: bool) -> Vec<u8> {
    let len = data.len() as u32;
    let mut b = Vec::new();
    for v in [iface, (ticks >> 32) as u32, ticks as u32, len, len] {
        b.extend(u32b(v, big));
    }
    b.extend(data);
    block(6, &b, big)
}

#[test]
fn classic_round_trip() {
    let mut w = PcapWriter::new(Vec::new(), LinkType::ETHERNET).unwrap();
    w.write(1_700_000_000_123_456_789, 1500, b"abc").unwrap();
    w.write(1_700_000_001_000_000_000, 0, b"").unwrap();
    assert_eq!(
        read_all(&w.finish().unwrap()).unwrap(),
        vec![
            (1_700_000_000_123_456_789, 1500, 1, b"abc".to_vec()),
            (1_700_000_001_000_000_000, 0, 1, vec![]),
        ]
    );
}

#[test]
fn classic_big_endian_microseconds() {
    let mut f = u32b(0xA1B2_C3D4, true).to_vec();
    f.extend(u16b(2, true));
    f.extend(u16b(4, true));
    f.extend([0; 12]);
    f.extend(u32b(101, true));
    for v in [5, 7, 2, 9] {
        f.extend(u32b(v, true));
    }
    f.extend(b"hi");
    assert_eq!(
        read_all(&f).unwrap(),
        vec![(5_000_007_000, 9, 101, b"hi".to_vec())]
    );
}

#[test]
fn pcapng_both_byte_orders_and_resolutions() {
    for big in [false, true] {
        let f = [
            shb(big),
            idb(1, None, big),
            idb(101, Some(9), big),
            idb(0, Some(0x80 | 10), big),
            block(0x0BAD, &[0; 40], big),
            epb(0, 1_000_001, b"abcde", big),
            epb(1, 1 << 33, b"x", big),
            epb(2, 1536, b"y", big),
        ]
        .concat();
        assert_eq!(
            read_all(&f).unwrap(),
            vec![
                (1_000_001_000, 5, 1, b"abcde".to_vec()),
                (1 << 33, 1, 101, b"x".to_vec()),
                (1_500_000_000, 1, 0, b"y".to_vec()),
            ]
        );
    }
}

#[test]
fn pcapng_new_section_resets_byte_order_and_interfaces() {
    let ok = [
        shb(false),
        idb(1, None, false),
        shb(true),
        idb(101, None, true),
        epb(0, 1, b"z", true),
    ];
    assert_eq!(read_all(&ok.concat()).unwrap()[0].2, 101);
    let bad = [
        shb(false),
        idb(1, None, false),
        shb(false),
        epb(0, 1, b"z", false),
    ];
    assert!(matches!(
        read_all(&bad.concat()),
        Err(CaptureError::Malformed(_))
    ));
}

#[test]
fn rejects_hostile_lengths_and_bad_input() {
    let mut f = PcapWriter::new(Vec::new(), LinkType::ETHERNET)
        .unwrap()
        .finish()
        .unwrap();
    for v in [0, 0, u32::MAX, 0] {
        f.extend(u32b(v, false));
    }
    assert!(matches!(read_all(&f), Err(CaptureError::Malformed(_))));
    assert!(matches!(
        read_all(b"GIF89a.."),
        Err(CaptureError::UnknownFormat(_))
    ));
    assert!(matches!(read_all(b""), Err(CaptureError::Truncated)));
    let overflow = [shb(false), idb(1, Some(127), false)].concat();
    assert!(matches!(
        read_all(&overflow),
        Err(CaptureError::Malformed(_))
    ));
}

#[test]
fn every_prefix_is_handled_without_panicking() {
    let p = udp(b"payload");
    let mut w = PcapWriter::new(Vec::new(), LinkType::ETHERNET).unwrap();
    w.write(1, p.len() as u32, &p).unwrap();
    w.write(2, p.len() as u32, &p).unwrap();
    let classic = w.finish().unwrap();
    let ng = [shb(false), idb(1, None, false), epb(0, 1, &p, false)].concat();
    for f in [classic, ng] {
        for cut in 0..f.len() {
            match read_all(&f[..cut]) {
                Ok(_) | Err(CaptureError::Truncated) => {}
                Err(e) => panic!("cut at {cut}: {e}"),
            }
        }
    }
    for cut in 0..p.len() {
        let _ = dec(LinkType::ETHERNET, &p[..cut]);
    }
}

#[test]
fn decodes_udp_ignoring_ethernet_padding() {
    let mut p = udp(b"hello");
    p.resize(60, 0);
    let d = dec(LinkType::ETHERNET, &p).unwrap();
    assert_eq!(d.protocol, Protocol::Udp);
    assert_eq!(d.src.to_string(), "10.0.0.1:40000");
    assert_eq!(d.dst.to_string(), "10.0.0.2:9999");
    assert_eq!((d.payload_len, d.tcp, d.payload), (5, None, &b"hello"[..]));
}

#[test]
fn recovers_payload_length_from_snapped_packets() {
    let p = udp(&[0; 500]);
    assert_eq!(dec(LinkType::ETHERNET, &p[..60]).unwrap().payload_len, 500);
    let mut t = Vec::new();
    PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv6([1; 16], [2; 16], 64)
        .tcp(1, 2, 77, 1024)
        .syn()
        .write(&mut t, &[0; 300])
        .unwrap();
    let d = dec(LinkType::ETHERNET, &t[..80]).unwrap();
    let tcp = d.tcp.unwrap();
    assert_eq!((d.payload_len, tcp.seq), (300, 77));
    assert!(tcp.syn && !tcp.ack && !tcp.fin && !tcp.rst);
}

#[test]
fn supports_every_documented_link_type() {
    let eth = udp(b"abc");
    let ip = &eth[14..];
    let want = dec(LinkType::ETHERNET, &eth).unwrap();
    let vlan = [&eth[..12], &[0x81, 0, 0, 5, 8, 0], ip].concat();
    let sll = [&[0; 14][..], &[8, 0], ip].concat();
    let sll2 = [&[8, 0][..], &[0; 18], ip].concat();
    let null = [&[2, 0, 0, 0][..], ip].concat();
    for (link, bytes) in [
        (LinkType::ETHERNET, vlan),
        (LinkType::LINUX_SLL, sll),
        (LinkType::LINUX_SLL2, sll2),
        (LinkType::NULL, null.clone()),
        (LinkType::LOOP, null),
        (LinkType::RAW, ip.to_vec()),
    ] {
        assert_eq!(dec(link, &bytes), Ok(want), "{link:?}");
    }
}

#[test]
fn classifies_undecodable_packets() {
    let p = udp(b"abc");
    assert_eq!(dec(LinkType(9999), &p), Err(SkipReason::UnsupportedLink));
    assert_eq!(
        dec(LinkType::ETHERNET, &p[..36]),
        Err(SkipReason::Malformed)
    );
    let arp = [&p[..12], &[8, 6], &[0; 28]].concat();
    assert_eq!(dec(LinkType::ETHERNET, &arp), Err(SkipReason::NotTcpOrUdp));
    let mut frag = p;
    frag[20] = 0x20; // more-fragments
    assert_eq!(dec(LinkType::ETHERNET, &frag), Err(SkipReason::Fragment));
}

/// Cheap deterministic corruption test; cargo-fuzz provides the thorough version.
#[test]
fn corrupted_input_never_panics() {
    let p = udp(b"payload");
    let file = [
        shb(false),
        idb(1, Some(6), false),
        epb(0, 1, &p, false),
        epb(0, 2, &p, false),
    ]
    .concat();
    let mut s = 0x9E37_79B9_7F4A_7C15_u64;
    for _ in 0..20_000 {
        let mut f = file.clone();
        for _ in 0..3 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let at = (s >> 8) as usize % f.len();
            f[at] = s as u8;
        }
        if let Ok(mut r) = CaptureReader::new(f.as_slice()) {
            while let Ok(Some(p)) = r.next_packet() {
                let _ = decode(&p);
            }
        }
    }
}
