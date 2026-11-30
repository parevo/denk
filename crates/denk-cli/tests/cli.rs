//! End-to-end tests of the `denk` binary.

use std::path::Path;
use std::process::{Command, Output};

use denk_capture::{LinkType, PcapWriter};
use etherparse::PacketBuilder;

fn denk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_denk"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> String {
    let o = denk(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn fails(args: &[&str]) -> String {
    let o = denk(args);
    assert!(!o.status.success(), "{args:?} should fail");
    String::from_utf8(o.stderr).unwrap()
}

fn fixture(dir: &Path, name: &str, port: u16, packets: u64) -> String {
    let mut w = PcapWriter::new(Vec::new(), LinkType::RAW).unwrap();
    for i in 0..packets {
        let mut data = Vec::new();
        PacketBuilder::ipv4([10, 1, 2, 3], [10, 1, 2, 4], 64)
            .udp(40_000, port)
            .write(&mut data, &[0; 56])
            .unwrap();
        w.write(
            1_700_000_000_000_000_000 + i * 10_000_000,
            data.len() as u32,
            &data,
        )
        .unwrap();
    }
    let path = dir.join(name);
    std::fs::write(&path, w.finish().unwrap()).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn reports() {
    let dir = tempfile::tempdir().unwrap();
    let f = fixture(dir.path(), "a.pcap", 9_999, 3);
    let s = ok(&["summary", &f]);
    assert!(
        s.contains("2023-11-14T22:13:20.000000000Z") && s.contains("UDP flows        1"),
        "{s}"
    );
    let s = ok(&["connections", &f]);
    assert!(
        s.contains("10.1.2.3:40000") && s.contains("10.1.2.4:9999") && s.contains("168"),
        "{s}"
    );
    assert!(ok(&["servers", &f]).contains("10.1.2.4"));
    assert_eq!(ok(&["packets", &f]).lines().count(), 4);
    assert_eq!(ok(&["packets", &f, "--max", "1"]).lines().count(), 2);
    let s = ok(&["timeline", &f, "--id", "0"]);
    assert!(
        s.contains("10.000") && s.contains("84") && s.contains("56"),
        "{s}"
    );
    assert!(fails(&["timeline", &f, "--id", "9"]).contains("no connection 9"));
}

#[test]
fn compares() {
    let dir = tempfile::tempdir().unwrap();
    let a = fixture(dir.path(), "a.pcap", 9_999, 3);
    let b = fixture(dir.path(), "b.pcap", 8_888, 2);
    let s = ok(&["compare", &a, &b]);
    assert_eq!(s.matches("absent").count(), 2, "{s}");
    assert!(ok(&["compare", &a, &b, "--by", "endpoint", "--json"]).contains("udp/10.1.2.4:8888"));
}

#[test]
fn exports_without_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let f = fixture(dir.path(), "a.pcap", 9_999, 3);
    let out = dir.path().join("out.json");
    let out = out.to_str().unwrap();
    ok(&["export", &f, "--anonymize", "-o", out]);
    let json = std::fs::read_to_string(out).unwrap();
    assert!(json.contains("denk.analysis/1") && !json.contains("10.1.2."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(fails(&["export", &f, "-o", out]).contains("cannot create"));
    assert!(ok(&["export", &f]).contains("10.1.2.3:40000"));
}

#[test]
fn bad_files_fail_and_cut_files_warn() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad");
    std::fs::write(&bad, "not a capture").unwrap();
    assert!(fails(&["summary", bad.to_str().unwrap()]).contains("not a PCAP"));
    assert!(fails(&["summary", "/no/such/file"]).contains("cannot read"));
    let f = fixture(dir.path(), "a.pcap", 1, 2);
    let bytes = std::fs::read(&f).unwrap();
    std::fs::write(&f, &bytes[..bytes.len() - 3]).unwrap();
    let o = denk(&["summary", &f]);
    assert!(o.status.success() && String::from_utf8_lossy(&o.stderr).contains("cut off"));
}

/// The outcome depends on the machine, but every run must report and exit cleanly.
#[test]
fn doctor_reports_on_any_machine() {
    let o = denk(&["doctor"]);
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains("lan-port"), "{text}");
    assert_eq!(
        o.status.success(),
        !text.lines().any(|l| l.starts_with("FAIL")),
        "{text}"
    );
}
