//! Readiness checks for recording.

use std::io::{ErrorKind, Result, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

/// Discovery port reported for AoE2 LAN games; not verified by Denk.
const LAN_PORT: u16 = 9_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Check {
    level: Level,
    name: &'static str,
    detail: String,
}

fn check(level: Level, name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        level,
        name,
        detail: detail.into(),
    }
}

/// Runs every check. Changes nothing and sends no packets.
pub fn checks() -> Vec<Check> {
    let mut all = platform_checks();
    all.push(port_check());
    all
}

/// Prints the checks and returns whether none failed.
pub fn report(out: &mut impl Write, checks: &[Check]) -> Result<bool> {
    for c in checks {
        let level = match c.level {
            Level::Ok => "OK",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        writeln!(out, "{level:<5} {:<12} {}", c.name, c.detail)?;
    }
    Ok(checks.iter().all(|c| c.level != Level::Fail))
}

fn port_check() -> Check {
    match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, LAN_PORT)) {
        Ok(_) => check(
            Level::Ok,
            "lan-port",
            format!("UDP {LAN_PORT} is free (nothing is listening on it)"),
        ),
        Err(e) if e.kind() == ErrorKind::AddrInUse => check(
            Level::Warn,
            "lan-port",
            format!("UDP {LAN_PORT} is in use; expected only while the game is open"),
        ),
        Err(e) => check(Level::Warn, "lan-port", format!("UDP {LAN_PORT}: {e}")),
    }
}

/// Local address the OS would route internet traffic from.
///
/// Connecting a UDP socket only selects a route; nothing is transmitted.
#[cfg_attr(not(all(unix, feature = "live")), allow(dead_code))]
fn route_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

#[cfg_attr(not(all(unix, feature = "live")), allow(dead_code))]
fn is_tunnel(interface: &str) -> bool {
    ["utun", "tun", "tap", "wg", "ppp", "ipsec", "zt", "feth"]
        .iter()
        .any(|p| interface.starts_with(p))
}

#[cfg(all(unix, feature = "live"))]
fn platform_checks() -> Vec<Check> {
    use denk_capture::live::{LiveCapture, Options, interfaces};

    let all = match interfaces() {
        Ok(all) => all,
        Err(e) => return vec![check(Level::Fail, "interface", e.to_string())],
    };
    let mut out = Vec::new();
    let Some(active) = route_address().and_then(|a| all.iter().find(|i| i.addresses.contains(&a)))
    else {
        out.push(check(
            Level::Fail,
            "interface",
            "no active network connection found",
        ));
        return out;
    };
    out.push(check(
        Level::Ok,
        "interface",
        format!("use -i {}", active.name),
    ));

    let tunnels: Vec<_> = all
        .iter()
        .filter(|i| i.up && is_tunnel(&i.name) && i.addresses.iter().any(IpAddr::is_ipv4))
        .map(|i| i.name.as_str())
        .collect();
    out.push(if is_tunnel(&active.name) {
        check(
            Level::Fail,
            "vpn",
            "internet traffic goes through a VPN; turn it off and run this again",
        )
    } else if tunnels.is_empty() {
        check(Level::Ok, "vpn", "no active VPN detected")
    } else {
        check(
            Level::Warn,
            "vpn",
            format!("{} may be a VPN; turn it off", tunnels.join(", ")),
        )
    });

    let opened = LiveCapture::open(Options {
        interface: active.name.clone(),
        filter: None,
        snaplen: 64,
        duration: None,
        max_packets: None,
    });
    out.push(match opened {
        Ok(_) => check(Level::Ok, "permission", "can capture"),
        Err(e) => check(
            Level::Fail,
            "permission",
            format!("cannot capture; run with sudo ({e})"),
        ),
    });
    out
}

#[cfg(not(all(unix, feature = "live")))]
fn platform_checks() -> Vec<Check> {
    let dumpcap = ["ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|dir| std::path::PathBuf::from(dir).join(r"Wireshark\dumpcap.exe"))
        .find(|p| p.is_file());
    vec![
        check(
            Level::Warn,
            "capture",
            "this build cannot record; use dumpcap and inspect the file with denk",
        ),
        match dumpcap {
            Some(p) => check(Level::Ok, "dumpcap", p.display().to_string()),
            None => check(Level::Fail, "dumpcap", "not found; install Wireshark"),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::{Level, check, is_tunnel, report};

    #[test]
    fn recognizes_tunnels() {
        for name in ["utun3", "tun0", "wg0", "ppp0", "feth1234", "zt0"] {
            assert!(is_tunnel(name), "{name}");
        }
        for name in ["en0", "eth0", "wlan0", "lo0", "bridge100"] {
            assert!(!is_tunnel(name), "{name}");
        }
    }

    #[test]
    fn only_failures_make_it_unready() {
        let mut checks = vec![check(Level::Ok, "a", "x"), check(Level::Warn, "b", "y")];
        let mut out = Vec::new();
        assert!(report(&mut out, &checks).unwrap());
        checks.push(check(Level::Fail, "c", "z"));
        assert!(!report(&mut out, &checks).unwrap());
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("FAIL  c            z")
        );
    }
}
