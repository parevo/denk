//! Plain-text reports.

use std::io::{Result, Write};

use denk_capture::Protocol;
use denk_inspector::{
    Analysis, Comparison, Connection, Direction, Event, GroupStats, NameSource, Percentiles, State,
};

fn ms(ns: u64) -> String {
    format!("{:.3}", ns as f64 / 1e6)
}

fn protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    }
}

fn state(s: State) -> &'static str {
    match s {
        State::Stateless => "-",
        State::Opening => "opening",
        State::Established => "established",
        State::Midstream => "midstream",
        State::Closed => "closed",
        State::Reset => "reset",
    }
}

fn flags(e: &Event) -> String {
    let Some(t) = e.tcp else {
        return "-".into();
    };
    let names: Vec<_> = [
        (t.syn, "SYN"),
        (t.ack, "ACK"),
        (t.fin, "FIN"),
        (t.rst, "RST"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect();
    names.join("+")
}

/// Formats nanoseconds since the Unix epoch as UTC.
fn utc(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    // Civil-from-days (Howard Hinnant), restricted to dates after 1970.
    let z = secs / 86_400 + 719_468;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + z / 146_097 * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        doy - (153 * mp + 2) / 5 + 1,
        secs / 3_600 % 24,
        secs / 60 % 60,
        secs % 60,
        ns % 1_000_000_000
    )
}

pub fn summary(out: &mut impl Write, a: &Analysis) -> Result<()> {
    let count = |p| a.connections.iter().filter(|c| c.protocol == p).count();
    let t = &a.totals;
    if let (Some(first), Some(last)) = (a.first_ns, a.last_ns) {
        writeln!(out, "Start            {}", utc(first))?;
        writeln!(out, "End              {}", utc(last))?;
        writeln!(out, "Duration         {} ms", ms(last - first))?;
    }
    writeln!(out, "Packets          {}", t.packets)?;
    writeln!(out, "TCP connections  {}", count(Protocol::Tcp))?;
    writeln!(out, "UDP flows        {}", count(Protocol::Udp))?;
    for (label, n) in [
        ("Not TCP/UDP", t.not_tcp_or_udp),
        ("Fragments", t.fragments),
        ("Malformed", t.malformed),
        ("Unknown link", t.unsupported_link),
        ("Over limit", t.over_connection_limit),
        ("Untimed", t.untimed),
    ] {
        if n > 0 {
            writeln!(out, "{label:<16} {n}")?;
        }
    }
    Ok(())
}

pub fn connections(out: &mut impl Write, a: &Analysis) -> Result<()> {
    writeln!(
        out,
        "{:>5} {:<5} {:<46} {:<46} {:<11} {:>12} {:>12} {:>9} {:>9} {:>11} {:>11}",
        "ID",
        "PROTO",
        "INITIATOR",
        "RESPONDER",
        "STATE",
        "START(ms)",
        "DURATION(ms)",
        "PKTS-OUT",
        "PKTS-IN",
        "BYTES-OUT",
        "BYTES-IN"
    )?;
    let start = a.first_ns.unwrap_or(0);
    for (id, c) in a.connections.iter().enumerate() {
        writeln!(
            out,
            "{id:>5} {:<5} {:<46} {:<46} {:<11} {:>12} {:>12} {:>9} {:>9} {:>11} {:>11}",
            protocol(c.protocol),
            c.initiator.to_string(),
            c.responder.to_string(),
            state(c.state),
            ms(c.first_ns - start),
            ms(c.duration_ns()),
            c.outbound.packets,
            c.inbound.packets,
            c.outbound.payload_bytes,
            c.inbound.payload_bytes
        )?;
    }
    Ok(())
}

pub fn servers(out: &mut impl Write, a: &Analysis) -> Result<()> {
    writeln!(
        out,
        "{:<5} {:>5} {:<4} {:>6} {:>11} {:>11} NAME",
        "PROTO", "PORT", "FROM", "CONNS", "BYTES-OUT", "BYTES-IN"
    )?;
    for s in denk_inspector::servers(a) {
        let source = match s.source {
            NameSource::Tls => "tls",
            NameSource::Dns => "dns",
            NameSource::Address => "ip",
        };
        writeln!(
            out,
            "{:<5} {:>5} {source:<4} {:>6} {:>11} {:>11} {}",
            s.protocol, s.port, s.connections, s.outbound_bytes, s.inbound_bytes, s.name
        )?;
    }
    Ok(())
}

pub fn packets(out: &mut impl Write, a: &Analysis, max: usize) -> Result<()> {
    writeln!(
        out,
        "{:<30} {:>5} {:<5} {:<46} {:<46} {:>7} {:>7} FLAGS",
        "TIME", "CONN", "PROTO", "SOURCE", "DESTINATION", "WIRE", "PAYLOAD"
    )?;
    let all = a
        .connections
        .iter()
        .enumerate()
        .flat_map(|(id, c)| c.events.iter().map(move |e| (id, c, e)));
    for (id, c, e) in all.take(max) {
        let (src, dst) = match e.direction {
            Direction::Outbound => (c.initiator, c.responder),
            Direction::Inbound => (c.responder, c.initiator),
        };
        writeln!(
            out,
            "{:<30} {id:>5} {:<5} {:<46} {:<46} {:>7} {:>7} {}",
            utc(e.timestamp_ns),
            protocol(c.protocol),
            src.to_string(),
            dst.to_string(),
            e.wire_len,
            e.payload_len,
            flags(e)
        )?;
    }
    Ok(())
}

pub fn timeline(out: &mut impl Write, c: &Connection) -> Result<()> {
    writeln!(
        out,
        "{} {} -> {} ({})",
        protocol(c.protocol),
        c.initiator,
        c.responder,
        state(c.state)
    )?;
    writeln!(
        out,
        "{:>14} {:>12} DIR {:>7} {:>7} FLAGS",
        "OFFSET(ms)", "GAP(ms)", "WIRE", "PAYLOAD"
    )?;
    let mut previous = None;
    for e in &c.events {
        writeln!(
            out,
            "{:>14} {:>12} {:<3} {:>7} {:>7} {}",
            ms(e.timestamp_ns - c.first_ns),
            previous.map_or("-".into(), |p| ms(e.timestamp_ns.saturating_sub(p))),
            match e.direction {
                Direction::Outbound => "->",
                Direction::Inbound => "<-",
            },
            e.wire_len,
            e.payload_len,
            flags(e)
        )?;
        previous = Some(e.timestamp_ns);
    }
    Ok(())
}

pub fn comparison(out: &mut impl Write, c: &Comparison) -> Result<()> {
    writeln!(
        out,
        "{:<40} {:<4} {:>6} {:>9} {:>11} {:>11} {:>9} {:>9} {:>12} {:>12}",
        "SERVICE",
        "IN",
        "CONNS",
        "PACKETS",
        "BYTES-OUT",
        "BYTES-IN",
        "SIZE-P50",
        "SIZE-P95",
        "GAP-P50(ms)",
        "GAP-P95(ms)"
    )?;
    for g in &c.groups {
        for (label, side) in [("A", &g.a), ("B", &g.b)] {
            match side {
                Some(s) => row(out, &g.service, label, s)?,
                None => writeln!(out, "{:<40} {label:<4} absent", g.service)?,
            }
        }
    }
    Ok(())
}

fn row(out: &mut impl Write, service: &str, label: &str, s: &GroupStats) -> Result<()> {
    let cell = |p: Option<Percentiles>, f: fn(Percentiles) -> String| p.map_or("-".into(), f);
    writeln!(
        out,
        "{service:<40} {label:<4} {:>6} {:>9} {:>11} {:>11} {:>9} {:>9} {:>12} {:>12}",
        s.connections,
        s.packets,
        s.outbound_bytes,
        s.inbound_bytes,
        cell(s.payload_len, |p| p.p50.to_string()),
        cell(s.payload_len, |p| p.p95.to_string()),
        cell(s.gap_ns, |p| ms(p.p50)),
        cell(s.gap_ns, |p| ms(p.p95)),
    )
}

#[cfg(test)]
mod tests {
    use super::utc;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            utc(951_782_400_000_000_001),
            "2000-02-29T00:00:00.000000001Z"
        );
        assert_eq!(
            utc(1_700_000_000_000_000_000),
            "2023-11-14T22:13:20.000000000Z"
        );
        assert_eq!(
            utc(1_735_689_599_000_000_000),
            "2024-12-31T23:59:59.000000000Z"
        );
    }
}
