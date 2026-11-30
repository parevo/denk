//! Server names visible in clear text: TLS Server Name Indication and DNS answers.
//!
//! Nothing is decrypted. Input is untrusted, and accepted names are limited to
//! host name characters so that they are safe to print.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes buffered at most while looking for a complete ClientHello.
pub const MAX_HELLO: usize = 16_384;
const MAX_RECORDS: usize = 64;

/// Result of examining the start of a TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// More bytes are needed.
    Incomplete,
    /// Not a TLS ClientHello, or one without a usable server name.
    NoName,
    /// The requested server name.
    Name(String),
}

/// Extracts the server name from the beginning of a TLS client's stream.
pub fn client_hello(stream: &[u8]) -> Hello {
    let mut handshake = Vec::new();
    let mut rest = stream;
    for _ in 0..MAX_RECORDS {
        if rest.first().is_some_and(|&t| t != 22) || rest.get(1).is_some_and(|&v| v != 3) {
            return Hello::NoName;
        }
        if rest.len() < 5 {
            return Hello::Incomplete;
        }
        let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        if len == 0 {
            return Hello::NoName;
        }
        let body = &rest[5..];
        handshake.extend_from_slice(&body[..len.min(body.len())]);
        if handshake.first().is_some_and(|&t| t != 1) {
            return Hello::NoName;
        }
        if let [_, a, b, c, hello @ ..] = handshake.as_slice() {
            let size = usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c);
            if size > MAX_HELLO {
                return Hello::NoName;
            }
            if hello.len() >= size {
                return match sni(&hello[..size]) {
                    Some(name) => Hello::Name(name),
                    None => Hello::NoName,
                };
            }
        }
        if body.len() < len {
            return Hello::Incomplete;
        }
        rest = &body[len..];
    }
    Hello::NoName
}

fn sni(hello: &[u8]) -> Option<String> {
    let mut c = Cursor(hello);
    c.take(34)?; // version and random
    let n = c.u8()?;
    c.take(n.into())?; // session ID
    let n = c.u16()?;
    c.take(n.into())?; // cipher suites
    let n = c.u8()?;
    c.take(n.into())?; // compression methods
    let n = c.u16()?;
    let mut extensions = Cursor(c.take(n.into())?);
    loop {
        let kind = extensions.u16()?;
        let n = extensions.u16()?;
        let body = extensions.take(n.into())?;
        if kind == 0 {
            let mut c = Cursor(body);
            c.take(2)?; // list length
            if c.u8()? != 0 {
                return None;
            }
            let n = c.u16()?;
            return host_name(c.take(n.into())?);
        }
    }
}

/// Extracts `(address, queried name)` pairs from a DNS response.
///
/// Addresses reached through CNAME records are attributed to the queried name.
pub fn dns_answers(message: &[u8]) -> Vec<(IpAddr, String)> {
    let mut out = Vec::new();
    // A cut-off message still yields the answers before the cut.
    let _ = read_dns(message, &mut out);
    out
}

fn read_dns(message: &[u8], out: &mut Vec<(IpAddr, String)>) -> Option<()> {
    let mut c = Cursor(message);
    c.take(2)?;
    let flags = c.u16()?;
    let (questions, answers) = (c.u16()?, c.u16()?);
    c.take(4)?;
    // Only successful standard responses to exactly one question.
    if flags & 0xF80F != 0x8000 || questions != 1 {
        return None;
    }
    let mut labels = Vec::new();
    loop {
        match c.u8()? {
            0 => break,
            n @ 1..=63 => {
                if !labels.is_empty() {
                    labels.push(b'.');
                }
                labels.extend_from_slice(c.take(n.into())?);
            }
            _ => return None,
        }
    }
    let name = host_name(&labels)?;
    c.take(4)?;
    for _ in 0..answers {
        skip_name(&mut c)?;
        let kind = c.u16()?;
        c.take(6)?;
        let n = c.u16()?;
        let data = c.take(n.into())?;
        let address = match kind {
            1 => <[u8; 4]>::try_from(data)
                .ok()
                .map(|a| Ipv4Addr::from(a).into()),
            28 => <[u8; 16]>::try_from(data)
                .ok()
                .map(|a| Ipv6Addr::from(a).into()),
            _ => None,
        };
        if let Some(address) = address {
            out.push((address, name.clone()));
        }
    }
    Some(())
}

/// Skips a possibly compressed name. Pointers are not followed, so cannot loop.
fn skip_name(c: &mut Cursor<'_>) -> Option<()> {
    loop {
        match c.u8()? {
            0 => return Some(()),
            n @ 1..=63 => {
                c.take(n.into())?;
            }
            n if n >= 0xC0 => {
                c.u8()?;
                return Some(());
            }
            _ => return None,
        }
    }
}

fn host_name(bytes: &[u8]) -> Option<String> {
    let valid = (1..=253).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then(|| {
        bytes
            .iter()
            .map(|&b| char::from(b.to_ascii_lowercase()))
            .collect()
    })
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Hello, client_hello, dns_answers};

    /// Handshake message of a minimal ClientHello.
    fn handshake(name: &[u8]) -> Vec<u8> {
        let n = name.len() as u16;
        let mut sni = vec![0, 0];
        for v in [n + 5, n + 3] {
            sni.extend(v.to_be_bytes());
        }
        sni.push(0);
        sni.extend(n.to_be_bytes());
        sni.extend(name);
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        // Another extension first, so the parser has to skip it.
        body.extend((sni.len() as u16 + 4).to_be_bytes());
        body.extend([0, 23, 0, 0]);
        body.extend(sni);
        let len = (body.len() as u32).to_be_bytes();
        [&[1, len[1], len[2], len[3]][..], &body].concat()
    }

    fn record(body: &[u8]) -> Vec<u8> {
        [&[22, 3, 1][..], &(body.len() as u16).to_be_bytes(), body].concat()
    }

    pub(crate) fn hello(name: &[u8]) -> Vec<u8> {
        record(&handshake(name))
    }

    #[test]
    fn server_name_and_every_prefix() {
        let full = hello(b"Lobby.Example.com");
        assert_eq!(client_hello(&full), Hello::Name("lobby.example.com".into()));
        for cut in 0..full.len() {
            assert_eq!(client_hello(&full[..cut]), Hello::Incomplete, "cut {cut}");
        }
    }

    #[test]
    fn hello_split_across_records() {
        let h = handshake(b"a.example");
        let split = [record(&h[..20]), record(&h[20..])].concat();
        assert_eq!(client_hello(&split), Hello::Name("a.example".into()));
    }

    #[test]
    fn rejects_other_protocols_and_unsafe_names() {
        assert_eq!(client_hello(b"GET / HTTP/1.1"), Hello::NoName);
        assert_eq!(client_hello(b"\x1b[31m"), Hello::NoName);
        assert_eq!(client_hello(&hello(b"evil\x1b[2J.com")), Hello::NoName);
        assert_eq!(client_hello(&hello(b"")), Hello::NoName);
        assert_eq!(client_hello(&[22, 3, 1, 0, 0, 22, 3, 1]), Hello::NoName);
    }

    pub(crate) fn dns() -> Vec<u8> {
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        m.extend(b"\x05Lobby\x07example\x00\x00\x01\x00\x01");
        m.extend(b"\xC0\x0C\x00\x05\x00\x01\x00\x00\x00\x3C\x00\x05\x02ab\xC0\x0C");
        m.extend(b"\x02ab\xC0\x0C\x00\x01\x00\x01\x00\x00\x00\x3C\x00\x04\xC0\x00\x02\x07");
        m.extend(b"\xC0\x0C\x00\x1C\x00\x01\x00\x00\x00\x3C\x00\x10");
        m.extend([0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        m
    }

    #[test]
    fn dns_names_through_cname() {
        let name = || "lobby.example".to_owned();
        assert_eq!(
            dns_answers(&dns()),
            vec![
                ("192.0.2.7".parse().unwrap(), name()),
                ("2001:db8::1".parse().unwrap(), name())
            ]
        );
        let mut query = dns();
        query[2] = 0x01;
        assert!(dns_answers(&query).is_empty());
        let mut failed = dns();
        failed[3] = 0x83;
        assert!(dns_answers(&failed).is_empty());
        for cut in 0..dns().len() {
            assert!(dns_answers(&dns()[..cut]).len() < 2);
        }
    }
}
