//! Name lookup with a time limit: through the system resolver, or by asking a
//! chosen DNS server directly over UDP (--dns), which also lets IT test their
//! internal resolver from any machine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Found(Vec<IpAddr>),
    /// The resolver answered that the name does not exist, or failed.
    NotFound(String),
    TimedOut,
}

#[derive(Clone, Debug)]
pub struct Answer {
    pub lookup: Lookup,
    pub took: Duration,
    /// Which resolver answered, for the report.
    pub source: String,
}

/// Looks `host` up the way most programs do (getaddrinfo), giving up after `timeout`.
pub fn system(host: &str, timeout: Duration) -> Answer {
    let start = Instant::now();
    let source = "system resolver".to_string();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Answer { lookup: Lookup::Found(vec![ip]), took: Duration::ZERO, source };
    }
    let (tx, rx) = mpsc::channel();
    let name = host.to_string();
    // getaddrinfo has no time limit of its own, so it runs on a thread we can walk away from.
    thread::spawn(move || {
        let result = (name.as_str(), 443).to_socket_addrs().map(|it| it.map(|a| a.ip()).collect::<Vec<_>>());
        let _ = tx.send(result);
    });
    let lookup = match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) if !ips.is_empty() => Lookup::Found(dedupe(ips)),
        Ok(Ok(_)) => Lookup::NotFound("no addresses".into()),
        Ok(Err(e)) => Lookup::NotFound(clean_error(&e.to_string())),
        Err(_) => Lookup::TimedOut,
    };
    Answer { lookup, took: start.elapsed(), source }
}

/// Asks `server` for the A and AAAA records of `host`.
pub fn ask(server: SocketAddr, host: &str, timeout: Duration) -> Answer {
    let start = Instant::now();
    let source = format!("DNS server {server}");
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Answer { lookup: Lookup::Found(vec![ip]), took: Duration::ZERO, source };
    }
    let mut ips = Vec::new();
    let mut refusal: Option<String> = None;
    let mut answered = false;
    for qtype in [TYPE_A, TYPE_AAAA] {
        match query(server, host, qtype, timeout) {
            Ok(Reply { rcode: 0, addresses }) => {
                answered = true;
                ips.extend(addresses);
            }
            Ok(Reply { rcode, .. }) => {
                answered = true;
                refusal.get_or_insert(rcode_text(rcode));
            }
            Err(_) => {}
        }
    }
    let lookup = if !ips.is_empty() {
        Lookup::Found(dedupe(ips))
    } else if let Some(why) = refusal {
        Lookup::NotFound(why)
    } else if answered {
        Lookup::NotFound("the server answered with no addresses".into())
    } else {
        Lookup::TimedOut
    };
    Answer { lookup, took: start.elapsed(), source }
}

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

#[derive(Debug, Default)]
pub struct Reply {
    pub rcode: u8,
    pub addresses: Vec<IpAddr>,
}

fn rcode_text(rcode: u8) -> String {
    match rcode {
        2 => "SERVFAIL: the server failed to look it up".into(),
        3 => "NXDOMAIN: the server says the name does not exist".into(),
        5 => "REFUSED: the server will not answer for this name".into(),
        n => format!("DNS error code {n}"),
    }
}

/// One UDP question, asked twice if the first gets no answer.
fn query(server: SocketAddr, host: &str, qtype: u16, timeout: Duration) -> std::io::Result<Reply> {
    let bind: SocketAddr = if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(timeout / 2))?;
    let r = crate::tls::random32();
    let id = u16::from_le_bytes([r[0], r[1]]);
    let packet = encode_query(id, host, qtype);
    let mut buf = [0u8; 1500];
    for _ in 0..2 {
        socket.send(&packet)?;
        loop {
            match socket.recv(&mut buf) {
                Ok(n) => match parse_reply(&buf[..n]) {
                    Some((got, reply)) if got == id => return Ok(reply),
                    _ => continue, // someone else's answer: keep waiting
                },
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Err(std::io::ErrorKind::TimedOut.into())
}

pub fn encode_query(id: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(32 + host.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, one question
    for label in host.trim_end_matches('.').split('.') {
        p.push(label.len().min(63) as u8);
        p.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    p
}

/// (id, reply) from a DNS response; None if it is not one.
pub fn parse_reply(b: &[u8]) -> Option<(u16, Reply)> {
    if b.len() < 12 || b[2] & 0x80 == 0 {
        return None;
    }
    let id = u16::from_be_bytes([b[0], b[1]]);
    let rcode = b[3] & 0x0f;
    let questions = u16::from_be_bytes([b[4], b[5]]);
    let answers = u16::from_be_bytes([b[6], b[7]]);
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(b, pos)? + 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        pos = skip_name(b, pos)?;
        let rtype = u16::from_be_bytes([*b.get(pos)?, *b.get(pos + 1)?]);
        let len = u16::from_be_bytes([*b.get(pos + 8)?, *b.get(pos + 9)?]) as usize;
        let data = b.get(pos + 10..pos + 10 + len)?;
        match (rtype, len) {
            (TYPE_A, 4) => addresses.push(IpAddr::from([data[0], data[1], data[2], data[3]])),
            (TYPE_AAAA, 16) => {
                let mut a = [0u8; 16];
                a.copy_from_slice(data);
                addresses.push(IpAddr::from(a));
            }
            _ => {} // CNAME and the like: the addresses follow
        }
        pos += 10 + len;
    }
    Some((id, Reply { rcode, addresses }))
}

fn skip_name(b: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2); // compressed: a pointer ends the name
        }
        pos += 1 + len;
    }
}

/// Builds a DNS reply for the lab's stand-in server.
pub fn encode_reply(query: &[u8], rcode: u8, addresses: &[IpAddr]) -> Vec<u8> {
    let qend = skip_name(query, 12).map(|p| p + 4).unwrap_or(query.len()).min(query.len());
    let qtype = u16::from_be_bytes([query[qend - 4], query[qend - 3]]);
    let matching: Vec<&IpAddr> = addresses
        .iter()
        .filter(|ip| (qtype == TYPE_A && ip.is_ipv4()) || (qtype == TYPE_AAAA && ip.is_ipv6()))
        .collect();
    let mut r = query[..qend].to_vec();
    r[2] = 0x81;
    r[3] = 0x80 | rcode;
    r[6..8].copy_from_slice(&(matching.len() as u16).to_be_bytes());
    r[8..12].copy_from_slice(&[0, 0, 0, 0]);
    for ip in matching {
        r.extend_from_slice(&[0xc0, 0x0c]);
        let data = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        r.extend_from_slice(&qtype.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(&data);
    }
    r
}

pub fn dedupe(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in ips {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Addresses a DNS filter hands out instead of the real one.
pub fn is_sinkhole(ip: &IpAddr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

/// Addresses that cannot belong to a public AI provider.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

fn clean_error(text: &str) -> String {
    // "No such host is known. (os error 11001)" -> "No such host is known"
    let text = match text.find(" (os error") {
        Some(i) => &text[..i],
        None => text,
    };
    text.trim_end_matches('.').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(is_sinkhole(&ip("0.0.0.0")) && is_sinkhole(&ip("127.0.0.1")) && is_sinkhole(&ip("::")));
        assert!(is_private(&ip("10.1.2.3")) && is_private(&ip("100.70.0.1")) && is_private(&ip("fd00::1")));
        assert!(!is_private(&ip("162.159.140.245")) && !is_sinkhole(&ip("2606:4700::1")));
    }

    #[test]
    fn literal_address_needs_no_lookup() {
        let a = system("192.0.2.7", Duration::from_secs(1));
        assert_eq!(a.lookup, Lookup::Found(vec!["192.0.2.7".parse().unwrap()]));
    }

    #[test]
    fn query_and_reply_round_trip() {
        let q = encode_query(0x1234, "api.example.test", TYPE_A);
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let (id, reply) = parse_reply(&encode_reply(&q, 0, &[ip, "2001:db8::1".parse().unwrap()])).unwrap();
        assert_eq!((id, reply.rcode, reply.addresses), (0x1234, 0, vec![ip]));
        let (_, nx) = parse_reply(&encode_reply(&q, 3, &[])).unwrap();
        assert_eq!((nx.rcode, nx.addresses.len()), (3, 0));
        assert!(parse_reply(&q).is_none(), "a query is not a reply");
    }

    #[test]
    fn asks_a_server_over_udp() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).unwrap();
                let reply = encode_reply(&buf[..n], 0, &["192.0.2.44".parse().unwrap()]);
                server.send_to(&reply, from).unwrap();
            }
        });
        let a = ask(addr, "lab.example.test", Duration::from_secs(2));
        assert_eq!(a.lookup, Lookup::Found(vec!["192.0.2.44".parse().unwrap()]));
        assert!(a.source.contains("127.0.0.1"));
    }

    #[test]
    fn trims_os_error_suffix() {
        assert_eq!(clean_error("No such host is known. (os error 11001)"), "No such host is known");
    }
}
