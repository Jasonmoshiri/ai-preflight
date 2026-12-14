//! TCP connections with time limits.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub struct Connected {
    pub stream: TcpStream,
    pub addr: SocketAddr,
    pub took: Duration,
    /// Addresses tried first that did not answer.
    pub failed: Vec<(SocketAddr, String)>,
}

/// Tries up to three of `ips` in turn, making sure both IPv6 and IPv4 get a
/// chance when the resolver returned both.
pub fn connect_any(ips: &[IpAddr], port: u16, timeout: Duration) -> Result<Connected, Vec<(SocketAddr, String)>> {
    let mut failed = Vec::new();
    for ip in try_order(ips) {
        let addr = SocketAddr::new(ip, port);
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(Connected { stream, addr, took: start.elapsed(), failed });
            }
            Err(e) => failed.push((addr, describe(&e))),
        }
    }
    Err(failed)
}

/// First address, then the first of the other family, then the next one.
pub fn try_order(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Some(first) = ips.first() {
        out.push(*first);
        if let Some(other) = ips.iter().find(|ip| ip.is_ipv4() != first.is_ipv4()) {
            out.push(*other);
        }
        if let Some(next) = ips.iter().find(|ip| !out.contains(ip)) {
            out.push(*next);
        }
    }
    out
}

/// A short reason a person can act on.
pub fn describe(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "no answer (timed out): something drops the packets".into(),
        io::ErrorKind::ConnectionRefused => "refused".into(),
        io::ErrorKind::ConnectionReset => "cut off (connection reset)".into(),
        io::ErrorKind::ConnectionAborted => "cut off (connection aborted)".into(),
        io::ErrorKind::UnexpectedEof => "closed without a word".into(),
        _ => {
            let text = e.to_string();
            match text.find(" (os error") {
                Some(i) => text[..i].trim_end_matches('.').to_string(),
                None => text,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tries_both_families() {
        let ips: Vec<IpAddr> = ["2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let order = try_order(&ips);
        assert_eq!(order, vec![ips[0], ips[2], ips[1]]);
    }

    #[test]
    fn connects_to_a_local_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let c = connect_any(&["127.0.0.1".parse().unwrap()], port, Duration::from_secs(2)).unwrap();
        assert_eq!(c.addr.port(), port);
        assert!(c.failed.is_empty());
    }
}
