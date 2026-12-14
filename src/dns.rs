//! Name lookup through the system resolver, with a time limit.

use std::net::{IpAddr, ToSocketAddrs};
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
    fn trims_os_error_suffix() {
        assert_eq!(clean_error("No such host is known. (os error 11001)"), "No such host is known");
    }
}
