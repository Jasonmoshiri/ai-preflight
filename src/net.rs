//! TCP connections with time limits.

use crate::url::Url;
use std::io::{self, Read, Write};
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

/// What a proxy said to CONNECT.
#[derive(Debug)]
pub enum Tunnel {
    Open(TcpStream),
    /// 407: the proxy wants sign-in. Schemes as offered ("Basic", "NTLM", ...).
    Auth { schemes: Vec<String>, sent_credentials: bool },
    Refused { status: u16, line: String, title: Option<String> },
    NotHttp(String),
    Failed(String),
}

/// Asks the proxy on `stream` to open a tunnel to host:port.
pub fn connect_tunnel(mut stream: TcpStream, proxy: &Url, host: &str, port: u16, timeout: Duration) -> Tunnel {
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: ai-preflight/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let sent_credentials = proxy.user.is_some();
    if let Some(user) = &proxy.user {
        let pair = format!("{}:{}", user, proxy.pass.as_deref().unwrap_or(""));
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", crate::x509::base64(pair.as_bytes())));
    }
    request.push_str("\r\n");
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return Tunnel::Failed(describe(&e));
    }
    let head = match read_head(&mut stream) {
        Ok(h) => h,
        Err(HeadError::NotHttp(first)) => return Tunnel::NotHttp(first),
        Err(HeadError::Io(e)) => return Tunnel::Failed(e),
    };
    let line = head.lines().next().unwrap_or("").to_string();
    let status: u16 = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    if (200..300).contains(&status) {
        return Tunnel::Open(stream);
    }
    if status == 407 {
        let schemes = head
            .lines()
            .filter_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.trim().eq_ignore_ascii_case("proxy-authenticate").then(|| value.split_whitespace().next().unwrap_or("").to_string())
            })
            .filter(|s| !s.is_empty())
            .collect();
        return Tunnel::Auth { schemes, sent_credentials };
    }
    // Block pages usually carry a <title> that names the rule or the product.
    let mut body = Vec::new();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = (&mut stream).take(8192).read_to_end(&mut body);
    Tunnel::Refused { status, line, title: html_title(&String::from_utf8_lossy(&body)) }
}

pub enum HeadError {
    NotHttp(String),
    Io(String),
}

/// Reads an HTTP response head one byte at a time, so nothing after it is consumed.
pub fn read_head<R: Read>(stream: &mut R) -> Result<String, HeadError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 32 * 1024 {
        match stream.read(&mut byte) {
            Ok(0) if buf.is_empty() => return Err(HeadError::Io("closed without a word".into())),
            Ok(0) => break,
            Ok(_) => buf.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HeadError::Io(describe(&e))),
        }
        if buf.len() == 5 && &buf[..] != b"HTTP/" {
            let shown: String = buf.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
            return Err(HeadError::NotHttp(shown));
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let end = lower[open_end..].find("</title>")? + open_end;
    let title = html.get(open_end..end)?.split_whitespace().collect::<Vec<_>>().join(" ");
    (!title.is_empty()).then(|| title.chars().take(100).collect())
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
    fn finds_block_page_titles() {
        assert_eq!(html_title("<html><HEAD><Title>\n Access  Denied </Title>").as_deref(), Some("Access Denied"));
        assert_eq!(html_title("no title here"), None);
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
