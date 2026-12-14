//! The two checks that need a whole encrypted session (a WebSocket upgrade, a
//! streamed reply) run through the curl that comes with Windows 10 and later,
//! macOS and most Linux. That keeps this program free of TLS code, and on
//! Windows that curl trusts the same certificate store as the rest of the
//! machine, so it gets through an inspection box exactly when apps that use the
//! system store would.

use crate::proxy::Via;
use crate::url::Url;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Curl {
    pub path: String,
    pub version: (u32, u32, u32),
    pub line: String,
}

/// Finds curl, preferring the copy that ships with Windows.
pub fn find() -> Option<Curl> {
    let mut candidates = Vec::new();
    if cfg!(windows) {
        if let Ok(root) = std::env::var("SystemRoot") {
            candidates.push(format!(r"{root}\System32\curl.exe"));
        }
    }
    candidates.push("curl".to_string());
    for path in candidates {
        let Ok(out) = Command::new(&path).arg("-V").stdin(Stdio::null()).output() else { continue };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().next().unwrap_or("").to_string();
        let mut parts = line.split_whitespace().nth(1).unwrap_or("0.0.0").split(|c: char| !c.is_ascii_digit());
        let mut num = || parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let version = (num(), num(), num());
        return Some(Curl { path, version, line });
    }
    None
}

/// One request.
pub struct Leg<'a> {
    pub url: &'a Url,
    pub via: &'a Via,
    /// Connect to this address (the one our own lookup found) when going direct.
    pub pin: Option<IpAddr>,
    pub headers: Vec<String>,
    /// Headers that must not show up in a process list (API keys): sent through stdin.
    pub secret_headers: Vec<String>,
    /// A POST body.
    pub body: Option<String>,
    pub timeout: Duration,
    /// Stop as soon as the response head is in (for upgrades).
    pub head_only: bool,
}

/// Everything curl wrote, with the time each piece arrived.
#[derive(Debug, Default)]
pub struct Timed {
    pub chunks: Vec<(Duration, Vec<u8>)>,
    /// The final response head as the -v trace showed it, and when.
    pub head: Option<(Duration, Head)>,
    /// curl's exit code; None when we stopped it.
    pub exit: Option<i32>,
    pub stderr: String,
}

#[derive(Clone, Debug, Default)]
pub struct Head {
    pub status: u16,
    pub line: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

impl Curl {
    pub fn args(&self, leg: &Leg) -> Vec<String> {
        let secs = format!("{:.1}", leg.timeout.as_secs_f64());
        let mut a: Vec<String> = ["-q", "-sS", "-i", "-N", "--http1.1", "--max-time", &secs, "--connect-timeout", &secs, "-K", "-"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let url = curl_url(leg.url);
        match leg.via {
            Via::Direct => {
                a.extend(["--noproxy".into(), "*".into()]);
                if let Some(ip) = leg.pin {
                    let ip = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
                    a.extend(["--resolve".into(), format!("{}:{}:{}", leg.url.host, leg.url.port, ip)]);
                }
            }
            Via::Proxy(p) => {
                a.extend([
                    "--proxy".into(),
                    format!("http://{}", p.url.authority()),
                    "--proxytunnel".into(),
                    "--suppress-connect-headers".into(),
                ]);
            }
        }
        if leg.head_only {
            a.push("-v".into());
        }
        if cfg!(windows) && self.version >= (7, 70, 0) {
            // Behind a proxy the revocation servers are often out of reach;
            // Windows' own curl would then refuse every certificate.
            a.push("--ssl-revoke-best-effort".into());
        }
        for h in &leg.headers {
            a.extend(["-H".into(), h.clone()]);
        }
        a.push(url);
        a
    }

    /// Settings passed on stdin, so secrets stay out of the process list.
    pub fn config(&self, leg: &Leg) -> String {
        let mut c = String::new();
        for h in &leg.secret_headers {
            c.push_str(&format!("header = {}\n", quote(h)));
        }
        if let Via::Proxy(p) = leg.via {
            if let Some(user) = &p.url.user {
                c.push_str(&format!("proxy-user = {}\n", quote(&format!("{}:{}", user, p.url.pass.as_deref().unwrap_or("")))));
            }
        }
        if let Some(body) = &leg.body {
            c.push_str(&format!("data-binary = {}\n", quote(body)));
        }
        c
    }

    pub fn run(&self, leg: &Leg) -> Timed {
        let mut child = match Command::new(&self.path)
            .args(self.args(leg))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Timed { stderr: format!("could not start curl: {e}"), exit: Some(-1), ..Timed::default() },
        };
        let started = Instant::now();
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(self.config(leg).as_bytes());
        }
        let (tx, rx) = mpsc::channel();
        if let Some(mut out) = child.stdout.take() {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 || tx.send(Event::Out(started.elapsed(), buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(err) = child.stderr.take() {
            thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    if tx.send(Event::Err(started.elapsed(), line)).is_err() {
                        break;
                    }
                }
            });
        } else {
            drop(tx);
        }
        let deadline = leg.timeout + Duration::from_secs(2);
        let mut timed = Timed::default();
        let mut trace = Trace::default();
        let mut stopped = false;
        loop {
            match rx.recv_timeout(deadline.saturating_sub(started.elapsed())) {
                Ok(Event::Out(t, bytes)) => timed.chunks.push((t, bytes)),
                Ok(Event::Err(t, line)) => {
                    // Request lines can carry credentials: never keep them.
                    if !line.starts_with('>') {
                        timed.stderr.push_str(&line);
                        timed.stderr.push('\n');
                    }
                    if let Some(head) = trace.feed(&line) {
                        timed.head = Some((t, head));
                        if leg.head_only {
                            stopped = true;
                            break;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    stopped = true;
                    break;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if stopped {
            let _ = child.kill();
        }
        let status = child.wait().ok();
        timed.exit = if stopped { None } else { status.and_then(|s| s.code()) };
        timed
    }
}

enum Event {
    Out(Duration, Vec<u8>),
    Err(Duration, String),
}

/// Follows curl's -v trace to find the response head the moment it ends.
/// curl writes a 101 it did not ask for to its output only when it exits,
/// but the trace shows it at once.
#[derive(Default)]
struct Trace {
    last_request: String,
    block: Option<(bool, Head)>,
}

impl Trace {
    fn feed(&mut self, line: &str) -> Option<Head> {
        let line = line.trim_end_matches('\r');
        if let Some(req) = line.strip_prefix("> ") {
            if req.contains(" HTTP/") {
                self.last_request = req.split_whitespace().next().unwrap_or("").to_string();
            }
            return None;
        }
        let rest = line.strip_prefix('<')?;
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        if rest.starts_with("HTTP/") {
            let status = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let connect = self.last_request == "CONNECT";
            self.block = Some((connect, Head { status, line: rest.to_string(), headers: Vec::new() }));
            return None;
        }
        let (connect, head) = self.block.as_mut()?;
        if rest.trim().is_empty() {
            let interim = (100..200).contains(&head.status) && head.status != 101;
            let (connect, head) = self.block.take()?;
            return (!connect && !interim).then_some(head);
        }
        if let Some((n, v)) = rest.split_once(':') {
            let _ = connect;
            head.headers.push((n.trim().to_string(), v.trim().to_string()));
        }
        None
    }
}

/// The URL curl should fetch: ws/wss become http/https, since the upgrade
/// headers are set by hand.
fn curl_url(u: &Url) -> String {
    let mut u = u.clone();
    u.scheme = match u.scheme.as_str() {
        "wss" => "https".into(),
        "ws" => "http".into(),
        s => s.into(),
    };
    u.user = None;
    u.pass = None;
    u.display()
}

/// A double-quoted value for a curl config file.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Splits off the final response head (skipping 100 Continue and the like).
/// Returns the head and where the body starts.
pub fn split_head(bytes: &[u8]) -> Option<(Head, usize)> {
    let mut start = 0;
    loop {
        let rest = bytes.get(start..)?;
        let end = rest.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        let text = String::from_utf8_lossy(&rest[..end]);
        let mut lines = text.split("\r\n");
        let line = lines.next().unwrap_or("").to_string();
        let status: u16 = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if (100..200).contains(&status) && status != 101 {
            start += end;
            continue;
        }
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .collect();
        return Some((Head { status, line, headers }, start + end));
    }
}

impl Timed {
    pub fn bytes(&self) -> Vec<u8> {
        self.chunks.iter().flat_map(|(_, b)| b.iter().copied()).collect()
    }

    /// The head, and the body with the time each piece of it arrived.
    pub fn response(&self) -> Option<(Head, Vec<(Duration, Vec<u8>)>)> {
        let all = self.bytes();
        let (head, body_start) = split_head(&all)?;
        let mut body = Vec::new();
        let mut offset = 0;
        for (t, chunk) in &self.chunks {
            let end = offset + chunk.len();
            if end > body_start {
                let from = body_start.saturating_sub(offset);
                body.push((*t, chunk[from..].to_vec()));
            }
            offset = end;
        }
        Some((head, body))
    }

    /// curl's own complaint, without the "curl: (35)" prefix.
    pub fn complaint(&self) -> String {
        let line = self.stderr.lines().rev().find(|l| l.starts_with("curl: (")).unwrap_or("").trim();
        let line = match line.find(") ") {
            Some(i) if line.starts_with("curl: (") => &line[i + 2..],
            _ => line,
        };
        if line.is_empty() {
            match self.exit {
                None => "no answer in time".into(),
                Some(code) => format!("curl stopped with code {code}"),
            }
        } else {
            line.chars().take(160).collect()
        }
    }

    /// True when curl stopped because it did not trust the certificate.
    pub fn untrusted(&self) -> bool {
        matches!(self.exit, Some(60) | Some(35) | Some(77))
            && {
                let e = self.stderr.to_ascii_lowercase();
                e.contains("certificate") || e.contains("issuer") || e.contains("trust") || e.contains("sec_e_untrusted_root")
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Setting;

    #[test]
    fn keeps_secrets_off_the_command_line() {
        let curl = Curl { path: "curl".into(), version: (8, 0, 0), line: String::new() };
        let url = Url::parse("https://api.example.test/v1/x", "https").unwrap();
        let proxy = Via::Proxy(Setting { url: Url::parse("http://u:p@proxy.test:8080", "http").unwrap(), source: "t".into(), bypass: vec![] });
        let leg = Leg {
            url: &url,
            via: &proxy,
            pin: None,
            headers: vec!["Accept: text/event-stream".into()],
            secret_headers: vec!["Authorization: Bearer sk-test".into()],
            body: Some("{\"a\":\"b\"}".into()),
            timeout: Duration::from_secs(5),
            head_only: false,
        };
        let args = curl.args(&leg).join(" ");
        assert!(!args.contains("sk-test") && !args.contains("u:p"));
        assert!(args.contains("--proxy http://proxy.test:8080") && args.contains("--proxytunnel"));
        let conf = curl.config(&leg);
        assert!(conf.contains("header = \"Authorization: Bearer sk-test\""));
        assert!(conf.contains("proxy-user = \"u:p\""));
        assert!(conf.contains("data-binary = \"{\\\"a\\\":\\\"b\\\"}\""));
    }

    #[test]
    fn pins_the_address_when_direct() {
        let curl = Curl { path: "curl".into(), version: (8, 0, 0), line: String::new() };
        let url = Url::parse("ws://lab.test:9000/ws", "http").unwrap();
        let leg = Leg {
            url: &url,
            via: &Via::Direct,
            pin: Some("127.0.0.1".parse().unwrap()),
            headers: vec![],
            secret_headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            head_only: true,
        };
        let args = curl.args(&leg);
        assert!(args.windows(2).any(|w| w[0] == "--resolve" && w[1] == "lab.test:9000:127.0.0.1"));
        assert_eq!(args.last().unwrap(), "http://lab.test:9000/ws");
    }

    #[test]
    fn trace_skips_the_connect_answer() {
        let mut t = Trace::default();
        let lines = [
            "> CONNECT api.example.test:443 HTTP/1.1",
            "> Proxy-Authorization: Basic dTpw",
            "< HTTP/1.1 200 Connection established",
            "< ",
            "> GET /ws HTTP/1.1",
            "< HTTP/1.1 101 Switching Protocols",
            "< Sec-WebSocket-Accept: abc=",
            "< ",
        ];
        let heads: Vec<Head> = lines.iter().filter_map(|l| t.feed(l)).collect();
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].status, 101);
        assert_eq!(heads[0].get("sec-websocket-accept"), Some("abc="));
    }

    #[test]
    fn skips_interim_heads() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n";
        let (head, start) = split_head(raw).unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.get("content-type"), Some("text/event-stream"));
        assert_eq!(&raw[start..], b"data: 1\n\n");
    }
}
