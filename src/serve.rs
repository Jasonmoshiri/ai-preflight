//! `ai-preflight serve`: a test endpoint the team can put behind its own HTTPS
//! front end, so the customer can test streaming and WebSockets to the team's
//! app without any provider key. The lab uses it as its stand-in provider.
//!
//!   GET /stream  server-sent events, one every gap (default 30 events, 50 ms)
//!   GET /ws      WebSocket upgrade (101), one text message, then close
//!   GET /        what this is

use crate::sha1;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    pub events: u32,
    pub gap: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config { events: 30, gap: Duration::from_millis(50) }
    }
}

const MAX_CONNECTIONS: usize = 64;

/// Listens on `bind` and serves on background threads. Returns the address.
pub fn start(bind: &str, cfg: Config) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(bind)?;
    let addr = listener.local_addr()?;
    let open = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                continue; // dropped: too many at once
            }
            open.fetch_add(1, Ordering::SeqCst);
            let (cfg, open) = (cfg.clone(), open.clone());
            thread::spawn(move || {
                let _ = handle(stream, &cfg);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(addr)
}

/// A request line and headers.
#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

impl Request {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn wants_websocket(&self) -> bool {
        self.get("upgrade").map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false)
            && self.get("connection").map(|v| v.to_ascii_lowercase().contains("upgrade")).unwrap_or(false)
            && self.get("sec-websocket-key").is_some()
    }
}

/// Reads a request head one byte at a time.
pub fn read_request<R: Read>(r: &mut R) -> io::Result<Request> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if r.read(&mut byte)? == 0 || buf.len() > 32 * 1024 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("/").to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    Ok(Request { method, path, headers })
}

/// Serves one connection.
pub fn handle(mut stream: TcpStream, cfg: &Config) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_nodelay(true)?;
    let req = read_request(&mut stream)?;
    respond(&mut stream, &req, cfg)
}

/// Answers `req` on `out`. Split from `handle` so the lab can reuse it
/// after reading the request itself.
pub fn respond<W: Write>(out: &mut W, req: &Request, cfg: &Config) -> io::Result<()> {
    let path = req.path.split('?').next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("GET", "/stream") => {
            out.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
                  X-Accel-Buffering: no\r\nX-AI-Preflight: serve\r\nConnection: close\r\n\r\n",
            )?;
            out.flush()?;
            for n in 1..=cfg.events {
                thread::sleep(cfg.gap);
                out.write_all(format!("data: {{\"n\":{n},\"text\":\"token {n}\"}}\n\n").as_bytes())?;
                out.flush()?;
            }
            out.write_all(b"data: [DONE]\n\n")?;
            out.flush()
        }
        ("GET", "/ws") if req.wants_websocket() => {
            let accept = sha1::websocket_accept(req.get("sec-websocket-key").unwrap_or(""));
            out.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\nX-AI-Preflight: serve\r\n\r\n"
                )
                .as_bytes(),
            )?;
            let message = b"hello from ai-preflight";
            let mut frame = vec![0x81, message.len() as u8];
            frame.extend_from_slice(message);
            frame.extend_from_slice(&[0x88, 0x02, 0x03, 0xe8]); // close, 1000
            out.write_all(&frame)?;
            out.flush()
        }
        ("GET", "/ws") => plain(out, "426 Upgrade Required", "Upgrade: websocket\r\n", "this address takes a WebSocket upgrade\n"),
        ("GET", "/") => plain(
            out,
            "200 OK",
            "",
            "ai-preflight test endpoint\n  GET /stream  server-sent events, one at a time\n  GET /ws      WebSocket upgrade\n",
        ),
        _ => plain(out, "404 Not Found", "", "not here\n"),
    }
}

fn plain<W: Write>(out: &mut W, status: &str, extra: &str, body: &str) -> io::Result<()> {
    out.write_all(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{extra}X-AI-Preflight: serve\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )?;
    out.flush()
}

const HELP: &str = "\
ai-preflight serve: a test endpoint for streaming and WebSockets

Put it behind your app's HTTPS front end; then the customer runs
  ai-preflight --stream-url https://YOUR-HOST/stream --ws-url wss://YOUR-HOST/ws
and no provider key is needed.

Options:
  --bind ADDR      address to listen on (default: 127.0.0.1:8080; use 0.0.0.0:8080 to accept from other machines)
  --events N       events per stream (default: 30)
  --gap-ms N       pause between events (default: 50)
";

pub fn main(args: Vec<String>) -> Result<u8, String> {
    let mut bind = "127.0.0.1:8080".to_string();
    let mut cfg = Config::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(0);
            }
            "--bind" => bind = value()?,
            "--events" => cfg.events = value()?.parse().map_err(|_| "--events takes a number".to_string())?,
            "--gap-ms" => cfg.gap = Duration::from_millis(value()?.parse().map_err(|_| "--gap-ms takes a number".to_string())?),
            other => return Err(format!("unknown option {other} for serve (see serve --help)")),
        }
    }
    let addr = start(&bind, cfg).map_err(|e| format!("cannot listen on {bind}: {e}"))?;
    println!("ai-preflight serve: listening on http://{addr} (/stream, /ws). Ctrl+C stops it.");
    loop {
        thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn streams_events_and_upgrades() {
        let addr = start("127.0.0.1:0", Config { events: 5, gap: Duration::from_millis(1) }).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert!(text.contains("text/event-stream") && text.matches("data: ").count() == 6);

        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .unwrap();
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 101") && text.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    }

    #[test]
    fn plain_get_on_ws_says_upgrade_required() {
        let req = read_request(&mut Cursor::new(b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n".to_vec())).unwrap();
        let mut out = Vec::new();
        respond(&mut out, &req, &Config::default()).unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 426"));
    }
}
