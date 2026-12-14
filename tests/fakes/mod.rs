//! The lab's stand-ins for a customer network. Everything listens on
//! 127.0.0.1, every certificate is made up, and nothing here touches the
//! internet. Shared by the lab tests and `cargo run --example lab`.

#![allow(dead_code)]

use ai_preflight::{dns, serve, tls, x509};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

/// Names the lab's DNS server and proxies know. All of them live on 127.0.0.1.
pub const DOMAIN: &str = ".lab.test";

/// A DNS server: names under lab.test point at 127.0.0.1, except
/// blocked.lab.test (NXDOMAIN), sinkhole.lab.test (0.0.0.0) and
/// silent.lab.test (no answer at all).
pub fn dns_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
            let query = &buf[..n];
            let name = query_name(query);
            let reply = match name.as_str() {
                "silent.lab.test" => continue,
                "blocked.lab.test" => dns::encode_reply(query, 3, &[]),
                "sinkhole.lab.test" => dns::encode_reply(query, 0, &["0.0.0.0".parse().unwrap()]),
                n if n.ends_with(DOMAIN) => dns::encode_reply(query, 0, &["127.0.0.1".parse().unwrap()]),
                _ => dns::encode_reply(query, 3, &[]),
            };
            let _ = sock.send_to(&reply, from);
        }
    });
    addr
}

fn query_name(q: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut pos = 12;
    while let Some(&len) = q.get(pos) {
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(&q[pos + 1..pos + 1 + len as usize]).into_owned());
        pos += 1 + len as usize;
    }
    labels.join(".")
}

/// The AI provider: answers a TLS hello with its own certificate from a
/// public-looking CA and HTTP/2, and plain HTTP with `ai-preflight serve`'s
/// /stream and /ws. A hello naming filtered.lab.test is cut off, the way a
/// firewall that filters by name does it.
pub fn provider() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = serve::Config { events: 20, gap: Duration::from_millis(40) };
    thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let cfg = cfg.clone();
            thread::spawn(move || provider_conn(s, &cfg));
        }
    });
    port
}

fn provider_conn(mut s: TcpStream, cfg: &serve::Config) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut first = [0u8; 1];
    if s.peek(&mut first).is_err() {
        return;
    }
    if first[0] == 22 {
        let name = tls::read_client_hello_name(&mut s).unwrap_or_default();
        if name.starts_with("filtered.") {
            let _ = s.shutdown(Shutdown::Both);
            return;
        }
        let cert = x509::fake_cert(&name, "WE1", "Google Trust Services", &[&name]);
        let _ = s.write_all(&tls::server_flight(Some("h2"), &[cert]));
        let _ = s.read(&mut [0u8; 64]); // until the client hangs up
        return;
    }
    if let Ok(req) = serve::read_request(&mut s) {
        let _ = serve::respond(&mut s, &req, cfg);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Auth {
    None,
    /// Wants Basic alice:s3cret.
    Password,
    /// Wants NTLM or Negotiate.
    Windows,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hold {
    /// Passes the reply on as it comes.
    Off,
    /// Holds the whole reply, then sends it.
    All,
    /// Lets it go in blocks of a few hundred bytes.
    Blocks,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ws {
    Pass,
    /// Removes the upgrade headers, as a proxy that does not know WebSockets does.
    Strip,
    /// Answers upgrades with a block page.
    Block,
}

/// A proxy. With `inspect` set it is a TLS inspection box: it answers TLS
/// hellos with a certificate from that issuer (cn, org) and HTTP/1.1, and
/// reads the plain HTTP inside the tunnel, where `hold` and `ws` apply.
#[derive(Clone, Copy, Debug)]
pub struct Middlebox {
    pub auth: Auth,
    pub inspect: Option<(&'static str, &'static str)>,
    pub hold: Hold,
    pub ws: Ws,
    /// The provider's port, where lab names lead.
    pub upstream: u16,
}

impl Middlebox {
    pub fn tunnel(upstream: u16) -> Middlebox {
        Middlebox { auth: Auth::None, inspect: None, hold: Hold::Off, ws: Ws::Pass, upstream }
    }

    pub fn inspecting(upstream: u16) -> Middlebox {
        Middlebox { inspect: Some(("Example Corp TLS Inspection CA", "Example Corp")), ..Middlebox::tunnel(upstream) }
    }

    pub fn start(self) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for s in listener.incoming().flatten() {
                thread::spawn(move || self.conn(s));
            }
        });
        port
    }

    fn conn(self, mut c: TcpStream) {
        let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
        let Ok(req) = serve::read_request(&mut c) else { return };
        if req.method != "CONNECT" {
            let _ = c.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        match self.auth {
            Auth::None => {}
            Auth::Password => {
                let ok = req.get("proxy-authorization") == Some(&format!("Basic {}", x509::base64(b"alice:s3cret")));
                if !ok {
                    let _ = c.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"lab\"\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
            }
            Auth::Windows => {
                let _ = c.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
                );
                return;
            }
        }
        let host = req.path.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_default();
        if !host.ends_with(DOMAIN) {
            let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let _ = c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
        let Some((cn, org)) = self.inspect else {
            let Ok(up) = TcpStream::connect(("127.0.0.1", self.upstream)) else { return };
            pipe(c, up);
            return;
        };
        let mut first = [0u8; 1];
        if c.peek(&mut first).is_err() {
            return;
        }
        if first[0] == 22 {
            let name = tls::read_client_hello_name(&mut c).unwrap_or_default();
            let cert = x509::fake_cert(&name, cn, org, &[&name]);
            let _ = c.write_all(&tls::server_flight(Some("http/1.1"), &[cert]));
            let _ = c.read(&mut [0u8; 64]);
            return;
        }
        self.inspect_http(c);
    }

    /// What an inspection box does with the decrypted request and reply.
    fn inspect_http(self, mut c: TcpStream) {
        let Ok(req) = serve::read_request(&mut c) else { return };
        let mut headers = req.headers.clone();
        if req.wants_websocket() {
            match self.ws {
                Ws::Pass => {}
                Ws::Block => {
                    let body = "<html><head><title>Blocked: WebSocket not allowed</title></head></html>";
                    let _ = c.write_all(
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                            .as_bytes(),
                    );
                    return;
                }
                Ws::Strip => headers.retain(|(n, _)| {
                    let n = n.to_ascii_lowercase();
                    n != "upgrade" && n != "connection" && !n.starts_with("sec-websocket")
                }),
            }
        }
        let Ok(mut up) = TcpStream::connect(("127.0.0.1", self.upstream)) else { return };
        let mut head = format!("{} {} HTTP/1.1\r\n", req.method, req.path);
        for (n, v) in &headers {
            head.push_str(&format!("{n}: {v}\r\n"));
        }
        head.push_str("\r\n");
        if up.write_all(head.as_bytes()).is_err() {
            return;
        }
        let mut held = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = match up.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            match self.hold {
                Hold::Off => {
                    if c.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
                Hold::All => held.extend_from_slice(&buf[..n]),
                Hold::Blocks => {
                    held.extend_from_slice(&buf[..n]);
                    if held.len() >= 320 {
                        if c.write_all(&held).is_err() {
                            return;
                        }
                        held.clear();
                    }
                }
            }
        }
        let _ = c.write_all(&held);
    }
}

fn pipe(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let (mut a, mut b) = (a, b);
    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = t.join();
}

/// Everything a lab run needs: one DNS server and one provider.
pub struct Lab {
    pub dns: SocketAddr,
    pub provider: u16,
}

impl Lab {
    pub fn new() -> Lab {
        Lab { dns: dns_server(), provider: provider() }
    }

    /// Arguments common to every lab run: our DNS, no provider defaults.
    pub fn args(&self) -> Vec<String> {
        vec!["--providers".into(), "none".into(), "--dns".into(), self.dns.to_string(), "--timeout".into(), "3".into()]
    }

    pub fn https(&self, name: &str) -> String {
        format!("https://{name}{DOMAIN}:{}", self.provider)
    }

    pub fn http(&self, name: &str, path: &str) -> String {
        format!("http://{name}{DOMAIN}:{}{path}", self.provider)
    }
}

pub fn localhost(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

pub fn loopback() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}
