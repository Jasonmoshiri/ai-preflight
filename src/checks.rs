//! Runs the checks for each target.

use crate::dns::{self, Answer, Lookup};
use crate::issuers::{self, Verdict};
use crate::net::{self, Tunnel};
use crate::proxy::{self, Choice, Discovery, Setting, Via};
use crate::report::{Check, PathResult, Report, Status, TargetResult};
use crate::target::Target;
use crate::time;
use crate::tls::{self, Outcome, ServerHello};
use crate::x509::{self, Cert};
use crate::{curl, stream, websocket};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

pub struct Settings {
    pub timeout: Duration,
    /// Extra issuer names to count as public CAs.
    pub trusted: Vec<String>,
    /// Where to write certificates a box in the middle presents.
    pub save_certs: Option<PathBuf>,
    pub proxy: Choice,
    /// Ask this DNS server instead of the system resolver.
    pub dns: Option<SocketAddr>,
    /// Time a streamed reply from each provider, with keys from the environment.
    pub stream: bool,
    /// Model per provider key, for --stream.
    pub models: Vec<(String, String)>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { timeout: Duration::from_secs(8), trusted: Vec::new(), save_certs: None, proxy: Choice::Discover, dns: None, stream: false, models: Vec::new() }
    }
}

pub fn run(targets: &[Target], s: &Settings) -> Report {
    let mut report = Report::new();
    let discovery = match s.proxy {
        Choice::Discover => proxy::discover(s.timeout),
        _ => Discovery::default(),
    };
    report.notes = discovery.lines.clone();
    let needs_curl = targets.iter().any(|t| t.ws.is_some() || t.stream_get.is_some() || (s.stream && t.api.is_some()));
    let curl = if needs_curl {
        let found = curl::find();
        report.notes.push(match &found {
            Some(c) => format!("WebSocket and streaming checks use {} ({})", c.path, c.line.split(" (").next().unwrap_or("")),
            None => format!("WebSocket and streaming checks skipped: {}", websocket::NO_CURL),
        });
        found
    } else {
        None
    };
    if !s.stream && targets.iter().all(|t| t.stream_get.is_none()) {
        report.notes.push("Streaming not timed: add --stream (uses OPENAI_API_KEY and the like) or --stream-url".into());
    }
    let stream_timeout = s.timeout.max(Duration::from_secs(30));
    for t in targets {
        let mut paths = Vec::new();
        for route in proxy::routes(&t.host, t.tls, &discovery, &s.proxy) {
            let mut path = PathResult { via: route.label(), note: route.note.clone(), checks: Vec::new() };
            let opened = match &route.via {
                Via::Direct => direct(t, s, &mut path.checks),
                Via::Proxy(p) => through_proxy(t, p, s, &mut path.checks).map(|stream| (stream, None)),
            };
            if let Some((mut stream, pin)) = opened {
                if t.tls {
                    tls_checks(t, &mut stream, s, &mut path.checks);
                }
                drop(stream);
                if let Some(ws) = &t.ws {
                    path.checks.push(websocket::check(curl.as_ref(), ws, &route.via, pin, s.timeout));
                }
                if let Some(url) = &t.stream_get {
                    path.checks.push(stream::check(curl.as_ref(), &stream::Request::get(url), &route.via, pin, stream_timeout));
                }
                if let (true, Some(api)) = (s.stream, t.api) {
                    path.checks.push(match stream::key_for(api) {
                        Some(key) => {
                            let model = s.models.iter().find(|(k, _)| k == &t.key).map(|(_, m)| m.as_str()).unwrap_or(stream::default_model(api));
                            let req = stream::provider_request(api, &t.host, model, &key);
                            stream::check(curl.as_ref(), &req, &route.via, pin, stream_timeout)
                        }
                        None => Check::new(
                            "streaming",
                            Status::Skip,
                            "stream.nokey",
                            format!("set {} to time a streamed reply", stream::key_env(api)),
                        ),
                    });
                }
            }
            paths.push(path);
        }
        report.targets.push(TargetResult { name: t.name.clone(), host: t.host.clone(), port: t.port, paths });
    }
    report
}

/// Opens a tunnel to the target through the proxy. The proxy looks the
/// target's name up itself, so local DNS does not matter on this route.
fn through_proxy(t: &Target, p: &Setting, s: &Settings, checks: &mut Vec<Check>) -> Option<TcpStream> {
    let proxy = &p.url;
    if proxy.scheme != "http" {
        checks.push(Check::new(
            "proxy",
            Status::Skip,
            "proxy.unsupported",
            format!("{} proxies are not tested by this check; only http:// proxies are", proxy.scheme),
        ));
        return None;
    }
    let answer = resolve(&proxy.host, s);
    let ips = match answer.lookup {
        Lookup::Found(ips) => ips,
        Lookup::NotFound(why) => {
            checks.push(Check::new("proxy", Status::Fail, "proxy.dns", format!("the proxy's name {} does not resolve ({why})", proxy.host)));
            return None;
        }
        Lookup::TimedOut => {
            checks.push(Check::new("proxy", Status::Fail, "proxy.dns", format!("no DNS answer for the proxy's name {}", proxy.host)));
            return None;
        }
    };
    let started = std::time::Instant::now();
    let conn = match net::connect_any(&ips, proxy.port, s.timeout) {
        Ok(c) => c,
        Err(failed) => {
            let why = failed.first().map(|(a, w)| format!("{a} {w}")).unwrap_or_default();
            checks.push(Check::new("proxy", Status::Fail, "proxy.unreachable", format!("can't reach the proxy: {why}")));
            return None;
        }
    };
    match net::connect_tunnel(conn.stream, proxy, &t.host, t.port, s.timeout) {
        Tunnel::Open(stream) => {
            checks.push(Check::new(
                "proxy",
                Status::Ok,
                "proxy.ok",
                format!("tunnel to {}:{} opened ({})", t.host, t.port, time::short(started.elapsed())),
            ));
            Some(stream)
        }
        Tunnel::Auth { sent_credentials: true, .. } => {
            checks.push(Check::new("proxy", Status::Fail, "proxy.badauth", "turned down the user name and password in the proxy address (407)"));
            None
        }
        Tunnel::Auth { schemes, .. } => {
            let windows = schemes.iter().any(|s| matches!(s.to_ascii_lowercase().as_str(), "ntlm" | "negotiate" | "kerberos"));
            let offered = if schemes.is_empty() { "no scheme named".to_string() } else { schemes.join(", ") };
            let (code, detail) = if windows {
                ("proxy.auth.windows", format!("asks for Windows sign-in ({offered}), which most AI SDKs can't do"))
            } else {
                ("proxy.auth", format!("asks for a user name and password ({offered})"))
            };
            checks.push(Check::new("proxy", Status::Fail, code, detail));
            None
        }
        Tunnel::Refused { status, line, title } => {
            let title = title.map(|t| format!(", page \"{t}\"")).unwrap_or_default();
            let (code, meaning) = match status {
                502..=504 => ("proxy.upstream", "the proxy could not reach the site itself"),
                _ => ("proxy.blocked", "its policy blocks this site"),
            };
            checks.push(Check::new("proxy", Status::Fail, code, format!("refused the tunnel: {line}{title}: {meaning}")));
            None
        }
        Tunnel::NotHttp(first) => {
            checks.push(Check::new("proxy", Status::Fail, "proxy.nothttp", format!("{} did not answer as an HTTP proxy (\"{first}\")", proxy.authority())));
            None
        }
        Tunnel::Failed(why) => {
            checks.push(Check::new("proxy", Status::Fail, "proxy.failed", format!("the tunnel request failed: {why}")));
            None
        }
    }
}

pub fn resolve(host: &str, s: &Settings) -> Answer {
    match s.dns {
        Some(server) => dns::ask(server, host, s.timeout),
        None => dns::system(host, s.timeout),
    }
}

/// Name lookup and a TCP connection straight to the target. Returns the
/// connection and the address it reached.
fn direct(t: &Target, s: &Settings, checks: &mut Vec<Check>) -> Option<(TcpStream, Option<IpAddr>)> {
    let answer = resolve(&t.host, s);
    let ips = lookup_check(t, &answer, s, checks)?;
    match net::connect_any(&ips, t.port, s.timeout) {
        Ok(c) => {
            checks.push(Check::new("connection", Status::Ok, "connect.ok", format!("{} ({})", c.addr, time::short(c.took))));
            if let Some((addr, why)) = c.failed.iter().find(|(a, _)| a.is_ipv6() != c.addr.is_ipv6()) {
                checks.push(Check::new(
                    "IPv6",
                    Status::Warn,
                    "connect.family",
                    format!("{addr} {why}; programs that try it first wait before falling back"),
                ));
            }
            Some((c.stream, Some(c.addr.ip())))
        }
        Err(failed) => {
            let detail = failed
                .iter()
                .map(|(addr, why)| format!("{addr} {why}"))
                .collect::<Vec<_>>()
                .join("; ");
            checks.push(Check::new("connection", Status::Fail, "connect.failed", detail));
            None
        }
    }
}

fn lookup_check(t: &Target, answer: &Answer, s: &Settings, checks: &mut Vec<Check>) -> Option<Vec<IpAddr>> {
    let took = time::short(answer.took);
    match &answer.lookup {
        Lookup::Found(ips) => {
            let shown = show_ips(ips);
            if ips.iter().all(|ip| ip.is_unspecified() || (t.builtin && dns::is_sinkhole(ip))) {
                checks.push(Check::new(
                    "name lookup",
                    Status::Fail,
                    "dns.sinkhole",
                    format!("answered {shown}: a DNS filter is blocking this name"),
                ));
                return None;
            }
            if t.builtin && ips.iter().all(dns::is_private) {
                checks.push(Check::new(
                    "name lookup",
                    Status::Warn,
                    "dns.private",
                    format!("answered a private address {shown}: something inside the network answers for this name"),
                ));
            } else {
                checks.push(Check::new("name lookup", Status::Ok, "dns.ok", format!("{shown} ({took}, {})", answer.source)));
            }
            Some(ips.clone())
        }
        Lookup::NotFound(why) => {
            let meaning = if t.builtin {
                "the name exists on the internet, so DNS here is blocking or filtering it"
            } else {
                "check the name, or whether DNS here filters it"
            };
            checks.push(Check::new(
                "name lookup",
                Status::Fail,
                "dns.notfound",
                format!("no address ({why}, {}): {meaning}", answer.source),
            ));
            None
        }
        Lookup::TimedOut => {
            checks.push(Check::new(
                "name lookup",
                Status::Fail,
                "dns.timeout",
                format!("no answer within {} ({})", time::short(s.timeout), answer.source),
            ));
            None
        }
    }
}

/// Sends a TLS hello over `stream` and judges what comes back.
/// Returns true when a box in the middle surely replaced the certificate
/// (a self-signed one could also be the server's own, so it doesn't count).
pub fn tls_checks(t: &Target, stream: &mut TcpStream, s: &Settings, checks: &mut Vec<Check>) -> bool {
    let _ = stream.set_read_timeout(Some(s.timeout));
    let _ = stream.set_write_timeout(Some(s.timeout));
    match tls::probe(stream, &t.host) {
        Outcome::Hello(hello) => {
            let swapped = certificate_check(t, &hello, s, checks);
            http2_check(&hello, swapped, checks);
            swapped
        }
        Outcome::Alert(tls::ALERT_PROTOCOL_VERSION) => {
            checks.push(Check::new(
                "certificate",
                Status::Skip,
                "tls.only13",
                "the server only speaks TLS 1.3, which encrypts the certificate, so it can't be read without a TLS library",
            ));
            false
        }
        Outcome::Alert(code) => {
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.alert",
                format!("the TLS hello was refused ({}), which the provider itself does not do: a box in the middle rejected it", tls::alert_name(code)),
            ));
            false
        }
        Outcome::Cut(why) => {
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.cut",
                format!("connection {why} right after the hello naming {}: a firewall filters this name", t.host),
            ));
            false
        }
        Outcome::NotTls(first) => {
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.nottls",
                format!("answered \"{first}\" instead of TLS: a proxy or sign-in page is in the way"),
            ));
            false
        }
        Outcome::TimedOut => {
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.timeout",
                format!(
                    "no reply to the hello naming {} within {}: something holds the connection but never answers",
                    t.host,
                    time::short(s.timeout)
                ),
            ));
            false
        }
    }
}

fn certificate_check(t: &Target, hello: &ServerHello, s: &Settings, checks: &mut Vec<Check>) -> bool {
    let certs: Vec<Cert> = hello.chain.iter().filter_map(|der| x509::parse(der).ok()).collect();
    let Some(leaf) = certs.first() else {
        checks.push(Check::new("certificate", Status::Fail, "tls.nocert", "no readable certificate was sent"));
        return false;
    };
    let now = time::now_unix() as i64;
    let mut problems = Vec::new();
    if t.host.parse::<IpAddr>().is_err() && !leaf.covers(&t.host) {
        let names = if leaf.dns_names.is_empty() { leaf.subject.show() } else { leaf.dns_names.join(", ") };
        problems.push(format!("made out for {names}, not {}", t.host));
    }
    if let Some(end) = leaf.not_after.filter(|&e| e < now) {
        problems.push(format!("expired on {}", day(end)));
    }
    if let Some(start) = leaf.not_before.filter(|&b| b > now) {
        problems.push(format!("not valid until {}", day(start)));
    }
    let issuer = leaf.issuer.show();
    let named = issuers::named_by_user(&leaf.issuer, &s.trusted);
    if leaf.self_signed() && !named {
        let saved = save_chain(t, hello, s);
        checks.push(Check::new(
            "certificate",
            Status::Fail,
            "tls.selfsigned",
            format!("self-signed by {issuer}: a box in the middle, or a server not set up for public use{saved}"),
        ));
        return false;
    }
    let verdict = issuers::judge(&leaf.issuer, &s.trusted);
    let until = leaf.not_after.map(|e| format!(", valid until {}", day(e))).unwrap_or_default();
    match verdict {
        Verdict::Public if problems.is_empty() => {
            let whose = if t.builtin { "the provider's own" } else { "the server's own" };
            let kind = if named { "which you named with --trust-issuer" } else { "a public CA" };
            checks.push(Check::new("certificate", Status::Ok, "tls.public", format!("{whose}: issued by {issuer}, {kind}{until}")));
            false
        }
        Verdict::Public => {
            checks.push(Check::new("certificate", Status::Fail, "tls.invalid", format!("issued by {issuer} but {}", problems.join("; "))));
            false
        }
        Verdict::Inspection(vendor) => {
            let saved = save_chain(t, hello, s);
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.swapped",
                format!("replaced in the middle: issued by {issuer}, a {vendor} certificate{saved}"),
            ));
            true
        }
        Verdict::Unknown => {
            let saved = save_chain(t, hello, s);
            let name = leaf.issuer.cn.clone().or(leaf.issuer.org.clone()).unwrap_or_default();
            checks.push(Check::new(
                "certificate",
                Status::Fail,
                "tls.swapped",
                format!(
                    "replaced in the middle: issued by {issuer}, which is not a public CA{saved} (if it is one, rerun with --trust-issuer \"{name}\")"
                ),
            ));
            true
        }
    }
}

fn http2_check(hello: &ServerHello, swapped: bool, checks: &mut Vec<Check>) {
    let who = if swapped { "the inspection box" } else { "the server" };
    let impact = "REST calls and streaming still work; gRPC clients need HTTP/2";
    match hello.alpn.as_deref() {
        Some("h2") => checks.push(Check::new("HTTP/2", Status::Ok, "h2.ok", format!("accepted by {who}"))),
        Some(other) => checks.push(Check::new("HTTP/2", Status::Warn, "h2.no", format!("{who} chose {other} instead: {impact}"))),
        None => checks.push(Check::new("HTTP/2", Status::Warn, "h2.none", format!("{who} picked no protocol, so HTTP/1.1: {impact}"))),
    }
}

/// Writes the chain the box presented, so the team can hand its CA to apps
/// that keep their own list (Node, Python). Returns text for the report.
fn save_chain(t: &Target, hello: &ServerHello, s: &Settings) -> String {
    let Some(dir) = &s.save_certs else { return String::new() };
    let file = dir.join(format!("{}-chain.pem", t.host.replace([':', '/', '\\'], "_")));
    let text: String = hello.chain.iter().map(|der| x509::pem(der)).collect();
    match std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&file, text)) {
        Ok(()) => format!("; chain saved to {}", file.display()),
        Err(e) => format!("; could not save the chain ({e})"),
    }
}

fn day(unix: i64) -> String {
    let (y, m, d) = time::civil_from_days(unix.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

fn show_ips(ips: &[IpAddr]) -> String {
    let first: Vec<String> = ips.iter().take(2).map(|ip| ip.to_string()).collect();
    if ips.len() > 2 {
        format!("{} +{} more", first.join(", "), ips.len() - 2)
    } else {
        first.join(", ")
    }
}
