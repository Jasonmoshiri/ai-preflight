//! The lab: fake networks, each with one thing wrong, and the real binary run
//! against them. Every fault must be caught, and the clean networks must pass.

mod fakes;

use fakes::{localhost, Auth, Hold, Lab, Middlebox, Ws};
use std::process::Command;

struct Run {
    exit: i32,
    json: String,
}

impl Run {
    /// Every finding code, in order.
    fn codes(&self) -> Vec<String> {
        self.json
            .match_indices("\"code\": \"")
            .map(|(i, m)| {
                let rest = &self.json[i + m.len()..];
                rest[..rest.find('"').unwrap()].to_string()
            })
            .collect()
    }

    fn has(&self, code: &str) -> bool {
        self.codes().iter().any(|c| c == code)
    }

    /// The detail text of the first finding with this code.
    fn detail(&self, code: &str) -> String {
        let at = self.json.find(&format!("\"code\": \"{code}\"")).unwrap_or_else(|| panic!("no {code} in {}", self.json));
        let rest = &self.json[at..];
        let start = rest.find("\"detail\": \"").unwrap() + 11;
        let end = rest[start..].find("\"}").unwrap();
        rest[start..start + end].to_string()
    }
}

fn run(args: Vec<String>) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_ai-preflight"))
        .args(args)
        .arg("--json")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .output()
        .expect("run ai-preflight");
    let json = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(json.trim_start().starts_with('{'), "not JSON: {json}\n{}", String::from_utf8_lossy(&out.stderr));
    Run { exit: out.status.code().unwrap_or(-1), json }
}

fn args(base: Vec<String>, more: &[&str]) -> Vec<String> {
    let mut v = base;
    v.extend(more.iter().map(|s| s.to_string()));
    v
}

/// Target, WebSocket and stream on one lab host.
fn everything(lab: &Lab, name: &str, proxy: &str) -> Vec<String> {
    args(
        lab.args(),
        &[
            "--proxy",
            proxy,
            "--target",
            &lab.https(name),
            "--ws-url",
            &lab.http(name, "/ws"),
            "--stream-url",
            &lab.http(name, "/stream"),
        ],
    )
}

#[test]
fn clean_network_passes_direct() {
    let lab = Lab::new();
    let r = run(everything(&lab, "api", "none"));
    for code in ["dns.ok", "connect.ok", "tls.public", "h2.ok", "ws.ok", "stream.ok"] {
        assert!(r.has(code), "missing {code}: {:?}", r.codes());
    }
    assert_eq!(r.exit, 0, "{}", r.json);
}

#[test]
fn clean_proxy_passes() {
    let lab = Lab::new();
    let proxy = Middlebox::tunnel(lab.provider).start();
    let r = run(everything(&lab, "api", &localhost(proxy)));
    for code in ["proxy.ok", "tls.public", "h2.ok", "ws.ok", "stream.ok"] {
        assert!(r.has(code), "missing {code}: {:?}", r.codes());
    }
    assert_eq!(r.exit, 0, "{}", r.json);
}

#[test]
fn blocked_dns_is_caught() {
    let lab = Lab::new();
    let r = run(args(lab.args(), &["--proxy", "none", "--target", &lab.https("blocked")]));
    assert!(r.has("dns.notfound") && r.detail("dns.notfound").contains("NXDOMAIN"), "{:?}", r.codes());
    let r = run(args(lab.args(), &["--proxy", "none", "--target", &lab.https("sinkhole")]));
    assert!(r.has("dns.sinkhole"), "{:?}", r.codes());
    let mut quick = args(lab.args(), &["--proxy", "none", "--target", &lab.https("silent")]);
    quick[5] = "1".into(); // --timeout 1
    let r = run(quick);
    assert!(r.has("dns.timeout"), "{:?}", r.codes());
    assert_eq!(r.exit, 1);
    assert!(r.json.contains("Ask IT") || r.json.contains("resolver"), "{}", r.json);
}

#[test]
fn proxy_that_needs_a_password_is_caught() {
    let lab = Lab::new();
    let proxy = Middlebox { auth: Auth::Password, ..Middlebox::tunnel(lab.provider) }.start();
    let r = run(everything(&lab, "api", &localhost(proxy)));
    assert!(r.has("proxy.auth") && r.detail("proxy.auth").contains("Basic"), "{:?}", r.codes());
    assert_eq!(r.exit, 1);

    let wrong = run(everything(&lab, "api", &format!("http://alice:nope@127.0.0.1:{proxy}")));
    assert!(wrong.has("proxy.badauth"), "{:?}", wrong.codes());

    // With the password, everything gets through, curl's requests included.
    let right = run(everything(&lab, "api", &format!("http://alice:s3cret@127.0.0.1:{proxy}")));
    for code in ["proxy.ok", "tls.public", "ws.ok", "stream.ok"] {
        assert!(right.has(code), "missing {code}: {:?}", right.codes());
    }
    assert!(!right.json.contains("s3cret"), "the password leaked into the report");
}

#[test]
fn proxy_that_wants_windows_sign_in_is_caught() {
    let lab = Lab::new();
    let proxy = Middlebox { auth: Auth::Windows, ..Middlebox::tunnel(lab.provider) }.start();
    let r = run(everything(&lab, "api", &localhost(proxy)));
    assert!(r.has("proxy.auth.windows"), "{:?}", r.codes());
    assert!(r.detail("proxy.auth.windows").contains("NTLM"));
}

#[test]
fn certificate_swapping_proxy_is_caught() {
    let lab = Lab::new();
    let proxy = Middlebox::inspecting(lab.provider).start();
    let dir = std::env::temp_dir().join(format!("ai-preflight-lab-{}", std::process::id()));
    let r = run(args(lab.args(), &["--proxy", &localhost(proxy), "--target", &lab.https("api"), "--save-certs", dir.to_str().unwrap()]));
    assert!(r.has("tls.swapped"), "{:?}", r.codes());
    assert!(r.detail("tls.swapped").contains("Example Corp TLS Inspection CA"));
    assert!(r.has("h2.no"), "the box speaks HTTP/1.1 only: {:?}", r.codes());
    let saved = std::fs::read_to_string(dir.join("api.lab.test-chain.pem")).expect("chain saved");
    assert!(saved.starts_with("-----BEGIN CERTIFICATE-----"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(r.json.contains("NODE_EXTRA_CA_CERTS"));

    // A known product is named.
    let zscaler = Middlebox { inspect: Some(("Zscaler Intermediate Root CA", "Zscaler Inc.")), ..Middlebox::tunnel(lab.provider) }.start();
    let r = run(args(lab.args(), &["--proxy", &localhost(zscaler), "--target", &lab.https("api")]));
    assert!(r.detail("tls.swapped").contains("a Zscaler certificate"), "{}", r.detail("tls.swapped"));

    // And --trust-issuer clears a public CA the list lacks.
    let r = run(args(
        lab.args(),
        &["--proxy", &localhost(proxy), "--target", &lab.https("api"), "--trust-issuer", "Example Corp TLS Inspection CA"],
    ));
    assert!(r.has("tls.public"), "{:?}", r.codes());
}

#[test]
fn buffering_proxy_is_caught() {
    let lab = Lab::new();
    let holds_all = Middlebox { hold: Hold::All, ..Middlebox::inspecting(lab.provider) }.start();
    let r = run(args(lab.args(), &["--proxy", &localhost(holds_all), "--stream-url", &lab.http("api", "/stream")]));
    assert!(r.has("stream.buffered"), "{:?}", r.codes());
    assert!(r.detail("stream.buffered").contains("all 21 events arrived at once"), "{}", r.detail("stream.buffered"));

    let in_blocks = Middlebox { hold: Hold::Blocks, ..Middlebox::inspecting(lab.provider) }.start();
    let r = run(args(lab.args(), &["--proxy", &localhost(in_blocks), "--stream-url", &lab.http("api", "/stream")]));
    assert!(r.has("stream.blocks"), "{:?}", r.codes());

    // The same box with holding off streams fine: the check is not fooled by
    // inspection alone.
    let passes = Middlebox::inspecting(lab.provider).start();
    let r = run(args(lab.args(), &["--proxy", &localhost(passes), "--stream-url", &lab.http("api", "/stream")]));
    assert!(r.has("stream.ok"), "{:?}", r.codes());
}

#[test]
fn blocked_websocket_is_caught() {
    let lab = Lab::new();
    let blocks = Middlebox { ws: Ws::Block, ..Middlebox::inspecting(lab.provider) }.start();
    let r = run(args(lab.args(), &["--proxy", &localhost(blocks), "--ws-url", &lab.http("api", "/ws")]));
    assert!(r.has("ws.blocked"), "{:?}", r.codes());
    assert!(r.detail("ws.blocked").contains("403"));

    let strips = Middlebox { ws: Ws::Strip, ..Middlebox::inspecting(lab.provider) }.start();
    let r = run(args(lab.args(), &["--proxy", &localhost(strips), "--ws-url", &lab.http("api", "/ws")]));
    assert!(r.has("ws.stripped"), "{:?}", r.codes());
    assert!(r.json.contains("allow WebSockets"));
}

#[test]
fn firewall_that_filters_by_name_is_caught() {
    let lab = Lab::new();
    let r = run(args(lab.args(), &["--proxy", "none", "--target", &lab.https("filtered")]));
    assert!(r.has("tls.cut"), "{:?}", r.codes());
    assert!(r.detail("tls.cut").contains("filtered.lab.test"));
}

#[test]
fn closed_port_and_dead_proxy_are_caught() {
    let lab = Lab::new();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let r = run(args(lab.args(), &["--proxy", "none", "--target", &format!("https://api.lab.test:{closed}")]));
    assert!(r.has("connect.failed") && r.detail("connect.failed").contains("refused"), "{:?}", r.codes());
    let r = run(args(lab.args(), &["--proxy", &localhost(closed), "--target", &lab.https("api")]));
    assert!(r.has("proxy.unreachable"), "{:?}", r.codes());
}
