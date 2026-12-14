//! Turns findings into steps, one per problem, naming every host it affects.

use crate::report::{PathResult, Report, Status};

/// Plain-words steps for the "What to do" list, most basic first.
pub fn actions(r: &Report, save_certs: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();

    // Apps go direct and fail, browsers go through a proxy and work.
    let mut use_proxy: Vec<(String, String)> = Vec::new(); // (host, proxy)
    for t in &r.targets {
        let direct_broken = t.paths.iter().any(|p| p.via == "direct" && p.worst() == Status::Fail && p.find("proxy.").is_none() && opened(p).is_none());
        let via_proxy = t.paths.iter().find(|p| p.via != "direct" && p.find("proxy.ok").is_some());
        if let (true, Some(p)) = (direct_broken, via_proxy) {
            use_proxy.push((t.host.clone(), p.via.clone()));
        }
    }
    if let Some((_, proxy)) = use_proxy.first() {
        let hosts = join(use_proxy.iter().map(|(h, _)| h.clone()).collect());
        out.push(format!(
            "Apps must go through the proxy to reach {hosts}: set HTTPS_PROXY={proxy} where the app runs. Browsers find the proxy on their own; most AI SDKs only read HTTPS_PROXY."
        ));
    }
    let skip_direct = |host: &str, p: &PathResult| p.via == "direct" && use_proxy.iter().any(|(h, _)| h == host);

    let hosts = |codes: &[&str]| -> Vec<String> {
        let mut found = Vec::new();
        for t in &r.targets {
            for p in &t.paths {
                if skip_direct(&t.host, p) {
                    continue;
                }
                if p.checks.iter().any(|c| codes.iter().any(|code| c.code == *code)) && !found.contains(&t.host) {
                    found.push(t.host.clone());
                }
            }
        }
        found
    };
    let mut add = |codes: &[&str], text: &dyn Fn(String) -> String| {
        let h = hosts(codes);
        if !h.is_empty() {
            out.push(text(join(h)));
        }
    };

    add(&["dns.notfound", "dns.sinkhole"], &|h| format!("Ask IT to let DNS resolve {h}: the resolver here blocks or filters these names."));
    add(&["dns.timeout"], &|h| format!("The DNS server gave no answer for {h}: ask IT to check the resolver this machine uses."));
    add(&["dns.private"], &|h| format!("DNS answers {h} with internal addresses: ask IT whether a filter or an internal zone covers these names."));
    add(&["connect.failed"], &|h| format!("Ask IT to allow outbound HTTPS (TCP 443) to {h}, or to name the proxy apps should use."));
    add(&["connect.family"], &|h| format!("IPv6 to {h} does not get through: apps that try IPv6 first stall before they fall back. Ask IT to fix IPv6 routing."));
    add(&["proxy.auth"], &|h| format!("The proxy asks for a password for {h}: give the app proxy credentials (HTTPS_PROXY=http://USER:PASS@proxy:port), or ask IT to exempt these hosts from proxy sign-in."));
    add(&["proxy.auth.windows"], &|h| format!("The proxy wants Windows sign-in (NTLM or Kerberos) for {h}, which most AI SDKs can't do: ask IT to exempt these hosts from proxy sign-in, or allow a service account with a password."));
    add(&["proxy.badauth"], &|h| format!("The proxy turned down the user name and password given for {h}: check them."));
    add(&["proxy.blocked"], &|h| format!("The proxy's policy blocks {h}: ask IT to allow these hosts (AI services are often blocked by category)."));
    add(&["proxy.upstream"], &|h| format!("The proxy could not reach {h} itself: ask IT to check the proxy's own way out."));
    add(&["proxy.unreachable", "proxy.dns", "proxy.nothttp", "proxy.failed"], &|h| format!("The proxy set for {h} can't be used from this machine: check its address."));
    add(&["tls.cut", "tls.alert"], &|h| format!("A firewall filters connections to {h} by name: ask IT to allow these hosts."));
    add(&["tls.timeout"], &|h| format!("Connections to {h} stall after the TLS hello. A firewall that filters by name does this, and so does an overloaded server: run the check again, and if it repeats, ask IT whether these hosts are filtered."));
    add(&["tls.nottls"], &|h| format!("Something answers in plain HTTP where {h} should answer in TLS (a proxy or a sign-in page): sign in to the network or set the proxy."));
    add(&["tls.invalid"], &|h| format!("The certificate shown for {h} has the wrong name or dates: something in the middle may be answering."));
    let saved = match save_certs {
        Some(dir) => format!(" (the chain it presents is saved in {dir})"),
        None => " (rerun with --save-certs DIR to get it)".into(),
    };
    let shown = match save_certs {
        Some(dir) => format!(" (the certificate is saved in {dir})"),
        None => " (rerun with --save-certs DIR to keep its certificate)".into(),
    };
    add(&["tls.selfsigned"], &|h| format!("The certificate for {h} is self-signed. If it is your own server, give it a certificate from a public CA, or name its issuer with --trust-issuer. If it is a public service, a box in the middle is answering for it{shown}."));
    add(&["tls.swapped"], &|h| {
        format!(
            "A TLS inspection box decrypts traffic to {h}. Best: ask IT to exempt these hosts from inspection, which also keeps streaming and WebSockets intact. Otherwise apps that keep their own CA list need the inspection CA{saved}: NODE_EXTRA_CA_CERTS for Node, SSL_CERT_FILE or REQUESTS_CA_BUNDLE for Python."
        )
    });
    add(&["ws.untrusted", "stream.untrusted"], &|h| format!("This machine does not trust the certificate shown for {h}: the inspection CA is missing from the system store, so even apps that use it fail. Ask IT to install it, or to exempt these hosts."));
    add(&["ws.stripped", "ws.blocked", "ws.cut"], &|h| format!("WebSocket upgrades to {h} are blocked: ask IT to allow WebSockets to these hosts (voice and realtime features need them)."));
    add(&["stream.buffered", "stream.blocks"], &|h| format!("A box holds streamed replies from {h} instead of passing them on: ask IT to exempt these hosts from content scanning (text/event-stream responses), or from inspection altogether."));
    add(&["ws.failed", "stream.failed", "stream.refused", "stream.notsse"], &|h| format!("Look at the WebSocket or streaming lines for {h} above: the request did not complete."));
    add(&["stream.key", "stream.model"], &|h| format!("The provider turned down the key or model for {h}: that is an account matter, not a network one."));
    add(&["h2.no", "h2.none"], &|h| format!("HTTP/2 is not available to {h}: fine for REST and streaming, but gRPC-based clients need it."));
    out
}

/// The certificate line of a path, if the path got that far.
fn opened(p: &PathResult) -> Option<&crate::report::Check> {
    p.find("tls.").or_else(|| p.find("connect.ok"))
}

fn join(mut hosts: Vec<String>) -> String {
    hosts.dedup();
    match hosts.len() {
        0 => String::new(),
        1 => hosts.remove(0),
        n => format!("{} and {}", hosts[..n - 1].join(", "), hosts[n - 1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Check, TargetResult};

    fn path(via: &str, checks: Vec<Check>) -> PathResult {
        PathResult { via: via.into(), note: String::new(), checks }
    }

    fn target(host: &str, paths: Vec<PathResult>) -> TargetResult {
        TargetResult { name: host.into(), host: host.into(), port: 443, paths }
    }

    #[test]
    fn one_step_per_problem_naming_every_host() {
        let mut r = Report::new();
        for host in ["api.openai.com", "api.anthropic.com"] {
            r.targets.push(target(
                host,
                vec![path(
                    "http://proxy.corp.test:8080",
                    vec![
                        Check::new("proxy", Status::Ok, "proxy.ok", ""),
                        Check::new("certificate", Status::Fail, "tls.swapped", ""),
                        Check::new("HTTP/2", Status::Warn, "h2.no", ""),
                    ],
                )],
            ));
        }
        let a = actions(&r, None);
        assert_eq!(a.len(), 2);
        assert!(a[0].contains("api.openai.com and api.anthropic.com") && a[0].contains("NODE_EXTRA_CA_CERTS") && a[0].contains("--save-certs"));
        assert!(a[1].starts_with("HTTP/2"));
    }

    #[test]
    fn suggests_the_proxy_when_only_browsers_get_out() {
        let mut r = Report::new();
        r.targets.push(target(
            "api.openai.com",
            vec![
                path("direct", vec![Check::new("name lookup", Status::Ok, "dns.ok", ""), Check::new("connection", Status::Fail, "connect.failed", "")]),
                path("http://proxy.corp.test:8080", vec![Check::new("proxy", Status::Ok, "proxy.ok", ""), Check::new("certificate", Status::Ok, "tls.public", "")]),
            ],
        ));
        let a = actions(&r, None);
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].contains("HTTPS_PROXY=http://proxy.corp.test:8080"));
    }
}
