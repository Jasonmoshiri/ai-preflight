//! Finds the proxy two ways, because apps and browsers disagree.
//!
//! Browsers follow the system setting (Windows Internet Options, macOS network
//! settings, PAC files). Most AI SDKs and command-line tools only read
//! HTTPS_PROXY / NO_PROXY. When the two differ, a network can work in the
//! browser and fail in the app, so both ways are tested.

use crate::url::Url;
use std::io::{Read, Write};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub url: Url,
    /// Where it came from: "HTTPS_PROXY", "Windows setting", "PAC file", "--proxy".
    pub source: String,
    /// Hosts that skip this proxy.
    pub bypass: Vec<String>,
}

/// What the machine is set up to do.
#[derive(Clone, Debug, Default)]
pub struct Discovery {
    /// From HTTPS_PROXY and friends, for TLS targets.
    pub env_https: Option<Setting>,
    /// From HTTP_PROXY and friends, for plain-HTTP targets.
    pub env_http: Option<Setting>,
    /// From the operating system: what browsers use.
    pub system: Option<Setting>,
    /// Lines for the top of the report.
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    Direct,
    Proxy(Setting),
}

#[derive(Clone, Debug)]
pub struct Route {
    pub via: Via,
    /// Why this route is tested.
    pub note: String,
}

impl Route {
    pub fn label(&self) -> String {
        match &self.via {
            Via::Direct => "direct".into(),
            Via::Proxy(p) => p.url.display(),
        }
    }
}

/// What the command line asked for.
#[derive(Clone, Debug, Default)]
pub enum Choice {
    /// Read the machine's settings and test what apps and browsers would do.
    #[default]
    Discover,
    /// --proxy none
    Direct,
    /// --proxy URL
    Use(Url),
}

pub fn discover(timeout: Duration) -> Discovery {
    let mut d = Discovery::default();
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let no_proxy = env("no_proxy").or_else(|| env("NO_PROXY")).map(|v| split_list(&v, ',')).unwrap_or_default();

    d.env_https = from_env(&env, true, &no_proxy, &mut d.lines);
    d.env_http = from_env(&env, false, &no_proxy, &mut d.lines);
    if d.env_https.is_none() {
        d.lines.push("  HTTPS_PROXY        not set: apps and SDKs connect directly".into());
    }
    if !no_proxy.is_empty() {
        d.lines.push(format!("  NO_PROXY           {}", no_proxy.join(",")));
    }
    system(&mut d, timeout);
    if !d.lines.is_empty() {
        d.lines.insert(0, "Proxy settings on this machine".into());
    }
    d
}

fn from_env(env: &dyn Fn(&str) -> Option<String>, https: bool, no_proxy: &[String], lines: &mut Vec<String>) -> Option<Setting> {
    let names: &[&str] = if https {
        &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
    } else {
        &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
    };
    for name in names {
        if let Some(value) = env(name) {
            match Url::parse(&value, "http") {
                Ok(url) => {
                    let shown = name.to_ascii_uppercase();
                    lines.push(format!("  {:<18} {}{}", shown, url.display(), if url.user.is_some() { " (with a user name)" } else { "" }));
                    return Some(Setting { url, source: shown, bypass: no_proxy.to_vec() });
                }
                Err(e) => lines.push(format!("  {:<18} unreadable: {e}", name.to_ascii_uppercase())),
            }
        }
    }
    None
}

/// The routes to test for one host.
pub fn routes(host: &str, tls: bool, d: &Discovery, choice: &Choice) -> Vec<Route> {
    match choice {
        Choice::Direct => return vec![Route { via: Via::Direct, note: "--proxy none".into() }],
        Choice::Use(url) => {
            let s = Setting { url: url.clone(), source: "--proxy".into(), bypass: Vec::new() };
            return vec![Route { via: Via::Proxy(s), note: "--proxy".into() }];
        }
        Choice::Discover => {}
    }
    let mut out = Vec::new();
    let env = if tls { &d.env_https } else { &d.env_http };
    let apps = match env {
        Some(s) if !bypassed(&s.bypass, host) => {
            Route { via: Via::Proxy(s.clone()), note: format!("{}: what apps and SDKs use", s.source) }
        }
        Some(s) => Route { via: Via::Direct, note: format!("NO_PROXY skips {} for this host: what apps and SDKs do", s.source) },
        None => Route { via: Via::Direct, note: "no HTTPS_PROXY: what apps and SDKs do".into() },
    };
    out.push(apps);
    if let Some(sys) = &d.system {
        let browsers = if bypassed(&sys.bypass, host) { Via::Direct } else { Via::Proxy(sys.clone()) };
        if !same_way(&browsers, &out[0].via) {
            let note = match &browsers {
                Via::Direct => format!("the {} skips the proxy for this host: what browsers do", sys.source),
                Via::Proxy(_) => format!("{}: what browsers use", sys.source),
            };
            out.push(Route { via: browsers, note });
        }
    }
    out
}

/// Same exit: both direct, or the same proxy host and port.
fn same_way(a: &Via, b: &Via) -> bool {
    match (a, b) {
        (Via::Direct, Via::Direct) => true,
        (Via::Proxy(x), Via::Proxy(y)) => x.url.host == y.url.host && x.url.port == y.url.port,
        _ => false,
    }
}

/// NO_PROXY rules as curl reads them: "*", exact hosts, domain suffixes,
/// plus Windows-style "*.domain" and "<local>".
pub fn bypassed(list: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|entry| {
        let e = entry.trim().to_ascii_lowercase();
        let e = e.trim_start_matches("*.").trim_start_matches('.');
        match e {
            "" => false,
            "*" => true,
            "<local>" => !host.contains('.'),
            _ if e.ends_with('*') => host.starts_with(e.trim_end_matches('*')),
            _ => {
                // A port on the entry ("example.com:443") is ignored.
                let e = e.split(':').next().unwrap_or(e);
                host == e || host.ends_with(&format!(".{e}"))
            }
        }
    })
}

fn split_list(text: &str, sep: char) -> Vec<String> {
    text.split(sep).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// "http=a:1;https=b:2" or "a:1" -> the proxy for https (or http) traffic.
pub fn pick_wininet_server(value: &str, https: bool) -> Option<String> {
    if !value.contains('=') {
        return Some(value.trim().to_string()).filter(|v| !v.is_empty());
    }
    let parts = split_list(value, ';');
    let want = if https { "https=" } else { "http=" };
    parts
        .iter()
        .find_map(|p| p.strip_prefix(want).map(String::from))
        .or_else(|| parts.iter().find_map(|p| p.strip_prefix("http=").map(String::from)))
}

/// Windows connection settings blob (WinHttpSettings, DefaultConnectionSettings).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnBlob {
    pub flags: u32,
    pub proxy: String,
    pub bypass: String,
    pub pac: String,
}

pub const FLAG_PROXY: u32 = 0x2;
pub const FLAG_PAC: u32 = 0x4;
pub const FLAG_AUTO_DETECT: u32 = 0x8;

pub fn parse_conn_blob(b: &[u8]) -> Option<ConnBlob> {
    let u32at = |i: usize| b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let flags = u32at(8)?;
    let mut pos = 12;
    let mut text = || -> Option<String> {
        let n = u32at(pos)? as usize;
        let s = b.get(pos + 4..pos + 4 + n)?;
        pos += 4 + n;
        Some(String::from_utf8_lossy(s).into_owned())
    };
    let proxy = text().unwrap_or_default();
    let bypass = text().unwrap_or_default();
    let pac = text().unwrap_or_default();
    Some(ConnBlob { flags, proxy, bypass, pac })
}

/// Reads `scutil --proxy` output: (https proxy, PAC URL, exceptions).
pub fn parse_scutil(text: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let mut map = std::collections::HashMap::new();
    let mut exceptions = Vec::new();
    let mut in_exceptions = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("ExceptionsList") {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
            } else if let Some((_, v)) = line.split_once(" : ") {
                exceptions.push(v.trim().to_string());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(" : ") {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let on = |k: &str| map.get(k).map(|v| v == "1").unwrap_or(false);
    let proxy = if on("HTTPSEnable") {
        map.get("HTTPSProxy").map(|h| format!("{}:{}", h, map.get("HTTPSPort").cloned().unwrap_or_else(|| "443".into())))
    } else {
        None
    };
    let pac = if on("ProxyAutoConfigEnable") { map.get("ProxyAutoConfigURLString").cloned() } else { None };
    (proxy, pac, exceptions)
}

/// Proxies named in a PAC script ("PROXY host:port"), in order. Running the
/// script needs a JavaScript engine; listing what it can return does not.
pub fn pac_candidates(script: &str) -> (Vec<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    for keyword in ["PROXY ", "HTTPS "] {
        let mut rest = script;
        while let Some(i) = rest.find(keyword) {
            let after = &rest[i + keyword.len()..];
            let token: String = after
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '[' | ']'))
                .collect();
            if token.contains(':') && !out.contains(&token) {
                out.push(token);
            }
            rest = after;
        }
    }
    (out, script.contains("DIRECT"))
}

fn system(d: &mut Discovery, timeout: Duration) {
    let mut found: Option<(String, Vec<String>, String)> = None; // (proxy, bypass, source)
    let mut pac: Option<String> = None;

    #[cfg(windows)]
    {
        use registry::{binary, dword, string, HKCU, HKLM};
        let key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if dword(HKCU, key, "ProxyEnable") == Some(1) {
            if let Some(server) = string(HKCU, key, "ProxyServer").and_then(|v| pick_wininet_server(&v, true)) {
                let bypass = string(HKCU, key, "ProxyOverride").map(|v| split_list(&v, ';')).unwrap_or_default();
                d.lines.push(format!(
                    "  Windows setting    {server}{}",
                    if bypass.is_empty() { String::new() } else { format!(", bypassed for {}", bypass.join(";")) }
                ));
                found = Some((server, bypass, "Windows setting".into()));
            }
        }
        pac = pac.or(string(HKCU, key, "AutoConfigURL"));
        let auto_detect = binary(HKCU, &format!(r"{key}\Connections"), "DefaultConnectionSettings")
            .and_then(|b| parse_conn_blob(&b))
            .map(|c| c.flags & FLAG_AUTO_DETECT != 0)
            .unwrap_or(false);
        if auto_detect && pac.is_none() {
            // WPAD over DNS: browsers fetch http://wpad/wpad.dat when the network publishes it.
            let quick = timeout.min(Duration::from_secs(2));
            if fetch_pac("http://wpad/wpad.dat", quick).is_ok() {
                pac = Some("http://wpad/wpad.dat".into());
            } else {
                d.lines.push("  Windows setting    \"Automatically detect settings\" is on; no WPAD server answered".into());
            }
        }
        let winhttp = binary(HKLM, &format!(r"{key}\Connections"), "WinHttpSettings").and_then(|b| parse_conn_blob(&b));
        match winhttp {
            Some(c) if c.flags & FLAG_PROXY != 0 && !c.proxy.is_empty() => {
                d.lines.push(format!("  WinHTTP            {} (used by Windows services)", c.proxy))
            }
            _ => d.lines.push("  WinHTTP            direct (used by Windows services)".into()),
        }
    }

    if cfg!(target_os = "macos") {
        if let Ok(out) = std::process::Command::new("scutil").arg("--proxy").output() {
            let (proxy, mac_pac, exceptions) = parse_scutil(&String::from_utf8_lossy(&out.stdout));
            if let Some(p) = proxy {
                d.lines.push(format!("  macOS setting      {p}"));
                found = Some((p, exceptions, "macOS setting".into()));
            }
            pac = pac.or(mac_pac);
        }
    }
    if cfg!(target_os = "linux") {
        d.lines.push("  desktop settings   not read on Linux; apps here follow HTTPS_PROXY".into());
    }

    if let Some(url) = pac {
        match fetch_pac(&url, timeout) {
            Ok(script) => {
                let (candidates, direct) = pac_candidates(&script);
                d.lines.push(format!(
                    "  PAC file           {url} names {}{}",
                    if candidates.is_empty() { "no proxies".to_string() } else { candidates.join(", ") },
                    if direct { ", or DIRECT" } else { "" }
                ));
                if found.is_none() {
                    if let Some(first) = candidates.first() {
                        found = Some((first.clone(), Vec::new(), "PAC file".into()));
                    }
                }
            }
            Err(e) => d.lines.push(format!("  PAC file           {url} could not be read: {e}")),
        }
    }

    if let Some((proxy, bypass, source)) = found {
        if let Ok(url) = Url::parse(&proxy, "http") {
            d.system = Some(Setting { url, source, bypass });
        }
    }
}

/// Fetches a PAC script over plain HTTP.
pub fn fetch_pac(text: &str, timeout: Duration) -> Result<String, String> {
    let url = Url::parse(text, "http")?;
    if url.is_tls() {
        return Err("it is served over https, which this check does not fetch".into());
    }
    let answer = crate::dns::system(&url.host, timeout);
    let crate::dns::Lookup::Found(ips) = answer.lookup else {
        return Err(format!("{} does not resolve", url.host));
    };
    let mut c = crate::net::connect_any(&ips, url.port, timeout).map_err(|f| {
        f.first().map(|(a, why)| format!("{a} {why}")).unwrap_or_else(|| "no address".into())
    })?;
    c.stream.set_read_timeout(Some(timeout)).ok();
    let request = format!("GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: ai-preflight\r\n\r\n", url.path, url.host);
    c.stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    c.stream.take(512 * 1024).read_to_end(&mut body).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&body).into_owned();
    let (head, script) = text.split_once("\r\n\r\n").ok_or("no HTTP answer")?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(format!("answered {status}"));
    }
    Ok(script.to_string())
}

#[cfg(windows)]
mod registry {
    use std::ptr;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(hkey: isize, sub_key: *const u16, value: *const u16, flags: u32, kind: *mut u32, data: *mut u8, size: *mut u32) -> i32;
    }

    // Predefined keys are sign-extended 32-bit values.
    pub const HKCU: isize = 0x8000_0001u32 as i32 as isize;
    pub const HKLM: isize = 0x8000_0002u32 as i32 as isize;
    const RRF_RT_ANY: u32 = 0x0000_ffff;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn raw(hive: isize, key: &str, value: &str) -> Option<(u32, Vec<u8>)> {
        let (k, v) = (wide(key), wide(value));
        let (mut kind, mut size) = (0u32, 0u32);
        // SAFETY: the name buffers are NUL-terminated and outlive the calls;
        // the first call only asks for the size, the second fills `buf`.
        let rc = unsafe { RegGetValueW(hive, k.as_ptr(), v.as_ptr(), RRF_RT_ANY, &mut kind, ptr::null_mut(), &mut size) };
        if rc != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe { RegGetValueW(hive, k.as_ptr(), v.as_ptr(), RRF_RT_ANY, &mut kind, buf.as_mut_ptr(), &mut size) };
        if rc != 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some((kind, buf))
    }

    pub fn string(hive: isize, key: &str, value: &str) -> Option<String> {
        let (kind, b) = raw(hive, key, value)?;
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
        Some(String::from_utf16_lossy(&units)).filter(|s| !s.trim().is_empty())
    }

    pub fn dword(hive: isize, key: &str, value: &str) -> Option<u32> {
        let (kind, b) = raw(hive, key, value)?;
        (kind == REG_DWORD && b.len() >= 4).then(|| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn binary(hive: isize, key: &str, value: &str) -> Option<Vec<u8>> {
        raw(hive, key, value).map(|(_, b)| b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(url: &str, source: &str, bypass: &[&str]) -> Setting {
        Setting {
            url: Url::parse(url, "http").unwrap(),
            source: source.into(),
            bypass: bypass.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn no_proxy_rules() {
        let list: Vec<String> = ["example.test", ".corp.test", "*.local", "10.0.0.5", "<local>"].iter().map(|s| s.to_string()).collect();
        assert!(bypassed(&list, "example.test") && bypassed(&list, "api.example.test"));
        assert!(bypassed(&list, "git.corp.test") && bypassed(&list, "printer.local") && bypassed(&list, "intranet"));
        assert!(bypassed(&list, "10.0.0.5") && !bypassed(&list, "notexample.test") && !bypassed(&list, "api.openai.com"));
        assert!(bypassed(&["*".to_string()], "anything.test"));
    }

    #[test]
    fn tests_apps_and_browsers_when_they_differ() {
        let d = Discovery { system: Some(setting("proxy.corp.test:8080", "Windows setting", &[])), ..Default::default() };
        let r = routes("api.openai.com", true, &d, &Choice::Discover);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].via, Via::Direct);
        assert!(r[0].note.contains("apps"));
        assert_eq!(r[1].label(), "http://proxy.corp.test:8080");

        let same = Discovery {
            env_https: Some(setting("http://proxy.corp.test:8080", "HTTPS_PROXY", &[])),
            system: Some(setting("proxy.corp.test:8080", "Windows setting", &[])),
            ..Default::default()
        };
        assert_eq!(routes("api.openai.com", true, &same, &Choice::Discover).len(), 1);
    }

    #[test]
    fn explicit_choice_wins() {
        let d = Discovery { system: Some(setting("proxy.corp.test:8080", "Windows setting", &[])), ..Default::default() };
        let r = routes("api.openai.com", true, &d, &Choice::Direct);
        assert_eq!((r.len(), &r[0].via), (1, &Via::Direct));
    }

    #[test]
    fn reads_wininet_and_blobs() {
        assert_eq!(pick_wininet_server("http=a.test:80;https=b.test:443", true).as_deref(), Some("b.test:443"));
        assert_eq!(pick_wininet_server("http=a.test:80;ftp=c:21", true).as_deref(), Some("a.test:80"));
        assert_eq!(pick_wininet_server("proxy.test:8080", true).as_deref(), Some("proxy.test:8080"));

        let mut blob = vec![0x46, 0, 0, 0, 9, 0, 0, 0, 0x03, 0, 0, 0];
        for s in ["proxy.test:8080", "<local>"] {
            blob.extend_from_slice(&(s.len() as u32).to_le_bytes());
            blob.extend_from_slice(s.as_bytes());
        }
        let c = parse_conn_blob(&blob).unwrap();
        assert_eq!((c.flags & FLAG_PROXY, c.proxy.as_str(), c.bypass.as_str()), (FLAG_PROXY, "proxy.test:8080", "<local>"));
    }

    #[test]
    fn reads_scutil_and_pac() {
        let text = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  HTTPSEnable : 1\n  HTTPSPort : 3128\n  HTTPSProxy : proxy.example.test\n  ProxyAutoConfigEnable : 0\n}\n";
        let (p, pac, ex) = parse_scutil(text);
        assert_eq!(p.as_deref(), Some("proxy.example.test:3128"));
        assert_eq!(pac, None);
        assert_eq!(ex, vec!["*.local", "169.254/16"]);

        let script = r#"function FindProxyForURL(url, host) { if (isPlainHostName(host)) return "DIRECT"; return "PROXY p1.example.test:8080; PROXY p2.example.test:8080"; }"#;
        assert_eq!(pac_candidates(script), (vec!["p1.example.test:8080".to_string(), "p2.example.test:8080".to_string()], true));
    }
}
