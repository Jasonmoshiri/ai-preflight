//! Just enough URL parsing for targets and proxies: scheme://[user[:pass]@]host[:port][/path]

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub host: String,
    pub port: u16,
    /// Path and query, always starting with '/'.
    pub path: String,
}

impl Url {
    /// Parses `text`. A missing scheme is taken as `default_scheme`.
    pub fn parse(text: &str, default_scheme: &str) -> Result<Url, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("empty address".into());
        }
        let (scheme, rest) = match text.find("://") {
            Some(i) => (text[..i].to_ascii_lowercase(), &text[i + 3..]),
            None => (default_scheme.to_string(), text),
        };
        let default_port = match scheme.as_str() {
            "https" | "wss" => 443,
            "http" | "ws" => 80,
            "socks5" | "socks5h" | "socks" => 1080,
            other => return Err(format!("unsupported scheme {other}:// in {text}")),
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest[i..].starts_with('?') => (&rest[..i], format!("/{}", &rest[i..])),
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let (user, pass) = match userinfo {
            Some(info) => match info.find(':') {
                Some(i) => (Some(decode(&info[..i])), Some(decode(&info[i + 1..]))),
                None => (Some(decode(info)), None),
            },
            None => (None, None),
        };
        let (host, port) = split_host_port(hostport, default_port)
            .ok_or_else(|| format!("cannot read host and port in {text}"))?;
        if host.is_empty() {
            return Err(format!("no host in {text}"));
        }
        Ok(Url { scheme, user, pass, host, port, path })
    }

    pub fn is_tls(&self) -> bool {
        matches!(self.scheme.as_str(), "https" | "wss")
    }

    /// host:port, with brackets around IPv6 addresses.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The URL without credentials, safe to print.
    pub fn display(&self) -> String {
        let default = matches!((self.scheme.as_str(), self.port), ("https" | "wss", 443) | ("http" | "ws", 80));
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let port = if default { String::new() } else { format!(":{}", self.port) };
        let path = if self.path == "/" { "" } else { self.path.as_str() };
        format!("{}://{}{}{}", self.scheme, host, port, path)
    }
}

/// Splits "host:port", "[v6]:port" or a bare host.
pub fn split_host_port(text: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((host, port));
    }
    match text.rfind(':') {
        // More than one colon and no brackets: a bare IPv6 address.
        Some(_) if text.matches(':').count() > 1 => Some((text.to_string(), default_port)),
        Some(i) => Some((text[..i].to_ascii_lowercase(), text[i + 1..].parse().ok()?)),
        None => Some((text.to_ascii_lowercase(), default_port)),
    }
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_full_proxy_url() {
        let u = Url::parse("http://alice:p%40ss@proxy.example.test:3128", "http").unwrap();
        assert_eq!(u.user.as_deref(), Some("alice"));
        assert_eq!(u.pass.as_deref(), Some("p@ss"));
        assert_eq!(u.host, "proxy.example.test");
        assert_eq!(u.port, 3128);
        assert_eq!(u.display(), "http://proxy.example.test:3128");
    }

    #[test]
    fn bare_host_gets_default_scheme_and_port() {
        let u = Url::parse("api.example.test", "https").unwrap();
        assert_eq!((u.scheme.as_str(), u.port, u.path.as_str()), ("https", 443, "/"));
    }

    #[test]
    fn ipv6_and_query() {
        let u = Url::parse("ws://[::1]:8080?x=1", "http").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/?x=1");
        assert_eq!(u.authority(), "[::1]:8080");
    }
}
