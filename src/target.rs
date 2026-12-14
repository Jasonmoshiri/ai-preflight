//! What to check: the AI providers we know, plus any host the team adds.

use crate::url::Url;

/// The streaming API a provider speaks, used when a key is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Api {
    OpenAi,
    Anthropic,
    Gemini,
}

#[derive(Clone, Debug)]
pub struct Target {
    /// Short key used on the command line: "openai", "anthropic", "google".
    pub key: String,
    /// Name shown in the report.
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// The WebSocket endpoint to try an upgrade on, if any.
    pub ws: Option<Url>,
    /// A server-sent-events address to time with a plain GET (--stream-url).
    pub stream_get: Option<Url>,
    pub api: Option<Api>,
    /// True for the providers built into the tool (their hosts are public, so
    /// a private address in DNS means something is answering in their place).
    pub builtin: bool,
}

struct Builtin {
    key: &'static str,
    name: &'static str,
    host: &'static str,
    ws_path: Option<&'static str>,
    api: Api,
}

const BUILTIN: &[Builtin] = &[
    Builtin {
        key: "openai",
        name: "OpenAI",
        host: "api.openai.com",
        ws_path: Some("/v1/realtime?model=gpt-realtime"),
        api: Api::OpenAi,
    },
    Builtin {
        key: "anthropic",
        name: "Anthropic",
        host: "api.anthropic.com",
        ws_path: None,
        api: Api::Anthropic,
    },
    Builtin {
        key: "google",
        name: "Google Gemini",
        host: "generativelanguage.googleapis.com",
        ws_path: Some("/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"),
        api: Api::Gemini,
    },
];

pub const DEFAULT_PROVIDERS: &[&str] = &["openai", "anthropic", "google"];

pub fn known_keys() -> Vec<&'static str> {
    BUILTIN.iter().map(|b| b.key).collect()
}

/// Builds the list to check from `--providers` keys, `--target` URLs, and
/// `--ws-url` and `--stream-url` URLs (which join the target with the same
/// host and port).
pub fn resolve(providers: &[String], extra: &[String], ws_urls: &[String], stream_urls: &[String]) -> Result<Vec<Target>, String> {
    let mut out = Vec::new();
    for key in providers {
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() || key == "none" {
            continue;
        }
        let b = BUILTIN
            .iter()
            .find(|b| b.key == key)
            .ok_or_else(|| format!("unknown provider {key} (known: {})", known_keys().join(", ")))?;
        out.push(Target {
            key: b.key.into(),
            name: b.name.into(),
            host: b.host.into(),
            port: 443,
            tls: true,
            ws: b.ws_path.map(|path| Url {
                scheme: "wss".into(),
                user: None,
                pass: None,
                host: b.host.into(),
                port: 443,
                path: path.into(),
            }),
            stream_get: None,
            api: Some(b.api),
            builtin: true,
        });
    }
    for text in extra {
        let url = Url::parse(text, "https")?;
        if !matches!(url.scheme.as_str(), "https" | "http") {
            return Err(format!("--target takes an http:// or https:// address, not {text}"));
        }
        custom(&mut out, &url);
    }
    for text in ws_urls {
        let mut url = Url::parse(text, "wss")?;
        url.scheme = match url.scheme.as_str() {
            "https" | "wss" => "wss".into(),
            "http" | "ws" => "ws".into(),
            _ => return Err(format!("--ws-url takes a ws://, wss://, http:// or https:// address, not {text}")),
        };
        let i = custom(&mut out, &url);
        out[i].ws = Some(url);
    }
    for text in stream_urls {
        let url = Url::parse(text, "https")?;
        if !matches!(url.scheme.as_str(), "https" | "http") {
            return Err(format!("--stream-url takes an http:// or https:// address, not {text}"));
        }
        let i = custom(&mut out, &url);
        out[i].stream_get = Some(url);
    }
    if out.is_empty() {
        return Err("nothing to check: give --providers or --target".into());
    }
    Ok(out)
}

/// Finds or adds the custom target for this URL's host and port.
fn custom(out: &mut Vec<Target>, url: &Url) -> usize {
    let tls = url.is_tls();
    if let Some(i) = out.iter().position(|t| !t.builtin && t.host == url.host && t.port == url.port && t.tls == tls) {
        return i;
    }
    out.push(Target {
        key: url.host.clone(),
        name: format!("{}://{}", if tls { "https" } else { "http" }, url.authority()),
        host: url.host.clone(),
        port: url.port,
        tls,
        ws: None,
        stream_get: None,
        api: None,
        builtin: false,
    });
    out.len() - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_extra_targets() {
        let p: Vec<String> = DEFAULT_PROVIDERS.iter().map(|s| s.to_string()).collect();
        let t = resolve(
            &p,
            &["http://gateway.example.test:8080".into()],
            &["ws://gateway.example.test:8080/ws".into()],
            &["http://gateway.example.test:8080/stream".into()],
        )
        .unwrap();
        assert_eq!(t.len(), 4);
        assert_eq!(t[0].host, "api.openai.com");
        assert!(t[0].tls && t[0].builtin);
        assert_eq!((t[3].host.as_str(), t[3].port, t[3].tls, t[3].builtin), ("gateway.example.test", 8080, false, false));
        assert_eq!(t[3].ws.as_ref().unwrap().path, "/ws");
        assert_eq!(t[3].stream_get.as_ref().unwrap().path, "/stream");
        assert_eq!(t[0].ws.as_ref().unwrap().display(), "wss://api.openai.com/v1/realtime?model=gpt-realtime");
        assert!(t[1].ws.is_none());
    }

    #[test]
    fn rejects_unknown_provider() {
        assert!(resolve(&["nope".into()], &[], &[], &[]).is_err());
    }
}
