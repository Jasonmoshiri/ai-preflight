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
    /// Path of the provider's WebSocket endpoint, if it has one.
    pub ws_path: Option<String>,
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

/// Builds the list to check from `--providers` keys and `--target` URLs.
pub fn resolve(providers: &[String], extra: &[String]) -> Result<Vec<Target>, String> {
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
            ws_path: b.ws_path.map(String::from),
            api: Some(b.api),
            builtin: true,
        });
    }
    for text in extra {
        let url = Url::parse(text, "https")?;
        if !matches!(url.scheme.as_str(), "https" | "http") {
            return Err(format!("--target takes an http:// or https:// address, not {text}"));
        }
        out.push(Target {
            key: url.host.clone(),
            name: url.host.clone(),
            host: url.host.clone(),
            port: url.port,
            tls: url.is_tls(),
            ws_path: None,
            api: None,
            builtin: false,
        });
    }
    if out.is_empty() {
        return Err("nothing to check: give --providers or --target".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_extra_targets() {
        let p: Vec<String> = DEFAULT_PROVIDERS.iter().map(|s| s.to_string()).collect();
        let t = resolve(&p, &["http://gateway.example.test:8080".into()]).unwrap();
        assert_eq!(t.len(), 4);
        assert_eq!(t[0].host, "api.openai.com");
        assert!(t[0].tls && t[0].builtin);
        assert_eq!((t[3].host.as_str(), t[3].port, t[3].tls, t[3].builtin), ("gateway.example.test", 8080, false, false));
    }

    #[test]
    fn rejects_unknown_provider() {
        assert!(resolve(&["nope".into()], &[]).is_err());
    }
}
