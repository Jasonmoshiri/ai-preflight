//! Does a streamed reply arrive piece by piece, or all at once?
//!
//! Chat apps stream tokens as server-sent events. A box that scans responses
//! before passing them on holds the whole stream and lets it go at the end:
//! nothing fails, the app just looks frozen and then dumps the answer. The
//! only way to see it is to time each event as it lands.

use crate::curl::{Curl, Leg};
use crate::proxy::Via;
use crate::report::{Check, Status};
use crate::target::Api;
use crate::time;
use crate::url::Url;
use std::net::IpAddr;
use std::time::Duration;

pub struct Request {
    pub url: Url,
    pub headers: Vec<String>,
    pub secret_headers: Vec<String>,
    pub body: Option<String>,
    /// For the report: "GET /stream" or "gpt-4.1-mini".
    pub label: String,
}

impl Request {
    /// A plain GET of any server-sent-events address (--stream-url).
    pub fn get(url: &Url) -> Request {
        Request {
            url: url.clone(),
            headers: vec!["Accept: text/event-stream".into(), "Cache-Control: no-cache".into()],
            secret_headers: Vec::new(),
            body: None,
            label: format!("GET {}", url.path),
        }
    }
}

const PROMPT: &str = "Count from 1 to 60, one number per line, and nothing else.";

pub fn default_model(api: Api) -> &'static str {
    match api {
        Api::OpenAi => "gpt-4.1-mini",
        Api::Anthropic => "claude-opus-5-5",
        Api::Gemini => "gemini-flash-latest",
    }
}

pub fn key_env(api: Api) -> &'static str {
    match api {
        Api::OpenAi => "OPENAI_API_KEY",
        Api::Anthropic => "ANTHROPIC_API_KEY",
        Api::Gemini => "GEMINI_API_KEY",
    }
}

/// The customer's key for this provider, from the environment.
pub fn key_for(api: Api) -> Option<String> {
    let get = |n: &str| std::env::var(n).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    get(key_env(api)).or_else(|| if api == Api::Gemini { get("GOOGLE_API_KEY") } else { None })
}

/// A short streamed request in the provider's own format.
pub fn provider_request(api: Api, host: &str, model: &str, key: &str) -> Request {
    let m = json_string(model);
    let p = json_string(PROMPT);
    let (path, headers, secret, body) = match api {
        Api::OpenAi => (
            "/v1/chat/completions".to_string(),
            vec!["Content-Type: application/json".to_string()],
            format!("Authorization: Bearer {key}"),
            format!(r#"{{"model":{m},"stream":true,"messages":[{{"role":"user","content":{p}}}]}}"#),
        ),
        Api::Anthropic => (
            "/v1/messages".to_string(),
            vec!["Content-Type: application/json".to_string(), "anthropic-version: 2026-10-21".to_string()],
            format!("x-api-key: {key}"),
            format!(
                r#"{{"model":{m},"max_tokens":2048,"stream":true,"output_config":{{"effort":"low"}},"messages":[{{"role":"user","content":{p}}}]}}"#
            ),
        ),
        Api::Gemini => (
            format!("/v1beta/models/{}:streamGenerateContent?alt=sse", model.trim()),
            vec!["Content-Type: application/json".to_string()],
            format!("x-goog-api-key: {key}"),
            format!(r#"{{"contents":[{{"role":"user","parts":[{{"text":{p}}}]}}]}}"#),
        ),
    };
    let mut headers = headers;
    headers.push("Accept: text/event-stream".into());
    Request {
        url: Url { scheme: "https".into(), user: None, pass: None, host: host.into(), port: 443, path },
        headers,
        secret_headers: vec![secret],
        body: Some(body),
        label: model.trim().to_string(),
    }
}

pub fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    PieceByPiece { events: usize, first: Duration, last: Duration },
    AllAtOnce { events: usize, at: Duration },
    Blocks { events: usize, blocks: usize, largest: usize },
    TooShort(usize),
}

/// Events closer together than this arrived in the same delivery.
const SAME_DELIVERY: Duration = Duration::from_millis(5);

/// Judges the arrival times of the events of one reply.
pub fn classify(times: &[Duration]) -> Shape {
    let n = times.len();
    if n < 5 {
        return Shape::TooShort(n);
    }
    let (first, last) = (times[0], times[n - 1]);
    if last.saturating_sub(first) <= Duration::from_millis(30) {
        return Shape::AllAtOnce { events: n, at: last };
    }
    let mut blocks = 1;
    let mut current = 1;
    let mut largest = 1;
    for pair in times.windows(2) {
        if pair[1].saturating_sub(pair[0]) > SAME_DELIVERY {
            blocks += 1;
            current = 1;
        } else {
            current += 1;
        }
        largest = largest.max(current);
    }
    if n >= 10 && largest * 10 >= n * 4 {
        return Shape::Blocks { events: n, blocks, largest };
    }
    Shape::PieceByPiece { events: n, first, last }
}

/// When each event (a block ending in a blank line) finished arriving.
pub fn event_times(body: &[(Duration, Vec<u8>)]) -> Vec<Duration> {
    let mut times = Vec::new();
    let mut line_empty = true; // at the start of a line, and the line so far is empty
    let mut has_data = false;
    for (t, chunk) in body {
        for &b in chunk {
            match b {
                b'\r' => {}
                b'\n' => {
                    if line_empty && has_data {
                        times.push(*t);
                        has_data = false;
                    }
                    line_empty = true;
                }
                _ => {
                    line_empty = false;
                    has_data = true;
                }
            }
        }
    }
    times
}

pub fn check(curl: Option<&Curl>, req: &Request, via: &Via, pin: Option<IpAddr>, timeout: Duration) -> Check {
    let Some(curl) = curl else {
        return Check::new("streaming", Status::Skip, "stream.nocurl", crate::websocket::NO_CURL);
    };
    let leg = Leg {
        url: &req.url,
        via,
        pin,
        headers: req.headers.clone(),
        secret_headers: req.secret_headers.clone(),
        body: req.body.clone(),
        timeout,
        head_only: false,
    };
    let run = curl.run(&leg);
    let Some((head, body)) = run.response() else {
        if run.untrusted() {
            return Check::new(
                "streaming",
                Status::Fail,
                "stream.untrusted",
                format!("this machine does not trust the certificate it was shown ({}), so the request was not sent", run.complaint()),
            );
        }
        return Check::new("streaming", Status::Fail, "stream.failed", format!("no answer: {}", run.complaint()));
    };
    let text: String = String::from_utf8_lossy(&body.iter().flat_map(|(_, b)| b.iter().copied()).collect::<Vec<u8>>()).into_owned();
    let content_type = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    if head.status != 200 {
        let html = content_type.contains("html");
        let lower = text.to_ascii_lowercase();
        let about_key = ["api key", "api_key", "apikey", "x-api-key", "authentication", "unauthorized", "invalid_request_error: invalid"]
            .iter()
            .any(|w| lower.contains(w));
        return match head.status {
            401 | 403 if !html => Check::new(
                "streaming",
                Status::Warn,
                "stream.key",
                format!("the provider turned the key down (\"{}\"): the path is open, the key is the problem", head.line),
            ),
            400 if !html && about_key => Check::new(
                "streaming",
                Status::Warn,
                "stream.key",
                format!("the provider turned the key down (\"{}\"): the path is open, the key is the problem", head.line),
            ),
            400 | 404 if !html && lower.contains("model") => Check::new(
                "streaming",
                Status::Warn,
                "stream.model",
                format!("the provider does not offer model {} to this key (\"{}\"): pass --model with one it does", req.label, head.line),
            ),
            _ => {
                let title = crate::net::html_title(&text).map(|t| format!(", page \"{t}\"")).unwrap_or_default();
                Check::new("streaming", Status::Fail, "stream.refused", format!("refused: \"{}\"{title}", head.line))
            }
        };
    }
    if !content_type.contains("event-stream") {
        return Check::new(
            "streaming",
            Status::Warn,
            "stream.notsse",
            format!("answered with {} instead of an event stream", if content_type.is_empty() { "no content type" } else { content_type.as_str() }),
        );
    }
    match classify(&event_times(&body)) {
        Shape::PieceByPiece { events, first, last } => Check::new(
            "streaming",
            Status::Ok,
            "stream.ok",
            format!("arrived piece by piece: {events} events between {} and {}", time::short(first), time::short(last)),
        ),
        Shape::AllAtOnce { events, at } => Check::new(
            "streaming",
            Status::Fail,
            "stream.buffered",
            format!("all {events} events arrived at once, after {}: a box in the middle holds the reply until it ends", time::short(at)),
        ),
        Shape::Blocks { events, blocks, largest } => Check::new(
            "streaming",
            Status::Fail,
            "stream.blocks",
            format!("arrived in {blocks} batches ({largest} of {events} events in one): a box in the middle releases the reply in blocks"),
        ),
        Shape::TooShort(n) => Check::new("streaming", Status::Warn, "stream.short", format!("only {n} events came back: too few to judge")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: &[u64]) -> Vec<Duration> {
        v.iter().map(|&m| Duration::from_millis(m)).collect()
    }

    #[test]
    fn tells_the_three_shapes_apart() {
        let steady: Vec<u64> = (0..30).map(|i| 300 + i * 40).collect();
        assert!(matches!(classify(&ms(&steady)), Shape::PieceByPiece { events: 30, .. }));

        let held: Vec<u64> = (0..30).map(|i| 1500 + i / 10).collect();
        assert_eq!(classify(&ms(&held)), Shape::AllAtOnce { events: 30, at: Duration::from_millis(1502) });

        let mut batched: Vec<u64> = (0..15).map(|_| 700).collect();
        batched.extend((0..15).map(|_| 1400));
        assert_eq!(classify(&ms(&batched)), Shape::Blocks { events: 30, blocks: 2, largest: 15 });

        assert_eq!(classify(&ms(&[1, 2, 3])), Shape::TooShort(3));
    }

    #[test]
    fn coalesced_pairs_still_count_as_streaming() {
        // Real providers often land two or three events in one read.
        let mut t = Vec::new();
        for i in 0..20u64 {
            t.push(200 + i * 30);
            t.push(200 + i * 30 + 1);
        }
        assert!(matches!(classify(&ms(&t)), Shape::PieceByPiece { events: 40, .. }));
    }

    #[test]
    fn finds_event_ends_across_chunks() {
        let d = Duration::from_millis;
        let body = vec![
            (d(10), b"data: 1\n".to_vec()),
            (d(20), b"\ndata: 2\r\n\r\nda".to_vec()),
            (d(30), b"ta: 3\n\n: ping\n\n".to_vec()),
        ];
        assert_eq!(event_times(&body), vec![d(20), d(20), d(30), d(30)]);
    }

    #[test]
    fn builds_provider_requests_with_the_key_kept_apart() {
        let r = provider_request(Api::Anthropic, "api.anthropic.com", "claude-opus-5-5", "k-test");
        assert_eq!(r.url.display(), "https://api.anthropic.com/v1/messages");
        assert!(r.headers.iter().any(|h| h == "anthropic-version: 2026-10-21"));
        assert_eq!(r.secret_headers, vec!["x-api-key: k-test"]);
        assert!(!r.body.as_deref().unwrap().contains("k-test"));
        let g = provider_request(Api::Gemini, "generativelanguage.googleapis.com", "gemini-flash-latest", "g");
        assert_eq!(g.url.path, "/v1beta/models/gemini-flash-latest:streamGenerateContent?alt=sse");
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
