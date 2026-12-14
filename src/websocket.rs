//! Does a WebSocket upgrade get through? Voice and realtime APIs need one.
//!
//! OpenAI's and Google's realtime endpoints answer the upgrade with
//! 101 Switching Protocols before they look at the key, so no key is needed:
//! a 101 with the right Sec-WebSocket-Accept proves the path carries
//! WebSockets end to end. When the answer is not 101, a plain request to the
//! same address tells a refusal apart from stripped upgrade headers.

use crate::curl::{Curl, Head, Leg};
use crate::proxy::Via;
use crate::report::{Check, Status};
use crate::url::Url;
use crate::{sha1, time};
use std::net::IpAddr;
use std::time::Duration;

pub const NO_CURL: &str = "needs curl (it ships with Windows 10+, macOS and most Linux), which was not found";

pub fn check(curl: Option<&Curl>, url: &Url, via: &Via, pin: Option<IpAddr>, timeout: Duration) -> Check {
    let Some(curl) = curl else {
        return Check::new("WebSocket", Status::Skip, "ws.nocurl", NO_CURL);
    };
    let key = crate::x509::base64(&crate::tls::random32()[..16]);
    let leg = Leg {
        url,
        via,
        pin,
        headers: vec![
            "Connection: Upgrade".into(),
            "Upgrade: websocket".into(),
            "Sec-WebSocket-Version: 13".into(),
            format!("Sec-WebSocket-Key: {key}"),
        ],
        secret_headers: Vec::new(),
        body: None,
        timeout,
        head_only: true,
    };
    let attempt = curl.run(&leg);
    let Some((took, head)) = attempt.head.clone() else {
        if attempt.untrusted() {
            return Check::new(
                "WebSocket",
                Status::Fail,
                "ws.untrusted",
                format!(
                    "this machine does not trust the certificate it was shown ({}): apps that use the system certificate store fail the same way",
                    attempt.complaint()
                ),
            );
        }
        return match plain(curl, url, via, pin, timeout) {
            Some(control) => Check::new(
                "WebSocket",
                Status::Fail,
                "ws.cut",
                format!(
                    "cut off when the upgrade was asked ({}), while a plain request gets \"{}\": a box in the middle blocks WebSockets",
                    attempt.complaint(),
                    control.line
                ),
            ),
            None => Check::new("WebSocket", Status::Fail, "ws.failed", format!("no answer: {}", attempt.complaint())),
        };
    };
    let took = time::short(took);
    if head.status == 101 {
        let expected = sha1::websocket_accept(&key);
        return match head.get("sec-websocket-accept") {
            Some(v) if v == expected => Check::new(
                "WebSocket",
                Status::Ok,
                "ws.ok",
                format!("upgrade accepted: 101 with a matching Sec-WebSocket-Accept ({took})"),
            ),
            _ => Check::new(
                "WebSocket",
                Status::Warn,
                "ws.odd",
                "answered 101 without the matching Sec-WebSocket-Accept: something in the middle answered for the server",
            ),
        };
    }
    match plain(curl, url, via, pin, timeout) {
        Some(control) if control.status == head.status && !refusal(head.status) => Check::new(
            "WebSocket",
            Status::Fail,
            "ws.stripped",
            format!(
                "the server answered \"{}\", as it does to a plain request: a box in the middle removed the upgrade headers",
                head.line
            ),
        ),
        Some(control) if control.status == head.status => Check::new(
            "WebSocket",
            Status::Fail,
            "ws.blocked",
            format!("refused, and plain requests too: \"{}\": a box in the middle blocks this site", head.line),
        ),
        Some(control) => Check::new(
            "WebSocket",
            Status::Fail,
            "ws.blocked",
            format!(
                "refused: \"{}\" while a plain request gets \"{}\": a box in the middle blocks WebSocket upgrades",
                head.line, control.line
            ),
        ),
        None => Check::new("WebSocket", Status::Fail, "ws.blocked", format!("refused: \"{}\"", head.line)),
    }
}

/// Statuses a filter uses to say no.
fn refusal(status: u16) -> bool {
    matches!(status, 401 | 403 | 407 | 451) || status >= 500
}

/// The same address without the upgrade headers.
fn plain(curl: &Curl, url: &Url, via: &Via, pin: Option<IpAddr>, timeout: Duration) -> Option<Head> {
    let leg = Leg {
        url,
        via,
        pin,
        headers: Vec::new(),
        secret_headers: Vec::new(),
        body: None,
        timeout,
        head_only: true,
    };
    curl.run(&leg).head.map(|(_, h)| h)
}
