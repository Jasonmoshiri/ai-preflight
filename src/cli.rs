//! Command line.

use crate::checks::{self, Settings};
use crate::report::{self, Status};
use crate::proxy::Choice;
use crate::target;
use crate::url::Url;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
ai-preflight: will AI work on this network?

Checks, for each AI provider: name lookup, connection, the proxy, whether a
box in the middle replaces the certificate (TLS inspection), HTTP/2, a
WebSocket upgrade where the provider has a realtime API (no key needed), and,
with --stream and a key, whether a streamed reply arrives piece by piece.
Reads the proxy both ways: HTTPS_PROXY (what apps and SDKs use) and the system
setting (what browsers use), and tests each when they differ.
Prints a report; exits 0 when everything passed, 1 when something needs fixing.

Usage:
  ai-preflight [options]
  ai-preflight serve [--bind ADDR]     a test endpoint for --stream-url and --ws-url

Options:
  --providers LIST   providers to check, comma-separated (default: openai,anthropic,google)
  --target URL       also check this host, e.g. https://gateway.example.com (repeatable)
  --ws-url URL       also try a WebSocket upgrade here, e.g. wss://app.example.com/ws
  --stream           time a short streamed reply from each provider whose key is set
                     (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY); costs a few
                     cents at most; keys go only to the provider, over verified TLS
  --model P=MODEL    model for --stream, e.g. openai=gpt-4.1-mini (repeatable)
  --stream-url URL   time the server-sent events at this address (no key needed),
                     e.g. from `ai-preflight serve` behind your HTTPS front end
  --proxy URL        test only this proxy, e.g. http://user:pass@proxy:8080
  --proxy none       test only the direct route
  --dns IP[:PORT]    ask this DNS server directly instead of the system resolver
  --timeout SECS     time limit for each step (default: 8)
  --json             print the report as JSON
  --trust-issuer NAME
                     count this certificate issuer as a public CA (repeatable)
  --save-certs DIR   write the certificates an inspection box presents to DIR, as PEM
  -h, --help         this help
  -V, --version      the version
";

pub fn run(args: Vec<String>) -> Result<u8, String> {
    let mut providers: Vec<String> = target::DEFAULT_PROVIDERS.iter().map(|s| s.to_string()).collect();
    let mut extra = Vec::new();
    let mut ws_urls = Vec::new();
    let mut stream_urls = Vec::new();
    let mut as_json = false;
    if args.first().map(|a| a == "serve").unwrap_or(false) {
        return crate::serve::main(args.into_iter().skip(1).collect());
    }
    let mut settings = Settings::default();

    let mut it = split_equals(args).into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                print!("{HELP}");
                return Ok(0);
            }
            "-V" | "--version" | "version" => {
                println!("ai-preflight {VERSION}");
                return Ok(0);
            }
            "--providers" => providers = list(&value(&mut it, &arg)?),
            "--target" => extra.push(value(&mut it, &arg)?),
            "--ws-url" => ws_urls.push(value(&mut it, &arg)?),
            "--stream-url" => stream_urls.push(value(&mut it, &arg)?),
            "--stream" => settings.stream = true,
            "--json" => as_json = true,
            "--model" => {
                let v = value(&mut it, &arg)?;
                let (provider, model) = v.split_once('=').ok_or_else(|| format!("--model takes PROVIDER=MODEL, not {v}"))?;
                settings.models.push((provider.trim().to_ascii_lowercase(), model.trim().to_string()));
            }
            "--timeout" => settings.timeout = seconds(&value(&mut it, &arg)?)?,
            "--trust-issuer" => settings.trusted.push(value(&mut it, &arg)?),
            "--save-certs" => settings.save_certs = Some(value(&mut it, &arg)?.into()),
            "--dns" => {
                let v = value(&mut it, &arg)?;
                let (host, port) = crate::url::split_host_port(&v, 53).ok_or_else(|| format!("--dns takes IP[:PORT], not {v}"))?;
                let ip: std::net::IpAddr = host.parse().map_err(|_| format!("--dns takes an IP address, not {host}"))?;
                settings.dns = Some(std::net::SocketAddr::new(ip, port));
            }
            "--proxy" => {
                let v = value(&mut it, &arg)?;
                settings.proxy = if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("direct") {
                    Choice::Direct
                } else {
                    Choice::Use(Url::parse(&v, "http")?)
                };
            }
            other => return Err(format!("unknown option {other} (see --help)")),
        }
    }

    let targets = target::resolve(&providers, &extra, &ws_urls, &stream_urls)?;
    let mut report = checks::run(&targets, &settings);
    let saved = settings.save_certs.as_ref().map(|d| d.display().to_string());
    report.actions = crate::advice::actions(&report, saved.as_deref());
    if as_json {
        print!("{}", report::json(&report));
    } else {
        print!("{}", report::text(&report));
    }
    Ok(if report.worst() >= Status::Fail { 1 } else { 0 })
}

/// "--name=value" becomes "--name" "value".
fn split_equals(args: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for a in args {
        match (a.starts_with("--"), a.find('=')) {
            (true, Some(i)) => {
                out.push(a[..i].to_string());
                out.push(a[i + 1..].to_string());
            }
            _ => out.push(a),
        }
    }
    out
}

fn value(it: &mut impl Iterator<Item = String>, name: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("{name} needs a value"))
}

fn list(text: &str) -> Vec<String> {
    text.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn seconds(text: &str) -> Result<Duration, String> {
    match text.parse::<f64>() {
        Ok(v) if v > 0.0 && v <= 600.0 => Ok(Duration::from_secs_f64(v)),
        _ => Err(format!("--timeout takes seconds between 0 and 600, not {text}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_equals_only_on_long_options() {
        let v = split_equals(vec!["--target=https://a.test".into(), "-x=1".into()]);
        assert_eq!(v, vec!["--target", "https://a.test", "-x=1"]);
    }
}
