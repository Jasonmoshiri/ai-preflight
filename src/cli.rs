//! Command line.

use crate::checks::{self, Settings};
use crate::report::{self, Status};
use crate::target;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
ai-preflight: will AI work on this network?

Checks, for each AI provider: name lookup and connection.
Prints a report; exits 0 when everything passed, 1 when something needs fixing.

Usage:
  ai-preflight [options]

Options:
  --providers LIST   providers to check, comma-separated (default: openai,anthropic,google)
  --target URL       also check this host, e.g. https://gateway.example.com (repeatable)
  --timeout SECS     time limit for each step (default: 8)
  -h, --help         this help
  -V, --version      the version
";

pub fn run(args: Vec<String>) -> Result<u8, String> {
    let mut providers: Vec<String> = target::DEFAULT_PROVIDERS.iter().map(|s| s.to_string()).collect();
    let mut extra = Vec::new();
    let mut timeout = Duration::from_secs(8);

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
            "--timeout" => timeout = seconds(&value(&mut it, &arg)?)?,
            other => return Err(format!("unknown option {other} (see --help)")),
        }
    }

    let targets = target::resolve(&providers, &extra)?;
    let report = checks::run(&targets, &Settings { timeout });
    print!("{}", report::text(&report));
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
