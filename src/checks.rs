//! Runs the checks for each target.

use crate::dns::{self, Answer, Lookup};
use crate::net;
use crate::report::{Check, PathResult, Report, Status, TargetResult};
use crate::target::Target;
use crate::time;
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

pub struct Settings {
    pub timeout: Duration,
}

pub fn run(targets: &[Target], s: &Settings) -> Report {
    let mut report = Report::new();
    for t in targets {
        let mut path = PathResult { via: "direct".into(), note: "no proxy".into(), checks: Vec::new() };
        let _ = direct(t, s, &mut path.checks);
        report.targets.push(TargetResult { name: t.name.clone(), host: t.host.clone(), port: t.port, paths: vec![path] });
    }
    report
}

/// Name lookup and a TCP connection straight to the target.
fn direct(t: &Target, s: &Settings, checks: &mut Vec<Check>) -> Option<TcpStream> {
    let answer = dns::system(&t.host, s.timeout);
    let ips = lookup_check(t, &answer, s, checks)?;
    match net::connect_any(&ips, t.port, s.timeout) {
        Ok(c) => {
            checks.push(Check::new("connection", Status::Ok, "connect.ok", format!("{} ({})", c.addr, time::short(c.took))));
            if let Some((addr, why)) = c.failed.iter().find(|(a, _)| a.is_ipv6() != c.addr.is_ipv6()) {
                checks.push(Check::new(
                    "IPv6",
                    Status::Warn,
                    "connect.family",
                    format!("{addr} {why}; programs that try it first wait before falling back"),
                ));
            }
            Some(c.stream)
        }
        Err(failed) => {
            let detail = failed
                .iter()
                .map(|(addr, why)| format!("{addr} {why}"))
                .collect::<Vec<_>>()
                .join("; ");
            checks.push(Check::new("connection", Status::Fail, "connect.failed", detail));
            None
        }
    }
}

fn lookup_check(t: &Target, answer: &Answer, s: &Settings, checks: &mut Vec<Check>) -> Option<Vec<IpAddr>> {
    let took = time::short(answer.took);
    match &answer.lookup {
        Lookup::Found(ips) => {
            let shown = show_ips(ips);
            if ips.iter().all(|ip| ip.is_unspecified() || (t.builtin && dns::is_sinkhole(ip))) {
                checks.push(Check::new(
                    "name lookup",
                    Status::Fail,
                    "dns.sinkhole",
                    format!("answered {shown}: a DNS filter is blocking this name"),
                ));
                return None;
            }
            if t.builtin && ips.iter().all(dns::is_private) {
                checks.push(Check::new(
                    "name lookup",
                    Status::Warn,
                    "dns.private",
                    format!("answered a private address {shown}: something inside the network answers for this name"),
                ));
            } else {
                checks.push(Check::new("name lookup", Status::Ok, "dns.ok", format!("{shown} ({took}, {})", answer.source)));
            }
            Some(ips.clone())
        }
        Lookup::NotFound(why) => {
            let meaning = if t.builtin {
                "the name exists on the internet, so DNS here is blocking or filtering it"
            } else {
                "check the name, or whether DNS here filters it"
            };
            checks.push(Check::new(
                "name lookup",
                Status::Fail,
                "dns.notfound",
                format!("no address ({why}, {}): {meaning}", answer.source),
            ));
            None
        }
        Lookup::TimedOut => {
            checks.push(Check::new(
                "name lookup",
                Status::Fail,
                "dns.timeout",
                format!("no answer within {} ({})", time::short(s.timeout), answer.source),
            ));
            None
        }
    }
}

fn show_ips(ips: &[IpAddr]) -> String {
    let first: Vec<String> = ips.iter().take(2).map(|ip| ip.to_string()).collect();
    if ips.len() > 2 {
        format!("{} +{} more", first.join(", "), ips.len() - 2)
    } else {
        first.join(", ")
    }
}
