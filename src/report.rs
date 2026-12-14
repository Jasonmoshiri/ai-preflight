//! Results and how they are printed.

use crate::time;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Skip,
    Ok,
    Warn,
    Fail,
}

impl Status {
    pub fn mark(self) -> &'static str {
        match self {
            Status::Ok => "[ok]  ",
            Status::Warn => "[warn]",
            Status::Fail => "[FAIL]",
            Status::Skip => "[skip]",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Skip => "skip",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    /// "name lookup", "connection", ...
    pub name: &'static str,
    pub status: Status,
    /// Stable code for scripts and for the advice: "dns.sinkhole", "tls.swapped", ...
    pub code: &'static str,
    pub detail: String,
}

impl Check {
    pub fn new(name: &'static str, status: Status, code: &'static str, detail: impl Into<String>) -> Check {
        Check { name, status, code, detail: detail.into() }
    }
}

/// One way out of the network: direct, or through a proxy.
#[derive(Clone, Debug, Default)]
pub struct PathResult {
    pub via: String,
    pub note: String,
    pub checks: Vec<Check>,
}

impl PathResult {
    pub fn worst(&self) -> Status {
        self.checks.iter().map(|c| c.status).max().unwrap_or(Status::Skip)
    }

    pub fn find(&self, code_prefix: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.code.starts_with(code_prefix))
    }
}

#[derive(Clone, Debug)]
pub struct TargetResult {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub paths: Vec<PathResult>,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub version: String,
    pub os: String,
    pub started: u64,
    /// Lines about the machine's settings, printed before the targets.
    pub notes: Vec<String>,
    pub targets: Vec<TargetResult>,
    /// What to do, in plain words.
    pub actions: Vec<String>,
}

impl Report {
    pub fn new() -> Report {
        Report {
            version: env!("CARGO_PKG_VERSION").into(),
            os: std::env::consts::OS.into(),
            started: time::now_unix(),
            notes: Vec::new(),
            targets: Vec::new(),
            actions: Vec::new(),
        }
    }

    pub fn worst(&self) -> Status {
        self.targets
            .iter()
            .flat_map(|t| t.paths.iter())
            .map(|p| p.worst())
            .max()
            .unwrap_or(Status::Skip)
    }
}

impl Default for Report {
    fn default() -> Self {
        Report::new()
    }
}

/// The report as plain text for a terminal or a ticket.
pub fn text(r: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("ai-preflight {}  |  {}  |  {}\n", r.version, r.os, time::utc_minute(r.started)));
    for note in &r.notes {
        out.push_str(&format!("{note}\n"));
    }
    for t in &r.targets {
        if t.name == t.host {
            out.push_str(&format!("\n{}:{}\n", t.host, t.port));
        } else {
            out.push_str(&format!("\n{} ({}:{})\n", t.name, t.host, t.port));
        }
        for p in &t.paths {
            if p.note.is_empty() {
                out.push_str(&format!("  via {}\n", p.via));
            } else {
                out.push_str(&format!("  via {} ({})\n", p.via, p.note));
            }
            for c in &p.checks {
                out.push_str(&format!("    {} {:<12} {}\n", c.status.mark(), c.name, c.detail));
            }
        }
    }
    if !r.actions.is_empty() {
        out.push_str("\nWhat to do\n");
        for (i, a) in r.actions.iter().enumerate() {
            out.push_str(&format!("  {}. {}\n", i + 1, a));
        }
    } else if r.worst() <= Status::Ok {
        out.push_str("\nNothing to fix: every check passed.\n");
    }
    out
}

/// The report as JSON, for scripts and tickets.
pub fn json(r: &Report) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"tool\": \"ai-preflight\",\n  \"version\": {},\n", json_string(&r.version)));
    out.push_str(&format!("  \"os\": {},\n  \"time\": {},\n", json_string(&r.os), json_string(&time::utc_minute(r.started))));
    out.push_str(&format!("  \"result\": {},\n", json_string(r.worst().word())));
    out.push_str(&format!("  \"settings\": {},\n", list(&r.notes.iter().map(|n| n.trim().to_string()).collect::<Vec<_>>())));
    out.push_str("  \"targets\": [");
    for (i, t) in r.targets.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str(&format!(
            "    {{\"name\": {}, \"host\": {}, \"port\": {}, \"routes\": [",
            json_string(&t.name),
            json_string(&t.host),
            t.port
        ));
        for (j, p) in t.paths.iter().enumerate() {
            out.push_str(if j == 0 { "\n" } else { ",\n" });
            out.push_str(&format!("      {{\"via\": {}, \"note\": {}, \"checks\": [", json_string(&p.via), json_string(&p.note)));
            for (k, c) in p.checks.iter().enumerate() {
                out.push_str(if k == 0 { "\n" } else { ",\n" });
                out.push_str(&format!(
                    "        {{\"check\": {}, \"status\": {}, \"code\": {}, \"detail\": {}}}",
                    json_string(c.name),
                    json_string(c.status.word()),
                    json_string(c.code),
                    json_string(&c.detail)
                ));
            }
            out.push_str("\n      ]}");
        }
        out.push_str("\n    ]}");
    }
    out.push_str("\n  ],\n");
    out.push_str(&format!("  \"actions\": {}\n}}\n", list(&r.actions)));
    out
}

fn list(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| json_string(s)).collect::<Vec<_>>().join(", "))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_and_nests() {
        let mut r = Report::new();
        r.notes.push("  HTTPS_PROXY        not set".into());
        r.targets.push(TargetResult {
            name: "Lab".into(),
            host: "lab.test".into(),
            port: 443,
            paths: vec![PathResult {
                via: "direct".into(),
                note: String::new(),
                checks: vec![Check::new("certificate", Status::Fail, "tls.swapped", "issued by \"Example\" CA\\x")],
            }],
        });
        r.actions.push("fix it".into());
        let j = json(&r);
        assert!(j.contains("\"result\": \"fail\""));
        assert!(j.contains("\"detail\": \"issued by \\\"Example\\\" CA\\\\x\""));
        assert!(j.contains("\"settings\": [\"HTTPS_PROXY        not set\"]"));
        assert!(j.contains("\"actions\": [\"fix it\"]"));
        assert_eq!(json_string("a\u{1}"), "\"a\\u0001\"");
    }
}
