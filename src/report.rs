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
