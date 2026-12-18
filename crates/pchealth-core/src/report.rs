//! Building a full report and writing it to disk.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};

use crate::collect::{self, Options};
use crate::history::{self, History};
use crate::model::*;
use crate::rules::{self, Thresholds};

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Assesses a snapshot and wraps it as a report.
pub fn build(
    checks: Snapshot,
    platform: Platform,
    mode: Mode,
    privacy: Privacy,
    forecasts: Vec<DiskForecast>,
    thresholds: &Thresholds,
) -> Report {
    let assessment = rules::assess(
        &checks,
        &rules::Context {
            platform,
            thresholds,
            forecasts: &forecasts,
        },
    );
    Report {
        schema_version: SCHEMA_VERSION.into(),
        tool_version: TOOL_VERSION.into(),
        generated_utc: now_utc(),
        mode,
        privacy,
        platform,
        checks,
        forecasts,
        assessment,
    }
}

/// Collects live data, adds forecasts from history, and assesses it.
/// History is read but not written; call [`record`] to save the run.
pub fn run_live(opts: &Options, history: Option<&History>, thresholds: &Thresholds) -> Report {
    let checks = collect::collect(opts);
    let forecasts = match (history, checks.disks.data()) {
        (Some(h), Some(disks)) => history::forecast(&h.load(), disks, Utc::now()),
        _ => Vec::new(),
    };
    let privacy = if opts.details {
        Privacy::Details
    } else {
        Privacy::Minimal
    };
    build(
        checks,
        Platform::current(),
        Mode::Live,
        privacy,
        forecasts,
        thresholds,
    )
}

pub fn record(history: &History, report: &Report) -> io::Result<()> {
    if report.mode == Mode::Demo {
        return Ok(());
    }
    history.append(&history::HistoryEntry::from_report(report))
}

/// CLI exit code: 0 complete, 2 some checks failed.
pub fn exit_code(report: &Report) -> i32 {
    if report.assessment.complete {
        0
    } else {
        2
    }
}

/// Writes through a temporary file and renames, so readers never see half a file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out"),
        std::process::id()
    ));
    fs::write(&tmp, bytes)?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

pub fn to_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

/// Writes `pchealth-report.json` and/or `.html` into `dir`.
pub fn write_outputs(
    report: &Report,
    dir: &Path,
    json: bool,
    html: bool,
) -> io::Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    if json {
        let p = dir.join("pchealth-report.json");
        write_atomic(&p, to_json(report).as_bytes())?;
        written.push(p);
    }
    if html {
        let p = dir.join("pchealth-report.html");
        write_atomic(&p, crate::html::render(report).as_bytes())?;
        written.push(p);
    }
    Ok(written)
}

/// Short plain-text summary for terminals.
pub fn text_summary(r: &Report) -> String {
    let a = &r.assessment;
    let mut s = format!(
        "PC Health {} ({}) - score {}/100, {}\n",
        r.tool_version,
        r.platform.label(),
        a.score,
        a.overall.label()
    );
    if r.mode == Mode::Demo {
        s.push_str("Demo data: nothing was read from this computer.\n");
    }
    if !a.complete {
        s.push_str(&format!(
            "Some checks could not run: {}. Results are partial.\n",
            a.incomplete_checks.join(", ")
        ));
    }
    if a.findings.is_empty() {
        s.push_str("\nNo problems found.\n");
    }
    for f in &a.findings {
        s.push_str(&format!(
            "\n[{}] {}\n  {}\n  Fix: {}\n",
            f.severity.label().to_uppercase(),
            f.title,
            f.detail,
            f.fix
        ));
    }
    s
}
