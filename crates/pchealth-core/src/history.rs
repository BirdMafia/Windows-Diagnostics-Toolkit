//! Local run history (JSON Lines) and the disk-full forecast built from it.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::*;

/// Entries kept on disk. At one run a day that is several years.
pub const MAX_ENTRIES: usize = 2000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DiskPoint {
    pub mount_point: String,
    pub free_gb: f64,
    pub total_gb: f64,
}

/// A compact summary of one run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HistoryEntry {
    pub generated_utc: String,
    pub score: u8,
    pub overall: Overall,
    pub complete: bool,
    pub disks: Vec<DiskPoint>,
    pub memory_used_percent: Option<f32>,
    pub finding_codes: Vec<String>,
}

impl HistoryEntry {
    pub fn from_report(r: &Report) -> Self {
        HistoryEntry {
            generated_utc: r.generated_utc.clone(),
            score: r.assessment.score,
            overall: r.assessment.overall,
            complete: r.assessment.complete,
            disks: r
                .checks
                .disks
                .data()
                .map(|ds| {
                    ds.iter()
                        .map(|d| DiskPoint {
                            mount_point: d.mount_point.clone(),
                            free_gb: d.free_gb,
                            total_gb: d.total_gb,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            memory_used_percent: r.checks.memory.data().map(|m| m.used_percent),
            finding_codes: r
                .assessment
                .findings
                .iter()
                .map(|f| f.code.clone())
                .collect(),
        }
    }

    pub fn time(&self) -> Option<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(&self.generated_utc)
            .ok()
            .map(|t| t.with_timezone(&Utc))
    }
}

pub struct History {
    path: PathBuf,
}

impl History {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        History { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads all entries, oldest first. Damaged lines are skipped.
    pub fn load(&self) -> Vec<HistoryEntry> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    pub fn append(&self, entry: &HistoryEntry) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let line = serde_json::to_string(entry).map_err(io::Error::other)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        drop(f);
        let entries = self.load();
        if entries.len() > MAX_ENTRIES + MAX_ENTRIES / 10 {
            let keep = &entries[entries.len() - MAX_ENTRIES..];
            let text: String = keep
                .iter()
                .filter_map(|e| serde_json::to_string(e).ok())
                .map(|l| l + "\n")
                .collect();
            crate::report::write_atomic(&self.path, text.as_bytes())?;
        }
        Ok(())
    }
}

/// Fits a line through recent free-space readings for each drive and
/// estimates when it reaches zero. Needs at least four readings over two days.
pub fn forecast(
    entries: &[HistoryEntry],
    current: &[DiskInfo],
    now: DateTime<Utc>,
) -> Vec<DiskForecast> {
    let window_start = now - Duration::days(30);
    let mut out = Vec::new();
    for disk in current.iter().filter(|d| !d.removable) {
        let mut points: Vec<(f64, f64)> = entries
            .iter()
            .filter_map(|e| {
                let t = e.time()?;
                if t < window_start || t > now {
                    return None;
                }
                let p = e.disks.iter().find(|p| p.mount_point == disk.mount_point)?;
                // A different total means the drive was swapped or resized.
                if (p.total_gb - disk.total_gb).abs() > 1.0 {
                    return None;
                }
                Some((
                    (t - window_start).num_seconds() as f64 / 86_400.0,
                    p.free_gb,
                ))
            })
            .collect();
        points.push((
            (now - window_start).num_seconds() as f64 / 86_400.0,
            disk.free_gb,
        ));
        if points.len() < 4 {
            continue;
        }
        let (min_t, max_t) = points.iter().fold((f64::MAX, f64::MIN), |(a, b), (t, _)| {
            (a.min(*t), b.max(*t))
        });
        if max_t - min_t < 2.0 {
            continue;
        }
        let n = points.len() as f64;
        let mean_t = points.iter().map(|p| p.0).sum::<f64>() / n;
        let mean_f = points.iter().map(|p| p.1).sum::<f64>() / n;
        let cov: f64 = points
            .iter()
            .map(|(t, f)| (t - mean_t) * (f - mean_f))
            .sum();
        let var: f64 = points.iter().map(|(t, _)| (t - mean_t).powi(2)).sum();
        if var == 0.0 {
            continue;
        }
        let slope = cov / var; // GB per day
        if slope >= -0.05 {
            continue;
        }
        let days = disk.free_gb / -slope;
        if days <= 365.0 {
            out.push(DiskForecast {
                mount_point: disk.mount_point.clone(),
                days_to_full: (days * 10.0).round() / 10.0,
                gb_per_day: (-slope * 100.0).round() / 100.0,
            });
        }
    }
    out
}

/// Findings worth a notification: warnings or worse that the previous run did not have.
pub fn new_findings<'a>(
    previous: Option<&HistoryEntry>,
    current: &'a Assessment,
) -> Vec<&'a Finding> {
    current
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warning)
        .filter(|f| previous.is_none_or(|p| !p.finding_codes.contains(&f.code)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(t: DateTime<Utc>, free: f64) -> HistoryEntry {
        HistoryEntry {
            generated_utc: t.to_rfc3339(),
            score: 90,
            overall: Overall::Healthy,
            complete: true,
            disks: vec![DiskPoint {
                mount_point: "C:\\".into(),
                free_gb: free,
                total_gb: 500.0,
            }],
            memory_used_percent: None,
            finding_codes: vec!["UPDATES_PENDING".into()],
        }
    }

    fn disk(free: f64) -> DiskInfo {
        DiskInfo {
            mount_point: "C:\\".into(),
            file_system: "NTFS".into(),
            total_gb: 500.0,
            free_gb: free,
            free_percent: (free / 5.0) as f32,
            removable: false,
        }
    }

    #[test]
    fn steady_decline_gives_forecast() {
        let now = Utc::now();
        // Losing 2 GB a day for 10 days.
        let entries: Vec<_> = (1..=10)
            .map(|d| entry(now - Duration::days(d), 40.0 + 2.0 * d as f64))
            .collect();
        let f = forecast(&entries, &[disk(40.0)], now);
        assert_eq!(f.len(), 1);
        assert!((f[0].gb_per_day - 2.0).abs() < 0.01);
        assert!((f[0].days_to_full - 20.0).abs() < 0.5);
    }

    #[test]
    fn flat_or_short_history_gives_nothing() {
        let now = Utc::now();
        let flat: Vec<_> = (1..=10)
            .map(|d| entry(now - Duration::days(d), 100.0))
            .collect();
        assert!(forecast(&flat, &[disk(100.0)], now).is_empty());
        let short: Vec<_> = (1..=3)
            .map(|h| entry(now - Duration::hours(h), 100.0 + h as f64))
            .collect();
        assert!(forecast(&short, &[disk(99.0)], now).is_empty());
    }

    #[test]
    fn history_round_trip_skips_bad_lines() {
        let dir = std::env::temp_dir().join(format!("pchealth-hist-{}", std::process::id()));
        let h = History::new(dir.join("history.jsonl"));
        h.append(&entry(Utc::now(), 10.0)).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(h.path())
            .unwrap()
            .write_all(b"not json\n")
            .unwrap();
        h.append(&entry(Utc::now(), 9.0)).unwrap();
        assert_eq!(h.load().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_new_warnings_notify() {
        let prev = entry(Utc::now(), 1.0);
        let mut f = Finding {
            code: "UPDATES_PENDING".into(),
            severity: Severity::Warning,
            check: "updates".into(),
            title: String::new(),
            detail: String::new(),
            fix: String::new(),
        };
        let mut a = Assessment {
            overall: Overall::NeedsAttention,
            score: 90,
            complete: true,
            incomplete_checks: vec![],
            counts: Counts::default(),
            findings: vec![f.clone()],
        };
        assert!(new_findings(Some(&prev), &a).is_empty());
        f.code = "FIREWALL_OFF".into();
        a.findings.push(f);
        assert_eq!(new_findings(Some(&prev), &a).len(), 1);
        assert_eq!(new_findings(None, &a).len(), 2);
    }
}
