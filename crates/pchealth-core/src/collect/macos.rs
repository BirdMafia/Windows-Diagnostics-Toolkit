use std::time::{Duration, SystemTime};

use super::Options;
use crate::cmd;
use crate::model::*;
use crate::parse::{self, macos as p};

const SHORT: Duration = Duration::from_secs(15);
const LONG: Duration = Duration::from_secs(180);

pub fn updates_and_drivers(
    _o: &Options,
    want_updates: bool,
    want_drivers: bool,
) -> (Probe<UpdateInfo>, Probe<DriversInfo>) {
    let updates = if want_updates {
        match cmd::run("softwareupdate", &["-l"], LONG) {
            Ok(o) if o.success() => {
                let text = format!("{}\n{}", o.stdout, o.stderr);
                let (pending, restart) = p::softwareupdate_list(&text);
                Probe::ok(UpdateInfo {
                    source: "Software Update".into(),
                    pending: Some(pending),
                    security_pending: None,
                    reboot_required: (pending > 0).then_some(restart),
                    days_since_last_update: None,
                })
            }
            Ok(_) => Probe::failed(ErrorCode::CollectionFailed),
            Err(e) => Probe::failed(e),
        }
    } else {
        Probe::skipped("skipped")
    };
    let drivers = if want_drivers {
        Probe::skipped(
            "Apple delivers Mac drivers inside macOS updates, covered by the Updates check",
        )
    } else {
        Probe::skipped("skipped")
    };
    (updates, drivers)
}

fn tool_state(program: &str, args: &[&str], parse: fn(&str) -> Option<bool>) -> Option<bool> {
    let o = cmd::run(program, args, SHORT).ok()?;
    parse(&format!("{}\n{}", o.stdout, o.stderr))
}

pub fn security(_o: &Options) -> Probe<SecurityInfo> {
    let firewall = tool_state(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
        p::firewall_state,
    );
    let filevault = tool_state("fdesetup", &["status"], p::filevault_state);
    let gatekeeper = tool_state("spctl", &["--status"], p::gatekeeper_state);
    let sip = tool_state("csrutil", &["status"], p::sip_state);
    if firewall.is_none() && filevault.is_none() && gatekeeper.is_none() && sip.is_none() {
        return Probe::failed(ErrorCode::CollectionFailed);
    }
    Probe::ok(SecurityInfo {
        firewall_enabled: firewall,
        disk_encrypted: filevault,
        antivirus: None,
        protections: vec![
            Protection {
                id: "gatekeeper".into(),
                label: "Gatekeeper (app checks)".into(),
                enabled: gatekeeper,
            },
            Protection {
                id: "sip".into(),
                label: "System Integrity Protection".into(),
                enabled: sip,
            },
        ],
    })
}

pub fn services(_o: &Options) -> Probe<ServicesInfo> {
    match cmd::run("launchctl", &["list"], SHORT) {
        Ok(o) if o.success() => Probe::ok(ServicesInfo {
            manager: "launchd".into(),
            failed: p::launchctl_failed(&o.stdout),
        }),
        Ok(_) => Probe::failed(ErrorCode::CollectionFailed),
        Err(e) => Probe::failed(e),
    }
}

pub fn events(o: &Options) -> Probe<EventsInfo> {
    let cutoff = SystemTime::now() - Duration::from_secs(o.event_hours as u64 * 3600);
    let mut names = Vec::new();
    let mut readable = 0;
    let mut dirs = vec![std::path::PathBuf::from("/Library/Logs/DiagnosticReports")];
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join("Library/Logs/DiagnosticReports"));
    }
    for dir in &dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        readable += 1;
        for e in entries.flatten() {
            let recent = e
                .metadata()
                .and_then(|m| m.modified())
                .map(|t| t >= cutoff)
                .unwrap_or(false);
            if recent {
                names.push(e.file_name().to_string_lossy().to_string());
            }
        }
    }
    if readable == 0 {
        return Probe::failed(ErrorCode::PermissionDenied);
    }
    let (crashes, panics, processes) = p::crash_reports(&names);
    let samples: Vec<EventSample> = processes
        .iter()
        .take(o.event_limit)
        .map(|name| EventSample {
            time_utc: String::new(),
            source: name.clone(),
            id: None,
            message: None,
        })
        .collect();
    Probe::ok(EventsInfo {
        window_hours: o.event_hours,
        error_count: crashes,
        crash_count: crashes,
        unexpected_shutdowns: panics,
        truncated: processes.len() > samples.len(),
        samples,
        partial: readable < dirs.len(),
    })
}

pub fn battery(_o: &Options) -> Probe<BatteryInfo> {
    match cmd::run("ioreg", &["-rn", "AppleSmartBattery"], SHORT) {
        Ok(o) => match p::ioreg_battery(&o.stdout) {
            Some((full, design, cycles)) => Probe::ok(BatteryInfo {
                health_percent: parse::battery_health(full, design),
                cycle_count: cycles,
            }),
            None => Probe::skipped("no battery"),
        },
        Err(e) => Probe::failed(e),
    }
}

pub fn startup(_o: &Options) -> Probe<StartupInfo> {
    let mut dirs = vec![
        std::path::PathBuf::from("/Library/LaunchAgents"),
        std::path::PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join("Library/LaunchAgents"));
    }
    let mut items = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) == Some("plist") {
                items.push(
                    path.file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default(),
                );
            }
        }
    }
    items.sort();
    items.dedup();
    Probe::ok(StartupInfo {
        item_count: items.len() as u32,
        items,
    })
}
