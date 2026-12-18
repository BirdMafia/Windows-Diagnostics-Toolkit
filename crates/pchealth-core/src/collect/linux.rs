use std::path::Path;
use std::time::{Duration, SystemTime};

use super::Options;
use crate::cmd::{self, looks_like_permission_error};
use crate::model::*;
use crate::parse::{self, linux as p};

const SHORT: Duration = Duration::from_secs(15);
const LONG: Duration = Duration::from_secs(120);

fn exists(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(program).is_file()))
        .unwrap_or(false)
}

fn days_since_modified(path: &str) -> Option<u32> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    Some((age.as_secs() / 86_400) as u32)
}

pub fn updates_and_drivers(
    _o: &Options,
    want_updates: bool,
    want_drivers: bool,
) -> (Probe<UpdateInfo>, Probe<DriversInfo>) {
    let updates = if want_updates {
        updates()
    } else {
        Probe::skipped("skipped")
    };
    let drivers = if want_drivers {
        drivers()
    } else {
        Probe::skipped("skipped")
    };
    (updates, drivers)
}

fn updates() -> Probe<UpdateInfo> {
    let reboot_required = Path::new("/var/run/reboot-required")
        .exists()
        .then_some(true)
        .or_else(|| Path::new("/var/lib/dpkg").exists().then_some(false));
    if exists("apt-get") {
        let out = match cmd::run("apt-get", &["-s", "-q", "upgrade"], LONG) {
            Ok(o) => o,
            Err(e) => return Probe::failed(e),
        };
        if !out.success() {
            return Probe::failed(ErrorCode::CollectionFailed);
        }
        let (pending, security) = p::apt_simulate(&out.stdout);
        return Probe::ok(UpdateInfo {
            source: "apt (from the last package list refresh)".into(),
            pending: Some(pending),
            security_pending: Some(security),
            reboot_required,
            days_since_last_update: days_since_modified("/var/lib/dpkg/status"),
        });
    }
    if exists("dnf") {
        return match cmd::run("dnf", &["check-update", "-q", "--cacheonly"], LONG) {
            // dnf exits 100 when updates exist, 0 when there are none.
            Ok(o) if o.code == Some(0) || o.code == Some(100) => Probe::ok(UpdateInfo {
                source: "dnf (cached metadata)".into(),
                pending: Some(p::dnf_check_update(&o.stdout)),
                security_pending: None,
                reboot_required: None,
                days_since_last_update: None,
            }),
            Ok(_) => Probe::failed(ErrorCode::CollectionFailed),
            Err(e) => Probe::failed(e),
        };
    }
    if exists("checkupdates") {
        return match cmd::run("checkupdates", &[], LONG) {
            // checkupdates exits 2 when there is nothing to update.
            Ok(o) if o.code == Some(0) || o.code == Some(2) => Probe::ok(UpdateInfo {
                source: "pacman".into(),
                pending: Some(p::pacman_checkupdates(&o.stdout)),
                security_pending: None,
                reboot_required: None,
                days_since_last_update: days_since_modified("/var/lib/pacman/local"),
            }),
            Ok(_) => Probe::failed(ErrorCode::CollectionFailed),
            Err(e) => Probe::failed(e),
        };
    }
    Probe::skipped("no supported package manager found (apt, dnf, pacman)")
}

fn drivers() -> Probe<DriversInfo> {
    if !exists("fwupdmgr") {
        return Probe::skipped("fwupd is not installed, so firmware updates can't be checked");
    }
    let updates = match cmd::run(
        "fwupdmgr",
        &[
            "get-updates",
            "--json",
            "--no-unreported-check",
            "--no-metadata-check",
        ],
        SHORT,
    ) {
        Ok(o) => p::fwupd_updates(&o.stdout).or_else(|| {
            // Exit code 2 means "nothing to do": no updatable devices or no updates.
            (o.code == Some(2)).then(Vec::new)
        }),
        Err(ErrorCode::Timeout) => None,
        Err(e) => return Probe::failed(e),
    };
    Probe::ok(DriversInfo {
        source: "fwupd".into(),
        problem_devices: Vec::new(),
        updates_available: updates,
        graphics: Vec::new(),
    })
}

pub fn security(_o: &Options) -> Probe<SecurityInfo> {
    let firewall = std::fs::read_to_string("/etc/ufw/ufw.conf")
        .ok()
        .and_then(|c| p::ufw_conf_enabled(&c))
        .or_else(|| {
            if !exists("firewall-cmd") {
                return None;
            }
            let o = cmd::run("firewall-cmd", &["--state"], SHORT).ok()?;
            let text = format!("{}{}", o.stdout, o.stderr);
            if text.contains("not running") {
                Some(false)
            } else if text.trim() == "running" {
                Some(true)
            } else {
                None
            }
        })
        .or_else(|| {
            let o = cmd::run("systemctl", &["is-active", "nftables"], SHORT).ok()?;
            (o.stdout.trim() == "active").then_some(true)
        });

    let encrypted = cmd::run("lsblk", &["-J", "-o", "NAME,TYPE,MOUNTPOINTS"], SHORT)
        .ok()
        .filter(|o| o.success())
        .or_else(|| cmd::run("lsblk", &["-J", "-o", "NAME,TYPE,MOUNTPOINT"], SHORT).ok())
        .and_then(|o| p::lsblk_root_encrypted(&o.stdout));

    let apparmor = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
        .ok()
        .map(|s| s.trim() == "Y");
    let selinux = std::fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .map(|s| s.trim() == "1");
    let mut protections = Vec::new();
    if apparmor.is_some() || selinux.is_some() {
        protections.push(Protection {
            id: "mac".into(),
            label: "App sandboxing (AppArmor or SELinux)".into(),
            enabled: Some(apparmor == Some(true) || selinux == Some(true)),
        });
    }
    Probe::ok(SecurityInfo {
        firewall_enabled: firewall,
        disk_encrypted: encrypted,
        antivirus: None,
        protections,
    })
}

pub fn services(_o: &Options) -> Probe<ServicesInfo> {
    match cmd::run(
        "systemctl",
        &["--failed", "--no-legend", "--plain", "--no-pager"],
        SHORT,
    ) {
        Ok(o) if o.success() => Probe::ok(ServicesInfo {
            manager: "systemd".into(),
            failed: p::systemctl_failed(&o.stdout),
        }),
        Ok(o) if o.stderr.contains("System has not been booted with systemd") => {
            Probe::skipped("this system does not use systemd")
        }
        Ok(_) => Probe::failed(ErrorCode::CollectionFailed),
        Err(ErrorCode::CommandNotFound) => Probe::skipped("this system does not use systemd"),
        Err(e) => Probe::failed(e),
    }
}

pub fn events(o: &Options) -> Probe<EventsInfo> {
    let since = format!("-{}h", o.event_hours);
    let out = match cmd::run(
        "journalctl",
        &[
            "-p",
            "3",
            "--since",
            &since,
            "-o",
            "json",
            "--no-pager",
            "-q",
            "-n",
            "2000",
        ],
        LONG,
    ) {
        Ok(out) => out,
        Err(ErrorCode::CommandNotFound) => {
            return Probe::skipped("no systemd journal on this system")
        }
        Err(e) => return Probe::failed(e),
    };
    if !out.success() && out.stdout.is_empty() {
        return Probe::failed(if looks_like_permission_error(&out.stderr) {
            ErrorCode::PermissionDenied
        } else {
            ErrorCode::CollectionFailed
        });
    }
    let s = p::journal(&out.stdout, &out.stderr, o.event_limit, o.details);
    Probe::ok(EventsInfo {
        window_hours: o.event_hours,
        error_count: s.error_count,
        crash_count: s.crash_count,
        unexpected_shutdowns: 0,
        truncated: s.error_count as usize > s.samples.len(),
        samples: s.samples,
        partial: s.partial,
    })
}

pub fn battery(_o: &Options) -> Probe<BatteryInfo> {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return Probe::skipped("no battery");
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).ok();
        if read("type").as_deref().map(str::trim) != Some("Battery") {
            continue;
        }
        if read("scope").as_deref().map(str::trim) == Some("Device") {
            continue; // a wireless mouse or keyboard
        }
        let full = p::sysfs_number(read("energy_full").as_deref())
            .or(p::sysfs_number(read("charge_full").as_deref()));
        let design = p::sysfs_number(read("energy_full_design").as_deref())
            .or(p::sysfs_number(read("charge_full_design").as_deref()));
        let cycles = p::sysfs_number(read("cycle_count").as_deref())
            .map(|c| c as u32)
            .filter(|c| *c > 0);
        return Probe::ok(BatteryInfo {
            health_percent: parse::battery_health(full, design),
            cycle_count: cycles,
        });
    }
    Probe::skipped("no battery")
}

pub fn startup(_o: &Options) -> Probe<StartupInfo> {
    // A user entry with the same name overrides the system one, so read the
    // user folder first and skip names already seen.
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut dirs = Vec::new();
    if let Some(cfg) = dirs::config_dir() {
        dirs.push(cfg.join("autostart"));
    }
    dirs.push(std::path::PathBuf::from("/etc/xdg/autostart"));
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("desktop") {
                continue;
            }
            let name = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if !seen.insert(name.clone()) {
                continue;
            }
            if std::fs::read_to_string(&path)
                .map(|c| p::desktop_entry_enabled(&c))
                .unwrap_or(false)
            {
                items.push(name);
            }
        }
    }
    items.sort();
    Probe::ok(StartupInfo {
        item_count: items.len() as u32,
        items,
    })
}
