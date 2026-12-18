//! Linux: firmware and device updates through fwupd (LVFS).

use std::time::Duration;

use super::*;
use crate::cmd;
use crate::parse::drivers as p;

const TIMEOUT: Duration = Duration::from_secs(60);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

fn has_fwupd() -> bool {
    cmd::run("fwupdmgr", &["--version"], TIMEOUT).is_ok()
}

pub fn scan(lookup_updates: bool) -> Result<DriverScan, ErrorCode> {
    let base = |devices, updates, note: Option<&str>| DriverScan {
        generated_utc: report::now_utc(),
        platform: Platform::Linux,
        source: "fwupd".into(),
        computer: computer(),
        devices,
        updates,
        updates_note: note.map(str::to_string),
        maker_tool: None,
    };
    if !has_fwupd() {
        return Ok(base(
            Vec::new(),
            None,
            Some("Install fwupd to check for firmware and device updates."),
        ));
    }
    let devices = cmd::run("fwupdmgr", &["get-devices", "--json"], TIMEOUT)
        .ok()
        .and_then(|o| p::fwupd_devices(&o.stdout))
        .unwrap_or_default();
    if !lookup_updates {
        return Ok(base(devices, None, Some("Update lookup skipped.")));
    }
    match cmd::run(
        "fwupdmgr",
        &[
            "get-updates",
            "--json",
            "--no-unreported-check",
            "--no-metadata-check",
        ],
        TIMEOUT,
    ) {
        Ok(o) => {
            let updates =
                p::fwupd_updates(&o.stdout).or_else(|| (o.code == Some(2)).then(Vec::new));
            let note = updates
                .is_none()
                .then_some("fwupd could not list updates. Try `fwupdmgr refresh`.");
            Ok(base(devices, updates, note))
        }
        Err(e) => Ok(base(devices, None, Some(e.describe()))),
    }
}

fn computer() -> Computer {
    let read = |f: &str| {
        std::fs::read_to_string(format!("/sys/class/dmi/id/{f}"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    Computer {
        manufacturer: read("sys_vendor"),
        model: read("product_name"),
    }
}

/// Installs fwupd updates. fwupd asks for permission itself through polkit.
pub fn apply(opts: &ApplyOptions) -> Result<ApplyResult, String> {
    let scan = scan(true).map_err(|e| e.describe().to_string())?;
    let updates = scan
        .updates
        .ok_or_else(|| scan.updates_note.unwrap_or_else(|| "no update list".into()))?;
    let mut items = Vec::new();
    for u in updates {
        let device_id = u.id.split('@').next().unwrap_or_default().to_string();
        let (outcome, detail) = if !opts.include_firmware {
            (
                Outcome::Skipped,
                Some("firmware updates are turned off in settings".to_string()),
            )
        } else if opts.dry_run {
            (Outcome::WouldInstall, None)
        } else {
            match cmd::run(
                "fwupdmgr",
                &["update", &device_id, "--assume-yes", "--no-reboot-check"],
                UPDATE_TIMEOUT,
            ) {
                Ok(o) if o.success() => (Outcome::Installed, None),
                Ok(o) => (
                    Outcome::Failed,
                    Some(
                        o.stderr
                            .lines()
                            .last()
                            .unwrap_or("fwupd reported an error")
                            .to_string(),
                    ),
                ),
                Err(e) => (Outcome::Failed, Some(e.describe().to_string())),
            }
        };
        items.push(ApplyItem {
            update: u,
            outcome,
            detail,
            previous_inf: None,
            previous_version: None,
            new_inf: None,
        });
    }
    let reboot_required = items.iter().any(|i| i.outcome == Outcome::Installed);
    Ok(ApplyResult {
        started_utc: String::new(),
        finished_utc: String::new(),
        dry_run: opts.dry_run,
        source: "fwupd".into(),
        restore_point: RestorePoint::NotNeeded,
        backup_dir: None,
        reboot_required,
        items,
        error: None,
        notes: Vec::new(),
    })
}
