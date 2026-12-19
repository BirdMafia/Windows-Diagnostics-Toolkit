//! Driver scan and automatic driver updates.
//!
//! Drivers only ever come from the operating system's own trusted channel:
//! Windows Update on Windows and fwupd (LVFS) on Linux. Every install is
//! preceded by a restore point and a backup of the driver being replaced,
//! verified afterwards, and rolled back automatically if the device stops
//! working.

use serde::{Deserialize, Serialize};

use crate::model::{ErrorCode, Platform};
use crate::{paths, report};

pub mod gpu;
#[cfg(windows)]
mod gpu_windows;
#[cfg(windows)]
pub mod helper;
#[cfg(target_os = "linux")]
mod linux;
pub mod oem;
#[cfg(windows)]
mod windows;

/// Argument that makes a PC Health binary run one unattended driver update.
pub const RUN_UNATTENDED_ARG: &str = "--run-driver-updater";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Working with a device-specific driver.
    Ok,
    /// No driver installed.
    NoDriver,
    /// Windows reports a problem with the device.
    Problem,
    /// Working on a generic fallback driver; a maker's driver would do better.
    GenericDriver,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub name: String,
    pub class: Option<String>,
    pub manufacturer: Option<String>,
    pub instance_id: String,
    pub hardware_id: Option<String>,
    pub driver_version: Option<String>,
    pub driver_date_utc: Option<String>,
    pub driver_provider: Option<String>,
    pub inf_name: Option<String>,
    pub signed: Option<bool>,
    pub error_code: Option<u32>,
    pub status: Option<DeviceStatus>,
    /// Plain-language problem, when there is one.
    pub problem: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    Driver,
    /// BIOS, UEFI or device firmware. Installed automatically only when the
    /// policy allows it, because a failed firmware update can stop a device.
    Firmware,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AvailableUpdate {
    /// Windows Update UpdateID, or "fwupd device id@version".
    pub id: String,
    pub title: String,
    pub kind: UpdateKind,
    pub device_class: Option<String>,
    pub provider: Option<String>,
    pub hardware_id: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Computer {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DriverScan {
    pub generated_utc: String,
    pub platform: Platform,
    /// Where updates come from, e.g. "Windows Update" or "fwupd".
    pub source: String,
    pub computer: Computer,
    pub devices: Vec<Device>,
    /// `None` when the update lookup was skipped or could not run.
    pub updates: Option<Vec<AvailableUpdate>>,
    /// Why there is no update list, when there isn't one.
    pub updates_note: Option<String>,
    /// The PC maker's own update tool (Dell, Lenovo, HP), when the maker has one.
    #[serde(default)]
    pub maker_tool: Option<oem::MakerToolInfo>,
}

impl DriverScan {
    pub fn count(&self, status: DeviceStatus) -> usize {
        self.devices
            .iter()
            .filter(|d| d.status == Some(status))
            .count()
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    /// Also install BIOS and firmware updates.
    #[serde(default)]
    pub include_firmware: bool,
    /// Install the newest graphics driver straight from NVIDIA, AMD or Intel,
    /// rather than waiting for Windows Update's (older, very stable) version.
    #[serde(default = "yes")]
    pub newest_graphics: bool,
}

fn yes() -> bool {
    true
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            include_firmware: false,
            newest_graphics: true,
        }
    }
}

impl Policy {
    pub fn load() -> Self {
        std::fs::read_to_string(paths::driver_policy_file())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        report::write_atomic(&paths::driver_policy_file(), json.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ApplyOptions {
    pub include_firmware: bool,
    /// Also install the newest graphics driver from the card's maker.
    pub newest_graphics: bool,
    /// Look up and plan, but install nothing.
    pub dry_run: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Installed,
    WouldInstall,
    Skipped,
    Failed,
    /// Installed, but the device stopped working, so the old driver was put back.
    RolledBack,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ApplyItem {
    pub update: AvailableUpdate,
    pub outcome: Outcome,
    pub detail: Option<String>,
    /// Driver package that was replaced, kept so it can be restored.
    pub previous_inf: Option<String>,
    pub previous_version: Option<String>,
    /// Driver package that was installed, used for undo.
    pub new_inf: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestorePoint {
    Created,
    /// Windows allows one per day; today's is reused.
    RecentExists,
    Unavailable,
    NotNeeded,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ApplyResult {
    pub started_utc: String,
    pub finished_utc: String,
    pub dry_run: bool,
    pub source: String,
    pub restore_point: RestorePoint,
    pub backup_dir: Option<String>,
    pub reboot_required: bool,
    pub items: Vec<ApplyItem>,
    /// Set when the run as a whole failed.
    pub error: Option<String>,
    /// Things worth telling the user that aren't single updates.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl ApplyResult {
    pub fn count(&self, outcome: Outcome) -> usize {
        self.items.iter().filter(|i| i.outcome == outcome).count()
    }

    /// One-line summary for notifications.
    pub fn summary(&self) -> String {
        if let Some(e) = &self.error {
            return format!("Driver update didn't run: {e}");
        }
        let installed = self.count(Outcome::Installed);
        let rolled = self.count(Outcome::RolledBack);
        let failed = self.count(Outcome::Failed);
        let mut parts = Vec::new();
        if self.dry_run {
            parts.push(format!(
                "{} driver updates ready",
                self.count(Outcome::WouldInstall)
            ));
        } else if installed > 0 {
            parts.push(format!(
                "Updated {installed} driver{}",
                if installed == 1 { "" } else { "s" }
            ));
        }
        if rolled > 0 {
            parts.push(format!("undid {rolled} that caused a problem"));
        }
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        if parts.is_empty() {
            return "Drivers are up to date.".into();
        }
        let mut s = parts.join(", ");
        s.push('.');
        if self.reboot_required {
            s.push_str(" Restart when convenient.");
        }
        s
    }
}

/// Asks NVIDIA, AMD and Intel for their newest graphics driver without
/// installing anything, to confirm the download sources still work.
#[cfg(windows)]
pub fn check_graphics_sources(nvidia_card: &str) -> Vec<(String, Result<String, String>)> {
    gpu_windows::check_sources(nvidia_card)
}

/// Lists every device and its driver, and optionally looks up updates.
pub fn scan(lookup_updates: bool) -> Result<DriverScan, ErrorCode> {
    #[cfg(windows)]
    return windows::scan(lookup_updates);
    #[cfg(target_os = "linux")]
    return linux::scan(lookup_updates);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = lookup_updates;
        Ok(DriverScan {
            generated_utc: report::now_utc(),
            platform: Platform::current(),
            source: "macOS Software Update".into(),
            computer: Computer::default(),
            devices: Vec::new(),
            updates: None,
            updates_note: Some("Apple delivers Mac drivers inside macOS updates. Keep automatic macOS updates turned on.".into()),
            maker_tool: None,
        })
    }
}

/// Installs available driver updates. Needs administrator or root rights.
pub fn apply(opts: &ApplyOptions) -> ApplyResult {
    let started = report::now_utc();
    #[cfg(windows)]
    let result = windows::apply(opts);
    #[cfg(target_os = "linux")]
    let result = linux::apply(opts);
    #[cfg(not(any(windows, target_os = "linux")))]
    let result: Result<ApplyResult, String> = {
        let _ = opts;
        Err("Mac drivers come with macOS updates.".into())
    };
    let mut r = result.unwrap_or_else(|e| ApplyResult {
        started_utc: String::new(),
        finished_utc: String::new(),
        dry_run: opts.dry_run,
        source: String::new(),
        restore_point: RestorePoint::NotNeeded,
        backup_dir: None,
        reboot_required: false,
        items: Vec::new(),
        error: Some(e),
        notes: Vec::new(),
    });
    r.started_utc = started;
    r.finished_utc = report::now_utc();
    r
}

/// Saves the run result for the app to read and records installs for undo.
pub fn record(result: &ApplyResult) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(result).map_err(std::io::Error::other)?;
    report::write_atomic(&paths::driver_last_run_file(), json.as_bytes())?;
    if result.dry_run {
        return Ok(());
    }
    use std::io::Write;
    let path = paths::driver_history_file();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    for item in result
        .items
        .iter()
        .filter(|i| i.outcome == Outcome::Installed)
    {
        let entry = HistoryEntry {
            installed_utc: result.finished_utc.clone(),
            title: item.update.title.clone(),
            new_inf: item.new_inf.clone(),
            previous_inf: item.previous_inf.clone(),
            previous_version: item.previous_version.clone(),
            undone: false,
        };
        writeln!(
            f,
            "{}",
            serde_json::to_string(&entry).map_err(std::io::Error::other)?
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HistoryEntry {
    pub installed_utc: String,
    pub title: String,
    pub new_inf: Option<String>,
    pub previous_inf: Option<String>,
    pub previous_version: Option<String>,
    #[serde(default)]
    pub undone: bool,
}

pub fn load_history() -> Vec<HistoryEntry> {
    std::fs::read_to_string(paths::driver_history_file())
        .map(|t| {
            t.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

pub fn load_last_run() -> Option<ApplyResult> {
    serde_json::from_str(&std::fs::read_to_string(paths::driver_last_run_file()).ok()?).ok()
}

/// What the background helper runs: apply with the machine policy, then save
/// the result. Waits for the charger when the battery is low.
pub fn run_unattended() -> ApplyResult {
    let policy = Policy::load();
    #[cfg(windows)]
    let unplugged = windows::battery_percent_if_unplugged();
    #[cfg(not(windows))]
    let unplugged: Option<u32> = None;
    if let Some(level) = unplugged.filter(|l| *l < 30) {
        let now = report::now_utc();
        let r = ApplyResult {
            started_utc: now.clone(),
            finished_utc: now,
            dry_run: false,
            source: String::new(),
            restore_point: RestorePoint::NotNeeded,
            backup_dir: None,
            reboot_required: false,
            items: Vec::new(),
            error: Some(format!(
                "battery is at {level}%, so updates will wait for the charger"
            )),
            notes: Vec::new(),
        };
        let _ = record(&r);
        return r;
    }
    // Firmware only ever installs on mains power.
    let include_firmware = policy.include_firmware && unplugged.is_none();
    let r = apply(&ApplyOptions {
        include_firmware,
        newest_graphics: policy.newest_graphics,
        dry_run: false,
    });
    let _ = record(&r);
    r
}

/// A Windows driver package name PC Health is allowed to remove: `oem<N>.inf`.
pub fn is_oem_inf(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Removes a driver that PC Health installed, so Windows goes back to the
/// previous one. Only packages listed in PC Health's own history are accepted.
pub fn undo(inf: &str) -> Result<(), String> {
    if !is_oem_inf(inf) {
        return Err("Not a driver package name.".into());
    }
    let history = load_history();
    if !history.iter().any(|h| {
        h.new_inf
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(inf))
            && !h.undone
    }) {
        return Err("PC Health didn't install that driver, so it won't remove it.".into());
    }
    #[cfg(windows)]
    {
        windows::remove_driver_package(inf)?;
        let text: String = history
            .into_iter()
            .map(|mut h| {
                if h.new_inf
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(inf))
                {
                    h.undone = true;
                }
                serde_json::to_string(&h).unwrap_or_default() + "\n"
            })
            .collect();
        report::write_atomic(&paths::driver_history_file(), text.as_bytes())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    Err("Undo is only needed for Windows drivers.".into())
}

/// Classifies a device from its driver details.
pub fn classify(d: &Device) -> (DeviceStatus, Option<String>) {
    match d.error_code {
        Some(28) => return (DeviceStatus::NoDriver, Some("no driver installed".into())),
        Some(code) if code != 0 && code != 22 && code != 45 => {
            return (
                DeviceStatus::Problem,
                Some(crate::parse::windows::device_problem(code).into()),
            )
        }
        _ => {}
    }
    let name = d.name.to_ascii_lowercase();
    let provider = d
        .driver_provider
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let class = d.class.as_deref().unwrap_or("").to_ascii_lowercase();
    if name.contains("microsoft basic display") || name.contains("standard vga") {
        return (
            DeviceStatus::GenericDriver,
            Some("using a basic Windows display driver; graphics run slowly".into()),
        );
    }
    if class == "display" && provider == "microsoft" {
        return (
            DeviceStatus::GenericDriver,
            Some("using a generic Windows graphics driver".into()),
        );
    }
    (DeviceStatus::Ok, None)
}

/// Whether a Windows Update driver is really BIOS or firmware.
pub fn is_firmware_update(title: &str, class: Option<&str>) -> bool {
    let t = title.to_ascii_lowercase();
    let c = class.unwrap_or("").to_ascii_lowercase();
    c.contains("firmware") || t.contains("firmware") || t.contains("bios") || t.contains("uefi")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_policy_files_keep_newest_graphics_on() {
        let p: Policy = serde_json::from_str(r#"{"include_firmware":true}"#).unwrap();
        assert!(p.include_firmware && p.newest_graphics);
        assert!(Policy::default().newest_graphics);
    }

    #[test]
    fn oem_inf_validation() {
        assert!(is_oem_inf("oem42.inf"));
        assert!(is_oem_inf("OEM7.INF"));
        assert!(!is_oem_inf("oem.inf"));
        assert!(!is_oem_inf("netrtwlane.inf"));
        assert!(!is_oem_inf("oem1.inf & calc"));
        assert!(!is_oem_inf("..\\oem1.inf"));
    }

    #[test]
    fn classify_devices() {
        let mut d = Device {
            name: "PCI Device".into(),
            error_code: Some(28),
            ..Default::default()
        };
        assert_eq!(classify(&d).0, DeviceStatus::NoDriver);
        d.error_code = Some(43);
        assert_eq!(classify(&d).0, DeviceStatus::Problem);
        d.error_code = Some(22);
        assert_eq!(
            classify(&d).0,
            DeviceStatus::Ok,
            "disabled on purpose is not a problem"
        );
        let basic = Device {
            name: "Microsoft Basic Display Adapter".into(),
            error_code: Some(0),
            ..Default::default()
        };
        assert_eq!(classify(&basic).0, DeviceStatus::GenericDriver);
    }

    #[test]
    fn firmware_detection() {
        assert!(is_firmware_update(
            "Dell Inc. - Firmware - 1.21.0",
            Some("Firmware")
        ));
        assert!(is_firmware_update("Lenovo BIOS update", None));
        assert!(!is_firmware_update(
            "Realtek - Audio - 6.0.9600.1",
            Some("MEDIA")
        ));
    }

    #[test]
    fn summaries() {
        let item = |outcome| ApplyItem {
            update: AvailableUpdate {
                id: "x".into(),
                title: "t".into(),
                kind: UpdateKind::Driver,
                device_class: None,
                provider: None,
                hardware_id: None,
                version: None,
            },
            outcome,
            detail: None,
            previous_inf: None,
            previous_version: None,
            new_inf: None,
        };
        let mut r = ApplyResult {
            started_utc: String::new(),
            finished_utc: String::new(),
            dry_run: false,
            source: "Windows Update".into(),
            restore_point: RestorePoint::Created,
            backup_dir: None,
            reboot_required: true,
            items: vec![
                item(Outcome::Installed),
                item(Outcome::Installed),
                item(Outcome::RolledBack),
            ],
            error: None,
            notes: Vec::new(),
        };
        assert_eq!(
            r.summary(),
            "Updated 2 drivers, undid 1 that caused a problem. Restart when convenient."
        );
        r.items.clear();
        assert_eq!(r.summary(), "Drivers are up to date.");
        r.error = Some("needs admin".into());
        assert!(r.summary().contains("needs admin"));
    }
}
