//! Report data model. Serialized as schema 2.0 JSON.
//!
//! Every check is a [`Probe`]: it either produced data, failed with a stable
//! error code, was skipped on purpose, or does not exist on this platform.
//! A failed check is never reported as healthy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "2.0";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    PermissionDenied,
    CommandNotFound,
    Timeout,
    ParseError,
    CollectionFailed,
}

impl ErrorCode {
    pub fn describe(self) -> &'static str {
        match self {
            ErrorCode::PermissionDenied => "permission denied",
            ErrorCode::CommandNotFound => "a required system tool is missing",
            ErrorCode::Timeout => "timed out",
            ErrorCode::ParseError => "unexpected output",
            ErrorCode::CollectionFailed => "collection failed",
        }
    }
}

/// The outcome of one check.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Probe<T> {
    Ok { data: T },
    Failed { error_code: ErrorCode },
    Skipped { reason: String },
    Unsupported,
}

impl<T> Probe<T> {
    pub fn ok(data: T) -> Self {
        Probe::Ok { data }
    }
    pub fn failed(error_code: ErrorCode) -> Self {
        Probe::Failed { error_code }
    }
    pub fn skipped(reason: impl Into<String>) -> Self {
        Probe::Skipped {
            reason: reason.into(),
        }
    }
    pub fn data(&self) -> Option<&T> {
        match self {
            Probe::Ok { data } => Some(data),
            _ => None,
        }
    }
    pub fn is_failed(&self) -> bool {
        matches!(self, Probe::Failed { .. })
    }
    pub fn status_label(&self) -> &'static str {
        match self {
            Probe::Ok { .. } => "ok",
            Probe::Failed { .. } => "failed",
            Probe::Skipped { .. } => "skipped",
            Probe::Unsupported => "unsupported",
        }
    }
}

impl<T> From<Result<T, ErrorCode>> for Probe<T> {
    fn from(r: Result<T, ErrorCode>) -> Self {
        match r {
            Ok(data) => Probe::ok(data),
            Err(code) => Probe::failed(code),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SystemInfo {
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub uptime_secs: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProcessUsage {
    pub name: String,
    pub cpu_percent: f32,
    pub memory_mb: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct CpuInfo {
    pub brand: String,
    pub physical_cores: Option<usize>,
    pub logical_cores: usize,
    pub usage_percent: f32,
    pub top_processes: Vec<ProcessUsage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct MemoryInfo {
    pub total_mb: u64,
    pub used_mb: u64,
    pub available_mb: u64,
    pub used_percent: f32,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub top_processes: Vec<ProcessUsage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DiskInfo {
    pub mount_point: String,
    pub file_system: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub free_percent: f32,
    pub removable: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct UpdateInfo {
    /// Which update source was asked, e.g. "Windows Update", "apt".
    pub source: String,
    pub pending: Option<u32>,
    pub security_pending: Option<u32>,
    pub reboot_required: Option<bool>,
    pub days_since_last_update: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Protection {
    pub id: String,
    pub label: String,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SecurityInfo {
    /// `None` means the state could not be determined, not that it is off.
    pub firewall_enabled: Option<bool>,
    pub disk_encrypted: Option<bool>,
    /// Only reported where the OS has a standard antivirus API (Windows).
    pub antivirus: Option<AntivirusInfo>,
    pub protections: Vec<Protection>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AntivirusInfo {
    pub name: String,
    pub enabled: Option<bool>,
    pub up_to_date: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct FailedService {
    pub name: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ServicesInfo {
    pub manager: String,
    pub failed: Vec<FailedService>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct EventSample {
    pub time_utc: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct EventsInfo {
    pub window_hours: u32,
    pub error_count: u32,
    pub crash_count: u32,
    pub unexpected_shutdowns: u32,
    pub samples: Vec<EventSample>,
    /// More matching events exist than were sampled.
    pub truncated: bool,
    /// Some logs could not be read, so counts may be low.
    pub partial: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct BatteryInfo {
    /// Full-charge capacity as a percentage of design capacity.
    pub health_percent: Option<f32>,
    pub cycle_count: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProblemDevice {
    pub name: String,
    /// Windows Device Manager error code, when there is one.
    pub error_code: Option<u32>,
    pub problem: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DriverUpdate {
    pub title: String,
    pub device_class: Option<String>,
    pub provider: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct GraphicsDriver {
    pub name: String,
    pub version: Option<String>,
    pub date_utc: Option<String>,
    pub age_days: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DriversInfo {
    /// Where driver updates were looked up, e.g. "Windows Update" or "fwupd".
    pub source: String,
    pub problem_devices: Vec<ProblemDevice>,
    /// `None` when the update lookup itself could not run.
    pub updates_available: Option<Vec<DriverUpdate>>,
    pub graphics: Vec<GraphicsDriver>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct StartupInfo {
    pub item_count: u32,
    pub items: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct NetworkInfo {
    pub connected_interfaces: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
}

/// Raw results of every check.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub system: Probe<SystemInfo>,
    pub cpu: Probe<CpuInfo>,
    pub memory: Probe<MemoryInfo>,
    pub disks: Probe<Vec<DiskInfo>>,
    pub updates: Probe<UpdateInfo>,
    pub drivers: Probe<DriversInfo>,
    pub security: Probe<SecurityInfo>,
    pub services: Probe<ServicesInfo>,
    pub events: Probe<EventsInfo>,
    pub battery: Probe<BatteryInfo>,
    pub startup: Probe<StartupInfo>,
    pub network: Probe<NetworkInfo>,
    #[serde(default)]
    pub durations_ms: BTreeMap<String, u64>,
}

/// Check ids in display order, matching the field names of [`Snapshot`].
pub const CHECK_IDS: [&str; 12] = [
    "system", "cpu", "memory", "disks", "updates", "drivers", "security", "services", "events",
    "battery", "startup", "network",
];

pub fn check_title(id: &str) -> &'static str {
    match id {
        "system" => "System",
        "cpu" => "Processor",
        "memory" => "Memory",
        "disks" => "Storage",
        "updates" => "Updates",
        "drivers" => "Drivers",
        "security" => "Security",
        "services" => "Background services",
        "events" => "Errors and crashes",
        "battery" => "Battery",
        "startup" => "Startup apps",
        "network" => "Network",
        _ => "Other",
    }
}

impl Snapshot {
    /// Status label of each check, keyed by id, in display order.
    pub fn statuses(&self) -> Vec<(&'static str, &'static str, Option<ErrorCode>)> {
        fn code<T>(p: &Probe<T>) -> Option<ErrorCode> {
            match p {
                Probe::Failed { error_code } => Some(*error_code),
                _ => None,
            }
        }
        vec![
            ("system", self.system.status_label(), code(&self.system)),
            ("cpu", self.cpu.status_label(), code(&self.cpu)),
            ("memory", self.memory.status_label(), code(&self.memory)),
            ("disks", self.disks.status_label(), code(&self.disks)),
            ("updates", self.updates.status_label(), code(&self.updates)),
            ("drivers", self.drivers.status_label(), code(&self.drivers)),
            (
                "security",
                self.security.status_label(),
                code(&self.security),
            ),
            (
                "services",
                self.services.status_label(),
                code(&self.services),
            ),
            ("events", self.events.status_label(), code(&self.events)),
            ("battery", self.battery.status_label(), code(&self.battery)),
            ("startup", self.startup.status_label(), code(&self.startup)),
            ("network", self.network.status_label(), code(&self.network)),
        ]
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// Stable code for automation, e.g. `DISK_LOW_SPACE`.
    pub code: String,
    pub severity: Severity,
    pub check: String,
    pub title: String,
    pub detail: String,
    /// Plain-language next step.
    pub fix: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Overall {
    Healthy,
    NeedsAttention,
    Critical,
}

impl Overall {
    pub fn label(self) -> &'static str {
        match self {
            Overall::Healthy => "Healthy",
            Overall::NeedsAttention => "Needs attention",
            Overall::Critical => "Critical",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Counts {
    pub critical: u32,
    pub warning: u32,
    pub info: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Assessment {
    pub overall: Overall,
    /// 0 to 100.
    pub score: u8,
    /// False when any check failed: results are then partial.
    pub complete: bool,
    pub incomplete_checks: Vec<String>,
    pub counts: Counts,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Live,
    Demo,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Privacy {
    /// Omits host names, addresses and event messages.
    Minimal,
    Details,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Macos,
    Linux,
    Other,
}

impl Platform {
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Macos
        } else if cfg!(target_os = "linux") {
            Platform::Linux
        } else {
            Platform::Other
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Platform::Windows => "Windows",
            Platform::Macos => "macOS",
            Platform::Linux => "Linux",
            Platform::Other => "Other",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DiskForecast {
    pub mount_point: String,
    /// Estimated days until the volume is full at the recent rate.
    pub days_to_full: f64,
    pub gb_per_day: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub schema_version: String,
    pub tool_version: String,
    pub generated_utc: String,
    pub mode: Mode,
    pub privacy: Privacy,
    pub platform: Platform,
    pub checks: Snapshot,
    #[serde(default)]
    pub forecasts: Vec<DiskForecast>,
    pub assessment: Assessment,
}
