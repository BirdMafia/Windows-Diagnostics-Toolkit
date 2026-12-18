use chrono::Duration;
use pchealth_core::{paths, report};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Schedule {
    Off,
    Daily,
    Weekly,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub schedule: Schedule,
    /// Notify about new warnings and critical problems.
    pub notify: bool,
    pub launch_at_login: bool,
    /// Include computer name, addresses and event messages in reports.
    pub details: bool,
    /// Ask the OS update service for pending updates and drivers.
    pub check_updates: bool,
    /// Install driver updates automatically once a day (Windows, after setup).
    pub auto_drivers: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            schedule: Schedule::Daily,
            notify: true,
            launch_at_login: false,
            details: false,
            check_updates: true,
            auto_drivers: true,
        }
    }
}

impl Settings {
    fn path() -> std::path::PathBuf {
        paths::data_dir().join("settings.json")
    }

    pub fn load() -> Self {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        report::write_atomic(&Self::path(), json.as_bytes())
    }

    pub fn interval(&self) -> Option<Duration> {
        match self.schedule {
            Schedule::Off => None,
            Schedule::Daily => Some(Duration::days(1)),
            Schedule::Weekly => Some(Duration::days(7)),
        }
    }
}
