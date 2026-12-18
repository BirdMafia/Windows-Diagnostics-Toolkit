//! Where reports, history and settings live. Shared by the CLI and the app.

use std::path::PathBuf;

pub const APP_DIR: &str = "PC Health";

pub fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(APP_DIR)
}

pub fn history_file() -> PathBuf {
    data_dir().join("history.jsonl")
}

pub fn reports_dir() -> PathBuf {
    data_dir().join("reports")
}

/// Machine-wide folder for the driver updater. Written only by the elevated
/// helper; readable by every user.
pub fn shared_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join(APP_DIR)
    } else if cfg!(target_os = "linux") {
        PathBuf::from("/var/lib/pchealth")
    } else {
        PathBuf::from("/Library/Application Support").join(APP_DIR)
    }
}

/// Result of the most recent driver update run.
pub fn driver_last_run_file() -> PathBuf {
    shared_dir().join("updater").join("last-run.json")
}

/// Every driver PC Health installed, for undo.
pub fn driver_history_file() -> PathBuf {
    shared_dir().join("updater").join("history.jsonl")
}

/// Settings for unattended runs, changeable only with admin rights.
pub fn driver_policy_file() -> PathBuf {
    shared_dir().join("updater").join("policy.json")
}
