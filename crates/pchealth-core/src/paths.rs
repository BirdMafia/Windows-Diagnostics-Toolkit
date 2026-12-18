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
