//! Driver scan and update commands for the dashboard, and the elevated
//! entry points the app runs itself with (one Windows permission prompt).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
#[cfg(windows)]
use std::time::Duration;

use chrono::{DateTime, Utc};
use pchealth_core::drivers::{self, ApplyResult, DriverScan, HistoryEntry, Policy};
use pchealth_core::{paths, report};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

#[cfg_attr(not(windows), allow(dead_code))]
pub const INSTALL_HELPER_ARG: &str = "--install-driver-helper";
pub const UNDO_ARG: &str = "--undo-driver";
pub const POLICY_ARG: &str = "--set-driver-policy";

#[derive(Default)]
pub struct DriverState {
    pub scan: Mutex<Option<DriverScan>>,
    pub running: AtomicBool,
}

fn scan_file() -> std::path::PathBuf {
    paths::data_dir().join("drivers-scan.json")
}

pub fn load_cached_scan() -> Option<DriverScan> {
    serde_json::from_str(&std::fs::read_to_string(scan_file()).ok()?).ok()
}

/// Handles the arguments the app passes to an elevated copy of itself.
/// Returns an exit code when one of them was given.
pub fn handle_elevated_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let first = args.get(1)?.as_str();
    let code = match first {
        drivers::RUN_UNATTENDED_ARG => i32::from(drivers::run_unattended().error.is_some()),
        #[cfg(windows)]
        INSTALL_HELPER_ARG => {
            let ok = std::env::current_exe()
                .map_err(|e| e.to_string())
                .and_then(|exe| drivers::helper::install(&exe));
            i32::from(ok.is_err())
        }
        UNDO_ARG => i32::from(
            args.get(2)
                .map(|inf| drivers::undo(inf))
                .is_none_or(|r| r.is_err()),
        ),
        POLICY_ARG => {
            // `--set-driver-policy firmware|graphics on|off`
            let mut policy = Policy::load();
            let on = args.get(3).map(String::as_str) == Some("on");
            match args.get(2).map(String::as_str) {
                Some("firmware") => policy.include_firmware = on,
                Some("graphics") => policy.newest_graphics = on,
                _ => return Some(1),
            }
            i32::from(policy.save().is_err())
        }
        _ => return None,
    };
    Some(code)
}

#[derive(Serialize)]
pub struct DriversView {
    platform: &'static str,
    scan: Option<DriverScan>,
    last_run: Option<ApplyResult>,
    history: Vec<HistoryEntry>,
    /// "ready", "setup_needed" (Windows helper missing or outdated) or "not_needed".
    helper: &'static str,
    policy: Policy,
    running: bool,
}

fn helper_state() -> &'static str {
    #[cfg(windows)]
    {
        match drivers::helper::status() {
            drivers::helper::HelperStatus::Ready => "ready",
            _ => "setup_needed",
        }
    }
    #[cfg(not(windows))]
    "not_needed"
}

#[tauri::command]
pub fn drivers_state(state: State<DriverState>) -> DriversView {
    let platform = pchealth_core::model::Platform::current();
    DriversView {
        platform: platform.label(),
        scan: state.scan.lock().unwrap().clone(),
        last_run: drivers::load_last_run(),
        history: drivers::load_history(),
        helper: helper_state(),
        policy: Policy::load(),
        running: state.running.load(Ordering::SeqCst),
    }
}

#[tauri::command]
pub async fn scan_drivers(app: AppHandle, lookup: bool) -> Result<DriverScan, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let scan = drivers::scan(lookup).map_err(|e| e.describe().to_string())?;
        let _ = report::write_atomic(
            &scan_file(),
            serde_json::to_string(&scan).unwrap_or_default().as_bytes(),
        );
        *app.state::<DriverState>().scan.lock().unwrap() = Some(scan.clone());
        Ok(scan)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Installs driver updates. On Windows this starts the background helper and
/// waits for its result; on Linux fwupd asks for permission itself.
pub fn perform_update(app: &AppHandle, notify: bool) -> Result<ApplyResult, String> {
    let state = app.state::<DriverState>();
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("Driver updates are already running.".into());
    }
    let _ = app.emit("drivers-started", ());
    let result = run_update();
    state.running.store(false, Ordering::SeqCst);
    if let Ok(r) = &result {
        if notify
            && (r.error.is_some()
                || !r
                    .items
                    .iter()
                    .all(|i| i.outcome == drivers::Outcome::Skipped))
        {
            let _ = app
                .notification()
                .builder()
                .title("PC Health: drivers")
                .body(r.summary())
                .show();
        }
        if let Ok(scan) = drivers::scan(false) {
            // Keep the update list from the last lookup, minus what was just installed.
            let mut cached = state.scan.lock().unwrap();
            let updates = cached.as_ref().and_then(|c| c.updates.clone()).map(|u| {
                u.into_iter()
                    .filter(|x| {
                        !r.items.iter().any(|i| {
                            i.update.id == x.id && i.outcome == drivers::Outcome::Installed
                        })
                    })
                    .collect()
            });
            *cached = Some(DriverScan {
                updates,
                updates_note: None,
                ..scan
            });
        }
    }
    let _ = app.emit("drivers-finished", ());
    result
}

#[cfg(windows)]
fn run_update() -> Result<ApplyResult, String> {
    use drivers::helper;
    if helper::status() != helper::HelperStatus::Ready {
        return Err("setup_needed".into());
    }
    let started = Utc::now();
    helper::start()?;
    // The helper writes its result when it finishes.
    let deadline = std::time::Instant::now() + Duration::from_secs(4 * 60 * 60 + 300);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(3));
        if let Some(r) = drivers::load_last_run() {
            let finished =
                DateTime::parse_from_rfc3339(&r.finished_utc).map(|t| t.with_timezone(&Utc));
            if finished.is_ok_and(|t| t >= started - chrono::Duration::seconds(2)) {
                return Ok(r);
            }
        }
    }
    Err("The driver updater didn't finish in time.".into())
}

#[cfg(not(windows))]
fn run_update() -> Result<ApplyResult, String> {
    let r = drivers::apply(&drivers::ApplyOptions {
        include_firmware: true,
        newest_graphics: true,
        dry_run: false,
    });
    let _ = drivers::record(&r);
    Ok(r)
}

#[tauri::command]
pub async fn update_drivers(app: AppHandle) -> Result<ApplyResult, String> {
    tauri::async_runtime::spawn_blocking(move || perform_update(&app, false))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn elevate_self(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    match drivers::helper::run_elevated(&exe, args)? {
        0 => Ok(()),
        code => Err(format!("That didn't work (code {code}).")),
    }
}

/// Sets up the Windows helper: one permission prompt, then no more.
#[tauri::command]
pub async fn setup_driver_helper() -> Result<(), String> {
    #[cfg(windows)]
    return tauri::async_runtime::spawn_blocking(|| elevate_self(&[INSTALL_HELPER_ARG]))
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    Ok(())
}

#[tauri::command]
pub async fn undo_driver(inf: String) -> Result<(), String> {
    if !drivers::is_oem_inf(&inf) {
        return Err("Not a driver package name.".into());
    }
    #[cfg(windows)]
    return tauri::async_runtime::spawn_blocking(move || elevate_self(&[UNDO_ARG, &inf]))
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    Err("Undo is only available on Windows.".into())
}

/// Opens the PC maker's official page for its update tool. Takes the maker,
/// not a URL, so the page can only open one of the three known addresses.
#[tauri::command]
pub fn open_maker_tool_page(app: AppHandle, maker: drivers::oem::Maker) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(maker.tool_url(), None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_graphics_policy(enabled: bool) -> Result<(), String> {
    let value = if enabled { "on" } else { "off" };
    #[cfg(windows)]
    return tauri::async_runtime::spawn_blocking(move || {
        elevate_self(&[POLICY_ARG, "graphics", value])
    })
    .await
    .map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    {
        let _ = value;
        Err("Graphics drivers come from the system's own updates here.".into())
    }
}

#[tauri::command]
pub async fn set_firmware_policy(enabled: bool) -> Result<(), String> {
    let value = if enabled { "on" } else { "off" };
    #[cfg(windows)]
    return tauri::async_runtime::spawn_blocking(move || {
        elevate_self(&[POLICY_ARG, "firmware", value])
    })
    .await
    .map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    {
        let _ = value;
        Err("On Linux, firmware updates install when you click Update all.".into())
    }
}

/// True when automatic updates should run now: helper ready and the last
/// run was more than a day ago.
pub fn auto_update_due() -> bool {
    if helper_state() != "ready" {
        return false;
    }
    match drivers::load_last_run() {
        None => true,
        Some(r) => DateTime::parse_from_rfc3339(&r.finished_utc)
            .map(|t| Utc::now() - t.with_timezone(&Utc) > chrono::Duration::hours(24))
            .unwrap_or(true),
    }
}
