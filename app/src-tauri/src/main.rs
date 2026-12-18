//! PC Health desktop app: a tray icon, a dashboard window, scheduled checks
//! and notifications for new problems. All checks run locally and read-only.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod driver_cmds;
mod settings;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use pchealth_core::collect::Options;
use pchealth_core::history::{self, History, HistoryEntry};
use pchealth_core::model::{check_title, Report, Severity};
use pchealth_core::rules::Thresholds;
use pchealth_core::{demo, html, paths, report};
use serde::Serialize;
use settings::Settings;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as _};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;

const TRAY_ID: &str = "main-tray";
const MINIMIZED_ARG: &str = "--minimized";

struct AppState {
    settings: Mutex<Settings>,
    latest: Mutex<Option<Report>>,
    running: AtomicBool,
}

/// A report plus display rows for the "All checks" table.
#[derive(Serialize)]
struct ReportView {
    report: Report,
    rows: Vec<CheckRow>,
}

#[derive(Serialize)]
struct CheckRow {
    id: &'static str,
    title: &'static str,
    status: &'static str,
    summary: String,
}

impl ReportView {
    fn new(report: Report) -> Self {
        let rows = report
            .checks
            .statuses()
            .into_iter()
            .map(|(id, status, _)| CheckRow {
                id,
                title: check_title(id),
                status,
                summary: html::check_summary(id, &report.checks),
            })
            .collect();
        ReportView { report, rows }
    }
}

#[derive(Serialize)]
struct Snapshot {
    settings: Settings,
    latest: Option<ReportView>,
    history: Vec<HistoryEntry>,
    running: bool,
    next_run_utc: Option<String>,
}

fn history() -> History {
    History::new(paths::history_file())
}

fn latest_file() -> std::path::PathBuf {
    paths::data_dir().join("latest.json")
}

fn load_latest() -> Option<Report> {
    let text = std::fs::read_to_string(latest_file()).ok()?;
    serde_json::from_str(&text).ok()
}

fn next_run(settings: &Settings, entries: &[HistoryEntry]) -> Option<chrono::DateTime<Utc>> {
    let interval = settings.interval()?;
    let last = entries.iter().rev().find_map(HistoryEntry::time);
    Some(last.map(|t| t + interval).unwrap_or_else(Utc::now))
}

#[tauri::command]
fn get_state(state: State<AppState>) -> Snapshot {
    let settings = state.settings.lock().unwrap().clone();
    let entries = history().load();
    let next = next_run(&settings, &entries).map(|t| t.to_rfc3339());
    let start = entries.len().saturating_sub(180);
    Snapshot {
        latest: state.latest.lock().unwrap().clone().map(ReportView::new),
        history: entries[start..].to_vec(),
        running: state.running.load(Ordering::SeqCst),
        next_run_utc: next,
        settings,
    }
}

#[tauri::command]
async fn run_check(app: AppHandle) -> Result<ReportView, String> {
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || perform_check(&handle).map(ReportView::new))
        .await
        .map_err(|e| e.to_string())?
}

/// Runs the checks, saves history and the latest report, and notifies about
/// new problems. Only one check runs at a time.
fn perform_check(app: &AppHandle) -> Result<Report, String> {
    let state = app.state::<AppState>();
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("A check is already running.".into());
    }
    let _ = app.emit("check-started", ());
    let settings = state.settings.lock().unwrap().clone();
    let opts = Options {
        details: settings.details,
        check_updates: settings.check_updates,
        ..Options::default()
    };
    let hist = history();
    let previous = hist.load().last().cloned();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        report::run_live(&opts, Some(&hist), &Thresholds::default())
    }));
    state.running.store(false, Ordering::SeqCst);
    let report = match result {
        Ok(r) => r,
        Err(_) => {
            let _ = app.emit("check-finished", ());
            return Err("The check stopped unexpectedly.".into());
        }
    };

    if let Err(e) = report::record(&hist, &report) {
        eprintln!("could not save history: {e}");
    }
    let _ = report::write_atomic(&latest_file(), report::to_json(&report).as_bytes());
    *state.latest.lock().unwrap() = Some(report.clone());
    update_tray(app, &report);

    if settings.notify {
        let fresh = history::new_findings(previous.as_ref(), &report.assessment);
        if let Some(first) = fresh.first() {
            let title = if first.severity == Severity::Critical {
                "PC Health: needs action"
            } else {
                "PC Health: something to check"
            };
            let body = if fresh.len() == 1 {
                first.title.clone()
            } else {
                format!("{} and {} more", first.title, fresh.len() - 1)
            };
            let _ = app.notification().builder().title(title).body(body).show();
        }
    }
    let _ = app.emit("check-finished", ());
    Ok(report)
}

#[derive(Serialize)]
struct DemoView {
    #[serde(flatten)]
    view: ReportView,
    history: Vec<HistoryEntry>,
}

#[tauri::command]
fn load_demo() -> DemoView {
    DemoView {
        view: ReportView::new(demo::report()),
        history: demo::history(),
    }
}

#[tauri::command]
fn save_settings(app: AppHandle, state: State<AppState>, settings: Settings) -> Result<(), String> {
    settings.save().map_err(|e| e.to_string())?;
    let autolaunch = app.autolaunch();
    let currently = autolaunch.is_enabled().unwrap_or(false);
    if settings.launch_at_login && !currently {
        autolaunch.enable().map_err(|e| e.to_string())?;
    } else if !settings.launch_at_login && currently {
        autolaunch.disable().map_err(|e| e.to_string())?;
    }
    *state.settings.lock().unwrap() = settings;
    Ok(())
}

/// Saves the HTML report and opens it in the default browser.
#[tauri::command]
fn export_report(
    app: AppHandle,
    state: State<AppState>,
    demo_mode: bool,
) -> Result<String, String> {
    let report = if demo_mode {
        demo::report()
    } else {
        state
            .latest
            .lock()
            .unwrap()
            .clone()
            .ok_or("Run a check first.")?
    };
    let files = report::write_outputs(&report, &paths::reports_dir(), true, true)
        .map_err(|e| e.to_string())?;
    let html = files
        .into_iter()
        .find(|f| f.extension().is_some_and(|e| e == "html"))
        .ok_or("No report written.")?;
    app.opener()
        .open_path(html.to_string_lossy(), None::<&str>)
        .map_err(|e| e.to_string())?;
    Ok(html.to_string_lossy().into_owned())
}

fn update_tray(app: &AppHandle, report: &Report) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let a = &report.assessment;
        let _ = tray.set_tooltip(Some(format!(
            "PC Health: {} ({}/100)",
            a.overall.label(),
            a.score
        )));
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Checks once a minute whether a scheduled run is due.
fn start_scheduler(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(20));
        loop {
            let settings = app.state::<AppState>().settings.lock().unwrap().clone();
            if let Some(due) = next_run(&settings, &history().load()) {
                if due <= Utc::now() {
                    let _ = perform_check(&app);
                }
            }
            if settings.auto_drivers && driver_cmds::auto_update_due() {
                let _ = driver_cmds::perform_update(&app, settings.notify);
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open PC Health", true, None::<&str>)?;
    let run = MenuItem::with_id(app, "run", "Run check now", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&open, &run, &PredefinedMenuItem::separator(app)?, &quit],
    )?;
    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("PC Health")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main(app),
            "run" => {
                let handle = app.clone();
                std::thread::spawn(move || {
                    let _ = perform_check(&handle);
                });
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

fn main() {
    // An elevated or scheduled copy of the app does one driver task and exits.
    if let Some(code) = driver_cmds::handle_elevated_args() {
        std::process::exit(code);
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app)
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec![MINIMIZED_ARG]),
        ))
        .manage(AppState {
            settings: Mutex::new(Settings::load()),
            latest: Mutex::new(load_latest()),
            running: AtomicBool::new(false),
        })
        .manage(driver_cmds::DriverState {
            scan: Mutex::new(driver_cmds::load_cached_scan()),
            ..Default::default()
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            run_check,
            load_demo,
            save_settings,
            export_report,
            driver_cmds::drivers_state,
            driver_cmds::scan_drivers,
            driver_cmds::update_drivers,
            driver_cmds::setup_driver_helper,
            driver_cmds::undo_driver,
            driver_cmds::set_firmware_policy,
            driver_cmds::set_graphics_policy,
            driver_cmds::open_maker_tool_page
        ])
        .setup(|app| {
            build_tray(app)?;
            let started_minimized = std::env::args().any(|a| a == MINIMIZED_ARG);
            if !started_minimized {
                show_main(app.handle());
            }
            if let Some(report) = app.state::<AppState>().latest.lock().unwrap().as_ref() {
                update_tray(app.handle(), report);
            }
            start_scheduler(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps the app running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running PC Health");
}
