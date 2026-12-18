//! Turns raw check results into findings with plain-language fixes.

use crate::model::*;

#[derive(Clone, Debug)]
pub struct Thresholds {
    pub disk_warn_free_percent: f32,
    pub disk_critical_free_percent: f32,
    pub disk_critical_free_gb: f64,
    pub forecast_warn_days: f64,
    pub forecast_critical_days: f64,
    pub memory_warn_percent: f32,
    pub cpu_warn_percent: f32,
    pub update_age_warn_days: u32,
    pub battery_info_percent: f32,
    pub battery_warn_percent: f32,
    pub startup_info_count: u32,
    pub uptime_info_days: u64,
    pub crash_warn_count: u32,
    pub graphics_driver_info_days: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            disk_warn_free_percent: 15.0,
            disk_critical_free_percent: 5.0,
            disk_critical_free_gb: 2.0,
            forecast_warn_days: 30.0,
            forecast_critical_days: 7.0,
            memory_warn_percent: 90.0,
            cpu_warn_percent: 85.0,
            update_age_warn_days: 45,
            battery_info_percent: 80.0,
            battery_warn_percent: 60.0,
            startup_info_count: 15,
            uptime_info_days: 14,
            crash_warn_count: 3,
            graphics_driver_info_days: 365,
        }
    }
}

pub struct Context<'a> {
    pub platform: Platform,
    pub thresholds: &'a Thresholds,
    pub forecasts: &'a [DiskForecast],
}

struct Out(Vec<Finding>);

impl Out {
    fn add(
        &mut self,
        code: &str,
        severity: Severity,
        check: &str,
        title: String,
        detail: String,
        fix: &str,
    ) {
        self.0.push(Finding {
            code: code.into(),
            severity,
            check: check.into(),
            title,
            detail,
            fix: fix.into(),
        });
    }
}

fn plural(n: u32, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

pub fn assess(s: &Snapshot, ctx: &Context) -> Assessment {
    let t = ctx.thresholds;
    let p = ctx.platform;
    let mut out = Out(Vec::new());

    if let Some(disks) = s.disks.data() {
        for d in disks.iter().filter(|d| !d.removable && d.total_gb >= 1.0) {
            let critical = d.free_percent <= t.disk_critical_free_percent
                || d.free_gb < t.disk_critical_free_gb;
            if critical || d.free_percent <= t.disk_warn_free_percent {
                out.add(
                    "DISK_LOW_SPACE",
                    if critical { Severity::Critical } else { Severity::Warning },
                    "disks",
                    format!("{} is almost full", d.mount_point),
                    format!("{:.1} GB free of {:.0} GB ({:.0}%).", d.free_gb, d.total_gb, d.free_percent),
                    match p {
                        Platform::Windows => "Open Settings > System > Storage and run Cleanup recommendations, then empty the Recycle Bin and move large files from Downloads.",
                        Platform::Macos => "Open System Settings > General > Storage to see what is using space, then empty the Trash and remove old downloads.",
                        _ => "Clear package caches (for example `sudo apt clean`), empty the Trash and move large files elsewhere.",
                    },
                );
            }
        }
    }
    for f in ctx.forecasts {
        if f.days_to_full <= t.forecast_warn_days {
            out.add(
                "DISK_FILLING_UP",
                if f.days_to_full <= t.forecast_critical_days { Severity::Critical } else { Severity::Warning },
                "disks",
                format!("{} could be full in about {:.0} days", f.mount_point, f.days_to_full.max(1.0)),
                format!("Free space has been dropping by about {:.1} GB a day.", f.gb_per_day),
                "Find out what is growing (often downloads, video, or backups) and clear space before the drive fills up.",
            );
        }
    }

    if let Some(m) = s.memory.data() {
        if m.used_percent >= t.memory_warn_percent {
            let top = m
                .top_processes
                .first()
                .map(|p| format!(" Biggest user: {} ({} MB).", p.name, p.memory_mb))
                .unwrap_or_default();
            out.add(
                "MEMORY_PRESSURE",
                Severity::Warning,
                "memory",
                "Memory is nearly full".into(),
                format!("{:.0}% of {} MB in use.{top}", m.used_percent, m.total_mb),
                "Close apps and browser tabs you aren't using. If this happens often, the computer may need more memory.",
            );
        }
    }

    if let Some(c) = s.cpu.data() {
        if c.usage_percent >= t.cpu_warn_percent {
            let top = c
                .top_processes
                .first()
                .map(|p| format!(" Busiest app: {} ({:.0}%).", p.name, p.cpu_percent))
                .unwrap_or_default();
            out.add(
                "CPU_BUSY",
                Severity::Warning,
                "cpu",
                "Processor is very busy".into(),
                format!("{:.0}% in use when checked.{top}", c.usage_percent),
                "If the computer feels slow, close or restart the busiest app. A short spike after startup is normal.",
            );
        }
    }

    if let Some(u) = s.updates.data() {
        if let Some(sec) = u.security_pending.filter(|n| *n > 0) {
            out.add(
                "SECURITY_UPDATES_PENDING",
                Severity::Warning,
                "updates",
                format!(
                    "{} waiting",
                    plural(sec, "security update", "security updates")
                ),
                format!("Found through {}.", u.source),
                update_fix(p),
            );
        } else if let Some(n) = u.pending.filter(|n| *n > 0) {
            out.add(
                "UPDATES_PENDING",
                Severity::Info,
                "updates",
                format!("{} available", plural(n, "update", "updates")),
                format!("Found through {}.", u.source),
                update_fix(p),
            );
        }
        if u.reboot_required == Some(true) {
            out.add(
                "RESTART_REQUIRED",
                Severity::Warning,
                "updates",
                "Restart needed to finish updates".into(),
                "Some updates are installed but only take effect after a restart.".into(),
                "Save your work and restart the computer.",
            );
        }
        if let Some(days) = u
            .days_since_last_update
            .filter(|d| *d >= t.update_age_warn_days)
        {
            out.add(
                "UPDATES_STALE",
                Severity::Warning,
                "updates",
                format!("No updates installed in {days} days"),
                "Long gaps between updates leave known security holes open.".into(),
                update_fix(p),
            );
        }
    }

    if let Some(d) = s.drivers.data() {
        if !d.problem_devices.is_empty() {
            let names: Vec<String> = d
                .problem_devices
                .iter()
                .take(3)
                .map(|x| format!("{} ({})", x.name, x.problem))
                .collect();
            out.add(
                "DRIVER_PROBLEM",
                Severity::Warning,
                "drivers",
                format!("{} not working properly", plural(d.problem_devices.len() as u32, "device is", "devices are")),
                names.join("; "),
                "Open Device Manager, right-click the device with the warning icon and choose Update driver. If that fails, check the device maker's support site.",
            );
        }
        if let Some(updates) = d.updates_available.as_ref().filter(|u| !u.is_empty()) {
            let names: Vec<&str> = updates.iter().take(3).map(|u| u.title.as_str()).collect();
            out.add(
                "DRIVER_UPDATES_AVAILABLE",
                Severity::Info,
                "drivers",
                format!("{} available", plural(updates.len() as u32, "driver update", "driver updates")),
                format!("From {}: {}.", d.source, names.join(", ")),
                match p {
                    Platform::Windows => "Open Settings > Windows Update > Advanced options > Optional updates > Driver updates and install them.",
                    _ => "Run `fwupdmgr update`, or install them from your Software app's Updates page.",
                },
            );
        }
        for g in &d.graphics {
            if let Some(age) = g.age_days.filter(|a| *a >= t.graphics_driver_info_days) {
                out.add(
                    "GRAPHICS_DRIVER_OLD",
                    Severity::Info,
                    "drivers",
                    format!(
                        "Graphics driver is {} old",
                        plural(age / 30, "month", "months")
                    ),
                    format!(
                        "{} driver {}.",
                        g.name,
                        g.version.as_deref().unwrap_or("version unknown")
                    ),
                    graphics_fix(&g.name),
                );
            }
        }
    }

    if let Some(sec) = s.security.data() {
        if sec.firewall_enabled == Some(false) {
            out.add(
                "FIREWALL_OFF",
                Severity::Warning,
                "security",
                "Firewall is turned off".into(),
                "The firewall blocks unwanted connections from other devices on the network.".into(),
                match p {
                    Platform::Windows => "Open Windows Security > Firewall & network protection and turn it on for every network type.",
                    Platform::Macos => "Open System Settings > Network > Firewall and turn it on.",
                    _ => "Turn on your firewall, for example with `sudo ufw enable`.",
                },
            );
        }
        if sec.disk_encrypted == Some(false) {
            out.add(
                "DISK_NOT_ENCRYPTED",
                Severity::Warning,
                "security",
                "Drive is not encrypted".into(),
                "If this computer is lost or stolen, anyone can read its files.".into(),
                match p {
                    Platform::Windows => "Turn on Device encryption or BitLocker in Settings > Privacy & security, and save the recovery key somewhere safe.",
                    Platform::Macos => "Turn on FileVault in System Settings > Privacy & Security, and keep the recovery key safe.",
                    _ => "Encryption is easiest to set up when installing Linux. Back up first if you plan to reinstall with encryption.",
                },
            );
        }
        if let Some(av) = &sec.antivirus {
            if av.enabled == Some(false) {
                out.add(
                    "ANTIVIRUS_OFF",
                    Severity::Critical,
                    "security",
                    "Virus protection is off".into(),
                    format!("{} real-time protection is disabled.", av.name),
                    "Open Windows Security > Virus & threat protection and turn real-time protection back on.",
                );
            } else if av.up_to_date == Some(false) {
                out.add(
                    "ANTIVIRUS_OUTDATED",
                    Severity::Warning,
                    "security",
                    "Virus definitions are out of date".into(),
                    format!("{} has not updated recently.", av.name),
                    "Open your antivirus and choose Check for updates.",
                );
            }
        }
        for prot in sec.protections.iter().filter(|x| x.enabled == Some(false)) {
            out.add(
                "PROTECTION_OFF",
                Severity::Warning,
                "security",
                format!("{} is turned off", prot.label),
                "This is a built-in protection that is on by default.".into(),
                "Turn it back on unless you disabled it on purpose for development work.",
            );
        }
    }

    if let Some(sv) = s.services.data() {
        if !sv.failed.is_empty() {
            let names: Vec<&str> = sv.failed.iter().take(5).map(|f| f.name.as_str()).collect();
            out.add(
                "SERVICES_FAILED",
                if p == Platform::Macos { Severity::Info } else { Severity::Warning },
                "services",
                format!("{} stopped with an error", plural(sv.failed.len() as u32, "background service", "background services")),
                names.join(", "),
                match p {
                    Platform::Windows => "Restart the computer. If it comes back, search the service name to see which app it belongs to and reinstall or update that app.",
                    Platform::Macos => "Update or remove the app these belong to. Restarting often clears one-off failures.",
                    _ => "Check `systemctl status <name>` for the reason, then restart the service or remove the package that owns it.",
                },
            );
        }
    }

    if let Some(e) = s.events.data() {
        if e.unexpected_shutdowns > 0 {
            out.add(
                "UNEXPECTED_SHUTDOWNS",
                Severity::Warning,
                "events",
                format!("{} recently", plural(e.unexpected_shutdowns, "unexpected shutdown", "unexpected shutdowns")),
                "The computer turned off or restarted without shutting down properly.".into(),
                "Common causes are power loss, overheating, or a failing driver. Keep vents clear and install driver updates.",
            );
        }
        if e.crash_count > 0 {
            out.add(
                "APP_CRASHES",
                if e.crash_count >= t.crash_warn_count {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "events",
                format!(
                    "{} in the last {} hours",
                    plural(e.crash_count, "app crash", "app crashes"),
                    e.window_hours
                ),
                "Crashes that repeat point to an app that needs updating.".into(),
                "Update the apps that crash. If one keeps crashing, reinstall it.",
            );
        } else if e.error_count > 0 {
            out.add(
                "SYSTEM_ERRORS",
                Severity::Info,
                "events",
                format!("{} logged in the last {} hours", plural(e.error_count, "system error", "system errors"), e.window_hours),
                "Many logged errors are harmless; they matter when they repeat or line up with a problem you noticed.".into(),
                "No action needed unless something isn't working. Then the samples in the full report help pinpoint it.",
            );
        }
    }

    if let Some(b) = s.battery.data() {
        if let Some(h) = b.health_percent.filter(|h| *h <= t.battery_info_percent) {
            out.add(
                "BATTERY_WORN",
                if h <= t.battery_warn_percent { Severity::Warning } else { Severity::Info },
                "battery",
                format!("Battery holds {h:.0}% of its original charge"),
                b.cycle_count.map(|c| format!("{c} charge cycles.")).unwrap_or_default(),
                "Expect shorter battery life. Below about 60% a battery replacement is worth considering.",
            );
        }
    }

    if let Some(st) = s.startup.data() {
        if st.item_count > t.startup_info_count {
            out.add(
                "STARTUP_HEAVY",
                Severity::Info,
                "startup",
                format!("{} apps start automatically", st.item_count),
                "Every startup app slows down boot and uses memory in the background.".into(),
                match p {
                    Platform::Windows => "Open Task Manager > Startup apps and disable the ones you don't need right away.",
                    Platform::Macos => "Open System Settings > General > Login Items and remove the ones you don't need.",
                    _ => "Open your desktop's Startup Applications settings and turn off the ones you don't need.",
                },
            );
        }
    }

    if let Some(sys) = s.system.data() {
        let days = sys.uptime_secs / 86_400;
        if days >= t.uptime_info_days {
            out.add(
                "LONG_UPTIME",
                Severity::Info,
                "system",
                format!("Not restarted in {days} days"),
                "Some updates and fixes only apply after a restart.".into(),
                "Restart when convenient.",
            );
        }
    }

    if let Some(n) = s.network.data() {
        if n.connected_interfaces == 0 {
            out.add(
                "NO_NETWORK",
                Severity::Warning,
                "network",
                "No network connection".into(),
                "No network adapter has an address.".into(),
                "Check Wi-Fi or the network cable, then restart the router if other devices are offline too.",
            );
        }
    }

    let mut findings = out.0;
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut counts = Counts::default();
    for f in &findings {
        match f.severity {
            Severity::Critical => counts.critical += 1,
            Severity::Warning => counts.warning += 1,
            Severity::Info => counts.info += 1,
        }
    }
    let penalty = counts.critical * 20 + counts.warning * 7 + counts.info;
    let score = 100u32.saturating_sub(penalty) as u8;
    let overall = if counts.critical > 0 {
        Overall::Critical
    } else if counts.warning > 0 {
        Overall::NeedsAttention
    } else {
        Overall::Healthy
    };
    let incomplete_checks: Vec<String> = s
        .statuses()
        .into_iter()
        .filter(|(_, status, _)| *status == "failed")
        .map(|(id, _, _)| id.to_string())
        .collect();
    Assessment {
        overall,
        score,
        complete: incomplete_checks.is_empty(),
        incomplete_checks,
        counts,
        findings,
    }
}

fn update_fix(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "Open Settings > Windows Update and select Install all.",
        Platform::Macos => {
            "Open System Settings > General > Software Update and install what's listed."
        }
        _ => {
            "Install updates from your Software app, or run your package manager's upgrade command."
        }
    }
}

fn graphics_fix(name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if n.contains("nvidia") {
        "Get the latest driver from nvidia.com/drivers or the NVIDIA app."
    } else if n.contains("amd") || n.contains("radeon") {
        "Get the latest driver from amd.com/support or AMD Software: Adrenalin Edition."
    } else if n.contains("intel") {
        "Get the latest driver with the Intel Driver & Support Assistant from intel.com."
    } else {
        "Check the computer maker's support page for a newer graphics driver."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Snapshot {
        Snapshot {
            system: Probe::Unsupported,
            cpu: Probe::Unsupported,
            memory: Probe::Unsupported,
            disks: Probe::Unsupported,
            updates: Probe::Unsupported,
            drivers: Probe::Unsupported,
            security: Probe::Unsupported,
            services: Probe::Unsupported,
            events: Probe::Unsupported,
            battery: Probe::Unsupported,
            startup: Probe::Unsupported,
            network: Probe::Unsupported,
            durations_ms: Default::default(),
        }
    }

    fn run(s: &Snapshot, forecasts: &[DiskForecast]) -> Assessment {
        assess(
            s,
            &Context {
                platform: Platform::Linux,
                thresholds: &Thresholds::default(),
                forecasts,
            },
        )
    }

    fn disk(free_percent: f32, total_gb: f64) -> DiskInfo {
        DiskInfo {
            mount_point: "/".into(),
            file_system: "ext4".into(),
            total_gb,
            free_gb: total_gb * free_percent as f64 / 100.0,
            free_percent,
            removable: false,
        }
    }

    #[test]
    fn nothing_found_is_healthy() {
        let a = run(&empty(), &[]);
        assert_eq!(a.overall, Overall::Healthy);
        assert_eq!(a.score, 100);
        assert!(a.complete);
    }

    #[test]
    fn failed_check_is_incomplete_not_healthy_claim() {
        let mut s = empty();
        s.security = Probe::failed(ErrorCode::PermissionDenied);
        let a = run(&s, &[]);
        assert!(!a.complete);
        assert_eq!(a.incomplete_checks, vec!["security"]);
    }

    #[test]
    fn disk_boundaries() {
        let mut s = empty();
        s.disks = Probe::ok(vec![disk(15.0, 500.0)]);
        assert_eq!(run(&s, &[]).findings[0].severity, Severity::Warning);
        s.disks = Probe::ok(vec![disk(15.1, 500.0)]);
        assert!(run(&s, &[]).findings.is_empty());
        s.disks = Probe::ok(vec![disk(5.0, 500.0)]);
        assert_eq!(run(&s, &[]).findings[0].severity, Severity::Critical);
        // Small drives go critical on absolute free space.
        s.disks = Probe::ok(vec![disk(12.0, 16.0)]);
        assert_eq!(run(&s, &[]).findings[0].severity, Severity::Critical);
        let mut usb = disk(1.0, 64.0);
        usb.removable = true;
        s.disks = Probe::ok(vec![usb]);
        assert!(
            run(&s, &[]).findings.is_empty(),
            "removable drives are ignored"
        );
    }

    #[test]
    fn forecast_warns_before_disk_is_low() {
        let f = DiskForecast {
            mount_point: "C:\\".into(),
            days_to_full: 6.0,
            gb_per_day: 3.0,
        };
        let a = run(&empty(), &[f]);
        assert_eq!(a.findings[0].code, "DISK_FILLING_UP");
        assert_eq!(a.overall, Overall::Critical);
    }

    #[test]
    fn unknown_security_state_is_not_a_finding() {
        let mut s = empty();
        s.security = Probe::ok(SecurityInfo::default());
        assert!(run(&s, &[]).findings.is_empty());
        s.security = Probe::ok(SecurityInfo {
            firewall_enabled: Some(false),
            ..Default::default()
        });
        assert_eq!(run(&s, &[]).findings[0].code, "FIREWALL_OFF");
    }

    #[test]
    fn security_updates_outrank_plain_updates() {
        let mut s = empty();
        s.updates = Probe::ok(UpdateInfo {
            source: "apt".into(),
            pending: Some(10),
            security_pending: Some(2),
            reboot_required: Some(true),
            days_since_last_update: Some(50),
        });
        let codes: Vec<String> = run(&s, &[]).findings.into_iter().map(|f| f.code).collect();
        assert!(codes.contains(&"SECURITY_UPDATES_PENDING".to_string()));
        assert!(!codes.contains(&"UPDATES_PENDING".to_string()));
        assert!(codes.contains(&"RESTART_REQUIRED".to_string()));
        assert!(codes.contains(&"UPDATES_STALE".to_string()));
    }

    #[test]
    fn driver_findings() {
        let mut s = empty();
        s.drivers = Probe::ok(DriversInfo {
            source: "Windows Update".into(),
            problem_devices: vec![ProblemDevice {
                name: "USB".into(),
                error_code: Some(43),
                problem: "stopped".into(),
            }],
            updates_available: Some(vec![DriverUpdate {
                title: "Realtek audio".into(),
                ..Default::default()
            }]),
            graphics: vec![GraphicsDriver {
                name: "NVIDIA GeForce".into(),
                age_days: Some(400),
                ..Default::default()
            }],
        });
        let a = run(&s, &[]);
        let codes: Vec<&str> = a.findings.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "DRIVER_PROBLEM",
                "DRIVER_UPDATES_AVAILABLE",
                "GRAPHICS_DRIVER_OLD"
            ]
        );
        assert!(a.findings[2].fix.contains("nvidia.com"));
    }

    #[test]
    fn score_and_ordering() {
        let mut s = empty();
        s.security = Probe::ok(SecurityInfo {
            antivirus: Some(AntivirusInfo {
                name: "Defender".into(),
                enabled: Some(false),
                up_to_date: None,
            }),
            firewall_enabled: Some(false),
            ..Default::default()
        });
        let a = run(&s, &[]);
        assert_eq!(a.findings[0].severity, Severity::Critical);
        assert_eq!(a.score, 73);
        assert_eq!(a.overall, Overall::Critical);
    }
}
