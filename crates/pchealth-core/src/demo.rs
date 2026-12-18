//! Synthetic data for demos, screenshots and tests. Reads nothing from the host.

use chrono::{Duration, Utc};

use crate::history::{forecast, DiskPoint, HistoryEntry};
use crate::model::*;
use crate::report;
use crate::rules::Thresholds;

pub fn snapshot() -> Snapshot {
    let procs = |a: (&str, f32, u64), b: (&str, f32, u64)| {
        vec![
            ProcessUsage {
                name: a.0.into(),
                cpu_percent: a.1,
                memory_mb: a.2,
            },
            ProcessUsage {
                name: b.0.into(),
                cpu_percent: b.1,
                memory_mb: b.2,
            },
        ]
    };
    Snapshot {
        system: Probe::ok(SystemInfo {
            os_name: "Windows".into(),
            os_version: "Windows 11 Pro 24H2".into(),
            kernel_version: "26100".into(),
            arch: "x86_64".into(),
            hostname: None,
            uptime_secs: 19 * 86_400 + 3_600,
        }),
        cpu: Probe::ok(CpuInfo {
            brand: "Demo 8-Core Processor".into(),
            physical_cores: Some(8),
            logical_cores: 16,
            usage_percent: 23.0,
            top_processes: procs(("chrome", 9.5, 2100), ("Teams", 4.0, 900)),
        }),
        memory: Probe::ok(MemoryInfo {
            total_mb: 16_384,
            used_mb: 11_900,
            available_mb: 4_484,
            used_percent: 72.6,
            swap_total_mb: 4_096,
            swap_used_mb: 300,
            top_processes: procs(("chrome", 9.5, 2100), ("Teams", 4.0, 900)),
        }),
        disks: Probe::ok(vec![
            DiskInfo {
                mount_point: "C:\\".into(),
                file_system: "NTFS".into(),
                total_gb: 476.0,
                free_gb: 41.2,
                free_percent: 8.7,
                removable: false,
            },
            DiskInfo {
                mount_point: "D:\\".into(),
                file_system: "NTFS".into(),
                total_gb: 931.0,
                free_gb: 512.0,
                free_percent: 55.0,
                removable: false,
            },
        ]),
        updates: Probe::ok(UpdateInfo {
            source: "Windows Update".into(),
            pending: Some(3),
            security_pending: Some(1),
            reboot_required: Some(false),
            days_since_last_update: Some(12),
        }),
        drivers: Probe::ok(DriversInfo {
            source: "Windows Update".into(),
            problem_devices: vec![ProblemDevice {
                name: "USB Composite Device".into(),
                error_code: Some(43),
                problem: "device reported a problem and was stopped".into(),
            }],
            updates_available: Some(vec![DriverUpdate {
                title: "Realtek Semiconductor Corp. - Audio - 6.0.9600.1".into(),
                device_class: Some("MEDIA".into()),
                provider: Some("Realtek".into()),
            }]),
            graphics: vec![GraphicsDriver {
                name: "NVIDIA GeForce RTX 3060".into(),
                version: Some("31.0.15.3640".into()),
                date_utc: Some("2025-06-01T00:00:00Z".into()),
                age_days: Some(565),
            }],
        }),
        security: Probe::ok(SecurityInfo {
            firewall_enabled: Some(true),
            disk_encrypted: Some(false),
            antivirus: Some(AntivirusInfo {
                name: "Microsoft Defender".into(),
                enabled: Some(true),
                up_to_date: Some(true),
            }),
            protections: vec![],
        }),
        services: Probe::ok(ServicesInfo {
            manager: "Windows services".into(),
            failed: vec![FailedService {
                name: "Demo Sync Service".into(),
                detail: "stopped with exit code 1067".into(),
            }],
        }),
        events: Probe::failed(ErrorCode::PermissionDenied),
        battery: Probe::ok(BatteryInfo {
            health_percent: Some(74.0),
            cycle_count: Some(612),
        }),
        startup: Probe::ok(StartupInfo {
            item_count: 18,
            items: (1..=18).map(|i| format!("Demo startup app {i}")).collect(),
        }),
        network: Probe::ok(NetworkInfo {
            connected_interfaces: 1,
            addresses: vec![],
        }),
        durations_ms: Default::default(),
    }
}

/// Two weeks of history in which C: loses about 1.5 GB a day.
pub fn history() -> Vec<HistoryEntry> {
    let now = Utc::now();
    (1..=14)
        .rev()
        .map(|d| HistoryEntry {
            generated_utc: (now - Duration::days(d)).to_rfc3339(),
            score: (56 + 2 * d) as u8,
            overall: Overall::NeedsAttention,
            complete: true,
            disks: vec![
                DiskPoint {
                    mount_point: "C:\\".into(),
                    free_gb: 41.2 + 1.5 * d as f64,
                    total_gb: 476.0,
                },
                DiskPoint {
                    mount_point: "D:\\".into(),
                    free_gb: 512.0,
                    total_gb: 931.0,
                },
            ],
            memory_used_percent: Some(70.0),
            finding_codes: vec![],
        })
        .collect()
}

pub fn report() -> Report {
    let snap = snapshot();
    let forecasts = forecast(&history(), snap.disks.data().unwrap(), Utc::now());
    report::build(
        snap,
        Platform::Windows,
        Mode::Demo,
        Privacy::Minimal,
        forecasts,
        &Thresholds::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_shows_every_kind_of_result() {
        let r = report();
        let a = &r.assessment;
        assert!(
            !a.complete,
            "events collector failure keeps the demo incomplete"
        );
        assert_eq!(a.incomplete_checks, vec!["events"]);
        assert_eq!(a.overall, Overall::NeedsAttention);
        let codes: Vec<&str> = a.findings.iter().map(|f| f.code.as_str()).collect();
        for expected in [
            "DISK_LOW_SPACE",
            "DISK_FILLING_UP",
            "SECURITY_UPDATES_PENDING",
            "DRIVER_PROBLEM",
            "DRIVER_UPDATES_AVAILABLE",
            "GRAPHICS_DRIVER_OLD",
            "DISK_NOT_ENCRYPTED",
            "SERVICES_FAILED",
            "BATTERY_WORN",
            "STARTUP_HEAVY",
            "LONG_UPTIME",
        ] {
            assert!(codes.contains(&expected), "missing {expected}");
        }
        assert_eq!(report::exit_code(&r), 2);
    }

    #[test]
    fn report_json_round_trips() {
        let r = report();
        let json = report::to_json(&r);
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
        assert!(json.contains("\"schema_version\": \"2.0\""));
        assert!(json.contains("\"status\": \"failed\""));
        assert!(json.contains("\"error_code\": \"permission_denied\""));
    }
}
