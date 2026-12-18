//! Parsers for the JSON our PowerShell snippets print. PowerShell turns a
//! one-item array into a bare object, so every list accepts both shapes.

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::model::{
    AntivirusInfo, DriverUpdate, EventSample, FailedService, GraphicsDriver, ProblemDevice,
};

pub fn as_list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

fn str_of(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn days_since(iso: &str, now: DateTime<Utc>) -> Option<u32> {
    let t = DateTime::parse_from_rfc3339(iso).ok()?.with_timezone(&Utc);
    Some((now - t).num_days().max(0) as u32)
}

pub struct WindowsUpdateScan {
    pub software_pending: Option<u32>,
    pub security_pending: Option<u32>,
    pub drivers: Option<Vec<DriverUpdate>>,
    pub reboot_required: Option<bool>,
    pub days_since_last_update: Option<u32>,
}

/// Output of the Windows Update scan script.
pub fn update_scan(json: &str, now: DateTime<Utc>) -> Option<WindowsUpdateScan> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let searched = v.get("searchError").is_none();
    let software = as_list(v.get("software"));
    let drivers = as_list(v.get("drivers"));
    let security = software
        .iter()
        .filter(|u| u.get("security").and_then(Value::as_bool) == Some(true))
        .count() as u32;
    Some(WindowsUpdateScan {
        software_pending: searched.then_some(software.len() as u32),
        security_pending: searched.then_some(security),
        drivers: searched.then(|| {
            drivers
                .iter()
                .map(|d| DriverUpdate {
                    title: str_of(d, "title").unwrap_or_else(|| "Driver update".into()),
                    device_class: str_of(d, "class"),
                    provider: str_of(d, "provider"),
                })
                .collect()
        }),
        reboot_required: v.get("rebootRequired").and_then(Value::as_bool),
        days_since_last_update: v
            .get("lastInstalled")
            .and_then(Value::as_str)
            .and_then(|s| days_since(s, now)),
    })
}

/// Device Manager problem code to plain language.
pub fn device_problem(code: u32) -> &'static str {
    match code {
        1 => "not configured correctly",
        3 => "driver may be corrupted",
        10 => "device cannot start",
        12 => "not enough free resources",
        14 => "needs a restart",
        18 => "drivers need reinstalling",
        19 => "registry information is damaged",
        21 => "Windows is removing this device",
        24 => "device not present or not working",
        28 => "no driver installed",
        31 => "driver could not be loaded",
        32 => "driver service is disabled",
        39 => "driver is corrupted or missing",
        43 => "device reported a problem and was stopped",
        45 => "device is not connected",
        52 => "driver is not digitally signed",
        _ => "device has a problem",
    }
}

/// Output of the drivers script: problem devices and graphics drivers.
pub fn driver_inventory(
    json: &str,
    now: DateTime<Utc>,
) -> Option<(Vec<ProblemDevice>, Vec<GraphicsDriver>)> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let problems: Vec<ProblemDevice> = as_list(v.get("problems"))
        .iter()
        .filter_map(|d| {
            let code = d.get("code").and_then(Value::as_u64)? as u32;
            // 22 = disabled on purpose, 45 = unplugged: not problems.
            if code == 0 || code == 22 || code == 45 {
                return None;
            }
            Some(ProblemDevice {
                name: str_of(d, "name").unwrap_or_else(|| "Unknown device".into()),
                error_code: Some(code),
                problem: device_problem(code).into(),
            })
        })
        .collect();
    let mut problems: Vec<ProblemDevice> = problems;
    let gpus = as_list(v.get("gpus"));
    for g in &gpus {
        let name = str_of(g, "name").unwrap_or_default();
        // Windows falls back to this generic adapter when no graphics driver is installed.
        if name.contains("Microsoft Basic Display") {
            problems.push(ProblemDevice {
                name,
                error_code: None,
                problem: "no graphics driver installed".into(),
            });
        }
    }
    let graphics = gpus
        .iter()
        .map(|g| {
            let date = str_of(g, "date");
            GraphicsDriver {
                name: str_of(g, "name").unwrap_or_else(|| "Display adapter".into()),
                version: str_of(g, "version"),
                age_days: date.as_deref().and_then(|d| days_since(d, now)),
                date_utc: date,
            }
        })
        .collect();
    Some((problems, graphics))
}

pub struct WindowsSecurity {
    pub firewall: Option<bool>,
    pub disk_encrypted: Option<bool>,
    pub antivirus: Option<AntivirusInfo>,
}

/// Output of the security script.
pub fn security(json: &str) -> Option<WindowsSecurity> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let profiles = as_list(v.get("firewall"));
    let firewall = if profiles.is_empty() {
        None
    } else {
        Some(
            profiles
                .iter()
                .all(|p| p.get("enabled").and_then(Value::as_bool) == Some(true)),
        )
    };
    // Shell property System.Volume.BitLockerProtection: 1 = on, 2 = off.
    let disk_encrypted = match v.get("bitlocker").and_then(Value::as_i64) {
        Some(1) => Some(true),
        Some(2) => Some(false),
        _ => None,
    };
    let products: Vec<AntivirusInfo> = as_list(v.get("av"))
        .iter()
        .filter_map(|p| {
            let state = p.get("state").and_then(Value::as_u64)?;
            let (enabled, up_to_date) = decode_product_state(state);
            Some(AntivirusInfo {
                name: str_of(p, "name").unwrap_or_else(|| "Antivirus".into()),
                enabled: Some(enabled),
                up_to_date: Some(up_to_date),
            })
        })
        .collect();
    let antivirus = products
        .iter()
        .find(|p| p.enabled == Some(true))
        .or(products.first())
        .cloned()
        .or_else(|| {
            let d = v.get("defender")?;
            Some(AntivirusInfo {
                name: "Microsoft Defender".into(),
                enabled: d.get("rtp").and_then(Value::as_bool),
                up_to_date: d
                    .get("sigAgeDays")
                    .and_then(Value::as_u64)
                    .map(|age| age <= 7),
            })
        });
    Some(WindowsSecurity {
        firewall,
        disk_encrypted,
        antivirus,
    })
}

/// Security Center `productState`: (real-time protection on, definitions current).
pub fn decode_product_state(state: u64) -> (bool, bool) {
    let scanner = (state >> 8) & 0xFF;
    let signatures = state & 0xFF;
    (scanner == 0x10 || scanner == 0x11, signatures == 0x00)
}

/// Output of the services script: automatic services that stopped with an error.
pub fn failed_services(json: &str) -> Option<Vec<FailedService>> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let list = if v.is_array() {
        as_list(Some(&v))
    } else {
        as_list(v.get("services"))
    };
    Some(
        list.iter()
            .filter_map(|s| {
                let exit = s.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
                // 1077: never started since boot (normal for delayed/trigger start).
                if exit == 0 || exit == 1077 {
                    return None;
                }
                Some(FailedService {
                    name: str_of(s, "displayName").or_else(|| str_of(s, "name"))?,
                    detail: format!("stopped with exit code {exit}"),
                })
            })
            .collect(),
    )
}

pub struct WindowsEvents {
    pub error_count: u32,
    pub crash_count: u32,
    pub unexpected_shutdowns: u32,
    pub samples: Vec<EventSample>,
    pub truncated: bool,
    pub partial: bool,
}

/// Output of the events script.
pub fn events(json: &str, sample_limit: usize) -> Option<WindowsEvents> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let num = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0) as u32;
    let mut samples: Vec<EventSample> = as_list(v.get("samples"))
        .iter()
        .map(|e| EventSample {
            time_utc: str_of(e, "time").unwrap_or_default(),
            source: str_of(e, "source").unwrap_or_else(|| "unknown".into()),
            id: e.get("id").and_then(Value::as_i64),
            message: str_of(e, "message").map(|m| super::linux::truncate(&m, 2000)),
        })
        .collect();
    let error_count = num("errorCount");
    let truncated =
        samples.len() > sample_limit || (error_count as usize) > samples.len().min(sample_limit);
    samples.truncate(sample_limit);
    Some(WindowsEvents {
        error_count,
        crash_count: num("appCrashes") + num("bugchecks"),
        unexpected_shutdowns: num("unexpected"),
        samples,
        truncated,
        partial: !as_list(v.get("unreadable")).is_empty(),
    })
}

/// Battery script result: (present, full, design, cycles).
pub type BatteryReading = (bool, Option<f64>, Option<f64>, Option<u32>);

/// Output of the battery script.
pub fn battery(json: &str) -> Option<BatteryReading> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    Some((
        v.get("present").and_then(Value::as_bool).unwrap_or(false),
        v.get("full").and_then(Value::as_f64),
        v.get("design").and_then(Value::as_f64),
        v.get("cycles").and_then(Value::as_u64).map(|c| c as u32),
    ))
}

/// Output of the startup script: names of startup commands.
pub fn startup(json: &str) -> Option<Vec<String>> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    Some(
        as_list(Some(&v))
            .iter()
            .filter_map(|i| i.as_str().map(str::to_string).or_else(|| str_of(i, "name")))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-18T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn update_scan_splits_software_security_and_drivers() {
        let json = r#"{"software":[{"title":"2026-12 Cumulative Update","security":true},{"title":"Defender update","security":false}],
            "drivers":{"title":"Intel - Display - 31.0.101.5590","class":"Display","provider":"Intel"},
            "rebootRequired":true,"lastInstalled":"2026-10-19T00:00:00Z"}"#;
        let s = update_scan(json, now()).unwrap();
        assert_eq!(s.software_pending, Some(2));
        assert_eq!(s.security_pending, Some(1));
        assert_eq!(
            s.drivers.as_ref().unwrap().len(),
            1,
            "a lone object is a one-item list"
        );
        assert_eq!(s.drivers.unwrap()[0].provider.as_deref(), Some("Intel"));
        assert_eq!(s.reboot_required, Some(true));
        assert_eq!(s.days_since_last_update, Some(60));
    }

    #[test]
    fn failed_update_search_is_unknown_not_zero() {
        let s = update_scan(r#"{"searchError":true,"rebootRequired":false}"#, now()).unwrap();
        assert_eq!(s.software_pending, None);
        assert!(s.drivers.is_none());
    }

    #[test]
    fn driver_inventory_ignores_disabled_devices() {
        let json = r#"{"problems":[{"name":"Unknown USB Device","code":43},{"name":"Old webcam","code":22},{"name":"PCI Device","code":28}],
            "gpus":{"name":"NVIDIA GeForce RTX 3060","version":"31.0.15.3640","date":"2025-06-01T00:00:00Z"}}"#;
        let (problems, gpus) = driver_inventory(json, now()).unwrap();
        assert_eq!(problems.len(), 2);
        assert_eq!(problems[1].problem, "no driver installed");
        assert_eq!(gpus[0].age_days, Some(565));
        let basic = r#"{"problems":[],"gpus":[{"name":"Microsoft Basic Display Adapter","version":"10.0"}]}"#;
        let (problems, _) = driver_inventory(basic, now()).unwrap();
        assert_eq!(problems[0].problem, "no graphics driver installed");
    }

    #[test]
    fn security_decoding() {
        let json = r#"{"firewall":[{"name":"Domain","enabled":true},{"name":"Public","enabled":false}],
            "bitlocker":2,"av":[{"name":"Windows Defender","state":397568}]}"#;
        let s = security(json).unwrap();
        assert_eq!(s.firewall, Some(false));
        assert_eq!(s.disk_encrypted, Some(false));
        let av = s.antivirus.unwrap();
        assert_eq!((av.enabled, av.up_to_date), (Some(true), Some(true)));
        // 393472 = 0x060100: real-time protection off.
        assert_eq!(decode_product_state(393472), (false, true));
        // 397584 = 0x061110: definitions out of date.
        assert_eq!(decode_product_state(397584), (true, false));
    }

    #[test]
    fn security_unknowns_stay_unknown() {
        let s = security(r#"{"bitlocker":0}"#).unwrap();
        assert_eq!(s.firewall, None);
        assert_eq!(s.disk_encrypted, None);
        assert!(s.antivirus.is_none());
    }

    #[test]
    fn services_skip_normal_exit_codes() {
        let json = r#"[{"name":"a","displayName":"Print Spooler","exitCode":1067},{"name":"b","exitCode":0},{"name":"c","exitCode":1077}]"#;
        let s = failed_services(json).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].name, "Print Spooler");
    }

    #[test]
    fn events_counts_and_truncation() {
        let json = r#"{"errorCount":5,"appCrashes":1,"bugchecks":1,"unexpected":2,"unreadable":["Application"],
            "samples":[{"time":"2026-12-17T10:00:00Z","source":"Disk","id":7},{"time":"2026-12-17T11:00:00Z","source":"Service Control Manager","id":7031}]}"#;
        let e = events(json, 1).unwrap();
        assert_eq!(
            (e.error_count, e.crash_count, e.unexpected_shutdowns),
            (5, 2, 2)
        );
        assert_eq!(e.samples.len(), 1);
        assert!(e.truncated);
        assert!(e.partial);
    }

    #[test]
    fn battery_and_startup() {
        assert_eq!(
            battery(r#"{"present":true,"full":40000,"design":50000,"cycles":null}"#).unwrap(),
            (true, Some(40000.0), Some(50000.0), None)
        );
        assert_eq!(
            startup(r#"["OneDrive","Teams"]"#).unwrap(),
            vec!["OneDrive", "Teams"]
        );
        assert_eq!(startup(r#""OneDrive""#).unwrap(), vec!["OneDrive"]);
    }
}
