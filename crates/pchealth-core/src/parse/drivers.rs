//! Parsers for driver scan and install output (Windows scripts, fwupd).

use serde_json::Value;

use super::windows::as_list;
use crate::drivers::*;

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Output of the Windows device inventory script.
pub fn windows_inventory(json: &str) -> Option<(Computer, Vec<Device>)> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let computer = Computer {
        manufacturer: s(&v, "manufacturer"),
        model: s(&v, "model"),
    };
    let mut devices: Vec<Device> = as_list(v.get("devices"))
        .iter()
        .filter_map(|d| {
            let mut dev = Device {
                name: s(d, "name")?,
                class: s(d, "class"),
                manufacturer: s(d, "manufacturer"),
                instance_id: s(d, "instanceId")?,
                hardware_id: s(d, "hardwareId"),
                driver_version: s(d, "version"),
                driver_date_utc: s(d, "date"),
                driver_provider: s(d, "provider"),
                inf_name: s(d, "inf"),
                signed: d.get("signed").and_then(Value::as_bool),
                error_code: d.get("code").and_then(Value::as_u64).map(|c| c as u32),
                status: None,
                problem: None,
            };
            let (status, problem) = classify(&dev);
            dev.status = Some(status);
            dev.problem = problem;
            Some(dev)
        })
        .collect();
    // Problems first, then by class and name.
    devices.sort_by(|a, b| {
        let rank = |d: &Device| match d.status {
            Some(DeviceStatus::NoDriver) => 0,
            Some(DeviceStatus::Problem) => 1,
            Some(DeviceStatus::GenericDriver) => 2,
            _ => 3,
        };
        (rank(a), a.class.as_deref(), a.name.as_str()).cmp(&(
            rank(b),
            b.class.as_deref(),
            b.name.as_str(),
        ))
    });
    Some((computer, devices))
}

fn update_from(u: &Value) -> Option<AvailableUpdate> {
    let title = s(u, "title")?;
    let class = s(u, "class");
    Some(AvailableUpdate {
        id: s(u, "id")?,
        kind: if is_firmware_update(&title, class.as_deref()) {
            UpdateKind::Firmware
        } else {
            UpdateKind::Driver
        },
        title,
        device_class: class,
        provider: s(u, "provider"),
        hardware_id: s(u, "hardwareId"),
        version: s(u, "version"),
    })
}

/// Output of the Windows driver update search: `None` inside means the search failed.
pub fn windows_driver_search(json: &str) -> Option<Result<Vec<AvailableUpdate>, String>> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    if let Some(e) = s(&v, "searchError") {
        return Some(Err(e));
    }
    Some(Ok(as_list(v.get("updates"))
        .iter()
        .filter_map(update_from)
        .collect()))
}

/// Output of the Windows install script.
pub fn windows_apply(json: &str, dry_run: bool) -> Option<ApplyResult> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let items = as_list(v.get("items"))
        .iter()
        .filter_map(|i| {
            let update = update_from(i)?;
            let outcome = match s(i, "outcome")?.as_str() {
                "installed" => Outcome::Installed,
                "would_install" => Outcome::WouldInstall,
                "skipped" => Outcome::Skipped,
                "rolled_back" => Outcome::RolledBack,
                _ => Outcome::Failed,
            };
            Some(ApplyItem {
                update,
                outcome,
                detail: s(i, "detail"),
                previous_inf: s(i, "previousInf"),
                previous_version: s(i, "previousVersion"),
                new_inf: s(i, "newInf").filter(|n| is_oem_inf(n)),
            })
        })
        .collect();
    let restore_point = match s(&v, "restorePoint").as_deref() {
        Some("created") => RestorePoint::Created,
        Some("recent_exists") => RestorePoint::RecentExists,
        Some("unavailable") => RestorePoint::Unavailable,
        _ => RestorePoint::NotNeeded,
    };
    Some(ApplyResult {
        started_utc: String::new(),
        finished_utc: String::new(),
        dry_run,
        source: "Windows Update".into(),
        restore_point,
        backup_dir: s(&v, "backupDir"),
        reboot_required: v
            .get("rebootRequired")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        items,
        error: s(&v, "error"),
        notes: Vec::new(),
    })
}

/// `fwupdmgr get-devices --json`: devices fwupd can see.
pub fn fwupd_devices(json: &str) -> Option<Vec<Device>> {
    let v: Value = serde_json::from_str(json).ok()?;
    Some(
        as_list(v.get("Devices"))
            .iter()
            .filter_map(|d| {
                let flags: Vec<String> = as_list(d.get("Flags"))
                    .iter()
                    .filter_map(|f| f.as_str().map(str::to_string))
                    .collect();
                if !flags.iter().any(|f| f == "updatable" || f == "internal") {
                    return None;
                }
                Some(Device {
                    name: s(d, "Name")?,
                    class: Some(if flags.iter().any(|f| f == "internal") {
                        "Internal".into()
                    } else {
                        "Peripheral".into()
                    }),
                    manufacturer: s(d, "Vendor"),
                    instance_id: s(d, "DeviceId")?,
                    driver_version: s(d, "Version"),
                    driver_provider: s(d, "Vendor"),
                    status: Some(DeviceStatus::Ok),
                    ..Default::default()
                })
            })
            .collect(),
    )
}

/// `fwupdmgr get-updates --json`: one update per device, id "device@version".
pub fn fwupd_updates(json: &str) -> Option<Vec<AvailableUpdate>> {
    let v: Value = serde_json::from_str(json).ok()?;
    Some(
        as_list(v.get("Devices"))
            .iter()
            .filter_map(|d| {
                let name = s(d, "Name")?;
                let device_id = s(d, "DeviceId")?;
                let release = as_list(d.get("Releases")).into_iter().next()?;
                let version = s(&release, "Version")?;
                Some(AvailableUpdate {
                    id: format!("{device_id}@{version}"),
                    title: format!("{name} firmware {version}"),
                    kind: UpdateKind::Firmware,
                    device_class: Some("Firmware".into()),
                    provider: s(d, "Vendor"),
                    hardware_id: None,
                    version: Some(version),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_sorts_problems_first() {
        let json = r#"{"manufacturer":"Dell Inc.","model":"XPS 13 9310","devices":[
          {"name":"Intel(R) Wi-Fi 6 AX201","class":"Net","instanceId":"PCI\\VEN_8086","code":0,"version":"23.20.0.4","provider":"Intel","inf":"oem12.inf","signed":true},
          {"name":"PCI Data Acquisition and Signal Processing Controller","class":"Unknown","instanceId":"PCI\\VEN_8086&DEV_9A03","code":28},
          {"name":"Microsoft Basic Display Adapter","class":"Display","instanceId":"PCI\\VEN_10DE","code":0,"provider":"Microsoft"},
          {"name":"","instanceId":"bad"}]}"#;
        let (computer, devices) = windows_inventory(json).unwrap();
        assert_eq!(computer.model.as_deref(), Some("XPS 13 9310"));
        assert_eq!(devices.len(), 3, "nameless entries are dropped");
        assert_eq!(devices[0].status, Some(DeviceStatus::NoDriver));
        assert_eq!(devices[1].status, Some(DeviceStatus::GenericDriver));
        assert_eq!(devices[2].status, Some(DeviceStatus::Ok));
    }

    #[test]
    fn driver_search_and_failure() {
        let ok = r#"{"updates":[{"id":"a1","title":"Intel - Display - 31.0.101.5590","class":"Display","provider":"Intel","hardwareId":"PCI\\VEN_8086&DEV_9A49"},
                                {"id":"b2","title":"Dell - Firmware - 1.21.0","class":"Firmware"}]}"#;
        let u = windows_driver_search(ok).unwrap().unwrap();
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].kind, UpdateKind::Driver);
        assert_eq!(u[1].kind, UpdateKind::Firmware);
        let err = windows_driver_search(r#"{"searchError":"0x8024402C"}"#).unwrap();
        assert_eq!(err.unwrap_err(), "0x8024402C");
    }

    #[test]
    fn apply_output() {
        let json = r#"{"restorePoint":"recent_exists","rebootRequired":true,"backupDir":"C:\\ProgramData\\PC Health\\backup\\20261218",
          "items":[
            {"id":"a1","title":"Intel - Display","class":"Display","outcome":"installed","previousInf":"oem3.inf","previousVersion":"30.0","newInf":"oem44.inf"},
            {"id":"b2","title":"Realtek - Audio","class":"MEDIA","outcome":"rolled_back","detail":"device stopped working (code 10)","newInf":"bad name"},
            {"id":"c3","title":"Dell - Firmware","class":"Firmware","outcome":"skipped","detail":"firmware needs opt-in"}]}"#;
        let r = windows_apply(json, false).unwrap();
        assert_eq!(r.restore_point, RestorePoint::RecentExists);
        assert_eq!(r.count(Outcome::Installed), 1);
        assert_eq!(r.items[0].new_inf.as_deref(), Some("oem44.inf"));
        assert_eq!(r.items[1].new_inf, None, "only oemN.inf names are kept");
        assert_eq!(r.items[2].update.kind, UpdateKind::Firmware);
        assert!(r.reboot_required);
    }

    #[test]
    fn fwupd_devices_and_updates() {
        let devices = r#"{"Devices":[{"Name":"System Firmware","DeviceId":"abc","Vendor":"Dell","Version":"1.20.0","Flags":["internal","updatable"]},
            {"Name":"USB hub","DeviceId":"def","Flags":["registered"]}]}"#;
        let d = fwupd_devices(devices).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].driver_version.as_deref(), Some("1.20.0"));
        let updates = r#"{"Devices":[{"Name":"System Firmware","DeviceId":"abc","Vendor":"Dell","Releases":[{"Version":"1.21.0"}]}]}"#;
        let u = fwupd_updates(updates).unwrap();
        assert_eq!(u[0].id, "abc@1.21.0");
        assert_eq!(u[0].kind, UpdateKind::Firmware);
    }
}
