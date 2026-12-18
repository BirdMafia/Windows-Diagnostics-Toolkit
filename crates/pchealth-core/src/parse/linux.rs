use serde_json::Value;

use crate::model::{EventSample, FailedService};

/// `apt-get -s upgrade` output: (pending, security pending).
pub fn apt_simulate(stdout: &str) -> (u32, u32) {
    let mut pending = 0;
    let mut security = 0;
    for line in stdout.lines().filter(|l| l.starts_with("Inst ")) {
        pending += 1;
        if line.contains("-security") {
            security += 1;
        }
    }
    (pending, security)
}

/// `dnf check-update -q` output: number of package lines.
pub fn dnf_check_update(stdout: &str) -> u32 {
    let mut count = 0;
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Obsoleting") || line.starts_with("Security:") {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() == 3 && cols[0].contains('.') {
            count += 1;
        }
    }
    count
}

/// `checkupdates` (Arch) output: one package per line.
pub fn pacman_checkupdates(stdout: &str) -> u32 {
    stdout.lines().filter(|l| l.contains(" -> ")).count() as u32
}

/// `systemctl --failed --no-legend --plain --no-pager` output.
pub fn systemctl_failed(stdout: &str) -> Vec<FailedService> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim_start().trim_start_matches('●');
            let mut cols = line.split_whitespace();
            let name = cols.next()?;
            if name.is_empty() {
                return None;
            }
            let rest: Vec<&str> = cols.collect();
            let detail = if rest.len() > 3 {
                rest[3..].join(" ")
            } else {
                "failed".into()
            };
            Some(FailedService {
                name: name.to_string(),
                detail,
            })
        })
        .collect()
}

pub struct JournalSummary {
    pub error_count: u32,
    pub crash_count: u32,
    pub samples: Vec<EventSample>,
    pub partial: bool,
}

/// `journalctl -p 3 -o json` output, one JSON object per line.
pub fn journal(stdout: &str, stderr: &str, sample_limit: usize, details: bool) -> JournalSummary {
    let mut error_count = 0;
    let mut crash_count = 0;
    let mut samples = Vec::new();
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        error_count += 1;
        let source = v
            .get("SYSLOG_IDENTIFIER")
            .or_else(|| v.get("_COMM"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let message = v.get("MESSAGE").and_then(Value::as_str).unwrap_or("");
        if source == "systemd-coredump"
            || message.contains("segfault")
            || message.contains("Out of memory: Killed")
        {
            crash_count += 1;
        }
        if samples.len() < sample_limit {
            let time_utc = v
                .get("__REALTIME_TIMESTAMP")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(chrono::DateTime::from_timestamp_micros)
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_default();
            samples.push(EventSample {
                time_utc,
                source,
                id: None,
                message: details.then(|| truncate(message, 2000)),
            });
        }
    }
    // journalctl prints this hint when the user cannot read the system journal.
    let partial =
        stderr.contains("not seeing messages") || stderr.contains("insufficient permissions");
    JournalSummary {
        error_count,
        crash_count,
        samples,
        partial,
    }
}

/// `lsblk -J -o NAME,TYPE,MOUNTPOINT[S]` output: is `/` on an encrypted device?
pub fn lsblk_root_encrypted(json: &str) -> Option<bool> {
    let v: Value = serde_json::from_str(json).ok()?;
    let devices = v.get("blockdevices")?.as_array()?;
    fn mounts_root(node: &Value) -> bool {
        let single = node.get("mountpoint").and_then(Value::as_str) == Some("/");
        let multi = node
            .get("mountpoints")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|m| m.as_str() == Some("/")));
        single || multi
    }
    fn walk(node: &Value, under_crypt: bool) -> Option<bool> {
        let crypt = under_crypt || node.get("type").and_then(Value::as_str) == Some("crypt");
        if mounts_root(node) {
            return Some(crypt);
        }
        for child in node
            .get("children")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(found) = walk(child, crypt) {
                return Some(found);
            }
        }
        None
    }
    devices.iter().find_map(|d| walk(d, false))
}

/// `/etc/ufw/ufw.conf` contents.
pub fn ufw_conf_enabled(contents: &str) -> Option<bool> {
    contents.lines().find_map(|l| {
        let l = l.trim();
        l.strip_prefix("ENABLED=")
            .map(|v| v.trim_matches('"').eq_ignore_ascii_case("yes"))
    })
}

/// Reads a numeric sysfs battery value.
pub fn sysfs_number(contents: Option<&str>) -> Option<f64> {
    contents?.trim().parse::<f64>().ok()
}

/// Whether a `.desktop` autostart entry is active.
pub fn desktop_entry_enabled(contents: &str) -> bool {
    !contents.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase();
        l == "hidden=true" || l == "x-gnome-autostart-enabled=false"
    })
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_counts_security_updates() {
        let out = "NOTE: This is only a simulation!\n\
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])\n\
Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates [amd64])\n";
        assert_eq!(apt_simulate(out), (2, 1));
        assert_eq!(apt_simulate(""), (0, 0));
    }

    #[test]
    fn dnf_counts_packages_and_stops_at_obsoletes() {
        let out = "\nkernel.x86_64   6.8.9-300.fc40   updates\nvim-common.x86_64  2:9.1.393-1.fc40  updates\n\nObsoleting Packages\nfoo.noarch 1-1 updates\n";
        assert_eq!(dnf_check_update(out), 2);
    }

    #[test]
    fn pacman_counts_lines() {
        assert_eq!(
            pacman_checkupdates("linux 6.9.1-1 -> 6.9.2-1\nfirefox 126-1 -> 127-1\n"),
            2
        );
    }

    #[test]
    fn systemctl_failed_units() {
        let out = "● nginx.service loaded failed failed A high performance web server\nbluetooth.service loaded failed failed Bluetooth service\n";
        let failed = systemctl_failed(out);
        assert_eq!(failed.len(), 2);
        assert_eq!(failed[0].name, "nginx.service");
        assert_eq!(failed[0].detail, "A high performance web server");
        assert!(systemctl_failed("").is_empty());
    }

    #[test]
    fn journal_counts_errors_crashes_and_flags_partial() {
        let out = r#"{"SYSLOG_IDENTIFIER":"kernel","MESSAGE":"app[123]: segfault at 0 ip","__REALTIME_TIMESTAMP":"1734480000000000"}
{"SYSLOG_IDENTIFIER":"systemd-coredump","MESSAGE":"Process 99 (foo) dumped core."}
{"_COMM":"sshd","MESSAGE":"error: bad thing"}
not json"#;
        let s = journal(
            out,
            "Hint: You are currently not seeing messages from other users",
            2,
            false,
        );
        assert_eq!(s.error_count, 3);
        assert_eq!(s.crash_count, 2);
        assert_eq!(s.samples.len(), 2);
        assert_eq!(s.samples[0].time_utc, "2024-12-18T00:00:00Z");
        assert!(s.samples[0].message.is_none(), "messages need --details");
        assert!(s.partial);
    }

    #[test]
    fn lsblk_detects_luks_root() {
        let luks = r#"{"blockdevices":[{"name":"nvme0n1","type":"disk","mountpoints":[null],"children":[
            {"name":"nvme0n1p1","type":"part","mountpoints":["/boot/efi"]},
            {"name":"nvme0n1p2","type":"part","mountpoints":[null],"children":[
              {"name":"luks-abc","type":"crypt","mountpoints":[null],"children":[
                {"name":"vg-root","type":"lvm","mountpoints":["/"]}]}]}]}]}"#;
        assert_eq!(lsblk_root_encrypted(luks), Some(true));
        let plain = r#"{"blockdevices":[{"name":"sda","type":"disk","mountpoint":null,"children":[{"name":"sda1","type":"part","mountpoint":"/"}]}]}"#;
        assert_eq!(lsblk_root_encrypted(plain), Some(false));
        assert_eq!(lsblk_root_encrypted(r#"{"blockdevices":[]}"#), None);
        assert_eq!(lsblk_root_encrypted("garbage"), None);
    }

    #[test]
    fn ufw_conf() {
        assert_eq!(ufw_conf_enabled("# comment\nENABLED=yes\n"), Some(true));
        assert_eq!(ufw_conf_enabled("ENABLED=no"), Some(false));
        assert_eq!(ufw_conf_enabled("LOGLEVEL=low"), None);
    }

    #[test]
    fn desktop_entries() {
        assert!(desktop_entry_enabled("[Desktop Entry]\nName=Foo\n"));
        assert!(!desktop_entry_enabled("[Desktop Entry]\nHidden=true\n"));
    }
}

/// `fwupdmgr get-updates --json` output: devices with a newer release.
pub fn fwupd_updates(json: &str) -> Option<Vec<crate::model::DriverUpdate>> {
    let v: Value = serde_json::from_str(json).ok()?;
    let devices = v.get("Devices")?.as_array()?;
    Some(
        devices
            .iter()
            .filter_map(|d| {
                let name = d.get("Name").and_then(Value::as_str)?;
                let release = d.get("Releases").and_then(Value::as_array)?.first()?;
                let version = release
                    .get("Version")
                    .and_then(Value::as_str)
                    .unwrap_or("new version");
                Some(crate::model::DriverUpdate {
                    title: format!("{name} firmware {version}"),
                    device_class: Some("Firmware".into()),
                    provider: d.get("Vendor").and_then(Value::as_str).map(str::to_string),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod fwupd_tests {
    #[test]
    fn fwupd_lists_devices_with_releases() {
        let json = r#"{"Devices":[{"Name":"System Firmware","Vendor":"Dell Inc.","Releases":[{"Version":"1.21.0"}]},{"Name":"Webcam","Releases":[]}]}"#;
        let u = super::fwupd_updates(json).unwrap();
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].title, "System Firmware firmware 1.21.0");
        assert!(super::fwupd_updates("{}").is_none());
    }
}
