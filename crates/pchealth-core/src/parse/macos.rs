use crate::model::FailedService;

/// `softwareupdate -l` output: (pending, restart required by any).
pub fn softwareupdate_list(stdout: &str) -> (u32, bool) {
    let pending = stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("* Label:"))
        .count() as u32;
    let restart = stdout.contains("Action: restart");
    (pending, restart)
}

/// `socketfilterfw --getglobalstate` output.
pub fn firewall_state(stdout: &str) -> Option<bool> {
    let s = stdout.to_ascii_lowercase();
    if s.contains("enabled") || s.contains("state = 1") || s.contains("state = 2") {
        Some(true)
    } else if s.contains("disabled") || s.contains("state = 0") {
        Some(false)
    } else {
        None
    }
}

/// `fdesetup status` output.
pub fn filevault_state(stdout: &str) -> Option<bool> {
    if stdout.contains("FileVault is On") || stdout.contains("Encryption in progress") {
        Some(true)
    } else if stdout.contains("FileVault is Off") {
        Some(false)
    } else {
        None
    }
}

/// `spctl --status` output.
pub fn gatekeeper_state(stdout: &str) -> Option<bool> {
    if stdout.contains("assessments enabled") {
        Some(true)
    } else if stdout.contains("assessments disabled") {
        Some(false)
    } else {
        None
    }
}

/// `csrutil status` output.
pub fn sip_state(stdout: &str) -> Option<bool> {
    let s = stdout.to_ascii_lowercase();
    if s.contains("status: enabled") {
        Some(true)
    } else if s.contains("status: disabled") {
        Some(false)
    } else {
        None
    }
}

/// `launchctl list` output: third-party jobs whose last exit was an error.
/// Apple's own jobs are left out because many exit non-zero by design.
pub fn launchctl_failed(stdout: &str) -> Vec<FailedService> {
    stdout
        .lines()
        .skip_while(|l| l.starts_with("PID"))
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let pid = cols.next()?.trim();
            let status = cols.next()?.trim().parse::<i64>().ok()?;
            let label = cols.next()?.trim();
            if pid != "-" || status == 0 || label.starts_with("com.apple.") || label.is_empty() {
                return None;
            }
            Some(FailedService {
                name: label.to_string(),
                detail: format!("last exit status {status}"),
            })
        })
        .collect()
}

/// Battery numbers from `ioreg -rn AppleSmartBattery`:
/// (full-charge capacity, design capacity, cycle count).
pub fn ioreg_battery(stdout: &str) -> Option<(Option<f64>, Option<f64>, Option<u32>)> {
    if !stdout.contains("AppleSmartBattery") && !stdout.contains("DesignCapacity") {
        return None;
    }
    let value = |key: &str| -> Option<f64> {
        let needle = format!("\"{key}\" = ");
        stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix(&needle)?.trim().parse::<f64>().ok())
    };
    let design = value("DesignCapacity");
    // Apple Silicon reports MaxCapacity as a percentage and the real value as
    // AppleRawMaxCapacity; Intel Macs report mAh in MaxCapacity.
    let full = value("AppleRawMaxCapacity").or_else(|| value("MaxCapacity").filter(|v| *v > 100.0));
    let cycles = value("CycleCount").map(|c| c as u32);
    Some((full, design, cycles))
}

/// Crash report files: (crash count, kernel panic count, process names).
pub fn crash_reports(file_names: &[String]) -> (u32, u32, Vec<String>) {
    let mut crashes = 0;
    let mut panics = 0;
    let mut names = Vec::new();
    for name in file_names {
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".ips") || lower.ends_with(".crash") || lower.ends_with(".panic")) {
            continue;
        }
        if lower.contains("panic") {
            panics += 1;
            continue;
        }
        crashes += 1;
        names.push(process_from_report(name));
    }
    (crashes, panics, names)
}

/// "Safari-2024-05-01-123456.ips" → "Safari".
fn process_from_report(file: &str) -> String {
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    let bytes = stem.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'-'
            && bytes
                .get(i + 1..i + 5)
                .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        {
            return stem[..i].to_string();
        }
    }
    stem.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softwareupdate() {
        let out = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sonoma 14.5-23F79\n\tTitle: macOS Sonoma 14.5, Version: 14.5, Size: 1234K, Recommended: YES, Action: restart,\n* Label: Safari17.5\n\tTitle: Safari, Version: 17.5, Size: 100K, Recommended: YES,\n";
        assert_eq!(softwareupdate_list(out), (2, true));
        assert_eq!(
            softwareupdate_list("No new software available."),
            (0, false)
        );
    }

    #[test]
    fn security_tools() {
        assert_eq!(
            firewall_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            firewall_state("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        assert_eq!(firewall_state("???"), None);
        assert_eq!(filevault_state("FileVault is On."), Some(true));
        assert_eq!(filevault_state("FileVault is Off."), Some(false));
        assert_eq!(gatekeeper_state("assessments enabled"), Some(true));
        assert_eq!(
            sip_state("System Integrity Protection status: enabled."),
            Some(true)
        );
        assert_eq!(
            sip_state("System Integrity Protection status: disabled."),
            Some(false)
        );
    }

    #[test]
    fn launchctl_ignores_apple_and_running_jobs() {
        let out = "PID\tStatus\tLabel\n-\t0\tcom.example.ok\n-\t78\tcom.example.broken\n123\t0\tcom.example.running\n-\t-9\tcom.apple.something\n";
        let failed = launchctl_failed(out);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].name, "com.example.broken");
    }

    #[test]
    fn battery_apple_silicon_and_intel() {
        let arm = "+-o AppleSmartBattery\n  \"CycleCount\" = 312\n  \"MaxCapacity\" = 100\n  \"AppleRawMaxCapacity\" = 4410\n  \"DesignCapacity\" = 4790\n";
        let (full, design, cycles) = ioreg_battery(arm).unwrap();
        assert_eq!(
            (full, design, cycles),
            (Some(4410.0), Some(4790.0), Some(312))
        );
        let intel =
            "+-o AppleSmartBattery\n  \"MaxCapacity\" = 5000\n  \"DesignCapacity\" = 6000\n";
        assert_eq!(ioreg_battery(intel).unwrap().0, Some(5000.0));
        assert!(ioreg_battery("").is_none());
    }

    #[test]
    fn crash_report_names() {
        let files = vec![
            "Safari-2024-05-01-123456.ips".to_string(),
            "panic-full-2024-05-02-000000.panic".to_string(),
            "Some App-2024-05-03-111111.crash".to_string(),
            "notes.txt".to_string(),
        ];
        let (crashes, panics, names) = crash_reports(&files);
        assert_eq!((crashes, panics), (2, 1));
        assert_eq!(names, vec!["Safari", "Some App"]);
    }
}
