//! Windows checks through read-only PowerShell and CIM queries.

use std::time::Duration;

use chrono::Utc;

use super::Options;
use crate::cmd::powershell;
use crate::model::*;
use crate::parse::{self, windows as p};

const SHORT: Duration = Duration::from_secs(60);
const UPDATE_SCAN: Duration = Duration::from_secs(300);

const UPDATE_SCRIPT: &str = r#"
$r = @{}
try {
  $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $res = $searcher.Search("IsInstalled=0 and IsHidden=0")
  $sw = @(); $dr = @()
  foreach ($u in $res.Updates) {
    if ($u.Type -eq 2) { $dr += @{ title = [string]$u.Title; class = [string]$u.DriverClass; provider = [string]$u.DriverProvider } }
    else {
      $sec = $false
      foreach ($c in $u.Categories) { if ($c.Name -eq 'Security Updates') { $sec = $true } }
      $sw += @{ title = [string]$u.Title; security = $sec }
    }
  }
  $r.software = $sw; $r.drivers = $dr
} catch { $r.searchError = $true }
$r.rebootRequired = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
try {
  $h = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
  if ($h) { $r.lastInstalled = $h.InstalledOn.ToUniversalTime().ToString('o') }
} catch {}
ConvertTo-Json -InputObject $r -Compress -Depth 4
"#;

const DRIVER_SCRIPT: &str = r#"
$r = @{}
$r.problems = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode<>0' | ForEach-Object { @{ name = [string]$_.Name; code = [int]$_.ConfigManagerErrorCode } })
$r.gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { @{ name = [string]$_.Name; version = [string]$_.DriverVersion; date = $(if ($_.DriverDate) { $_.DriverDate.ToUniversalTime().ToString('o') } else { $null }) } })
ConvertTo-Json -InputObject $r -Compress -Depth 4
"#;

const SECURITY_SCRIPT: &str = r#"
$r = @{}
try { $r.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }) } catch {}
try { $mp = Get-MpComputerStatus; $r.defender = @{ rtp = [bool]$mp.RealTimeProtectionEnabled; sigAgeDays = [int]$mp.AntivirusSignatureAge } } catch {}
try { $r.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name = [string]$_.displayName; state = [int64]$_.productState } }) } catch {}
try {
  $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
  if ($null -ne $v) { $r.bitlocker = [int]$v }
} catch {}
ConvertTo-Json -InputObject $r -Compress -Depth 4
"#;

const SERVICES_SCRIPT: &str = r#"
$s = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | ForEach-Object { @{ name = [string]$_.Name; displayName = [string]$_.DisplayName; exitCode = [int64]$_.ExitCode } })
ConvertTo-Json -InputObject $s -Compress -Depth 3
"#;

const BATTERY_SCRIPT: &str = r#"
$present = @(Get-CimInstance Win32_Battery).Count -gt 0
$r = @{ present = $present }
if ($present) {
  try { $r.design = [double](@(Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData)[0].DesignedCapacity) } catch {}
  try { $r.full = [double](@(Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity)[0].FullChargedCapacity) } catch {}
  try { $r.cycles = [int](@(Get-CimInstance -Namespace root/wmi -ClassName BatteryCycleCount)[0].CycleCount) } catch {}
}
ConvertTo-Json -InputObject $r -Compress
"#;

const STARTUP_SCRIPT: &str = r#"
ConvertTo-Json -InputObject @(Get-CimInstance Win32_StartupCommand | ForEach-Object { [string]$_.Name }) -Compress
"#;

fn events_script(hours: u32, limit: usize, details: bool) -> String {
    let message = if details {
        "$(if ($_.Message) { [string]$_.Message } else { $null })"
    } else {
        "$null"
    };
    format!(
        r#"
$since = (Get-Date).AddHours(-{hours}); $week = (Get-Date).AddDays(-7)
$r = @{{ errorCount = 0; samples = @(); unreadable = @() }}
foreach ($log in 'System', 'Application') {{
  try {{ $e = @(Get-WinEvent -FilterHashtable @{{ LogName = $log; Level = 1, 2; StartTime = $since }} -MaxEvents 1000) }}
  catch {{ if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{ $e = @() }} else {{ $r.unreadable += $log; continue }} }}
  $r.errorCount += $e.Count
  $r.samples += @($e | Select-Object -First {limit} | ForEach-Object {{ @{{ time = $_.TimeCreated.ToUniversalTime().ToString('o'); source = [string]$_.ProviderName; id = $_.Id; message = {message} }} }})
}}
function Count-Events($h) {{ try {{ @(Get-WinEvent -FilterHashtable $h -MaxEvents 500).Count }} catch {{ 0 }} }}
$r.unexpected = Count-Events @{{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $week }}
$r.bugchecks = Count-Events @{{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $week }}
$r.appCrashes = Count-Events @{{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since }}
ConvertTo-Json -InputObject $r -Compress -Depth 4
"#
    )
}

fn run_json<T>(
    script: &str,
    timeout: Duration,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, ErrorCode> {
    let out = powershell(script, timeout)?;
    parse(&out).ok_or(ErrorCode::ParseError)
}

pub fn updates_and_drivers(
    _o: &Options,
    want_updates: bool,
    want_drivers: bool,
) -> (Probe<UpdateInfo>, Probe<DriversInfo>) {
    let now = Utc::now();
    // One Windows Update search serves both checks; it is the slow part.
    let scan = if want_updates || want_drivers {
        Some(run_json(UPDATE_SCRIPT, UPDATE_SCAN, |s| {
            p::update_scan(s, now)
        }))
    } else {
        None
    };

    let updates = match (&scan, want_updates) {
        (Some(Ok(s)), true) => Probe::ok(UpdateInfo {
            source: "Windows Update".into(),
            pending: s.software_pending,
            security_pending: s.security_pending,
            reboot_required: s.reboot_required,
            days_since_last_update: s.days_since_last_update,
        }),
        (Some(Err(e)), true) => Probe::failed(*e),
        _ => Probe::skipped("skipped"),
    };

    let drivers = if want_drivers {
        match run_json(DRIVER_SCRIPT, SHORT, |s| p::driver_inventory(s, now)) {
            Ok((problems, graphics)) => Probe::ok(DriversInfo {
                source: "Windows Update".into(),
                problem_devices: problems,
                updates_available: match &scan {
                    Some(Ok(s)) => s.drivers.clone(),
                    _ => None,
                },
                graphics,
            }),
            Err(e) => Probe::failed(e),
        }
    } else {
        Probe::skipped("skipped")
    };
    (updates, drivers)
}

pub fn security(_o: &Options) -> Probe<SecurityInfo> {
    run_json(SECURITY_SCRIPT, SHORT, p::security)
        .map(|s| SecurityInfo {
            firewall_enabled: s.firewall,
            disk_encrypted: s.disk_encrypted,
            antivirus: s.antivirus,
            protections: Vec::new(),
        })
        .into()
}

pub fn services(_o: &Options) -> Probe<ServicesInfo> {
    run_json(SERVICES_SCRIPT, SHORT, p::failed_services)
        .map(|failed| ServicesInfo {
            manager: "Windows services".into(),
            failed,
        })
        .into()
}

pub fn events(o: &Options) -> Probe<EventsInfo> {
    let script = events_script(o.event_hours, o.event_limit, o.details);
    match run_json(&script, SHORT, |s| {
        let unreadable = serde_json::from_str::<serde_json::Value>(s.trim())
            .ok()
            .map(|v| p::as_list(v.get("unreadable")).len())
            .unwrap_or(0);
        p::events(s, o.event_limit).map(|e| (e, unreadable))
    }) {
        Ok((_, 2)) => Probe::failed(ErrorCode::PermissionDenied),
        Ok((e, _)) => Probe::ok(EventsInfo {
            window_hours: o.event_hours,
            error_count: e.error_count,
            crash_count: e.crash_count,
            unexpected_shutdowns: e.unexpected_shutdowns,
            samples: e.samples,
            truncated: e.truncated,
            partial: e.partial,
        }),
        Err(code) => Probe::failed(code),
    }
}

pub fn battery(_o: &Options) -> Probe<BatteryInfo> {
    match run_json(BATTERY_SCRIPT, SHORT, p::battery) {
        Ok((false, ..)) => Probe::skipped("no battery"),
        Ok((true, full, design, cycles)) => Probe::ok(BatteryInfo {
            health_percent: parse::battery_health(full, design),
            cycle_count: cycles.filter(|c| *c > 0),
        }),
        Err(e) => Probe::failed(e),
    }
}

pub fn startup(_o: &Options) -> Probe<StartupInfo> {
    run_json(STARTUP_SCRIPT, SHORT, p::startup)
        .map(|mut items| {
            items.sort();
            items.dedup();
            StartupInfo {
                item_count: items.len() as u32,
                items,
            }
        })
        .into()
}
