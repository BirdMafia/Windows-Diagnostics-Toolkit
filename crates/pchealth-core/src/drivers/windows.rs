//! Windows: device inventory through CIM and driver installs through the
//! Windows Update Agent, with a restore point, backup, verify and rollback.

use std::time::Duration;

use super::*;
use crate::cmd::{self, powershell};
use crate::parse::drivers as p;

const INVENTORY_TIMEOUT: Duration = Duration::from_secs(120);
const SEARCH_TIMEOUT: Duration = Duration::from_secs(600);
const APPLY_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

const INVENTORY_SCRIPT: &str = r#"
$cs = Get-CimInstance Win32_ComputerSystem
$drv = @{}
foreach ($d in Get-CimInstance Win32_PnPSignedDriver) { if ($d.DeviceID) { $drv[$d.DeviceID] = $d } }
$skip = 'SoftwareDevice','SoftwareComponent','Volume','VolumeSnapshot','LegacyDriver','PrintQueue'
$devices = @(Get-CimInstance Win32_PnPEntity | Where-Object {
    $_.Present -ne $false -and $_.DeviceID -notlike 'ROOT\*' -and $_.DeviceID -notlike 'SWD\*' -and
    $_.DeviceID -notlike 'STORAGE\VOLUME*' -and $skip -notcontains [string]$_.PNPClass
  } | ForEach-Object {
    $d = $drv[$_.DeviceID]
    @{
      name = [string]$_.Name; class = [string]$_.PNPClass; manufacturer = [string]$_.Manufacturer
      instanceId = [string]$_.DeviceID; hardwareId = [string](@($_.HardwareID)[0]); code = [int]$_.ConfigManagerErrorCode
      version = $(if ($d) { [string]$d.DriverVersion } else { $null })
      date = $(if ($d -and $d.DriverDate) { $d.DriverDate.ToUniversalTime().ToString('o') } else { $null })
      provider = $(if ($d) { [string]$d.DriverProviderName } else { $null })
      inf = $(if ($d) { [string]$d.InfName } else { $null })
      signed = $(if ($d) { [bool]$d.IsSigned } else { $null })
    }
  })
ConvertTo-Json -InputObject @{ manufacturer = [string]$cs.Manufacturer; model = [string]$cs.Model; devices = $devices } -Compress -Depth 4
"#;

const SEARCH_SCRIPT: &str = r#"
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'PC Health'
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
  $u = @(foreach ($x in $r.Updates) { @{ id = [string]$x.Identity.UpdateID; title = [string]$x.Title; class = [string]$x.DriverClass; provider = [string]$x.DriverProvider; hardwareId = [string]$x.DriverHardwareID } })
  ConvertTo-Json -InputObject @{ updates = $u } -Compress -Depth 4
} catch {
  ConvertTo-Json -InputObject @{ searchError = ('0x{0:X8}' -f $_.Exception.HResult) } -Compress
}
"#;

/// Install script. Placeholders: __FIRMWARE__, __DRYRUN__ ($true/$false), __BACKUP__ (path).
const APPLY_SCRIPT: &str = r#"
$IncludeFirmware = __FIRMWARE__; $DryRun = __DRYRUN__; $BackupRoot = '__BACKUP__'
$out = @{ items = @(); restorePoint = 'not_needed'; rebootRequired = $false }
function Emit { ConvertTo-Json -InputObject $out -Compress -Depth 6 }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $DryRun) { $out.error = 'Installing drivers needs administrator rights.'; Emit; return }

function Snap {
  $m = @{}; $sd = @{}
  foreach ($d in Get-CimInstance Win32_PnPSignedDriver) { if ($d.DeviceID) { $sd[$d.DeviceID] = $d } }
  foreach ($e in Get-CimInstance Win32_PnPEntity) {
    $d = $sd[$e.DeviceID]
    $ids = @(@($e.HardwareID) + @($e.CompatibleID) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpperInvariant() })
    $m[$e.DeviceID] = @{ ids = $ids; code = [int]$e.ConfigManagerErrorCode; inf = $(if ($d) { [string]$d.InfName } else { '' }); ver = $(if ($d) { [string]$d.DriverVersion } else { '' }) }
  }
  $m
}
function DevicesFor($snap, $hwid) {
  $h = ([string]$hwid).ToUpperInvariant()
  if (-not $h) { return @() }
  @($snap.Keys | Where-Object { $snap[$_].ids -contains $h })
}

try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'PC Health'
  $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
} catch {
  $out.error = 'Windows Update could not be searched (' + ('0x{0:X8}' -f $_.Exception.HResult) + ').'; Emit; return
}

$todo = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $found.Updates) {
  $title = [string]$u.Title; $cls = [string]$u.DriverClass
  $item = @{ id = [string]$u.Identity.UpdateID; title = $title; class = $cls; provider = [string]$u.DriverProvider; hardwareId = [string]$u.DriverHardwareID }
  $fw = ($cls -match 'firmware') -or ($title -match 'firmware|bios|uefi')
  if ($fw -and -not $IncludeFirmware) { $item.outcome = 'skipped'; $item.detail = 'BIOS and firmware updates are turned off in settings' }
  elseif ($u.InstallationBehavior.CanRequestUserInput) { $item.outcome = 'skipped'; $item.detail = 'needs someone at the computer to install' }
  elseif ($DryRun) { $item.outcome = 'would_install' }
  else {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    $item.outcome = 'pending'; $item.idx = $todo.Add($u)
  }
  $out.items += $item
}

if ($todo.Count -gt 0) {
  try {
    $warn = $null
    Checkpoint-Computer -Description 'PC Health driver updates' -RestorePointType MODIFY_SETTINGS -WarningVariable warn -WarningAction SilentlyContinue
    $out.restorePoint = $(if ($warn) { 'recent_exists' } else { 'created' })
  } catch { $out.restorePoint = 'unavailable' }

  $before = Snap
  $bdir = Join-Path $BackupRoot (Get-Date).ToString('yyyyMMdd-HHmmss')
  New-Item -ItemType Directory -Force -Path $bdir | Out-Null
  $out.backupDir = $bdir
  foreach ($item in @($out.items | Where-Object { $_.outcome -eq 'pending' })) {
    $item.devices = @(DevicesFor $before $item.hardwareId)
    foreach ($id in $item.devices) {
      $inf = $before[$id].inf
      if (-not $item.previousInf -and $inf) { $item.previousInf = $inf; $item.previousVersion = $before[$id].ver }
      if ($inf -like 'oem*.inf') { & pnputil.exe /export-driver $inf $bdir | Out-Null }
    }
  }

  try {
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $todo; [void]$dl.Download()
    $inst = $session.CreateUpdateInstaller(); $inst.Updates = $todo
    $res = $inst.Install()
  } catch {
    $out.error = 'Windows Update could not install drivers (' + ('0x{0:X8}' -f $_.Exception.HResult) + ').'
    foreach ($item in $out.items) { $item.Remove('idx'); $item.Remove('devices'); if ($item.outcome -eq 'pending') { $item.outcome = 'failed' } }
    Emit; return
  }
  $out.rebootRequired = [bool]$res.RebootRequired
  Start-Sleep -Seconds 5
  $after = Snap

  foreach ($item in @($out.items | Where-Object { $_.outcome -eq 'pending' })) {
    $r = $res.GetUpdateResult($item.idx)
    if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) {
      $item.outcome = 'failed'; $item.detail = 'Windows Update error ' + ('0x{0:X8}' -f $r.HResult); continue
    }
    $item.outcome = 'installed'
    $broken = $null
    foreach ($id in $item.devices) {
      $a = $after[$id]
      if (-not $a) { continue }
      if ($a.inf -and $a.inf -ne $before[$id].inf) { $item.newInf = $a.inf }
      # 14 = restart needed, 21/22/45 = removing, disabled, unplugged: not breakage.
      if ($before[$id].code -eq 0 -and @(0, 14, 21, 22, 45) -notcontains $a.code) { $broken = $a.code }
    }
    if ($broken -and $item.newInf -like 'oem*.inf') {
      & pnputil.exe /delete-driver $item.newInf /uninstall /force | Out-Null
      & pnputil.exe /scan-devices | Out-Null
      foreach ($u in $found.Updates) { if ([string]$u.Identity.UpdateID -eq $item.id) { $u.IsHidden = $true } }
      $item.outcome = 'rolled_back'
      $item.detail = "the device stopped working (code $broken), so the previous driver was restored and this update is hidden"
    }
  }
}
foreach ($item in $out.items) { $item.Remove('idx'); $item.Remove('devices') }
Emit
"#;

const POWER_SCRIPT: &str = r#"
$b = @(Get-CimInstance Win32_Battery)
if ($b.Count -eq 0) { 'ac' } elseif ($b[0].BatteryStatus -eq 2 -or $b[0].BatteryStatus -ge 6) { 'ac' } else { [string]$b[0].EstimatedChargeRemaining }
"#;

pub fn scan(lookup_updates: bool) -> Result<DriverScan, ErrorCode> {
    let out = powershell(INVENTORY_SCRIPT, INVENTORY_TIMEOUT)?;
    let (computer, devices) = p::windows_inventory(&out).ok_or(ErrorCode::ParseError)?;
    let (updates, updates_note) = if lookup_updates {
        match powershell(SEARCH_SCRIPT, SEARCH_TIMEOUT).map(|o| p::windows_driver_search(&o)) {
            Ok(Some(Ok(u))) => (Some(u), None),
            Ok(Some(Err(code))) => (
                None,
                Some(format!("Windows Update could not be reached ({code}).")),
            ),
            Ok(None) => (
                None,
                Some("Windows Update gave an unexpected answer.".into()),
            ),
            Err(e) => (
                None,
                Some(format!("Windows Update lookup failed: {}.", e.describe())),
            ),
        }
    } else {
        (None, Some("Update lookup skipped.".into()))
    };
    Ok(DriverScan {
        generated_utc: report::now_utc(),
        platform: Platform::Windows,
        source: "Windows Update".into(),
        computer,
        devices,
        updates,
        updates_note,
    })
}

fn ps_literal(path: &str) -> String {
    path.replace('\'', "''")
}

pub fn apply(opts: &ApplyOptions) -> Result<ApplyResult, String> {
    let backup = paths::shared_dir().join("updater").join("backup");
    let script = APPLY_SCRIPT
        .replace(
            "__FIRMWARE__",
            if opts.include_firmware {
                "$true"
            } else {
                "$false"
            },
        )
        .replace("__DRYRUN__", if opts.dry_run { "$true" } else { "$false" })
        .replace("__BACKUP__", &ps_literal(&backup.to_string_lossy()));
    let out = powershell(&script, APPLY_TIMEOUT)
        .map_err(|e| format!("the installer stopped: {}", e.describe()))?;
    let result =
        p::windows_apply(&out, opts.dry_run).ok_or("the installer gave an unexpected answer")?;
    prune_backups(&backup, 10);
    Ok(result)
}

/// Battery charge when on battery power, or `None` when plugged in or unknown.
pub fn battery_percent_if_unplugged() -> Option<u32> {
    powershell(POWER_SCRIPT, Duration::from_secs(30))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Keeps the newest `keep` backup folders.
fn prune_backups(root: &std::path::Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    if dirs.len() > keep {
        for d in &dirs[..dirs.len() - keep] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

pub fn remove_driver_package(inf: &str) -> Result<(), String> {
    let out = cmd::run(
        "pnputil.exe",
        &["/delete-driver", inf, "/uninstall", "/force"],
        Duration::from_secs(300),
    )
    .map_err(|e| e.describe().to_string())?;
    if !out.success() {
        return Err(format!(
            "pnputil could not remove {inf}: {}",
            out.stdout.trim()
        ));
    }
    let _ = cmd::run("pnputil.exe", &["/scan-devices"], Duration::from_secs(300));
    Ok(())
}
