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
    let maker_computer = computer.clone();
    let graphics = if lookup_updates && Policy::load().newest_graphics {
        super::gpu_windows::find_updates(&devices).0
    } else {
        Vec::new()
    };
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
    let updates = match updates {
        Some(mut u) => {
            u.extend(graphics.iter().map(|g| g.as_update()));
            Some(u)
        }
        None if !graphics.is_empty() => Some(graphics.iter().map(|g| g.as_update()).collect()),
        None => None,
    };
    Ok(DriverScan {
        generated_utc: report::now_utc(),
        platform: Platform::Windows,
        source: "Windows Update".into(),
        computer,
        devices,
        updates,
        updates_note,
        maker_tool: oem::tool_info(
            maker_computer.manufacturer.as_deref(),
            &oem::ProgramDirs::from_env(),
        ),
    })
}

pub(super) fn ps_literal(path: &str) -> String {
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
    let mut result =
        p::windows_apply(&out, opts.dry_run).ok_or("the installer gave an unexpected answer")?;
    prune_backups(&backup, 10);
    if result.error.is_none() {
        apply_maker_tool(opts, &mut result);
        super::gpu_windows::apply(opts, &mut result);
    }
    Ok(result)
}

const SIGNATURE_SCRIPT: &str = r#"
$s = Get-AuthenticodeSignature -LiteralPath '__PATH__'
[string]$s.Status + '|' + $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' })
"#;

const RESTORE_POINT_SCRIPT: &str = r#"
try {
  $warn = $null
  Checkpoint-Computer -Description 'PC Health driver updates' -RestorePointType MODIFY_SETTINGS -WarningVariable warn -WarningAction SilentlyContinue
  if ($warn) { 'recent_exists' } else { 'created' }
} catch { 'unavailable' }
"#;

const LIST_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAKER_INSTALL_TIMEOUT: Duration = Duration::from_secs(90 * 60);

pub(super) fn inventory() -> Option<(Computer, Vec<Device>)> {
    p::windows_inventory(&powershell(INVENTORY_SCRIPT, INVENTORY_TIMEOUT).ok()?)
}

/// Authenticode status ("Valid" when Windows trusts it) and signer subject.
pub(super) fn signature_subject(exe: &std::path::Path) -> Option<(String, String)> {
    let script = SIGNATURE_SCRIPT.replace("__PATH__", &ps_literal(&exe.to_string_lossy()));
    let out = powershell(&script, Duration::from_secs(60)).ok()?;
    let (status, subject) = out.trim().split_once('|')?;
    Some((status.to_string(), subject.to_string()))
}

/// True when the tool is signed by its maker and Windows trusts the signature.
fn signed_by_maker(maker: oem::Maker, exe: &std::path::Path) -> bool {
    signature_subject(exe)
        .is_some_and(|(status, subject)| status == "Valid" && oem::signer_matches(maker, &subject))
}

pub(super) fn create_restore_point() -> RestorePoint {
    match powershell(RESTORE_POINT_SCRIPT, Duration::from_secs(300))
        .unwrap_or_default()
        .trim()
    {
        "created" => RestorePoint::Created,
        "recent_exists" => RestorePoint::RecentExists,
        _ => RestorePoint::Unavailable,
    }
}

/// Newest file with the given extension in `dir` or its subfolders.
fn newest_file(dir: &std::path::Path, ext: &str) -> Option<std::path::PathBuf> {
    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).ok()?.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case(ext))
            {
                let t = e.metadata().and_then(|m| m.modified()).ok()?;
                if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                    best = Some((t, path));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

fn tool_item(
    tool: oem::ToolKind,
    title: String,
    outcome: Outcome,
    detail: Option<String>,
) -> ApplyItem {
    ApplyItem {
        update: AvailableUpdate {
            id: tool.name().into(),
            title,
            kind: UpdateKind::Driver,
            device_class: None,
            provider: Some(tool.maker().name().into()),
            hardware_id: None,
            version: None,
        },
        outcome,
        detail,
        previous_inf: None,
        previous_version: None,
        new_inf: None,
    }
}

/// Runs the PC maker's own update tool after Windows Update, when there is one.
fn apply_maker_tool(opts: &ApplyOptions, result: &mut ApplyResult) {
    use oem::{Action, ToolExit};
    let Some((computer, before)) = inventory() else {
        return;
    };
    let Some(maker) = computer
        .manufacturer
        .as_deref()
        .and_then(oem::Maker::from_manufacturer)
    else {
        return;
    };
    let mut state = oem::OemState::load();
    if let Some(until) = state.paused_until(chrono::Utc::now()) {
        result.notes.push(format!(
            "{} updates are paused until {} because one caused a problem.",
            maker.name(),
            &until[..10.min(until.len())]
        ));
        return;
    }
    let Some((tool, exe)) = oem::find_tool(maker, &oem::ProgramDirs::from_env()) else {
        result.notes.push(format!(
            "Install {} ({}) so PC Health can also keep {}'s BIOS and drivers up to date.",
            maker.tool_name(),
            maker.tool_url(),
            maker.name()
        ));
        return;
    };
    if !signed_by_maker(maker, &exe) {
        result.notes.push(format!(
            "Skipped {}: it isn't signed by {}, so PC Health won't run it.",
            tool.name(),
            maker.name()
        ));
        return;
    }
    // A fresh work folder inside the locked updater folder. Only
    // administrators can create it, which also tells us we are elevated.
    let work = paths::shared_dir().join("updater").join("oem");
    let _ = std::fs::remove_dir_all(&work);
    if std::fs::create_dir_all(&work).is_err() {
        result.notes.push(format!(
            "Checking {}'s updates needs administrator rights; the background updater does it.",
            maker.name()
        ));
        return;
    }

    // What the tool would install, where it can tell us.
    let mut list_exit = None;
    let listed: Vec<AvailableUpdate> = if tool.can_list() {
        let line = oem::command_line(tool, Action::List, opts.include_firmware, &work);
        match cmd::run_raw(&exe, &line, LIST_TIMEOUT)
            .ok()
            .and_then(|o| o.code)
        {
            Some(code) => {
                let exit = oem::interpret_exit(tool, code);
                if let ToolExit::Failed(msg) = &exit {
                    result.notes.push(format!("{}: {msg}.", tool.name()));
                }
                list_exit = Some(exit);
            }
            None => result
                .notes
                .push(format!("{} didn't finish checking.", tool.name())),
        }
        let report = if tool == oem::ToolKind::DellCommandUpdate {
            newest_file(&work, "xml")
                .and_then(|f| std::fs::read_to_string(f).ok())
                .map(|x| oem::parse_dell_report(&x))
        } else {
            newest_file(&work, "json")
                .and_then(|f| std::fs::read_to_string(f).ok())
                .map(|x| oem::parse_hpia_report(&x))
        };
        report
            .unwrap_or_default()
            .into_iter()
            .filter(|u| opts.include_firmware || u.kind == UpdateKind::Driver)
            .collect()
    } else {
        Vec::new()
    };

    if opts.dry_run {
        if tool.can_list() {
            for u in listed {
                result.items.push(ApplyItem {
                    update: u,
                    outcome: Outcome::WouldInstall,
                    detail: Some(format!("from {}", tool.name())),
                    previous_inf: None,
                    previous_version: None,
                    new_inf: None,
                });
            }
        } else {
            result.notes.push(format!(
                "{} checks for updates while it installs them, so it only runs during a real update.",
                tool.name()
            ));
        }
        result.source = format!("{} + {}", result.source, tool.name());
        let _ = std::fs::remove_dir_all(&work);
        return;
    }
    // Nothing to install, or the tool can't work on this PC. A report we
    // couldn't read doesn't stop the install: the exit code decides.
    if matches!(
        list_exit,
        Some(ToolExit::NothingToDo) | Some(ToolExit::Failed(_))
    ) {
        result.source = format!("{} + {}", result.source, tool.name());
        let _ = std::fs::remove_dir_all(&work);
        return;
    }

    if matches!(
        result.restore_point,
        RestorePoint::NotNeeded | RestorePoint::Unavailable
    ) {
        result.restore_point = create_restore_point();
    }

    let line = oem::command_line(tool, Action::Install, opts.include_firmware, &work);
    let exit = match cmd::run_raw(&exe, &line, MAKER_INSTALL_TIMEOUT) {
        Ok(o) => o
            .code
            .map(|c| oem::interpret_exit(tool, c))
            .unwrap_or(ToolExit::Failed(format!("{} was stopped", tool.name()))),
        Err(e) => ToolExit::Failed(format!("{} didn't run: {}", tool.name(), e.describe())),
    };
    result.source = format!("{} + {}", result.source, tool.name());
    std::thread::sleep(Duration::from_secs(5));
    let after = inventory().map(|(_, d)| d).unwrap_or_default();
    let changes = oem::diff_devices(&before, &after);

    let mut rolled_back = false;
    for c in &changes {
        let mut item = ApplyItem {
            update: AvailableUpdate {
                id: format!("{}:{}", tool.name(), c.device),
                title: match &c.new_version {
                    Some(v) => format!("{} {v}", c.device),
                    None => c.device.clone(),
                },
                kind: UpdateKind::Driver,
                device_class: c.class.clone(),
                provider: Some(maker.name().into()),
                hardware_id: None,
                version: c.new_version.clone(),
            },
            outcome: Outcome::Installed,
            detail: Some(format!("from {}", tool.name())),
            previous_inf: c.previous_inf.clone(),
            previous_version: c.previous_version.clone(),
            new_inf: c.new_inf.clone(),
        };
        if let (Some(code), Some(inf)) = (c.broke_with, c.new_inf.as_deref()) {
            if remove_driver_package(inf).is_ok() {
                item.outcome = Outcome::RolledBack;
                item.detail = Some(format!(
                    "the device stopped working (code {code}), so the previous driver was restored"
                ));
                rolled_back = true;
            }
        }
        result.items.push(item);
    }
    // BIOS and firmware don't show up as device driver changes.
    let firmware: Vec<_> = listed
        .into_iter()
        .filter(|u| u.kind == UpdateKind::Firmware)
        .collect();
    match exit {
        ToolExit::Done { reboot } => {
            result.reboot_required |= reboot;
            for u in firmware {
                result.reboot_required = true;
                result.items.push(ApplyItem {
                    update: u,
                    outcome: Outcome::Installed,
                    detail: Some(format!(
                        "from {}; finishes on the next restart",
                        tool.name()
                    )),
                    previous_inf: None,
                    previous_version: None,
                    new_inf: None,
                });
            }
        }
        ToolExit::NothingToDo => {}
        ToolExit::Partial(msg) => {
            result.reboot_required = true;
            result.notes.push(format!("{}: {msg}.", tool.name()));
        }
        ToolExit::Failed(msg) => {
            result.items.push(tool_item(
                tool,
                format!("{} updates", maker.name()),
                Outcome::Failed,
                Some(msg),
            ));
        }
    }
    if rolled_back {
        state.pause_for_days(chrono::Utc::now(), oem::PAUSE_DAYS);
        let _ = state.save();
        result.notes.push(format!(
            "Paused {} updates for {} days because one caused a problem.",
            maker.name(),
            oem::PAUSE_DAYS
        ));
    }
    let _ = std::fs::remove_dir_all(&work);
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

pub(super) fn remove_driver_package(inf: &str) -> Result<(), String> {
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
