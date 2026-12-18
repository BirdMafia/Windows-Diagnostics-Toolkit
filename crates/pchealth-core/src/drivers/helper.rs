//! The Windows background helper: a scheduled task that runs as SYSTEM so
//! driver updates can install without a permission prompt each time.
//!
//! Security model:
//! - The task runs a copy of PC Health placed in Program Files, which only
//!   administrators can change. It never runs the user's own copy, which may
//!   live in a folder the user can write to.
//! - The task takes no input from the user. Its only settings live in a
//!   ProgramData folder that only administrators and SYSTEM can write.
//! - Signed-in users may start the task, but it can only do one thing:
//!   install driver updates offered by Windows Update.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cmd::{self, powershell};
use crate::paths;

pub const TASK: &str = r"\PC Health\Driver Updater";
use super::RUN_UNATTENDED_ARG as RUN_ARG;

pub fn helper_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("PC Health Updater")
}

fn helper_exe() -> PathBuf {
    helper_dir().join("pchealth-updater.exe")
}

fn version_file() -> PathBuf {
    paths::shared_dir()
        .join("updater")
        .join("helper-version.txt")
}

#[derive(Clone, Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HelperStatus {
    NotInstalled,
    /// Installed by an older version of PC Health; setup should run again.
    Outdated,
    Ready,
}

pub fn status() -> HelperStatus {
    let registered = cmd::run(
        "schtasks.exe",
        &["/Query", "/TN", TASK],
        Duration::from_secs(30),
    )
    .map(|o| o.success())
    .unwrap_or(false);
    if !registered || !helper_exe().is_file() {
        return HelperStatus::NotInstalled;
    }
    let installed = std::fs::read_to_string(version_file()).unwrap_or_default();
    if installed.trim() == crate::report::TOOL_VERSION {
        HelperStatus::Ready
    } else {
        HelperStatus::Outdated
    }
}

/// Starts the helper task. Returns once Windows has started it.
pub fn start() -> Result<(), String> {
    let out = cmd::run(
        "schtasks.exe",
        &["/Run", "/TN", TASK],
        Duration::from_secs(30),
    )
    .map_err(|e| e.describe().to_string())?;
    if out.success() {
        Ok(())
    } else {
        Err(format!(
            "Windows would not start the driver updater: {}",
            out.stderr.trim()
        ))
    }
}

fn ps(s: &str) -> String {
    s.replace('\'', "''")
}

/// Installs or refreshes the helper. Must run as administrator.
/// `source_exe` is the PC Health binary to copy; it must handle [`RUN_ARG`].
pub fn install(source_exe: &Path) -> Result<(), String> {
    let dir = helper_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let target = helper_exe();
    std::fs::copy(source_exe, &target).map_err(|e| format!("could not copy the helper: {e}"))?;

    let updater_dir = paths::shared_dir().join("updater");
    std::fs::create_dir_all(&updater_dir).map_err(|e| e.to_string())?;
    // A fresh, protected ACL: SYSTEM and Administrators full control, Users
    // read only. This drops the ProgramData default (users may create files)
    // and any rules added by whoever created the folder first.
    let script = format!(
        r#"
try {{
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($entry in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {{
  $sid = New-Object System.Security.Principal.SecurityIdentifier $entry[0]
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $entry[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}}
$acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
[System.IO.Directory]::SetAccessControl('{dir}', $acl)
# Anything already inside (for example, created before setup) now inherits the locked folder's rules.
if (@([System.IO.Directory]::EnumerateFileSystemEntries('{dir}')).Count -gt 0) {{
  & icacls.exe '{dir}\*' /setowner '*S-1-5-32-544' /T /C | Out-Null
  & icacls.exe '{dir}\*' /reset /T /C | Out-Null
}}
$svc = New-Object -ComObject Schedule.Service; $svc.Connect()
$root = $svc.GetFolder('\')
try {{ $folder = $root.GetFolder('PC Health') }} catch {{ $folder = $root.CreateFolder('PC Health') }}
$def = $svc.NewTask(0)
$def.RegistrationInfo.Description = 'Installs driver updates from Windows Update for PC Health. Started by the PC Health app.'
$def.Settings.ExecutionTimeLimit = 'PT2H'
$def.Settings.MultipleInstances = 2
$def.Settings.DisallowStartIfOnBatteries = $false
$def.Settings.StopIfGoingOnBatteries = $false
$def.Settings.StartWhenAvailable = $true
$def.Principal.UserId = 'S-1-5-18'
$def.Principal.LogonType = 5
$def.Principal.RunLevel = 1
$act = $def.Actions.Create(0)
$act.Path = '{exe}'
$act.Arguments = '{arg}'
# SYSTEM and Administrators: full control. Authenticated users: read and run.
[void]$folder.RegisterTaskDefinition('Driver Updater', $def, 6, 'SYSTEM', $null, 5, 'D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)')
'ok'
}} catch {{
  'error: ' + $_.Exception.Message + ' (script line ' + $_.InvocationInfo.ScriptLineNumber + ')'
}}
"#,
        dir = ps(&updater_dir.to_string_lossy()),
        exe = ps(&target.to_string_lossy()),
        arg = RUN_ARG,
    );
    let out = cmd::powershell_with_errors(&script, Duration::from_secs(120)).map_err(
        |(code, text)| format!("could not register the task: {} {text}", code.describe()),
    )?;
    let answer = out.trim();
    if answer != "ok" {
        return Err(format!("could not register the task: {answer}"));
    }
    std::fs::write(version_file(), crate::report::TOOL_VERSION).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let _ = cmd::run(
        "schtasks.exe",
        &["/Delete", "/TN", TASK, "/F"],
        Duration::from_secs(30),
    );
    let _ = std::fs::remove_dir_all(helper_dir());
    let _ = std::fs::remove_file(version_file());
    Ok(())
}

/// Runs `exe args...` as administrator, showing one Windows permission prompt.
/// Returns the program's exit code, or an error if the prompt was declined.
pub fn run_elevated(exe: &Path, args: &[&str]) -> Result<i32, String> {
    let arg_list = args
        .iter()
        .map(|a| format!("'{}'", ps(a)))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "try {{ $p = Start-Process -FilePath '{}' -ArgumentList {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; [string]$p.ExitCode }} catch {{ 'declined' }}",
        ps(&exe.to_string_lossy()),
        if arg_list.is_empty() { "@()".to_string() } else { arg_list }
    );
    let out = powershell(&script, Duration::from_secs(3 * 60 * 60))
        .map_err(|e| e.describe().to_string())?;
    match out.trim() {
        "declined" => Err("The permission prompt was declined.".into()),
        code => code
            .parse()
            .map_err(|_| "unexpected answer from Windows".to_string()),
    }
}
