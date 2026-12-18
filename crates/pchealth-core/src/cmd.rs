//! Running system tools with a timeout and no console window.

use std::io::{ErrorKind, Read};
use std::process::{Command, Stdio};
use std::time::Duration;

use wait_timeout::ChildExt;

use crate::model::ErrorCode;

#[derive(Debug, Clone)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Runs `program` and captures its output. Never goes through a shell.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, ErrorCode> {
    run_without_env(program, args, timeout, &[])
}

/// Like [`run`], but the child does not inherit the named environment variables.
fn run_without_env(
    program: &str,
    args: &[&str],
    timeout: Duration,
    remove_env: &[&str],
) -> Result<Output, ErrorCode> {
    let mut command = Command::new(program);
    for name in remove_env {
        command.env_remove(name);
    }
    command.args(args);
    finish(command, timeout)
}

/// Runs `program` with a command line passed exactly as given, for Windows
/// tools that parse their own quoting (for example `/Folder:"C:\a b"`).
#[cfg(windows)]
pub fn run_raw(
    program: &std::path::Path,
    raw_args: &str,
    timeout: Duration,
) -> Result<Output, ErrorCode> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new(program);
    command.raw_arg(raw_args);
    finish(command, timeout)
}

fn finish(mut command: Command, timeout: Duration) -> Result<Output, ErrorCode> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .env("LANG", "C");
    hide_window(&mut command);
    let mut child = command.spawn().map_err(|e| match e.kind() {
        ErrorKind::NotFound => ErrorCode::CommandNotFound,
        ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        _ => ErrorCode::CollectionFailed,
    })?;

    // Drain both pipes on threads so a chatty tool cannot block on a full pipe.
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });

    let status = match child.wait_timeout(timeout) {
        Ok(Some(status)) => status,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ErrorCode::Timeout);
        }
        Err(_) => return Err(ErrorCode::CollectionFailed),
    };
    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
    Ok(Output {
        code: status.code(),
        stdout,
        stderr,
    })
}

/// True when a tool's error text says it lacked privileges.
pub fn looks_like_permission_error(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("permission denied")
        || t.contains("access is denied")
        || t.contains("access denied")
        || t.contains("must be root")
        || t.contains("operation not permitted")
        || t.contains("requires elevation")
        || t.contains("unauthorizedaccess")
}

#[cfg(windows)]
fn hide_window(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_command: &mut Command) {}

/// Runs a Windows PowerShell script and returns its stdout.
///
/// The script is passed with `-EncodedCommand` so no quoting can break it.
#[cfg(windows)]
pub fn powershell(script: &str, timeout: Duration) -> Result<String, ErrorCode> {
    powershell_with_errors(script, timeout).map_err(|(code, _)| code)
}

/// Like [`powershell`], but a failure also carries PowerShell's error text.
#[cfg(windows)]
pub fn powershell_with_errors(
    script: &str,
    timeout: Duration,
) -> Result<String, (ErrorCode, String)> {
    use base64::Engine;
    let full = format!(
        "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; \
         [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"
    );
    let utf16: Vec<u8> = full.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    // PSModulePath is dropped so Windows PowerShell builds its own. When PC Health
    // is started from PowerShell 7, the inherited value points at modules that
    // Windows PowerShell 5.1 cannot load (for example, Set-Acl fails).
    let out = run_without_env(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ],
        timeout,
        &["PSModulePath"],
    )
    .map_err(|code| (code, String::new()))?;
    if !out.success() {
        let code = if looks_like_permission_error(&out.stderr) {
            ErrorCode::PermissionDenied
        } else {
            ErrorCode::CollectionFailed
        };
        let text = out
            .stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(6)
            .collect::<Vec<_>>()
            .join(" ");
        return Err((code, text));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_tool_is_reported_as_missing() {
        let err = run("pchealth-no-such-tool", &[], Duration::from_secs(2)).unwrap_err();
        assert_eq!(err, ErrorCode::CommandNotFound);
    }

    #[test]
    fn permission_text_detection() {
        assert!(looks_like_permission_error("ERROR: Access is denied."));
        assert!(looks_like_permission_error(
            "ufw: You need to be root"
                .replace("You need to be root", "must be root")
                .as_str()
        ));
        assert!(!looks_like_permission_error("all good"));
    }

    #[cfg(unix)]
    #[test]
    fn slow_tool_times_out() {
        let err = run("sleep", &["5"], Duration::from_millis(200)).unwrap_err();
        assert_eq!(err, ErrorCode::Timeout);
    }
}
