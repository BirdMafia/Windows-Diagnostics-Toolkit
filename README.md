# PC Health

[![CI](https://github.com/BirdMafia/Windows-Diagnostics-Toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/BirdMafia/Windows-Diagnostics-Toolkit/actions/workflows/ci.yml)

PC Health checks your computer and tells you, in plain words, what needs fixing before it turns into a problem. It runs on **Windows, macOS and Linux**, sits in the system tray, checks on a schedule, and warns you when something new goes wrong, such as a drive that will be full in a few weeks, a device without a working driver, or security updates that have been waiting too long.

Everything runs locally and read-only. Nothing is uploaded and nothing on the computer is changed.

![Overview with health score and findings](docs/screenshots/overview.png)

| All checks | History and disk forecast |
| --- | --- |
| ![All checks table](docs/screenshots/checks.png) | ![History charts](docs/screenshots/history.png) |

## What it checks

| Check | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Storage, plus a "full in N days" forecast | ✓ | ✓ | ✓ |
| Memory and processor load, with the busiest apps | ✓ | ✓ | ✓ |
| Pending updates, security updates, restart needed | Windows Update | Software Update | apt, dnf, pacman |
| Drivers: broken devices, driver updates, old graphics drivers | Device Manager + Windows Update | Included in macOS updates | Firmware via fwupd |
| Firewall and drive encryption | ✓ (BitLocker) | ✓ (FileVault) | ✓ (ufw, firewalld, LUKS) |
| Antivirus on and up to date | ✓ | n/a | n/a |
| Built-in protections | | Gatekeeper, SIP | AppArmor, SELinux |
| Background services that crashed | Windows services | launchd jobs | systemd units |
| Crashes, unexpected shutdowns, system errors | Event Log | Crash reports | systemd journal |
| Battery wear | ✓ | ✓ | ✓ |
| Startup apps, time since restart, network | ✓ | ✓ | ✓ |

### Automatic driver updates

The **Drivers** tab scans every device and its driver, flags devices with no driver, a problem, or a generic fallback driver (for example a graphics card running on "Microsoft Basic Display Adapter"), and lists available driver updates. With **Keep my drivers up to date automatically** on, PC Health installs them in the background once a day and sends a short notification.

- **Trusted sources only.** Drivers come from Windows Update, which matches them to your exact hardware and only offers Microsoft-signed drivers. On Linux, firmware comes through fwupd and the Linux Vendor Firmware Service. PC Health never downloads drivers from third-party sites.
- **The PC maker's own tool.** On Dell, Lenovo and HP computers, PC Health also runs the maker's official updater after Windows Update, for the BIOS, chipset and laptop drivers that Windows Update often lags on: Dell Command | Update, Lenovo Thin Installer (or Lenovo System Update) and HP Image Assistant. If the tool isn't installed, the Drivers tab links to the maker's download page. PC Health only runs a tool from Program Files that is digitally signed by its maker, never forces a restart, and checks every device afterwards. If one of the maker's drivers breaks a device, PC Health removes it and pauses that maker's updates for 30 days.
- **Safety net.** Before installing, PC Health creates a restore point and backs up the driver being replaced. Afterwards it checks each device. If one stopped working, it removes the new driver so Windows goes back to the old one, and hides that update. Every install can also be undone from the app.
- **The newest graphics drivers.** Graphics card makers ship drivers well before Windows Update does, so PC Health gets them straight from the source: NVIDIA's own driver lookup service and AMD's official driver page (Adrenalin). Intel's download pages refuse automated requests, so Intel graphics keep Windows Update's driver, and the app points Arc and Iris Xe owners to Intel Driver & Support Assistant. Each download must be digitally signed by that company before it runs, and it installs silently without a restart. If a new driver stops the card from working, PC Health puts the old one back and pauses direct graphics updates for 30 days. If AMD changes its page and the newest driver can't be found, nothing is installed and Windows Update's driver stays. Turn it off in the Drivers tab to keep Windows Update's older, very stable version.
- **BIOS and firmware** are off by default, because a failed firmware update can stop a device. When turned on, they install only while the PC is plugged in. Automatic runs wait when the battery is below 30%.
- **One permission prompt.** The installer sets up a small helper, a scheduled task that runs as SYSTEM, so updates install without asking each time. The task runs a copy of PC Health in Program Files that only administrators can change, takes no input from users, and reads its settings from a folder only administrators can write. Signed-in users can start it, but all it can do is install driver updates from Windows Update.

```sh
pchealth drivers scan                  # every device, its driver and status, plus available updates
pchealth drivers apply --dry-run       # what would be installed
pchealth drivers apply                 # install now (administrator or root)
pchealth drivers history               # drivers PC Health installed
pchealth drivers undo oem42.inf        # put the previous driver back (administrator)
pchealth helper install                # set up background installs (Windows, administrator)
```

Every finding comes with a severity (critical, warning or tip) and a "What to do" step written for non-experts.

### Honest results

A check that could not run is shown as **unknown, not healthy**. If the event log needs administrator rights, or the update service is unreachable, the report says so and marks the run incomplete, so a permission problem can never pass for a clean bill of health. The same goes for individual facts: if drive encryption can't be read, it is reported as unknown rather than off.

## Install

Download the installer for your system from [Releases](https://github.com/BirdMafia/Windows-Diagnostics-Toolkit/releases): `.exe` for Windows, `.dmg` for macOS, `.AppImage` or `.deb` for Linux. Early builds are not code-signed yet, so Windows SmartScreen and macOS Gatekeeper will ask you to confirm before opening them.

Closing the window keeps PC Health running in the tray. From the tray menu you can open it, run a check, or quit.

## Command line

The same checks are available as `pchealth`, for scripts and IT work:

```sh
pchealth                       # run all checks, print a summary, save JSON + HTML reports
pchealth --demo                # example data, reads nothing from this computer
pchealth --format json         # full report on stdout
pchealth --no-update-check     # skip the slow update/driver lookup
pchealth --skip battery,events # leave out some checks
pchealth --details             # include computer name, addresses and log messages
pchealth --fail-on warning     # exit 3 if anything needs attention (for monitoring)
pchealth history               # recent runs from local history
```

| Exit code | Meaning |
| --- | --- |
| 0 | All requested checks ran |
| 2 | Some checks could not run; results are partial |
| 3 | A finding met `--fail-on` |
| 1 | Bad input or the report could not be written |

Reports, history and settings are stored in your user data folder under `PC Health` (for example `%LOCALAPPDATA%\PC Health` on Windows). The CLI and the app share the same history.

### Report format

Reports use JSON schema `2.0`. Each check is `{"status": "ok", "data": {...}}`, `{"status": "failed", "error_code": "permission_denied"}`, `{"status": "skipped", "reason": "..."}` or `{"status": "unsupported"}`. Findings carry stable codes such as `DISK_LOW_SPACE`, `DISK_FILLING_UP`, `SECURITY_UPDATES_PENDING`, `DRIVER_PROBLEM` and `FIREWALL_OFF` for automation. The HTML report is a single self-contained file with no scripts or remote assets.

## Privacy

By default, reports leave out the computer name, network addresses and log message text. `--details` (or the matching setting in the app) adds them. This is not anonymization: hardware, app names and timestamps remain, so review a report before sharing it. The update and driver lookup asks your operating system's own update tools, which may contact Microsoft, Apple or your Linux distribution as they normally would. PC Health itself sends nothing anywhere.

## How it's built

```mermaid
flowchart LR
    subgraph core [pchealth-core, Rust]
        C[Collectors per OS] --> S[Snapshot]
        S --> R[Rules and plain-language fixes]
        H[(Local history)] --> F[Disk forecast] --> R
        R --> Rep[Report: JSON and HTML]
    end
    CLI[pchealth CLI] --> core
    App[Desktop app, Tauri 2] --> core
    App --> Tray[Tray, schedule, notifications]
```

- `crates/pchealth-core`: collectors, parsers, rules, history, forecast and report rendering. System tools are run directly with timeouts (never through a shell), and on Windows through read-only PowerShell and CIM queries with no console window.
- `crates/pchealth-cli`: the `pchealth` command.
- `app/`: the desktop app. A Rust backend with a plain HTML, CSS and JavaScript dashboard, no frontend framework.
- `legacy/powershell/`: the original Windows-only PowerShell toolkit this project grew from, still tested in CI.

Parsers for all three systems are pure functions with fixture tests, so the Windows and macOS parsing logic is tested on every platform. CI runs lint and tests on Windows, macOS and Linux, then runs the live checks on each runner. Pushing a `v*` tag builds installers for all three systems.

## Development

```sh
cargo test --workspace
cargo run -p pchealth-cli -- --demo

# Desktop app (Linux needs: libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev)
cd app && npm install && npm run dev
```

## Roadmap

- **App updates and safe cleanups:** update installed apps through winget, Homebrew or the Linux package manager, clear junk files, and manage startup apps, each with undo.
- **Backup check:** warn when Time Machine or File History stops running.
- **Family and small-office view:** see every PC you look after in one place and get alerts on your phone.

## License

MIT. See [LICENSE](LICENSE).
