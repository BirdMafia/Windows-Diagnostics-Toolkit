//! Windows: finds and installs the newest graphics driver from NVIDIA, AMD or
//! Intel. See [`super::gpu`] for where each driver comes from.

use std::path::Path;
use std::time::Duration;

use super::gpu::{self, GpuMaker};
use super::windows::{inventory, ps_literal, remove_driver_package, signature_subject};
use super::*;
use crate::cmd::{self, powershell};

const PAGE_TIMEOUT: Duration = Duration::from_secs(180);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(90 * 60);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PCHealth/0.2";

const FETCH_SCRIPT: &str = r#"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$h = @{}
if ('__REFERER__') { $h['Referer'] = '__REFERER__' }
$r = Invoke-WebRequest -Uri '__URL__' -UseBasicParsing -UserAgent '__UA__' -Headers $h -TimeoutSec 120
[string]$r.Content
"#;

const DOWNLOAD_SCRIPT: &str = r#"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$h = @{}
if ('__REFERER__') { $h['Referer'] = '__REFERER__' }
Invoke-WebRequest -Uri '__URL__' -OutFile '__OUT__' -UseBasicParsing -UserAgent '__UA__' -Headers $h
'ok'
"#;

/// The Adrenalin version AMD records in the display driver's registry key.
const AMD_VERSION_SCRIPT: &str = r#"
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
@(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
  $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
  if ($p -and $p.RadeonSoftwareVersion) { [string]$p.RadeonSoftwareVersion }
}) | Select-Object -First 1
"#;

fn fetch_text(url: &str, referer: &str) -> Result<String, String> {
    let script = FETCH_SCRIPT
        .replace("__REFERER__", &ps_literal(referer))
        .replace("__URL__", &ps_literal(url))
        .replace("__UA__", USER_AGENT);
    cmd::powershell_with_errors(&script, PAGE_TIMEOUT).map_err(|(_, text)| text)
}

fn download(url: &str, referer: &str, out: &Path) -> Result<(), String> {
    let script = DOWNLOAD_SCRIPT
        .replace("__REFERER__", &ps_literal(referer))
        .replace("__URL__", &ps_literal(url))
        .replace("__OUT__", &ps_literal(&out.to_string_lossy()))
        .replace("__UA__", USER_AGENT);
    match cmd::powershell_with_errors(&script, DOWNLOAD_TIMEOUT) {
        Ok(o) if o.trim() == "ok" => Ok(()),
        Ok(_) => Err("the download didn't finish".into()),
        Err((_, text)) => Err(format!("the download failed: {text}")),
    }
}

/// A newer graphics driver for one card.
#[derive(Clone, Debug)]
pub struct GraphicsUpdate {
    pub maker: GpuMaker,
    pub device: Device,
    pub current: String,
    pub latest: String,
    pub url: String,
}

impl GraphicsUpdate {
    fn referer(&self) -> &'static str {
        match self.maker {
            GpuMaker::Amd => gpu::AMD_REFERER,
            _ => "",
        }
    }

    fn install_args(&self) -> &'static str {
        match self.maker {
            GpuMaker::Nvidia => gpu::NVIDIA_INSTALL_ARGS,
            GpuMaker::Amd => gpu::AMD_INSTALL_ARGS,
            GpuMaker::Intel => gpu::INTEL_INSTALL_ARGS,
        }
    }

    fn exit(&self, code: i32) -> Result<bool, String> {
        match self.maker {
            GpuMaker::Nvidia => gpu::nvidia_exit(code),
            m => gpu::installer_exit(m, code),
        }
    }

    pub fn as_update(&self) -> AvailableUpdate {
        AvailableUpdate {
            id: format!("{}:{}", self.maker.name(), self.latest),
            title: format!("{} driver {}", self.device.name, self.latest),
            kind: UpdateKind::Driver,
            device_class: Some("Display".into()),
            provider: Some(self.maker.name().into()),
            hardware_id: self.device.hardware_id.clone(),
            version: Some(self.latest.clone()),
        }
    }
}

fn newer(latest: &str, current: &str) -> bool {
    gpu::compare_versions(latest, current) == std::cmp::Ordering::Greater
}

fn nvidia_update(card: &Device) -> Result<Option<GraphicsUpdate>, String> {
    let current = card
        .driver_version
        .as_deref()
        .and_then(gpu::nvidia_version_from_windows)
        .ok_or("couldn't read the installed NVIDIA driver version")?;
    let products = gpu::parse_nvidia_products(&fetch_text(gpu::NVIDIA_PRODUCTS_URL, "")?);
    let product = gpu::match_product(&products, &card.name)
        .ok_or_else(|| format!("NVIDIA's driver list doesn't include the {}", card.name))?;
    let driver = gpu::parse_nvidia_lookup(&fetch_text(
        &gpu::nvidia_lookup_url(&product.series_id, &product.product_id),
        "",
    )?)
    .ok_or("NVIDIA's driver service gave an unexpected answer")?;
    Ok(newer(&driver.version, &current).then(|| GraphicsUpdate {
        maker: GpuMaker::Nvidia,
        device: card.clone(),
        current,
        latest: driver.version,
        url: driver.url,
    }))
}

fn amd_update(card: &Device) -> Result<Option<GraphicsUpdate>, String> {
    let current = powershell(AMD_VERSION_SCRIPT, Duration::from_secs(60))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("couldn't read the installed AMD Software version")?;
    let (latest, url) = gpu::parse_amd_page(&fetch_text(gpu::AMD_PAGE_URL, "")?)
        .ok_or("couldn't find the newest driver on AMD's download page")?;
    Ok(newer(&latest, &current).then(|| GraphicsUpdate {
        maker: GpuMaker::Amd,
        device: card.clone(),
        current,
        latest,
        url,
    }))
}

fn intel_update(card: &Device) -> Result<Option<GraphicsUpdate>, String> {
    let Some(current) = card
        .driver_version
        .as_deref()
        .and_then(gpu::intel_build_from_windows)
    else {
        // Older Intel graphics: Windows Update's driver is the right one.
        return Ok(None);
    };
    let (latest, url) = gpu::parse_intel_page(&fetch_text(gpu::INTEL_PAGE_URL, "")?)
        .ok_or("couldn't find the newest driver on Intel's download page")?;
    Ok(newer(&latest, &current).then(|| GraphicsUpdate {
        maker: GpuMaker::Intel,
        device: card.clone(),
        current,
        latest,
        url,
    }))
}

/// Newer drivers for each graphics card, plus notes on cards that couldn't
/// be checked. One check per maker, even with two cards from the same maker.
pub fn find_updates(devices: &[Device]) -> (Vec<GraphicsUpdate>, Vec<String>) {
    let mut updates = Vec::new();
    let mut notes = Vec::new();
    let mut seen = Vec::new();
    for card in devices {
        let Some(maker) = gpu::gpu_maker(card) else {
            continue;
        };
        if seen.contains(&maker) || card.error_code.is_some_and(|c| c == 22) {
            continue;
        }
        seen.push(maker);
        let found = match maker {
            GpuMaker::Nvidia => nvidia_update(card),
            GpuMaker::Amd => amd_update(card),
            GpuMaker::Intel => intel_update(card),
        };
        match found {
            Ok(Some(u)) => updates.push(u),
            Ok(None) => {}
            Err(e) => notes.push(format!(
                "Couldn't check for a newer {} graphics driver: {e}. Windows Update's driver stays.",
                maker.name()
            )),
        }
    }
    (updates, notes)
}

fn item(u: &GraphicsUpdate, outcome: Outcome, detail: String) -> ApplyItem {
    ApplyItem {
        update: u.as_update(),
        outcome,
        detail: Some(detail),
        previous_inf: u.device.inf_name.clone(),
        previous_version: u.device.driver_version.clone(),
        new_inf: None,
    }
}

/// Installs the newest graphics drivers, after Windows Update and the PC
/// maker's tool have run.
pub fn apply(opts: &ApplyOptions, result: &mut ApplyResult) {
    if !opts.newest_graphics {
        return;
    }
    let mut state = oem::OemState::load();
    if let Some(until) = state.graphics_paused_until(chrono::Utc::now()) {
        result.notes.push(format!(
            "Direct graphics driver updates are paused until {} because one caused a problem.",
            &until[..10.min(until.len())]
        ));
        return;
    }
    let Some((_, devices)) = inventory() else {
        return;
    };
    let (updates, notes) = find_updates(&devices);
    result.notes.extend(notes);
    if updates.is_empty() {
        return;
    }
    if opts.dry_run {
        for u in &updates {
            result.items.push(item(
                u,
                Outcome::WouldInstall,
                format!("from {}, replacing {}", u.maker.name(), u.current),
            ));
        }
        return;
    }

    let work = paths::shared_dir().join("updater").join("graphics");
    let _ = std::fs::remove_dir_all(&work);
    if std::fs::create_dir_all(&work).is_err() {
        result.notes.push(
            "Installing graphics drivers needs administrator rights; the background updater does it."
                .into(),
        );
        return;
    }
    if matches!(
        result.restore_point,
        RestorePoint::NotNeeded | RestorePoint::Unavailable
    ) {
        result.restore_point = super::windows::create_restore_point();
    }

    for u in &updates {
        let file = work.join(format!(
            "{}-driver.exe",
            u.maker.name().to_ascii_lowercase()
        ));
        if let Err(e) = download(&u.url, u.referer(), &file) {
            result.items.push(item(u, Outcome::Failed, e));
            continue;
        }
        let signed = signature_subject(&file).is_some_and(|(status, subject)| {
            status == "Valid" && subject.to_ascii_lowercase().contains(u.maker.signer())
        });
        if !signed {
            let _ = std::fs::remove_file(&file);
            result.items.push(item(
                u,
                Outcome::Failed,
                format!(
                    "the download isn't signed by {}, so it wasn't installed",
                    u.maker.name()
                ),
            ));
            continue;
        }
        let before = inventory()
            .map(|(_, d)| d)
            .unwrap_or_else(|| devices.clone());
        let exit = match cmd::run_raw(&file, u.install_args(), INSTALL_TIMEOUT) {
            Ok(o) => o
                .code
                .map(|c| u.exit(c))
                .unwrap_or_else(|| Err("the installer was stopped".into())),
            Err(e) => Err(format!("the installer didn't run: {}", e.describe())),
        };
        std::thread::sleep(Duration::from_secs(10));
        let after = inventory().map(|(_, d)| d).unwrap_or_default();
        let change = oem::diff_devices(&before, &after)
            .into_iter()
            .find(|c| c.instance_id == u.device.instance_id);
        let mut it = item(u, Outcome::Installed, format!("from {}", u.maker.name()));
        match (&exit, change) {
            (_, Some(c)) => {
                it.new_inf = c.new_inf.clone();
                it.previous_inf = c.previous_inf.clone();
                it.previous_version = c.previous_version.clone();
                if let (Some(code), Some(inf)) = (c.broke_with, c.new_inf.as_deref()) {
                    if remove_driver_package(inf).is_ok() {
                        it.outcome = Outcome::RolledBack;
                        it.detail = Some(format!(
                            "the graphics card stopped working (code {code}), so the previous driver was restored"
                        ));
                        state.pause_graphics_for_days(chrono::Utc::now(), oem::PAUSE_DAYS);
                        let _ = state.save();
                        result.notes.push(format!(
                            "Paused direct graphics driver updates for {} days.",
                            oem::PAUSE_DAYS
                        ));
                    }
                }
                if let Ok(true) = exit {
                    result.reboot_required = true;
                }
            }
            (Ok(true), None) => {
                result.reboot_required = true;
                it.detail = Some(format!(
                    "from {}; finishes on the next restart",
                    u.maker.name()
                ));
            }
            (Ok(false), None) => {
                it.outcome = Outcome::Failed;
                it.detail = Some("the installer finished but the driver didn't change".into());
            }
            (Err(e), None) => {
                it.outcome = Outcome::Failed;
                it.detail = Some(e.clone());
            }
        }
        result.items.push(it);
        let _ = std::fs::remove_file(&file);
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// Asks each maker's site for its newest driver without installing anything,
/// to confirm the sources still work. NVIDIA is checked with `nvidia_card`.
pub fn check_sources(nvidia_card: &str) -> Vec<(String, Result<String, String>)> {
    let nvidia = (|| {
        let products = gpu::parse_nvidia_products(&fetch_text(gpu::NVIDIA_PRODUCTS_URL, "")?);
        let p = gpu::match_product(&products, nvidia_card).ok_or_else(|| {
            format!(
                "{nvidia_card} not in NVIDIA's list ({} products)",
                products.len()
            )
        })?;
        let d = gpu::parse_nvidia_lookup(&fetch_text(
            &gpu::nvidia_lookup_url(&p.series_id, &p.product_id),
            "",
        )?)
        .ok_or("unexpected answer from NVIDIA's driver service")?;
        Ok(format!("{} {}", d.version, d.url))
    })();
    let amd = fetch_text(gpu::AMD_PAGE_URL, "").and_then(|html| {
        gpu::parse_amd_page(&html)
            .map(|(v, u)| format!("{v} {u}"))
            .ok_or_else(|| format!("no installer link on AMD's page ({} bytes)", html.len()))
    });
    let intel = fetch_text(gpu::INTEL_PAGE_URL, "").and_then(|html| {
        gpu::parse_intel_page(&html)
            .map(|(v, u)| format!("{v} {u}"))
            .ok_or_else(|| format!("no driver link on Intel's page ({} bytes)", html.len()))
    });
    vec![
        ("NVIDIA".into(), nvidia),
        ("AMD".into(), amd),
        ("Intel".into(), intel),
    ]
}
