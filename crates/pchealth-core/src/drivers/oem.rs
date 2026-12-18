//! PC makers' own update tools: Dell Command | Update, Lenovo Thin Installer
//! (or Lenovo System Update) and HP Image Assistant.
//!
//! These cover BIOS, chipset and laptop-specific drivers that Windows Update
//! often lags on. PC Health never downloads drivers itself: it runs the
//! maker's official tool, which fetches and checks the maker's own packages.
//!
//! Before a tool runs with system rights, PC Health checks that it sits in a
//! folder only administrators can change and that it is digitally signed by
//! the maker. Restarts are never forced: every tool runs with its "don't
//! restart" option, and Lenovo packages that would force a restart are left out.
//!
//! The parts here are plain functions so they can be tested on any platform;
//! the Windows module runs them.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{AvailableUpdate, Device, UpdateKind};
use crate::paths;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Maker {
    Dell,
    Lenovo,
    Hp,
}

impl Maker {
    /// Recognises the maker from Windows' "Manufacturer" value.
    pub fn from_manufacturer(manufacturer: &str) -> Option<Maker> {
        let m = manufacturer.trim().to_ascii_lowercase();
        if m.starts_with("dell") || m.starts_with("alienware") {
            Some(Maker::Dell)
        } else if m.starts_with("lenovo") {
            Some(Maker::Lenovo)
        } else if m == "hp" || m.starts_with("hp ") || m.starts_with("hewlett") {
            Some(Maker::Hp)
        } else {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Maker::Dell => "Dell",
            Maker::Lenovo => "Lenovo",
            Maker::Hp => "HP",
        }
    }

    /// The tool PC Health asks people to install when none is found.
    pub fn tool_name(self) -> &'static str {
        match self {
            Maker::Dell => "Dell Command | Update",
            Maker::Lenovo => "Lenovo Thin Installer",
            Maker::Hp => "HP Image Assistant",
        }
    }

    /// The maker's official download page for that tool.
    pub fn tool_url(self) -> &'static str {
        match self {
            Maker::Dell => "https://www.dell.com/support/kbdoc/en-us/000177325/dell-command-update",
            Maker::Lenovo => "https://support.lenovo.com/us/en/solutions/ht037099",
            Maker::Hp => "https://ftp.ext.hp.com/pub/caps-softpaq/cmit/HPIA.html",
        }
    }

    /// Text that must appear in the tool's code-signing certificate subject.
    pub fn signers(self) -> &'static [&'static str] {
        match self {
            Maker::Dell => &["dell"],
            Maker::Lenovo => &["lenovo"],
            Maker::Hp => &["hp inc", "hewlett-packard", "hp development"],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolKind {
    DellCommandUpdate,
    LenovoThinInstaller,
    LenovoSystemUpdate,
    HpImageAssistant,
}

impl ToolKind {
    pub fn maker(self) -> Maker {
        match self {
            ToolKind::DellCommandUpdate => Maker::Dell,
            ToolKind::LenovoThinInstaller | ToolKind::LenovoSystemUpdate => Maker::Lenovo,
            ToolKind::HpImageAssistant => Maker::Hp,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ToolKind::DellCommandUpdate => "Dell Command | Update",
            ToolKind::LenovoThinInstaller => "Lenovo Thin Installer",
            ToolKind::LenovoSystemUpdate => "Lenovo System Update",
            ToolKind::HpImageAssistant => "HP Image Assistant",
        }
    }

    /// Whether the tool can list updates without installing them.
    pub fn can_list(self) -> bool {
        matches!(
            self,
            ToolKind::DellCommandUpdate | ToolKind::HpImageAssistant
        )
    }
}

/// What the scan tells the user about the maker's tool.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MakerToolInfo {
    pub maker: Maker,
    /// The tool found, or the one to install.
    pub tool: String,
    pub installed: bool,
    /// Where to get the tool when it isn't installed.
    pub get_url: Option<String>,
    /// Set when PC Health won't use the tool, for example after an update
    /// from it caused a problem.
    pub paused_until_utc: Option<String>,
}

/// The program folders only administrators can change, as
/// (ProgramFiles, ProgramFiles(x86)).
pub struct ProgramDirs {
    pub program_files: PathBuf,
    pub program_files_x86: Option<PathBuf>,
}

impl ProgramDirs {
    pub fn from_env() -> Self {
        let pf = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
        ProgramDirs {
            program_files: pf,
            program_files_x86: x86,
        }
    }

    fn both(&self) -> Vec<&Path> {
        let mut v = vec![self.program_files.as_path()];
        if let Some(x) = &self.program_files_x86 {
            v.push(x.as_path());
        }
        v
    }
}

/// Places each tool installs itself, best first. All are under Program
/// Files, or PC Health's own locked folder, never a folder users can write to.
pub fn candidates(maker: Maker, dirs: &ProgramDirs) -> Vec<(ToolKind, PathBuf)> {
    let mut v = Vec::new();
    match maker {
        Maker::Dell => {
            for d in dirs.both() {
                v.push((
                    ToolKind::DellCommandUpdate,
                    d.join(r"Dell\CommandUpdate\dcu-cli.exe"),
                ));
            }
        }
        Maker::Lenovo => {
            for d in dirs.both() {
                v.push((
                    ToolKind::LenovoThinInstaller,
                    d.join(r"Lenovo\ThinInstaller\ThinInstaller.exe"),
                ));
            }
            for d in dirs.both() {
                v.push((
                    ToolKind::LenovoSystemUpdate,
                    d.join(r"Lenovo\System Update\tvsu.exe"),
                ));
            }
        }
        Maker::Hp => {
            for d in dirs.both() {
                v.push((
                    ToolKind::HpImageAssistant,
                    d.join(r"HP\HPIA\bin\HPImageAssistant.exe"),
                ));
                v.push((
                    ToolKind::HpImageAssistant,
                    d.join(r"HP\HPIA\HPImageAssistant.exe"),
                ));
                v.push((
                    ToolKind::HpImageAssistant,
                    d.join(r"HP\HP Image Assistant\HPImageAssistant.exe"),
                ));
            }
            v.push((
                ToolKind::HpImageAssistant,
                paths::shared_dir().join(r"tools\HPIA\HPImageAssistant.exe"),
            ));
        }
    }
    v
}

/// The first installed tool for this maker.
pub fn find_tool(maker: Maker, dirs: &ProgramDirs) -> Option<(ToolKind, PathBuf)> {
    candidates(maker, dirs)
        .into_iter()
        .find(|(_, p)| p.is_file())
}

/// True when a code-signing subject belongs to the maker.
pub fn signer_matches(maker: Maker, subject: &str) -> bool {
    let s = subject.to_ascii_lowercase();
    // The organisation is the CN or O field; check the whole subject.
    maker.signers().iter().any(|m| s.contains(m))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Find updates and report them, installing nothing.
    List,
    Install,
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// The tool's command line (after the program name). `work` is a folder in
/// PC Health's locked data folder for reports, logs and downloads.
pub fn command_line(tool: ToolKind, action: Action, include_firmware: bool, work: &Path) -> String {
    match tool {
        ToolKind::DellCommandUpdate => {
            let types = if include_firmware {
                "driver,bios,firmware"
            } else {
                "driver"
            };
            match action {
                Action::List => {
                    format!("/scan -updateType={types} -silent -report={}", quoted(work))
                }
                Action::Install => {
                    let mut s = format!(
                        "/applyUpdates -updateType={types} -reboot=disable -silent -outputLog={}",
                        quoted(&work.join("dcu.log"))
                    );
                    if include_firmware {
                        // Otherwise BIOS updates are skipped when BitLocker is on.
                        s.push_str(" -autoSuspendBitLocker=enable");
                    }
                    s
                }
            }
        }
        ToolKind::HpImageAssistant => {
            let category = if include_firmware {
                "Drivers,BIOS,Firmware"
            } else {
                "Drivers"
            };
            let act = match action {
                Action::List => "List",
                Action::Install => "Install",
            };
            let mut s = format!(
                "/Operation:Analyze /Category:{category} /Selection:All /Action:{act} /Silent /ReportFolder:{} /SoftpaqDownloadFolder:{}",
                quoted(&work.join("report")),
                quoted(&work.join("softpaqs"))
            );
            if action == Action::Install {
                s.push_str(" /AutoCleanup");
            }
            s
        }
        ToolKind::LenovoThinInstaller | ToolKind::LenovoSystemUpdate => {
            // Reboot type 3 packages need a restart but let us postpone it
            // (-noreboot). Types 1, 4 and 5 force a restart or shutdown, so
            // they are never included; most Lenovo BIOS packages are those.
            let mut s = String::from(
                "/CM -search A -action INSTALL -noicon -nolicense -includerebootpackages 3 -noreboot",
            );
            if tool == ToolKind::LenovoThinInstaller {
                // 2 = drivers, 3 = BIOS, 4 = firmware.
                s.push_str(if include_firmware {
                    " -packagetypes 2,3,4"
                } else {
                    " -packagetypes 2"
                });
            }
            let _ = action;
            s
        }
    }
}

/// How a tool's exit code reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolExit {
    Done {
        reboot: bool,
    },
    NothingToDo,
    /// Some updates went in and some didn't.
    Partial(String),
    Failed(String),
}

pub fn interpret_exit(tool: ToolKind, code: i32) -> ToolExit {
    use ToolExit::*;
    match tool {
        ToolKind::DellCommandUpdate => match code {
            0 => Done { reboot: false },
            1 => Done { reboot: true },
            500 => NothingToDo,
            3 => Failed("Dell's tool says this isn't a Dell computer".into()),
            4 => Failed("Dell's tool needs administrator rights".into()),
            5 => Failed("a restart is pending from an earlier update; restart first".into()),
            6 => Failed("Dell's tool is already running".into()),
            7 => Failed("Dell doesn't publish updates for this model".into()),
            501 | 1000 => Failed("Dell's tool couldn't work out the updates".into()),
            503 | 1002 => Failed("Dell's tool couldn't download the updates".into()),
            3000..=3002 => Failed("the Dell Client Management Service isn't running".into()),
            other => Failed(format!("Dell's tool stopped with code {other}")),
        },
        ToolKind::HpImageAssistant => match code {
            0 => Done { reboot: false },
            3010 => Done { reboot: true },
            256 | 257 | 9627 => NothingToDo,
            3011 => Partial("some updates need someone at the computer to install".into()),
            3020 => Partial("some updates failed to install".into()),
            4096 | 4104 => Failed(
                "HP doesn't publish updates for this model through HP Image Assistant".into(),
            ),
            4098 | 4103 => Failed("HP Image Assistant couldn't reach HP's servers".into()),
            9527 => Failed("HP Image Assistant needs administrator rights".into()),
            other => Failed(format!("HP Image Assistant stopped with code {other}")),
        },
        ToolKind::LenovoThinInstaller | ToolKind::LenovoSystemUpdate => match code {
            0 => Done { reboot: false },
            3010 => Done { reboot: true },
            other => Failed(format!("Lenovo's tool stopped with code {other}")),
        },
    }
}

fn kind_for(category: &str, title: &str) -> UpdateKind {
    if super::is_firmware_update(title, Some(category)) {
        UpdateKind::Firmware
    } else {
        UpdateKind::Driver
    }
}

/// Text of each `<tag>…</tag>` directly inside `block`, first match only.
fn xml_field(block: &str, tag: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = lower.find(&open)? + open.len();
    let end = start + lower[start..].find(&close)?;
    let text = block[start..end].trim();
    if text.is_empty() {
        None
    } else {
        Some(xml_unescape(text))
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Dell Command | Update scan report (DCUApplicableUpdates.xml).
pub fn parse_dell_report(xml: &str) -> Vec<AvailableUpdate> {
    let lower = xml.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<update>") {
        let start = pos + i;
        let Some(len) = lower[start..].find("</update>") else {
            break;
        };
        let block = &xml[start..start + len];
        pos = start + len + "</update>".len();
        let Some(name) = xml_field(block, "name") else {
            continue;
        };
        let category = xml_field(block, "type")
            .or_else(|| xml_field(block, "category"))
            .unwrap_or_default();
        out.push(AvailableUpdate {
            id: xml_field(block, "release").unwrap_or_else(|| name.clone()),
            kind: kind_for(&category, &name),
            device_class: Some(category).filter(|c| !c.is_empty()),
            provider: Some("Dell".into()),
            hardware_id: None,
            version: xml_field(block, "version"),
            title: name,
        });
    }
    out
}

fn js(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| match v.get(*k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

/// HP Image Assistant JSON report: `HPIA.Recommendations[]`.
pub fn parse_hpia_report(json: &str) -> Vec<AvailableUpdate> {
    let Ok(v) = serde_json::from_str::<Value>(json.trim_start_matches('\u{feff}')) else {
        return Vec::new();
    };
    let recs = v
        .get("HPIA")
        .and_then(|h| h.get("Recommendations"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    recs.iter()
        .filter_map(|r| {
            let title = js(r, &["Name", "TargetComponent"])?;
            let category = js(r, &["Type", "Category", "TargetComponent"]).unwrap_or_default();
            Some(AvailableUpdate {
                id: js(r, &["SoftPaqID", "SoftPaqId", "SoftpaqId"])
                    .unwrap_or_else(|| title.clone()),
                kind: kind_for(&category, &title),
                device_class: Some(category).filter(|c| !c.is_empty()),
                provider: Some("HP".into()),
                hardware_id: None,
                version: js(r, &["ReferenceVersion", "Version"]),
                title,
            })
        })
        .collect()
}

/// A device whose driver changed during a maker-tool run.
#[derive(Clone, Debug, PartialEq)]
pub struct DriverChange {
    pub instance_id: String,
    pub device: String,
    pub class: Option<String>,
    pub previous_inf: Option<String>,
    pub previous_version: Option<String>,
    pub new_inf: Option<String>,
    pub new_version: Option<String>,
    /// Device Manager code when the device stopped working after the change.
    pub broke_with: Option<u32>,
}

/// Compares the device list before and after a maker-tool run.
pub fn diff_devices(before: &[Device], after: &[Device]) -> Vec<DriverChange> {
    let mut changes = Vec::new();
    for a in after {
        let Some(b) = before.iter().find(|b| b.instance_id == a.instance_id) else {
            continue;
        };
        let inf_changed = a.inf_name.is_some()
            && !a
                .inf_name
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(b.inf_name.as_deref().unwrap_or(""));
        let version_changed = a.driver_version.is_some() && a.driver_version != b.driver_version;
        if !inf_changed && !version_changed {
            continue;
        }
        // 14 = restart needed, 21/22/45 = removing, disabled, unplugged.
        let was_ok = b.error_code.unwrap_or(0) == 0;
        let now = a.error_code.unwrap_or(0);
        let broke_with = (was_ok && ![0, 14, 21, 22, 45].contains(&now)).then_some(now);
        changes.push(DriverChange {
            instance_id: a.instance_id.clone(),
            device: a.name.clone(),
            class: a.class.clone(),
            previous_inf: b.inf_name.clone(),
            previous_version: b.driver_version.clone(),
            new_inf: a.inf_name.clone().filter(|n| super::is_oem_inf(n)),
            new_version: a.driver_version.clone(),
            broke_with,
        });
    }
    changes
}

/// Persistent state for maker tools.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct OemState {
    /// No maker-tool runs before this time, after one of its updates broke a device.
    pub paused_until_utc: Option<String>,
    /// No direct graphics driver installs before this time, after one broke the card.
    #[serde(default)]
    pub graphics_paused_until_utc: Option<String>,
}

fn still_future(until: Option<&str>, now: DateTime<Utc>) -> Option<String> {
    let until = until?;
    let t = DateTime::parse_from_rfc3339(until)
        .ok()?
        .with_timezone(&Utc);
    (t > now).then(|| until.to_string())
}

fn days_from(now: DateTime<Utc>, days: i64) -> String {
    (now + ChronoDuration::days(days)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn state_file() -> PathBuf {
    paths::shared_dir().join("updater").join("oem-state.json")
}

impl OemState {
    pub fn load() -> Self {
        std::fs::read_to_string(state_file())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        crate::report::write_atomic(&state_file(), json.as_bytes())
    }

    /// The pause end, if it is still in the future.
    pub fn paused_until(&self, now: DateTime<Utc>) -> Option<String> {
        still_future(self.paused_until_utc.as_deref(), now)
    }

    pub fn pause_for_days(&mut self, now: DateTime<Utc>, days: i64) {
        self.paused_until_utc = Some(days_from(now, days));
    }

    pub fn graphics_paused_until(&self, now: DateTime<Utc>) -> Option<String> {
        still_future(self.graphics_paused_until_utc.as_deref(), now)
    }

    pub fn pause_graphics_for_days(&mut self, now: DateTime<Utc>, days: i64) {
        self.graphics_paused_until_utc = Some(days_from(now, days));
    }
}

/// Days the maker tool is paused after one of its updates broke a device.
pub const PAUSE_DAYS: i64 = 30;

/// What the scan shows about the maker's tool for this computer.
pub fn tool_info(manufacturer: Option<&str>, dirs: &ProgramDirs) -> Option<MakerToolInfo> {
    let maker = Maker::from_manufacturer(manufacturer?)?;
    let found = find_tool(maker, dirs);
    Some(MakerToolInfo {
        maker,
        tool: found
            .as_ref()
            .map(|(k, _)| k.name())
            .unwrap_or(maker.tool_name())
            .to_string(),
        installed: found.is_some(),
        get_url: found.is_none().then(|| maker.tool_url().to_string()),
        paused_until_utc: OemState::load().paused_until(Utc::now()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makers_from_manufacturer() {
        assert_eq!(Maker::from_manufacturer("Dell Inc."), Some(Maker::Dell));
        assert_eq!(Maker::from_manufacturer("LENOVO"), Some(Maker::Lenovo));
        assert_eq!(Maker::from_manufacturer("HP"), Some(Maker::Hp));
        assert_eq!(Maker::from_manufacturer("Hewlett-Packard"), Some(Maker::Hp));
        assert_eq!(Maker::from_manufacturer("HPE Something"), None);
        assert_eq!(Maker::from_manufacturer("Microsoft Corporation"), None);
        assert_eq!(Maker::from_manufacturer("ASUSTeK COMPUTER INC."), None);
    }

    #[test]
    fn signer_check() {
        assert!(signer_matches(
            Maker::Dell,
            "CN=Dell Inc, O=Dell Inc, L=Round Rock, S=Texas, C=US"
        ));
        assert!(signer_matches(Maker::Hp, "CN=HP Inc., O=HP Inc., C=US"));
        assert!(!signer_matches(Maker::Hp, "CN=Shop Helper LLC"));
        assert!(!signer_matches(Maker::Lenovo, "CN=Dell Inc"));
    }

    #[test]
    fn tools_only_from_protected_folders() {
        let dirs = ProgramDirs {
            program_files: PathBuf::from(r"C:\Program Files"),
            program_files_x86: Some(PathBuf::from(r"C:\Program Files (x86)")),
        };
        for maker in [Maker::Dell, Maker::Lenovo, Maker::Hp] {
            for (_, p) in candidates(maker, &dirs) {
                let s = p.to_string_lossy().to_string();
                assert!(
                    s.starts_with(r"C:\Program Files") || p.starts_with(paths::shared_dir()),
                    "{s}"
                );
            }
        }
    }

    #[test]
    fn command_lines() {
        let work = Path::new(r"C:\ProgramData\PC Health\updater\oem");
        let dell = command_line(ToolKind::DellCommandUpdate, Action::Install, false, work);
        assert!(dell.contains("-updateType=driver "));
        assert!(dell.contains("-reboot=disable"));
        assert!(!dell.contains("bios"));
        let dell_fw = command_line(ToolKind::DellCommandUpdate, Action::Install, true, work);
        assert!(
            dell_fw.contains("driver,bios,firmware") && dell_fw.contains("autoSuspendBitLocker")
        );
        let scan = command_line(ToolKind::DellCommandUpdate, Action::List, false, work);
        assert!(
            scan.starts_with("/scan")
                && scan.contains(r#"-report="C:\ProgramData\PC Health\updater\oem""#)
        );
        let hp = command_line(ToolKind::HpImageAssistant, Action::List, false, work);
        assert!(
            hp.contains("/Category:Drivers /")
                && hp.contains("/Action:List")
                && hp.contains("/Silent")
        );
        assert!(!hp.contains("AutoCleanup"));
        let lenovo = command_line(ToolKind::LenovoThinInstaller, Action::Install, false, work);
        assert!(lenovo.contains("-includerebootpackages 3 -noreboot"));
        assert!(lenovo.contains("-packagetypes 2") && !lenovo.contains("2,3"));
        let su = command_line(ToolKind::LenovoSystemUpdate, Action::Install, true, work);
        assert!(!su.contains("packagetypes"));
    }

    #[test]
    fn exit_codes() {
        assert_eq!(
            interpret_exit(ToolKind::DellCommandUpdate, 1),
            ToolExit::Done { reboot: true }
        );
        assert_eq!(
            interpret_exit(ToolKind::DellCommandUpdate, 500),
            ToolExit::NothingToDo
        );
        assert!(matches!(
            interpret_exit(ToolKind::DellCommandUpdate, 5),
            ToolExit::Failed(_)
        ));
        assert_eq!(
            interpret_exit(ToolKind::HpImageAssistant, 256),
            ToolExit::NothingToDo
        );
        assert!(matches!(
            interpret_exit(ToolKind::HpImageAssistant, 3020),
            ToolExit::Partial(_)
        ));
        assert!(matches!(
            interpret_exit(ToolKind::LenovoThinInstaller, 1),
            ToolExit::Failed(_)
        ));
    }

    #[test]
    fn dell_report() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<updates>
  <update>
    <release>9XKWG</release>
    <name>Intel Chipset Device Software</name>
    <version>10.1.19444.8378</version>
    <date>2025-02-11</date>
    <urgency>Recommended</urgency>
    <type>Driver</type>
    <category>Chipset</category>
  </update>
  <update>
    <release>R7FJ2</release>
    <name>Dell Latitude 5440 System BIOS</name>
    <version>1.21.0</version>
    <urgency>Urgent</urgency>
    <type>BIOS</type>
    <category>BIOS</category>
  </update>
  <update><release>X</release></update>
</updates>"#;
        let u = parse_dell_report(xml);
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].title, "Intel Chipset Device Software");
        assert_eq!(u[0].kind, UpdateKind::Driver);
        assert_eq!(u[0].id, "9XKWG");
        assert_eq!(u[1].kind, UpdateKind::Firmware);
        assert!(parse_dell_report("not xml").is_empty());
    }

    #[test]
    fn hpia_report() {
        let json = r#"{"HPIA":{"HPIAOperation":"Analyze","ExitCode":0,"Recommendations":[
          {"Name":"Realtek Audio Driver","TargetComponent":"Audio","Type":"Drivers","SoftPaqID":"sp150123","ReferenceVersion":"6.0.9600.1","RecommendationValue":"Recommended"},
          {"Name":"HP EliteBook 840 G9 System BIOS","Type":"BIOS","SoftPaqID":"sp151000","ReferenceVersion":"01.12.00"}
        ]}}"#;
        let u = parse_hpia_report(json);
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].id, "sp150123");
        assert_eq!(u[0].kind, UpdateKind::Driver);
        assert_eq!(u[1].kind, UpdateKind::Firmware);
        assert!(parse_hpia_report("{}").is_empty());
    }

    fn dev(id: &str, inf: &str, ver: &str, code: u32) -> Device {
        Device {
            name: format!("Device {id}"),
            instance_id: id.into(),
            inf_name: Some(inf.into()),
            driver_version: Some(ver.into()),
            error_code: Some(code),
            ..Default::default()
        }
    }

    #[test]
    fn device_diff() {
        let before = vec![
            dev("A", "oem3.inf", "1.0", 0),
            dev("B", "oem4.inf", "2.0", 0),
            dev("C", "oem5.inf", "3.0", 0),
        ];
        let after = vec![
            dev("A", "oem3.inf", "1.0", 0),
            dev("B", "oem9.inf", "2.1", 0),
            dev("C", "oem10.inf", "3.1", 43),
        ];
        let d = diff_devices(&before, &after);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].new_inf.as_deref(), Some("oem9.inf"));
        assert_eq!(d[0].previous_version.as_deref(), Some("2.0"));
        assert_eq!(d[0].broke_with, None);
        assert_eq!(d[1].broke_with, Some(43));
        // A restart-needed code is not breakage.
        let after = vec![dev("B", "oem9.inf", "2.1", 14)];
        assert_eq!(diff_devices(&before, &after)[0].broke_with, None);
    }

    #[test]
    fn pause_window() {
        let now = Utc::now();
        let mut s = OemState::default();
        assert_eq!(s.paused_until(now), None);
        s.pause_for_days(now, PAUSE_DAYS);
        assert!(s.paused_until(now).is_some());
        assert!(s
            .paused_until(now + ChronoDuration::days(PAUSE_DAYS + 1))
            .is_none());
        assert!(s.graphics_paused_until(now).is_none());
        s.pause_graphics_for_days(now, PAUSE_DAYS);
        assert!(s.graphics_paused_until(now).is_some());
    }
}
