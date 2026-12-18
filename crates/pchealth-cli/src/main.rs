//! `pchealth`: run PC health checks from a terminal or script.
//!
//! Exit codes: 0 all checks ran, 2 some checks failed (partial results),
//! 3 a finding met `--fail-on`, 1 bad input or could not write output.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pchealth_core::collect::Options;
use pchealth_core::drivers::{self, ApplyOptions, DeviceStatus, Outcome};
use pchealth_core::history::History;
use pchealth_core::model::{Severity, CHECK_IDS};
use pchealth_core::rules::Thresholds;
use pchealth_core::{demo, paths, report};

#[derive(Parser)]
#[command(
    name = "pchealth",
    version,
    about = "Read-only PC health checks for Windows, macOS and Linux"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    check: CheckArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Run the checks (the default).
    Check(CheckArgs),
    /// Scan devices and install driver updates.
    #[command(subcommand)]
    Drivers(DriversCmd),
    /// Set up the background helper that installs drivers without prompts (Windows, needs admin).
    #[command(subcommand)]
    Helper(HelperCmd),
    /// Show recent runs from local history.
    History {
        /// How many runs to show.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Print JSON Lines instead of a table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DriversCmd {
    /// List every device, its driver and its status, and look up updates.
    Scan {
        /// Skip the update lookup (faster, no network).
        #[arg(long)]
        no_lookup: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Install driver updates from the system's trusted update service (needs admin or root).
    Apply {
        /// Show what would be installed without installing.
        #[arg(long)]
        dry_run: bool,
        /// Also install BIOS and firmware updates.
        #[arg(long)]
        include_firmware: bool,
        /// Keep Windows Update's graphics driver instead of the newest from NVIDIA, AMD or Intel.
        #[arg(long)]
        no_newest_graphics: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove a driver PC Health installed so Windows goes back to the previous one (needs admin).
    Undo {
        /// The driver package, e.g. oem42.inf, as shown by `pchealth drivers history`.
        inf: String,
    },
    /// Show drivers PC Health has installed.
    History,
    /// Check that NVIDIA, AMD and Intel still publish their newest graphics driver where PC Health looks (Windows).
    CheckGraphicsSources {
        /// The NVIDIA card to look up.
        #[arg(long, default_value = "NVIDIA GeForce RTX 4070")]
        nvidia_card: String,
    },
    /// Set what the background helper installs (needs admin).
    Policy {
        /// Also install BIOS and firmware updates.
        #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
        include_firmware: Option<bool>,
        /// Install the newest graphics driver from NVIDIA, AMD or Intel.
        #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
        newest_graphics: Option<bool>,
    },
}

#[derive(Subcommand)]
enum HelperCmd {
    /// Install or refresh the helper (run as administrator).
    Install,
    /// Remove the helper (run as administrator).
    Uninstall,
    /// Show whether the helper is set up.
    Status,
    /// Ask the helper to install driver updates now.
    Run,
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum Format {
    /// Summary on screen, JSON and HTML files saved.
    Text,
    /// Full JSON report on stdout, nothing saved.
    Json,
    /// No screen output, JSON and HTML files saved.
    Files,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Warning,
    Critical,
}

#[derive(clap::Args, Clone)]
struct CheckArgs {
    /// Use built-in synthetic data. Reads nothing from this computer.
    #[arg(long)]
    demo: bool,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Folder for the JSON and HTML reports.
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// Include computer name, network addresses and event messages.
    #[arg(long)]
    details: bool,
    /// Hours of system logs to scan (1 to 168).
    #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=168))]
    event_hours: u32,
    /// Most log samples to keep (1 to 100).
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=100))]
    event_limit: u16,
    /// Don't ask the update service for pending updates (faster, no network).
    #[arg(long)]
    no_update_check: bool,
    /// Checks to skip, comma separated.
    #[arg(long, value_delimiter = ',', value_parser = check_id)]
    skip: Vec<String>,
    /// Don't save this run to local history.
    #[arg(long)]
    no_history: bool,
    /// Exit with code 3 when a finding is at least this severe.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
}

fn check_id(s: &str) -> Result<String, String> {
    let s = s.trim().to_ascii_lowercase();
    if CHECK_IDS.contains(&s.as_str()) {
        Ok(s)
    } else {
        Err(format!(
            "unknown check; expected one of: {}",
            CHECK_IDS.join(", ")
        ))
    }
}

fn main() -> ExitCode {
    // The background helper's scheduled task starts us with this one argument.
    if std::env::args().nth(1).as_deref() == Some(drivers::RUN_UNATTENDED_ARG) {
        let r = drivers::run_unattended();
        return ExitCode::from(if r.error.is_some() { 1 } else { 0 });
    }
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Drivers(cmd)) => drivers_cmd(cmd),
        Some(Command::Helper(cmd)) => helper_cmd(cmd),
        Some(Command::History { limit, json }) => show_history(limit, json),
        Some(Command::Check(args)) => run_check(args),
        None => run_check(cli.check),
    }
}

fn run_check(args: CheckArgs) -> ExitCode {
    let history = History::new(paths::history_file());
    let report = if args.demo {
        demo::report()
    } else {
        let opts = Options {
            details: args.details,
            event_hours: args.event_hours,
            event_limit: args.event_limit as usize,
            check_updates: !args.no_update_check,
            skip: args.skip.clone(),
        };
        if args.format == Format::Text {
            eprintln!("Checking this computer. The update check can take a minute...");
        }
        report::run_live(&opts, Some(&history), &Thresholds::default())
    };

    if !args.demo && !args.no_history {
        if let Err(e) = report::record(&history, &report) {
            eprintln!(
                "warning: could not save history to {}: {e}",
                history.path().display()
            );
        }
    }

    match args.format {
        Format::Json => println!("{}", report::to_json(&report)),
        Format::Text | Format::Files => {
            let dir = args.out.clone().unwrap_or_else(paths::reports_dir);
            match report::write_outputs(&report, &dir, true, true) {
                Ok(files) => {
                    if args.format == Format::Text {
                        print!("{}", report::text_summary(&report));
                        println!();
                        for f in files {
                            println!("Saved {}", f.display());
                        }
                    }
                }
                Err(e) => {
                    eprintln!("error: could not write reports to {}: {e}", dir.display());
                    return ExitCode::from(1);
                }
            }
        }
    }

    let threshold = args.fail_on.map(|f| match f {
        FailOn::Warning => Severity::Warning,
        FailOn::Critical => Severity::Critical,
    });
    if let Some(min) = threshold {
        if report.assessment.findings.iter().any(|f| f.severity >= min) {
            return ExitCode::from(3);
        }
    }
    ExitCode::from(report::exit_code(&report) as u8)
}

fn show_history(limit: usize, json: bool) -> ExitCode {
    let entries = History::new(paths::history_file()).load();
    let start = entries.len().saturating_sub(limit);
    if entries.is_empty() {
        println!("No history yet. Run `pchealth` to record the first check.");
        return ExitCode::SUCCESS;
    }
    for e in &entries[start..] {
        if json {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        } else {
            println!(
                "{}  score {:>3}  {:<15}  {}",
                e.generated_utc,
                e.score,
                e.overall_label(),
                if e.finding_codes.is_empty() {
                    "-".to_string()
                } else {
                    e.finding_codes.join(", ")
                }
            );
        }
    }
    ExitCode::SUCCESS
}

trait OverallLabel {
    fn overall_label(&self) -> &'static str;
}

impl OverallLabel for pchealth_core::history::HistoryEntry {
    fn overall_label(&self) -> &'static str {
        self.overall.label()
    }
}

fn drivers_cmd(cmd: DriversCmd) -> ExitCode {
    match cmd {
        DriversCmd::Scan { no_lookup, json } => {
            if !json && !no_lookup {
                eprintln!(
                    "Scanning devices and asking for driver updates. This can take a minute..."
                );
            }
            let scan = match drivers::scan(!no_lookup) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: could not scan devices: {}", e.describe());
                    return ExitCode::from(1);
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&scan).unwrap_or_default()
                );
                return ExitCode::SUCCESS;
            }
            let c = &scan.computer;
            if c.manufacturer.is_some() || c.model.is_some() {
                println!(
                    "{} {}",
                    c.manufacturer.as_deref().unwrap_or(""),
                    c.model.as_deref().unwrap_or("")
                );
            }
            println!(
                "{} devices: {} without a driver, {} with a problem, {} on a generic driver",
                scan.devices.len(),
                scan.count(DeviceStatus::NoDriver),
                scan.count(DeviceStatus::Problem),
                scan.count(DeviceStatus::GenericDriver)
            );
            for d in scan
                .devices
                .iter()
                .filter(|d| d.status != Some(DeviceStatus::Ok))
            {
                println!(
                    "  ! {} ({})",
                    d.name,
                    d.problem.as_deref().unwrap_or("needs attention")
                );
            }
            match &scan.updates {
                Some(u) if u.is_empty() => println!("No driver updates waiting ({}).", scan.source),
                Some(u) => {
                    println!("{} updates from {}:", u.len(), scan.source);
                    for x in u {
                        let tag = if x.kind == drivers::UpdateKind::Firmware {
                            " [firmware]"
                        } else {
                            ""
                        };
                        println!("  - {}{tag}", x.title);
                    }
                }
                None => println!(
                    "{}",
                    scan.updates_note
                        .as_deref()
                        .unwrap_or("No update information.")
                ),
            }
            if let Some(t) = &scan.maker_tool {
                if let Some(until) = &t.paused_until_utc {
                    println!("{} updates are paused until {until}.", t.tool);
                } else if t.installed {
                    println!("{} is installed; the updater also uses it.", t.tool);
                } else if let Some(url) = &t.get_url {
                    println!(
                        "Install {} for BIOS and driver updates from the PC maker: {url}",
                        t.tool
                    );
                }
            }
            ExitCode::SUCCESS
        }
        DriversCmd::Apply {
            dry_run,
            include_firmware,
            no_newest_graphics,
            json,
        } => {
            let r = drivers::apply(&ApplyOptions {
                include_firmware,
                newest_graphics: !no_newest_graphics,
                dry_run,
            });
            if let Err(e) = drivers::record(&r) {
                if !dry_run {
                    eprintln!("warning: could not save the result: {e}");
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            } else {
                for i in &r.items {
                    let label = match i.outcome {
                        Outcome::Installed => "installed",
                        Outcome::WouldInstall => "would install",
                        Outcome::Skipped => "skipped",
                        Outcome::Failed => "failed",
                        Outcome::RolledBack => "undone",
                    };
                    match &i.detail {
                        Some(d) => println!("[{label}] {} ({d})", i.update.title),
                        None => println!("[{label}] {}", i.update.title),
                    }
                }
                for n in &r.notes {
                    println!("note: {n}");
                }
                println!("{}", r.summary());
            }
            ExitCode::from(if r.error.is_some() || r.count(Outcome::Failed) > 0 {
                1
            } else {
                0
            })
        }
        DriversCmd::Undo { inf } => match drivers::undo(&inf) {
            Ok(()) => {
                println!("Removed {inf}. Windows is back on the previous driver.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        DriversCmd::History => {
            let h = drivers::load_history();
            if h.is_empty() {
                println!("PC Health hasn't installed any drivers yet.");
            }
            for e in h {
                println!(
                    "{}  {}  {}{}",
                    e.installed_utc,
                    e.new_inf.as_deref().unwrap_or("-"),
                    e.title,
                    if e.undone { "  (undone)" } else { "" }
                );
            }
            ExitCode::SUCCESS
        }
        DriversCmd::CheckGraphicsSources { nvidia_card } => {
            #[cfg(windows)]
            {
                let mut ok = true;
                for (maker, r) in drivers::check_graphics_sources(&nvidia_card) {
                    match r {
                        Ok(found) => println!("{maker}: {found}"),
                        Err(e) => {
                            ok = false;
                            println!("{maker}: FAILED: {e}");
                        }
                    }
                }
                ExitCode::from(if ok { 0 } else { 1 })
            }
            #[cfg(not(windows))]
            {
                let _ = nvidia_card;
                println!("Graphics drivers are downloaded directly only on Windows.");
                ExitCode::SUCCESS
            }
        }
        DriversCmd::Policy {
            include_firmware,
            newest_graphics,
        } => {
            let mut policy = drivers::Policy::load();
            if let Some(v) = include_firmware {
                policy.include_firmware = v;
            }
            if let Some(v) = newest_graphics {
                policy.newest_graphics = v;
            }
            println!(
                "BIOS and firmware: {}. Newest graphics drivers: {}.",
                if policy.include_firmware { "on" } else { "off" },
                if policy.newest_graphics { "on" } else { "off" }
            );
            match policy.save() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: could not save the policy (run as administrator): {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

#[cfg(windows)]
fn helper_cmd(cmd: HelperCmd) -> ExitCode {
    use pchealth_core::drivers::helper;
    let result = match cmd {
        HelperCmd::Install => std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| helper::install(&exe)),
        HelperCmd::Uninstall => helper::uninstall(),
        HelperCmd::Status => {
            println!("{:?}", helper::status());
            Ok(())
        }
        HelperCmd::Run => helper::start(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn helper_cmd(_cmd: HelperCmd) -> ExitCode {
    eprintln!("The background helper is only needed on Windows. On Linux, fwupd asks for permission itself.");
    ExitCode::from(1)
}
