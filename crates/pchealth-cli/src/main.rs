//! `pchealth`: run PC health checks from a terminal or script.
//!
//! Exit codes: 0 all checks ran, 2 some checks failed (partial results),
//! 3 a finding met `--fail-on`, 1 bad input or could not write output.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pchealth_core::collect::Options;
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
    let cli = Cli::parse();
    match cli.command {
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
