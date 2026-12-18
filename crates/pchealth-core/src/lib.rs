//! PC Health core: read-only health checks for Windows, macOS and Linux.
//!
//! ```no_run
//! use pchealth_core::{collect::Options, report, rules::Thresholds};
//! let r = report::run_live(&Options::default(), None, &Thresholds::default());
//! println!("{}", report::text_summary(&r));
//! ```

pub mod cmd;
pub mod collect;
pub mod demo;
pub mod drivers;
pub mod history;
pub mod html;
pub mod model;
pub mod parse;
pub mod paths;
pub mod report;
pub mod rules;
