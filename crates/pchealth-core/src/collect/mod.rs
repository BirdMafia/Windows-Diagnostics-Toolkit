//! Live, read-only collection. Each check runs on its own thread and is timed.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::model::*;

mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

#[derive(Clone, Debug)]
pub struct Options {
    /// Include host names, addresses and event messages.
    pub details: bool,
    pub event_hours: u32,
    pub event_limit: usize,
    /// Ask the update service for pending updates (can take a while and uses the network).
    pub check_updates: bool,
    /// Check ids to skip, e.g. "events".
    pub skip: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            details: false,
            event_hours: 24,
            event_limit: 20,
            check_updates: true,
            skip: Vec::new(),
        }
    }
}

impl Options {
    fn wants(&self, id: &str) -> bool {
        !self.skip.iter().any(|s| s.eq_ignore_ascii_case(id))
    }
}

fn timed<T>(
    durations: &std::sync::Mutex<BTreeMap<String, u64>>,
    id: &str,
    f: impl FnOnce() -> T,
) -> T {
    let start = Instant::now();
    let out = f();
    durations
        .lock()
        .unwrap()
        .insert(id.to_string(), start.elapsed().as_millis() as u64);
    out
}

fn skipped<T>() -> Probe<T> {
    Probe::skipped("skipped on request")
}

/// Runs every requested check and returns the raw snapshot.
pub fn collect(opts: &Options) -> Snapshot {
    let durations = std::sync::Mutex::new(BTreeMap::new());
    let d = &durations;
    let o = opts;

    let snapshot = std::thread::scope(|scope| {
        let sys = scope.spawn(move || {
            let mut s = common::Sampler::new();
            let system = if o.wants("system") {
                timed(d, "system", || s.system(o.details))
            } else {
                skipped()
            };
            let cpu = if o.wants("cpu") {
                timed(d, "cpu", || s.cpu())
            } else {
                skipped()
            };
            let memory = if o.wants("memory") {
                timed(d, "memory", || s.memory())
            } else {
                skipped()
            };
            let disks = if o.wants("disks") {
                timed(d, "disks", common::disks)
            } else {
                skipped()
            };
            let network = if o.wants("network") {
                timed(d, "network", || common::network(o.details))
            } else {
                skipped()
            };
            (system, cpu, memory, disks, network)
        });
        let upd = scope.spawn(move || {
            let want_u = o.wants("updates") && o.check_updates;
            let want_d = o.wants("drivers");
            if !want_u && !want_d {
                return (skipped(), skipped());
            }
            let (u, dr) = timed(d, "updates", || {
                platform_updates_and_drivers(o, want_u, want_d)
            });
            let u = if want_u {
                u
            } else if o.wants("updates") {
                Probe::skipped("update lookup turned off")
            } else {
                skipped()
            };
            let dr = if want_d { dr } else { skipped() };
            (u, dr)
        });
        let sec = scope.spawn(move || {
            if o.wants("security") {
                timed(d, "security", || platform_security(o))
            } else {
                skipped()
            }
        });
        let svc = scope.spawn(move || {
            if o.wants("services") {
                timed(d, "services", || platform_services(o))
            } else {
                skipped()
            }
        });
        let evt = scope.spawn(move || {
            if o.wants("events") {
                timed(d, "events", || platform_events(o))
            } else {
                skipped()
            }
        });
        let bat = scope.spawn(move || {
            if o.wants("battery") {
                timed(d, "battery", || platform_battery(o))
            } else {
                skipped()
            }
        });
        let stp = scope.spawn(move || {
            if o.wants("startup") {
                timed(d, "startup", || platform_startup(o))
            } else {
                skipped()
            }
        });

        let (system, cpu, memory, disks, network) = sys.join().expect("system sampler");
        let (updates, drivers) = upd.join().expect("updates");
        Snapshot {
            system,
            cpu,
            memory,
            disks,
            updates,
            drivers,
            security: sec
                .join()
                .unwrap_or(Probe::failed(ErrorCode::CollectionFailed)),
            services: svc
                .join()
                .unwrap_or(Probe::failed(ErrorCode::CollectionFailed)),
            events: evt
                .join()
                .unwrap_or(Probe::failed(ErrorCode::CollectionFailed)),
            battery: bat
                .join()
                .unwrap_or(Probe::failed(ErrorCode::CollectionFailed)),
            startup: stp
                .join()
                .unwrap_or(Probe::failed(ErrorCode::CollectionFailed)),
            network,
            durations_ms: BTreeMap::new(),
        }
    });
    Snapshot {
        durations_ms: durations.into_inner().unwrap(),
        ..snapshot
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod dispatch {
    use super::*;
    pub fn platform_updates_and_drivers(
        o: &Options,
        u: bool,
        d: bool,
    ) -> (Probe<UpdateInfo>, Probe<DriversInfo>) {
        platform::updates_and_drivers(o, u, d)
    }
    pub fn platform_security(o: &Options) -> Probe<SecurityInfo> {
        platform::security(o)
    }
    pub fn platform_services(o: &Options) -> Probe<ServicesInfo> {
        platform::services(o)
    }
    pub fn platform_events(o: &Options) -> Probe<EventsInfo> {
        platform::events(o)
    }
    pub fn platform_battery(o: &Options) -> Probe<BatteryInfo> {
        platform::battery(o)
    }
    pub fn platform_startup(o: &Options) -> Probe<StartupInfo> {
        platform::startup(o)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod dispatch {
    use super::*;
    pub fn platform_updates_and_drivers(
        _: &Options,
        _: bool,
        _: bool,
    ) -> (Probe<UpdateInfo>, Probe<DriversInfo>) {
        (Probe::Unsupported, Probe::Unsupported)
    }
    pub fn platform_security(_: &Options) -> Probe<SecurityInfo> {
        Probe::Unsupported
    }
    pub fn platform_services(_: &Options) -> Probe<ServicesInfo> {
        Probe::Unsupported
    }
    pub fn platform_events(_: &Options) -> Probe<EventsInfo> {
        Probe::Unsupported
    }
    pub fn platform_battery(_: &Options) -> Probe<BatteryInfo> {
        Probe::Unsupported
    }
    pub fn platform_startup(_: &Options) -> Probe<StartupInfo> {
        Probe::Unsupported
    }
}

use dispatch::*;
