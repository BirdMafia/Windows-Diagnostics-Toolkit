//! Checks that work the same everywhere, via the `sysinfo` crate.

use std::collections::HashSet;

use sysinfo::{Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::model::*;

const MB: u64 = 1024 * 1024;
const GB: f64 = 1024.0 * 1024.0 * 1024.0;

pub struct Sampler {
    sys: Option<System>,
}

impl Sampler {
    pub fn new() -> Self {
        Sampler {
            sys: System::new().ok(),
        }
    }

    pub fn system(&mut self, details: bool) -> Probe<SystemInfo> {
        let Ok(uptime) = System::uptime() else {
            return Probe::failed(ErrorCode::CollectionFailed);
        };
        Probe::ok(SystemInfo {
            os_name: System::name().unwrap_or_else(|_| "Unknown".into()),
            os_version: System::long_os_version()
                .or_else(|_| System::os_version())
                .unwrap_or_default(),
            kernel_version: System::kernel_version().unwrap_or_default(),
            arch: System::cpu_arch(),
            hostname: if details {
                System::host_name().ok()
            } else {
                None
            },
            uptime_secs: uptime,
        })
    }

    /// Samples CPU over about a second, then lists the busiest processes.
    pub fn cpu(&mut self) -> Probe<CpuInfo> {
        let Some(sys) = self.sys.as_mut() else {
            return Probe::failed(ErrorCode::CollectionFailed);
        };
        sys.refresh_cpu_all();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        std::thread::sleep(
            std::time::Duration::from_millis(1000).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL),
        );
        sys.refresh_cpu_usage();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        let logical = sys.cpus().len().max(1);
        let brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default();
        let mut top = processes(sys);
        // Per-process CPU is relative to one core; scale to the whole machine.
        for p in &mut top {
            p.cpu_percent /= logical as f32;
        }
        top.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent));
        top.truncate(5);
        Probe::ok(CpuInfo {
            brand,
            physical_cores: System::physical_core_count().ok(),
            logical_cores: logical,
            usage_percent: sys.global_cpu_usage(),
            top_processes: top,
        })
    }

    pub fn memory(&mut self) -> Probe<MemoryInfo> {
        let Some(sys) = self.sys.as_mut() else {
            return Probe::failed(ErrorCode::CollectionFailed);
        };
        sys.refresh_memory();
        let total = sys.total_memory();
        if total == 0 {
            return Probe::failed(ErrorCode::CollectionFailed);
        }
        if sys.processes().is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing().with_memory(),
            );
        }
        let available = sys.available_memory();
        let used = total.saturating_sub(available);
        let mut top = processes(sys);
        top.sort_by_key(|p| std::cmp::Reverse(p.memory_mb));
        top.truncate(5);
        Probe::ok(MemoryInfo {
            total_mb: total / MB,
            used_mb: used / MB,
            available_mb: available / MB,
            used_percent: (used as f64 / total as f64 * 100.0) as f32,
            swap_total_mb: sys.total_swap() / MB,
            swap_used_mb: sys.used_swap() / MB,
            top_processes: top,
        })
    }
}

/// Groups processes by name so a browser's 40 helpers count as one app.
fn processes(sys: &System) -> Vec<ProcessUsage> {
    let mut by_name: std::collections::HashMap<String, ProcessUsage> = Default::default();
    for p in sys.processes().values() {
        let name = p
            .name()
            .to_string_lossy()
            .trim_end_matches(".exe")
            .to_string();
        if name.is_empty() || name == "System Idle Process" || name == "Idle" {
            continue;
        }
        let e = by_name.entry(name.clone()).or_insert(ProcessUsage {
            name,
            ..Default::default()
        });
        e.cpu_percent += p.cpu_usage();
        e.memory_mb += p.memory() / MB;
    }
    by_name.into_values().collect()
}

const PSEUDO_FS: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "squashfs",
    "overlay",
    "proc",
    "sysfs",
    "devfs",
    "autofs",
    "ramfs",
    "efivarfs",
    "fuse.snapfuse",
    "nullfs",
];

pub fn disks() -> Probe<Vec<DiskInfo>> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Probe::failed(ErrorCode::CollectionFailed);
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for d in disks.iter() {
        let fs = d.file_system().to_string_lossy().to_string();
        let mount = d.mount_point().to_string_lossy().to_string();
        let total = d.total_space();
        if (total as f64) < GB
            || PSEUDO_FS.contains(&fs.as_str())
            || mount.starts_with("/snap/")
            || mount.starts_with("/boot")
        {
            continue;
        }
        // APFS volumes share one container, so they report the same space.
        if !seen.insert((total, d.available_space())) {
            continue;
        }
        if cfg!(target_os = "macos")
            && mount.starts_with("/System/Volumes/")
            && mount != "/System/Volumes/Data"
        {
            continue;
        }
        let free = d.available_space();
        out.push(DiskInfo {
            mount_point: mount,
            file_system: fs,
            total_gb: round1(total as f64 / GB),
            free_gb: round1(free as f64 / GB),
            free_percent: (free as f64 / total as f64 * 100.0) as f32,
            removable: d.is_removable(),
        });
    }
    if out.is_empty() {
        return Probe::failed(ErrorCode::CollectionFailed);
    }
    Probe::ok(out)
}

pub fn network(details: bool) -> Probe<NetworkInfo> {
    let Ok(nets) = Networks::new_with_refreshed_list() else {
        return Probe::failed(ErrorCode::CollectionFailed);
    };
    let mut connected = 0;
    let mut addresses = Vec::new();
    for data in nets.values() {
        let ips: Vec<_> = data
            .ip_networks()
            .iter()
            .filter(|n| !n.addr.is_loopback() && !is_link_local(&n.addr))
            .collect();
        if !ips.is_empty() {
            connected += 1;
            if details {
                addresses.extend(ips.iter().map(|n| n.addr.to_string()));
            }
        }
    }
    Probe::ok(NetworkInfo {
        connected_interfaces: connected,
        addresses,
    })
}

fn is_link_local(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
