//! Process watchdog: reads /proc via the procfs crate and computes per-process
//! CPU and memory statistics on every scan cycle.

use anyhow::Result;
use log::{debug, warn};
use procfs::process::{all_processes, Process};
use std::collections::HashMap;
use std::time::Instant;

/// A lightweight snapshot of a single process taken during one scan cycle.
#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub pid: i32,
    /// The comm field from /proc/<pid>/stat (basename of the executable, max 15 chars).
    pub name: String,
    /// Resident set size in megabytes.
    pub mem_mb: f64,
    /// Raw (utime + stime) ticks at snapshot time – used to compute CPU % between two scans.
    pub cpu_ticks: u64,
    /// Wall-clock time of this snapshot.
    pub captured_at: Instant,
    /// Number of open file descriptors.
    pub open_fds: usize,
}

/// Per-process data carried between two consecutive scans so that CPU % can be
/// derived as a delta.
#[derive(Debug, Clone)]
pub struct CpuBaseline {
    pub cpu_ticks: u64,
    pub captured_at: Instant,
}

/// Output of one full watchdog scan cycle.
#[derive(Debug, Clone)]
pub struct ProcessStats {
    pub pid: i32,
    pub name: String,
    pub mem_mb: f64,
    /// CPU utilisation expressed as a percentage of one core (0.0 – 100.0+).
    pub cpu_percent: f32,
    pub open_fds: usize,
}

/// Maintains the previous-scan baselines needed to compute CPU %.
pub struct Watchdog {
    /// pid → last-seen (ticks, instant) pair.
    baselines: HashMap<i32, CpuBaseline>,
    /// Number of logical CPU cores on this machine (used to cap CPU %).
    ticks_per_sec: u64,
}

impl Watchdog {
    pub fn new() -> Self {
        let ticks_per_sec = procfs::ticks_per_second() as u64;
        Self {
            baselines: HashMap::new(),
            ticks_per_sec,
        }
    }

    /// Scan every readable process in /proc and return per-process statistics.
    /// The first call after startup will return 0.0 CPU for all processes because
    /// there is no previous baseline.
    pub fn scan(&mut self) -> Vec<ProcessStats> {
        let snapshots = collect_snapshots();
        let now = Instant::now();
        let mut results = Vec::with_capacity(snapshots.len());

        for snap in &snapshots {
            let cpu_percent = if let Some(prev) = self.baselines.get(&snap.pid) {
                let delta_ticks = snap.cpu_ticks.saturating_sub(prev.cpu_ticks) as f64;
                let delta_secs = now.duration_since(prev.captured_at).as_secs_f64();
                if delta_secs > 0.0 {
                    ((delta_ticks / self.ticks_per_sec as f64) / delta_secs * 100.0) as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };

            results.push(ProcessStats {
                pid: snap.pid,
                name: snap.name.clone(),
                mem_mb: snap.mem_mb,
                cpu_percent,
                open_fds: snap.open_fds,
            });

            // Update baseline for next cycle.
            self.baselines.insert(
                snap.pid,
                CpuBaseline {
                    cpu_ticks: snap.cpu_ticks,
                    captured_at: snap.captured_at,
                },
            );
        }

        // Evict baselines for processes that have disappeared.
        let live_pids: std::collections::HashSet<i32> = snapshots.iter().map(|s| s.pid).collect();
        self.baselines.retain(|pid, _| live_pids.contains(pid));

        results
    }
}

/// Read every accessible process from /proc and return a snapshot vector.
fn collect_snapshots() -> Vec<ProcessSnapshot> {
    let mut snapshots = Vec::new();

    let procs = match all_processes() {
        Ok(p) => p,
        Err(e) => {
            warn!("Failed to enumerate /proc: {}", e);
            return snapshots;
        }
    };

    for proc_result in procs {
        let proc = match proc_result {
            Ok(p) => p,
            Err(_) => continue,
        };

        if let Some(snap) = snapshot_process(&proc) {
            snapshots.push(snap);
        }
    }

    snapshots
}

fn snapshot_process(proc: &Process) -> Option<ProcessSnapshot> {
    let stat = proc.stat().ok()?;
    let status = proc.status().ok()?;

    let name = stat.comm.clone();
    let cpu_ticks = stat.utime.saturating_add(stat.stime);

    // RSS is given in pages by the kernel; procfs converts it to bytes via page_size.
    let mem_kb = status.vmrss.unwrap_or(0);
    let mem_mb = mem_kb as f64 / 1024.0;

    // Count open file descriptors (best-effort; may fail if we lack permissions).
    let open_fds = proc
        .fd_count()
        .unwrap_or(0);

    debug!("Snapshot PID {} ({}) – {:.1} MB", proc.pid, name, mem_mb);

    Some(ProcessSnapshot {
        pid: proc.pid,
        name,
        mem_mb,
        cpu_ticks,
        captured_at: Instant::now(),
        open_fds,
    })
}

/// Returns disk usage percentage for the filesystem containing `path`.
pub fn disk_usage_percent(path: &str) -> Result<f64> {
    use std::ffi::CString;

    let cpath = CString::new(path)?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        anyhow::bail!("statvfs({}) failed: errno {}", path, unsafe {
            *libc::__errno_location()
        });
    }
    let total = stat.f_blocks as f64 * stat.f_frsize as f64;
    let free = stat.f_bfree as f64 * stat.f_frsize as f64;
    if total == 0.0 {
        return Ok(0.0);
    }
    Ok((1.0 - free / total) * 100.0)
}
