use anyhow::Result;
use procfs::process::{all_processes, FDTarget, Process};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ProcessStats {
    pub pid: i32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_mb: f64,
}

#[derive(Debug, Clone)]
pub struct ScanSnapshot {
    pub stats: Vec<ProcessStats>,
    pub open_files: HashSet<String>,
}

#[derive(Debug, Clone)]
struct CpuSample {
    timestamp: Instant,
    total_jiffies: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessObservation {
    pub current: ProcessStats,
    pub mem_growth_mb_per_min: f64,
}

pub struct Watchdog {
    prev_cpu: HashMap<i32, CpuSample>,
    mem_history: HashMap<i32, VecDeque<(Instant, f64)>>,
}

impl Watchdog {
    pub fn new() -> Self {
        Self {
            prev_cpu: HashMap::new(),
            mem_history: HashMap::new(),
        }
    }

    pub fn scan_processes(&mut self) -> Result<ScanSnapshot> {
        let mut stats = Vec::new();
        let mut open_files = HashSet::new();
        let mut seen_pids = HashSet::new();
        let now = Instant::now();

        for proc_res in all_processes()? {
            let proc = match proc_res {
                Ok(p) => p,
                Err(_) => continue,
            };

            let pid = proc.pid();
            seen_pids.insert(pid);
            if let Some(stat) = self.get_process_stats(&proc, now) {
                stats.push(stat);
            }

            if let Ok(fds) = proc.fd() {
                for fd in fds.flatten() {
                    if let FDTarget::Path(path) = fd.target {
                        open_files.insert(path.to_string_lossy().to_string());
                    }
                }
            }
        }

        self.prev_cpu.retain(|pid, _| seen_pids.contains(pid));
        self.mem_history.retain(|pid, _| seen_pids.contains(pid));

        Ok(ScanSnapshot { stats, open_files })
    }

    pub fn observe(&self, proc_stats: &ProcessStats) -> Option<ProcessObservation> {
        let history = self.mem_history.get(&proc_stats.pid)?;
        let mem_growth_mb_per_min = if history.len() >= 2 {
            let (start_t, start_mem) = history.front().copied()?;
            let (end_t, end_mem) = history.back().copied()?;
            let seconds = end_t.duration_since(start_t).as_secs_f64().max(1.0);
            let growth = end_mem - start_mem;
            growth / (seconds / 60.0)
        } else {
            0.0
        };

        Some(ProcessObservation {
            current: proc_stats.clone(),
            mem_growth_mb_per_min,
        })
    }

    fn get_process_stats(&mut self, proc: &Process, now: Instant) -> Option<ProcessStats> {
        let stat = proc.stat().ok()?;
        let status = proc.status().ok()?;
        let total_jiffies = stat.utime.saturating_add(stat.stime);

        let cpu_percent = match self.prev_cpu.get(&proc.pid()) {
            Some(prev) => {
                let elapsed = now.duration_since(prev.timestamp).as_secs_f32().max(0.001);
                let jiffies_delta = total_jiffies.saturating_sub(prev.total_jiffies) as f32;
                (jiffies_delta / 100.0) / elapsed * 100.0
            }
            None => 0.0,
        };

        self.prev_cpu.insert(
            proc.pid(),
            CpuSample {
                timestamp: now,
                total_jiffies,
            },
        );

        let mem_mb = status.vmrss.unwrap_or(0) as f64 / 1024.0;

        let history = self.mem_history.entry(proc.pid()).or_default();
        history.push_back((now, mem_mb));
        while let Some((t, _)) = history.front() {
            if now.duration_since(*t) > Duration::from_secs(3 * 3600 + 120) {
                history.pop_front();
            } else {
                break;
            }
        }

        Some(ProcessStats {
            pid: proc.pid(),
            name: stat.comm,
            cpu_percent,
            mem_mb,
        })
    }
}
