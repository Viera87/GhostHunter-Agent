use crate::config::Config;
use crate::models::{AnomalyKind, ProcessStats};
use anyhow::Result;
use procfs::process::all_processes;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone)]
struct CpuSample {
    ticks: u64,
    total_ticks: u64,
}

#[derive(Debug, Clone)]
struct ProcessHistory {
    cpu: Option<CpuSample>,
    memory: VecDeque<(SystemTime, f64)>,
    high_cpu_since: Option<SystemTime>,
    leak_hits: u32,
}

#[derive(Debug, Clone)]
pub struct ProcessAnomaly {
    pub stats: ProcessStats,
    pub kind: AnomalyKind,
    pub detail: String,
}

pub struct Watchdog {
    histories: HashMap<i32, ProcessHistory>,
    page_size_bytes: u64,
}

impl Watchdog {
    pub fn new() -> Self {
        Self {
            histories: HashMap::new(),
            page_size_bytes: procfs::page_size(),
        }
    }

    pub fn scan(&mut self, config: &Config) -> Result<Vec<ProcessAnomaly>> {
        let total_ticks = read_total_cpu_ticks().unwrap_or(0);
        let observed_at = SystemTime::now();
        let mut seen = Vec::new();
        let mut anomalies = Vec::new();

        for process in all_processes()? {
            let Ok(process) = process else {
                continue;
            };
            let Ok(stat) = process.stat() else {
                continue;
            };

            let pid = stat.pid;
            seen.push(pid);
            let cpu_ticks = stat.utime.saturating_add(stat.stime);
            let mem_mb = (stat.rss.max(0) as u64 * self.page_size_bytes) as f64 / 1024.0 / 1024.0;
            let name = stat.comm.clone();
            let cmdline = process
                .cmdline()
                .ok()
                .filter(|parts| !parts.is_empty())
                .map(|parts| parts.join(" "))
                .unwrap_or_else(|| name.clone());
            let open_files = process.fd_count().ok();

            let history = self.histories.entry(pid).or_insert_with(|| ProcessHistory {
                cpu: None,
                memory: VecDeque::new(),
                high_cpu_since: None,
                leak_hits: 0,
            });

            let cpu_percent = calculate_cpu_percent(history.cpu.as_ref(), cpu_ticks, total_ticks);
            history.cpu = Some(CpuSample {
                ticks: cpu_ticks,
                total_ticks,
            });

            history.memory.push_back((observed_at, mem_mb));
            prune_memory_history(&mut history.memory, Duration::from_secs(4 * 60 * 60));

            let stats = ProcessStats {
                pid,
                name,
                cmdline,
                cpu_percent,
                mem_mb,
                open_files,
            };

            if config.is_whitelisted(stats.pid, &stats.name) {
                history.high_cpu_since = None;
                continue;
            }

            if stats.cpu_percent >= config.monitoring.cpu_threshold_percent {
                let since = history.high_cpu_since.get_or_insert(observed_at);
                if elapsed(*since, observed_at)
                    >= Duration::from_secs(config.monitoring.cpu_sustained_sec)
                {
                    anomalies.push(ProcessAnomaly {
                        stats: stats.clone(),
                        kind: AnomalyKind::SustainedHighCpu,
                        detail: format!(
                            "CPU {:.1}% exceeded threshold {:.1}% for at least {}s",
                            stats.cpu_percent,
                            config.monitoring.cpu_threshold_percent,
                            config.monitoring.cpu_sustained_sec
                        ),
                    });
                }
            } else {
                history.high_cpu_since = None;
            }

            if let Some(rate) = memory_growth_rate_mb_per_min(&history.memory) {
                if rate >= config.monitoring.memory_growth_threshold_mb_per_min {
                    anomalies.push(ProcessAnomaly {
                        stats: stats.clone(),
                        kind: AnomalyKind::RapidMemoryGrowth,
                        detail: format!(
                            "memory growth {:.1} MB/min exceeded threshold {:.1} MB/min",
                            rate, config.monitoring.memory_growth_threshold_mb_per_min
                        ),
                    });
                }
            }

            if stats.mem_mb >= config.monitoring.max_memory_mb {
                anomalies.push(ProcessAnomaly {
                    stats: stats.clone(),
                    kind: AnomalyKind::MaxMemoryExceeded,
                    detail: format!(
                        "memory {:.1} MB exceeded max {:.1} MB",
                        stats.mem_mb, config.monitoring.max_memory_mb
                    ),
                });
            }

            if leak_trend_detected(
                &history.memory,
                config.monitoring.memory_leak_threshold_mb_per_hour,
            ) {
                history.leak_hits = history.leak_hits.saturating_add(1);
                if history.leak_hits >= config.monitoring.memory_leak_consecutive_hours {
                    anomalies.push(ProcessAnomaly {
                        stats,
                        kind: AnomalyKind::MemoryLeakTrend,
                        detail: format!(
                            "memory leak trend persisted for {} consecutive checks",
                            history.leak_hits
                        ),
                    });
                    history.leak_hits = 0;
                }
            } else {
                history.leak_hits = 0;
            }
        }

        self.histories.retain(|pid, _| seen.contains(pid));
        Ok(anomalies)
    }
}

fn calculate_cpu_percent(previous: Option<&CpuSample>, ticks: u64, total_ticks: u64) -> f32 {
    let Some(previous) = previous else {
        return 0.0;
    };
    let proc_delta = ticks.saturating_sub(previous.ticks);
    let total_delta = total_ticks.saturating_sub(previous.total_ticks);
    if total_delta == 0 {
        return 0.0;
    }
    ((proc_delta as f64 / total_delta as f64) * 100.0) as f32
}

fn read_total_cpu_ticks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let cpu_line = stat.lines().find(|line| line.starts_with("cpu "))?;
    Some(
        cpu_line
            .split_whitespace()
            .skip(1)
            .filter_map(|part| part.parse::<u64>().ok())
            .sum(),
    )
}

fn prune_memory_history(history: &mut VecDeque<(SystemTime, f64)>, max_age: Duration) {
    let Some(&(latest, _)) = history.back() else {
        return;
    };
    while history
        .front()
        .and_then(|(at, _)| latest.duration_since(*at).ok())
        .is_some_and(|age| age > max_age)
    {
        history.pop_front();
    }
}

fn memory_growth_rate_mb_per_min(history: &VecDeque<(SystemTime, f64)>) -> Option<f64> {
    let (first_at, first_mem) = history.front()?;
    let (last_at, last_mem) = history.back()?;
    let minutes = last_at.duration_since(*first_at).ok()?.as_secs_f64() / 60.0;
    if minutes < 1.0 || *last_mem <= *first_mem {
        return None;
    }
    Some((last_mem - first_mem) / minutes)
}

fn leak_trend_detected(history: &VecDeque<(SystemTime, f64)>, threshold_mb_per_hour: f64) -> bool {
    let Some(rate_per_min) = memory_growth_rate_mb_per_min(history) else {
        return false;
    };
    let Some((first_at, _)) = history.front() else {
        return false;
    };
    let Some((last_at, _)) = history.back() else {
        return false;
    };
    let Ok(window) = last_at.duration_since(*first_at) else {
        return false;
    };
    window >= Duration::from_secs(60 * 60) && rate_per_min * 60.0 >= threshold_mb_per_hour
}

fn elapsed(start: SystemTime, end: SystemTime) -> Duration {
    end.duration_since(start).unwrap_or_default()
}
