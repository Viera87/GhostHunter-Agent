mod alert;
mod config;
mod dump;
mod healer;
mod janitor;
mod store;
mod watchdog;

use alert::AlertClient;
use anyhow::Result;
use chrono::{Timelike, Utc};
use config::Config;
use healer::graceful_kill_sequence;
use janitor::maybe_cleanup;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use store::EventStore;
use watchdog::Watchdog;

fn main() -> Result<()> {
    let config_path = resolve_config_path();
    let cfg = Config::from_path(&config_path)?;
    let db_path = PathBuf::from("ghosthunter.db");
    let store = EventStore::open(&db_path)?;
    let alerts = AlertClient::new(&cfg.alerting);
    let mut watchdog = Watchdog::new();
    let mut cpu_hot_streak: HashMap<i32, u64> = HashMap::new();
    let mut leak_tracker = LeakTracker::new();

    store.log_event(
        "START",
        None,
        None,
        &format!("ghosthunter started with config={}", config_path.display()),
    )?;

    loop {
        let snapshot = match watchdog.scan_processes() {
            Ok(s) => s,
            Err(err) => {
                store.log_event("SCAN_ERROR", None, None, &err.to_string())?;
                thread::sleep(Duration::from_secs(cfg.monitoring.scan_interval_sec));
                continue;
            }
        };

        for proc_stats in &snapshot.stats {
            if cfg.whitelist.safe_pids.contains(&proc_stats.pid)
                || cfg.whitelist.safe_names.contains(&proc_stats.name)
            {
                continue;
            }

            let observation = match watchdog.observe(proc_stats) {
                Some(o) => o,
                None => continue,
            };

            let high_cpu = observation.current.cpu_percent >= cfg.monitoring.cpu_threshold_percent;
            let entry = cpu_hot_streak.entry(proc_stats.pid).or_insert(0);
            if high_cpu {
                *entry += cfg.monitoring.scan_interval_sec;
            } else {
                *entry = 0;
            }

            if *entry >= cfg.monitoring.cpu_hot_minutes * 60
                || observation.mem_growth_mb_per_min
                    >= cfg.monitoring.memory_growth_threshold_mb_per_min
                || observation.current.mem_mb >= cfg.monitoring.max_memory_mb
            {
                let reason = format!(
                    "cpu={:.2}% hot_for={}s mem={:.2}MB mem_growth={:.2}MB/min",
                    observation.current.cpu_percent,
                    *entry,
                    observation.current.mem_mb,
                    observation.mem_growth_mb_per_min
                );
                graceful_kill_sequence(proc_stats, &reason, &cfg, &store, &alerts)?;
                *entry = 0;
                continue;
            }

            leak_tracker.record(proc_stats.pid, &proc_stats.name, proc_stats.mem_mb);
            if leak_tracker.is_leaking(
                proc_stats.pid,
                cfg.monitoring.memory_leak_threshold_mb_per_hour,
                &cfg.monitoring.low_traffic_hours,
            ) {
                store.log_event(
                    "MEMORY_LEAK_RESTART",
                    Some(proc_stats.pid),
                    Some(&proc_stats.name),
                    "3-hour leak trend detected in low-traffic window",
                )?;
                graceful_kill_sequence(
                    proc_stats,
                    "memory leak trend for 3 consecutive hours",
                    &cfg,
                    &store,
                    &alerts,
                )?;
                leak_tracker.reset(proc_stats.pid);
            }
        }

        if cfg.actions.enable_disk_cleanup {
            let report = maybe_cleanup(&cfg, &snapshot.open_files, &store, &alerts)?;
            if report.removed_files > 0 {
                store.log_event(
                    "JANITOR_SUMMARY",
                    None,
                    None,
                    &format!(
                        "disk={} removed_files={} reclaimed_mb={:.2}",
                        report.disk_percent,
                        report.removed_files,
                        report.reclaimed_bytes as f64 / (1024.0 * 1024.0)
                    ),
                )?;
            }
        }

        thread::sleep(Duration::from_secs(cfg.monitoring.scan_interval_sec));
    }
}

fn resolve_config_path() -> PathBuf {
    if let Some(path) = env::args().nth(1) {
        return PathBuf::from(path);
    }
    PathBuf::from("config.toml")
}

#[derive(Debug, Default)]
struct LeakTracker {
    samples: HashMap<i32, LeakSample>,
}

#[derive(Debug, Default)]
struct LeakSample {
    process_name: String,
    hourly_points: VecDeque<(i64, f64)>,
}

impl LeakTracker {
    fn new() -> Self {
        Self {
            samples: HashMap::new(),
        }
    }

    fn record(&mut self, pid: i32, name: &str, mem_mb: f64) {
        let now = Utc::now();
        let hour_key = now.timestamp() / 3600;
        let sample = self.samples.entry(pid).or_default();
        sample.process_name = name.to_string();

        match sample.hourly_points.back_mut() {
            Some((h, mb)) if *h == hour_key => {
                if mem_mb > *mb {
                    *mb = mem_mb;
                }
            }
            _ => sample.hourly_points.push_back((hour_key, mem_mb)),
        }

        while sample.hourly_points.len() > 6 {
            sample.hourly_points.pop_front();
        }
    }

    fn is_leaking(&self, pid: i32, threshold_mb_per_hour: f64, low_traffic_hours: &[u8]) -> bool {
        let hour = Utc::now().hour() as u8;
        if !low_traffic_hours.contains(&hour) {
            return false;
        }
        let Some(sample) = self.samples.get(&pid) else {
            return false;
        };
        if sample.hourly_points.len() < 4 {
            return false;
        }

        let points: Vec<(i64, f64)> = sample.hourly_points.iter().copied().collect();
        let tail = &points[points.len() - 4..];
        let d1 = tail[1].1 - tail[0].1;
        let d2 = tail[2].1 - tail[1].1;
        let d3 = tail[3].1 - tail[2].1;
        d1 >= threshold_mb_per_hour && d2 >= threshold_mb_per_hour && d3 >= threshold_mb_per_hour
    }

    fn reset(&mut self, pid: i32) {
        self.samples.remove(&pid);
    }
}
