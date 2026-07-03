use crate::config::Config;
use crate::dump::capture_process_dump;
use crate::models::{ActionOutcome, AnomalyKind, DumpRecord, ProcessStats};
use anyhow::Result;
use chrono::{Local, NaiveTime};
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use std::thread;
use std::time::Duration;

pub struct HealResult {
    pub outcome: ActionOutcome,
    pub dump: Option<DumpRecord>,
}

pub fn attempt_heal(stats: &ProcessStats, kind: &AnomalyKind, config: &Config) -> HealResult {
    if config.is_whitelisted(stats.pid, &stats.name) {
        return HealResult {
            outcome: ActionOutcome::Skipped("process is whitelisted".to_string()),
            dump: None,
        };
    }

    if matches!(kind, AnomalyKind::MemoryLeakTrend) && !inside_low_traffic_window(config) {
        return HealResult {
            outcome: ActionOutcome::Skipped("outside configured low-traffic window".to_string()),
            dump: None,
        };
    }

    let enabled = match kind {
        AnomalyKind::MemoryLeakTrend => config.actions.enable_memory_leak_restart,
        _ => config.actions.enable_process_healing,
    };

    if config.actions.dry_run || !enabled {
        return HealResult {
            outcome: ActionOutcome::DryRun,
            dump: None,
        };
    }

    let dump = capture_process_dump(stats.pid, &config.storage.dump_dir).ok();

    if let Err(err) = send_signal(stats.pid, Signal::SIGTERM) {
        return HealResult {
            outcome: ActionOutcome::SignalFailed(format!("SIGTERM failed: {err}")),
            dump,
        };
    }

    thread::sleep(Duration::from_secs(config.actions.graceful_wait_sec));
    if !is_process_alive(stats.pid) {
        return HealResult {
            outcome: ActionOutcome::GracefulTerminated,
            dump,
        };
    }

    match send_signal(stats.pid, Signal::SIGKILL) {
        Ok(()) => HealResult {
            outcome: ActionOutcome::ForceKilled,
            dump,
        },
        Err(err) => HealResult {
            outcome: ActionOutcome::SignalFailed(format!("SIGKILL failed: {err}")),
            dump,
        },
    }
}

fn send_signal(pid: i32, signal_kind: Signal) -> Result<()> {
    signal::kill(Pid::from_raw(pid), signal_kind)?;
    Ok(())
}

pub fn is_process_alive(pid: i32) -> bool {
    signal::kill(Pid::from_raw(pid), None).is_ok()
}

fn inside_low_traffic_window(config: &Config) -> bool {
    let Ok(start) = NaiveTime::parse_from_str(&config.actions.low_traffic_window_start, "%H:%M")
    else {
        return false;
    };
    let Ok(end) = NaiveTime::parse_from_str(&config.actions.low_traffic_window_end, "%H:%M") else {
        return false;
    };
    let now = Local::now().time();

    if start <= end {
        now >= start && now <= end
    } else {
        now >= start || now <= end
    }
}
