//! Graduated kill sequence and self-healing logic.
//!
//! Protocol:
//!   1. Capture forensic dump (black box).
//!   2. Send SIGTERM and wait `graceful_wait_sec`.
//!   3. If the process is still alive, send SIGKILL.
//!   4. Log the outcome.

use crate::config::Config;
use crate::forensics;
use crate::logger::{EventKind, Logger};
use crate::watchdog::ProcessStats;
use anyhow::Result;
use log::{error, info, warn};
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use std::path::Path;
use std::thread;
use std::time::Duration;

pub enum HealOutcome {
    GracefulStop,
    ForcedKill,
    AlreadyGone,
    Skipped,
}

/// Attempt to heal a process that has breached a resource threshold.
/// Returns the outcome so the caller can log / alert accordingly.
pub fn attempt_heal(
    stats: &ProcessStats,
    reason: &str,
    config: &Config,
    logger: &Logger,
    dump_dir: &Path,
) -> HealOutcome {
    if config.is_whitelisted(&stats.name, stats.pid) {
        warn!(
            "PID {} ({}) is whitelisted – skipping kill (reason: {})",
            stats.pid, stats.name, reason
        );
        return HealOutcome::Skipped;
    }

    info!(
        "GHOST DETECTED – PID {} ({}) | reason: {} | CPU: {:.1}% | MEM: {:.1} MB | FDs: {}",
        stats.pid, stats.name, reason, stats.cpu_percent, stats.mem_mb, stats.open_fds
    );

    // 1. Forensic snapshot before we touch anything.
    match forensics::capture(stats.pid, &stats.name, dump_dir) {
        Ok(dump) => info!("Forensic dump: {}", dump.path.display()),
        Err(e) => warn!("Forensic dump failed for PID {}: {}", stats.pid, e),
    }

    // 2. Graceful kill (SIGTERM).
    info!("Sending SIGTERM to PID {} ({})…", stats.pid, stats.name);
    if let Err(e) = signal::kill(Pid::from_raw(stats.pid), Signal::SIGTERM) {
        error!("SIGTERM to PID {} failed: {}", stats.pid, e);
    }

    thread::sleep(Duration::from_secs(config.actions.graceful_wait_sec));

    // 3. Check whether the process is still alive.
    if !is_process_alive(stats.pid) {
        info!(
            "PID {} ({}) terminated gracefully after SIGTERM.",
            stats.pid, stats.name
        );
        logger
            .log(EventKind::Kill, stats.pid, &stats.name, "Graceful (SIGTERM)")
            .ok();
        return HealOutcome::GracefulStop;
    }

    // 4. Force kill (SIGKILL).
    warn!(
        "PID {} ({}) still alive – sending SIGKILL.",
        stats.pid, stats.name
    );
    match signal::kill(Pid::from_raw(stats.pid), Signal::SIGKILL) {
        Ok(_) => {
            info!("SIGKILL sent to PID {} ({}).", stats.pid, stats.name);
            logger
                .log(EventKind::Kill, stats.pid, &stats.name, "Forced (SIGKILL)")
                .ok();
            HealOutcome::ForcedKill
        }
        Err(e) if e == nix::errno::Errno::ESRCH => {
            info!("PID {} disappeared before SIGKILL.", stats.pid);
            HealOutcome::AlreadyGone
        }
        Err(e) => {
            error!("SIGKILL to PID {} failed: {}", stats.pid, e);
            HealOutcome::ForcedKill
        }
    }
}

/// Check whether a PID is still present in /proc.
pub fn is_process_alive(pid: i32) -> bool {
    Path::new(&format!("/proc/{}", pid)).exists()
}

/// Attempt to restart a service via systemd.
/// This is used by the memory-leak handler during the low-traffic window.
pub fn restart_via_systemd(service_name: &str, logger: &Logger) -> Result<()> {
    info!("Restarting systemd service '{}'…", service_name);
    let status = std::process::Command::new("systemctl")
        .args(["restart", service_name])
        .status()?;

    if status.success() {
        info!("Service '{}' restarted successfully.", service_name);
        logger.log(EventKind::Restart, 0, service_name, "Memory leak auto-restart")?;
    } else {
        warn!(
            "systemctl restart '{}' exited with status: {}",
            service_name, status
        );
    }

    Ok(())
}
