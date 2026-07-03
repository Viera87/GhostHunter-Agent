use crate::alert::AlertClient;
use crate::config::Config;
use crate::dump::capture_process_dump;
use crate::store::EventStore;
use crate::watchdog::ProcessStats;
use anyhow::Result;
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use std::path::Path;
use std::thread;
use std::time::Duration;

pub fn is_process_alive(pid: i32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

pub fn graceful_kill_sequence(
    proc_stats: &ProcessStats,
    reason: &str,
    config: &Config,
    store: &EventStore,
    alerts: &AlertClient,
) -> Result<()> {
    if config.whitelist.safe_pids.contains(&proc_stats.pid)
        || config.whitelist.safe_names.contains(&proc_stats.name)
    {
        store.log_event(
            "SKIP_WHITELIST",
            Some(proc_stats.pid),
            Some(&proc_stats.name),
            &format!("skipped kill; reason={reason}"),
        )?;
        return Ok(());
    }

    let dump_path = capture_process_dump(Path::new(&config.actions.dump_dir), proc_stats.pid)?;
    store.log_dump(
        proc_stats.pid,
        &proc_stats.name,
        dump_path.to_string_lossy().as_ref(),
        reason,
    )?;

    store.log_event(
        "SIGTERM",
        Some(proc_stats.pid),
        Some(&proc_stats.name),
        &format!(
            "sending SIGTERM reason={reason} mem_mb={:.2} cpu_percent={:.2}",
            proc_stats.mem_mb, proc_stats.cpu_percent
        ),
    )?;
    let _ = signal::kill(Pid::from_raw(proc_stats.pid), Signal::SIGTERM);

    thread::sleep(Duration::from_secs(config.actions.graceful_wait_sec));
    if is_process_alive(proc_stats.pid) {
        store.log_event(
            "SIGKILL",
            Some(proc_stats.pid),
            Some(&proc_stats.name),
            "process still alive after graceful wait",
        )?;
        let _ = signal::kill(Pid::from_raw(proc_stats.pid), Signal::SIGKILL);
        if config.alerting.notify_on_kill {
            let _ = alerts.send(
                "process_killed",
                &format!(
                    "GhostHunter killed pid={} name={} reason={}",
                    proc_stats.pid, proc_stats.name, reason
                ),
            );
        }
    } else {
        store.log_event(
            "TERM_OK",
            Some(proc_stats.pid),
            Some(&proc_stats.name),
            "process exited gracefully",
        )?;
    }

    Ok(())
}
