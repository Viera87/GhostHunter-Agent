//! GhostHunter – ultra-lightweight self-healing system daemon.
//!
//! Monitors every process on the host, applies a graduated kill sequence to
//! resource hogs, detects memory leaks, keeps disks clean, and logs every
//! action to an SQLite audit database.

mod alerting;
mod config;
mod forensics;
mod healer;
mod janitor;
mod logger;
mod memory_tracker;
mod watchdog;

use alerting::{AlertKind, Alerter};
use anyhow::{Context, Result};
use chrono::{Local, Timelike};
use clap::Parser;
use config::Config;
use log::{error, info, warn};
use logger::{EventKind, Logger};
use memory_tracker::MemoryTracker;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use watchdog::Watchdog;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "ghosthunter",
    version,
    about = "Ultra-lightweight self-healing system daemon",
    long_about = "GhostHunter monitors resource usage, applies a graduated kill sequence \
                  to misbehaving processes, detects memory leaks, and keeps disks clean. \
                  All actions are logged to a local SQLite database for audit."
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "/etc/ghosthunter/config.toml")]
    config: PathBuf,

    /// Directory for forensic dump files.
    #[arg(long, default_value = "ghost_hunter_dumps")]
    dump_dir: PathBuf,

    /// Path to the SQLite audit log database.
    #[arg(long, default_value = "ghosthunter.db")]
    db: PathBuf,

    /// Override dry-run mode on the command line (useful for testing).
    #[arg(long)]
    dry_run: bool,

    /// Print the last N audit events and exit.
    #[arg(long)]
    audit: Option<usize>,
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_secs()
        .init();

    let cli = Cli::parse();

    // Load config (fall back to defaults if the file is missing).
    let mut config = if cli.config.exists() {
        Config::load(&cli.config)
            .with_context(|| format!("Loading config from {}", cli.config.display()))?
    } else {
        warn!(
            "Config file '{}' not found – using built-in defaults.",
            cli.config.display()
        );
        Config::default()
    };

    // CLI flag overrides config.
    if cli.dry_run {
        config.actions.dry_run = true;
    }

    // Open audit database.
    let logger = Logger::open(&cli.db)
        .with_context(|| format!("Opening database at {}", cli.db.display()))?;

    // Handle --audit: print recent events and exit.
    if let Some(n) = cli.audit {
        print_audit(&logger, n)?;
        return Ok(());
    }

    info!(
        "GhostHunter {} starting up. Scan interval: {}s | CPU threshold: {}% | dry_run: {}",
        env!("CARGO_PKG_VERSION"),
        config.monitoring.scan_interval_sec,
        config.monitoring.cpu_threshold_percent,
        config.actions.dry_run,
    );

    // Graceful shutdown on SIGTERM / SIGINT.
    let running = Arc::new(AtomicBool::new(true));
    {
        let r = Arc::clone(&running);
        ctrlc::set_handler(move || {
            info!("Shutdown signal received – exiting.");
            r.store(false, Ordering::SeqCst);
        })
        .ok();
    }

    run_daemon(config, logger, cli.dump_dir, running)
}

// ---------------------------------------------------------------------------
// Daemon main loop
// ---------------------------------------------------------------------------

/// High-CPU "sustained breach" tracker: pid → (first_breach_instant, consecutive_ticks).
/// A process must exceed the threshold for a minimum number of consecutive cycles
/// before the healer fires.  This prevents reacting to harmless short bursts.
const CPU_BREACH_CYCLES_REQUIRED: u32 = 10; // ~5 min at 30 s intervals

fn run_daemon(
    config: Config,
    logger: Logger,
    dump_dir: PathBuf,
    running: Arc<AtomicBool>,
) -> Result<()> {
    let mut watchdog = Watchdog::new();
    let mut mem_tracker = MemoryTracker::new(
        config.monitoring.memory_leak_threshold_mb_per_hour,
        config.monitoring.memory_leak_consecutive_hours,
    );
    let alerter = Alerter::from_config(&config);

    // pid → consecutive cycles above CPU threshold.
    let mut cpu_breach_counts: HashMap<i32, u32> = HashMap::new();
    // pid → last time we fired the healer (to avoid rapid re-firing).
    let mut last_healed: HashMap<i32, Instant> = HashMap::new();

    // Tracks which PIDs have already triggered a leak restart to avoid looping.
    let mut leak_restart_done: std::collections::HashSet<i32> = std::collections::HashSet::new();

    let scan_interval = Duration::from_secs(config.monitoring.scan_interval_sec);

    while running.load(Ordering::SeqCst) {
        let cycle_start = Instant::now();

        // ------------------------------------------------------------------
        // 1. Scan all processes.
        // ------------------------------------------------------------------
        let all_stats = watchdog.scan();

        // Build PID list for eviction.
        let live_pids: Vec<i32> = all_stats.iter().map(|s| s.pid).collect();
        mem_tracker.evict(&live_pids);

        // Evict CPU breach counters for dead processes.
        cpu_breach_counts.retain(|pid, _| live_pids.contains(pid));
        last_healed.retain(|pid, _| live_pids.contains(pid));

        // ------------------------------------------------------------------
        // 2. Per-process analysis.
        // ------------------------------------------------------------------
        for stats in &all_stats {
            // Skip whitelisted processes.
            if config.is_whitelisted(&stats.name, stats.pid) {
                continue;
            }

            // ---- CPU hog detection ----------------------------------------
            if stats.cpu_percent > config.monitoring.cpu_threshold_percent {
                let count = cpu_breach_counts.entry(stats.pid).or_insert(0);
                *count += 1;
                info!(
                    "CPU breach #{}/{} – PID {} ({}) | {:.1}%",
                    count, CPU_BREACH_CYCLES_REQUIRED, stats.pid, stats.name, stats.cpu_percent
                );

                if *count >= CPU_BREACH_CYCLES_REQUIRED {
                    if should_heal(&last_healed, stats.pid) {
                        let outcome = healer::attempt_heal(
                            stats,
                            &format!("CPU {:.1}% > {:.1}%", stats.cpu_percent, config.monitoring.cpu_threshold_percent),
                            &config,
                            &logger,
                            &dump_dir,
                        );
                        last_healed.insert(stats.pid, Instant::now());
                        *count = 0;

                        let msg = format!(
                            "PID {} ({}) killed. CPU was {:.1}%. Outcome: {:?}",
                            stats.pid,
                            stats.name,
                            stats.cpu_percent,
                            outcome_label(&outcome),
                        );
                        alerter.send(AlertKind::ProcessKilled, &msg);
                    }
                }
            } else {
                // Reset breach counter when CPU drops back to normal.
                cpu_breach_counts.remove(&stats.pid);
            }

            // ---- Absolute memory ceiling ----------------------------------
            if stats.mem_mb > config.monitoring.max_memory_mb {
                warn!(
                    "PID {} ({}) exceeds memory ceiling: {:.1} MB > {:.1} MB",
                    stats.pid, stats.name, stats.mem_mb, config.monitoring.max_memory_mb
                );
                if should_heal(&last_healed, stats.pid) {
                    let outcome = healer::attempt_heal(
                        stats,
                        &format!("Memory {:.1} MB exceeds ceiling {:.1} MB", stats.mem_mb, config.monitoring.max_memory_mb),
                        &config,
                        &logger,
                        &dump_dir,
                    );
                    last_healed.insert(stats.pid, Instant::now());
                    let msg = format!(
                        "PID {} ({}) killed for memory ceiling breach ({:.1} MB). Outcome: {}",
                        stats.pid, stats.name, stats.mem_mb, outcome_label(&outcome)
                    );
                    alerter.send(AlertKind::ProcessKilled, &msg);
                }
            }

            // ---- Memory leak heuristic ------------------------------------
            if let Some(verdict) = mem_tracker.record(stats.pid, &stats.name, stats.mem_mb) {
                if !leak_restart_done.contains(&stats.pid) {
                    warn!(
                        "MEMORY LEAK – PID {} ({}) growing at {:.1} MB/h for {} consecutive windows",
                        verdict.pid, verdict.name, verdict.slope_mb_per_hour, verdict.consecutive_breaches
                    );
                    logger.log(
                        EventKind::LeakDetected,
                        verdict.pid,
                        &verdict.name,
                        &format!("{:.1} MB/h", verdict.slope_mb_per_hour),
                    )?;
                    alerter.send(
                        AlertKind::MemoryLeak,
                        &format!(
                            "PID {} ({}) growing at {:.1} MB/h. Scheduling restart in low-traffic window.",
                            verdict.pid, verdict.name, verdict.slope_mb_per_hour
                        ),
                    );
                    // The restart itself happens below when the low-traffic window is open.
                    leak_restart_done.insert(verdict.pid);
                }
            }
        }

        // ------------------------------------------------------------------
        // 3. Leak restarts during low-traffic window.
        // ------------------------------------------------------------------
        if !leak_restart_done.is_empty() && in_low_traffic_window(&config) {
            for pid in leak_restart_done.drain() {
                // For a real deployment we'd look up the systemd unit name
                // from /proc/<pid>/cgroup or a config mapping.  Here we use
                // the process name as a best-effort guess.
                if let Some(stats) = all_stats.iter().find(|s| s.pid == pid) {
                    if should_heal(&last_healed, pid) {
                        info!(
                            "Low-traffic window: restarting PID {} ({}) for memory leak.",
                            pid, stats.name
                        );
                        // Try systemd first; fall back to graceful kill.
                        if healer::restart_via_systemd(&stats.name, &logger).is_err() {
                            healer::attempt_heal(stats, "Memory leak scheduled restart", &config, &logger, &dump_dir);
                        }
                        last_healed.insert(pid, Instant::now());
                        mem_tracker.reset_breach_count(pid);
                    }
                }
            }
        }

        // ------------------------------------------------------------------
        // 4. Disk janitor.
        // ------------------------------------------------------------------
        if config.actions.enable_disk_cleanup {
            match janitor::run(&config, &logger) {
                Ok((report, disk_alert)) => {
                    if report.files_removed > 0 {
                        let action = if report.dry_run { "Would free" } else { "Freed" };
                        alerter.send(
                            AlertKind::DiskCleanup,
                            &format!(
                                "{} {} across {} files ({} skipped-open, {} skipped-recent)",
                                action,
                                report.bytes_freed / (1024 * 1024),
                                report.files_removed,
                                report.files_skipped_open,
                                report.files_skipped_recent,
                            ),
                        );
                    }
                    if disk_alert {
                        logger.log(EventKind::DiskAlert, 0, "disk", "Disk usage critical")?;
                        alerter.send(
                            AlertKind::DiskCritical,
                            "Disk usage exceeded critical threshold. Manual intervention may be required.",
                        );
                    }
                }
                Err(e) => error!("Janitor error: {}", e),
            }
        }

        // ------------------------------------------------------------------
        // 5. Sleep until next scan.
        // ------------------------------------------------------------------
        let elapsed = cycle_start.elapsed();
        if let Some(sleep) = scan_interval.checked_sub(elapsed) {
            thread::sleep(sleep);
        }
    }

    info!("GhostHunter stopped.");
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns true if we haven't healed this PID in the last 5 minutes.
fn should_heal(last_healed: &HashMap<i32, Instant>, pid: i32) -> bool {
    last_healed
        .get(&pid)
        .map_or(true, |t| t.elapsed() > Duration::from_secs(300))
}

/// Returns true if the current local time falls in the configured low-traffic window.
fn in_low_traffic_window(config: &Config) -> bool {
    let hour = Local::now().hour();
    let start = config.monitoring.low_traffic_window_start;
    let end = config.monitoring.low_traffic_window_end;
    if start <= end {
        hour >= start && hour < end
    } else {
        // Wraps midnight: e.g. 22 – 04
        hour >= start || hour < end
    }
}

fn outcome_label(outcome: &healer::HealOutcome) -> &'static str {
    match outcome {
        healer::HealOutcome::GracefulStop => "graceful stop",
        healer::HealOutcome::ForcedKill => "forced kill",
        healer::HealOutcome::AlreadyGone => "already gone",
        healer::HealOutcome::Skipped => "skipped (whitelisted)",
    }
}

fn print_audit(logger: &Logger, n: usize) -> Result<()> {
    let events = logger.recent_events(n)?;
    if events.is_empty() {
        println!("No events recorded yet.");
        return Ok(());
    }
    println!(
        "{:<6}  {:<16}  {:<8}  {:<20}  {:<40}  {}",
        "ID", "Kind", "PID", "Process", "Detail", "Recorded At"
    );
    println!("{}", "-".repeat(120));
    for e in events {
        println!(
            "{:<6}  {:<16}  {:<8}  {:<20}  {:<40}  {}",
            e.id, e.kind, e.pid, e.process, e.detail, e.recorded_at
        );
    }
    Ok(())
}
