mod alerts;
mod audit;
mod config;
mod dump;
mod healer;
mod janitor;
mod models;
mod watchdog;

use alerts::AlertClient;
use anyhow::{Context, Result};
use audit::AuditLog;
use config::Config;
use healer::attempt_heal;
use janitor::{disk_usage_percent, run_cleanup};
use models::{ActionOutcome, CleanupReport};
use std::env;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use watchdog::Watchdog;

#[derive(Debug)]
struct Cli {
    config_path: Option<PathBuf>,
    once: bool,
    dry_run: bool,
    print_default_config: bool,
}

fn main() -> Result<()> {
    let cli = parse_cli()?;
    if cli.print_default_config {
        print_default_config();
        return Ok(());
    }

    let mut config = match cli.config_path {
        Some(ref path) => Config::load(path)?,
        None => Config::default(),
    };
    if cli.dry_run {
        config.actions.dry_run = true;
    }

    let audit = AuditLog::open(&config.storage.database_path)?;
    let alerts = AlertClient::new(config.alerting.clone());
    let mut watchdog = Watchdog::new();

    loop {
        if let Err(err) = run_iteration(&mut watchdog, &config, &audit, &alerts) {
            let message = format!("GhostHunter iteration failed: {err:#}");
            eprintln!("{message}");
            let _ = audit.log_alert("error", &message);
            if alerts.should_notify_alert() {
                let _ = alerts.send("error", &message);
            }
        }

        if cli.once {
            break;
        }

        thread::sleep(Duration::from_secs(config.monitoring.scan_interval_sec));
    }

    Ok(())
}

fn run_iteration(
    watchdog: &mut Watchdog,
    config: &Config,
    audit: &AuditLog,
    alerts: &AlertClient,
) -> Result<()> {
    let anomalies = watchdog.scan(config)?;
    for anomaly in anomalies {
        let result = attempt_heal(&anomaly.stats, &anomaly.kind, config);
        audit.log_process_event(
            &anomaly.stats,
            &anomaly.kind,
            &result.outcome,
            result.dump.as_ref(),
        )?;

        if alerts.should_notify_kill() && should_alert_for_outcome(&result.outcome) {
            let dump_path = result
                .dump
                .as_ref()
                .map(|dump| {
                    format!(
                        "{} (pid={}, captured_at={})",
                        dump.path.display(),
                        dump.pid,
                        dump.captured_at
                    )
                })
                .unwrap_or_else(|| "none".to_string());
            alerts.send(
                "warning",
                &format!(
                    "GhostHunter action={} pid={} name={} anomaly={} detail={} dump={}",
                    result.outcome.as_str(),
                    anomaly.stats.pid,
                    anomaly.stats.name,
                    anomaly.kind.as_str(),
                    anomaly.detail,
                    dump_path
                ),
            )?;
        }
    }

    maybe_run_janitor(config, audit, alerts)?;
    Ok(())
}

fn maybe_run_janitor(config: &Config, audit: &AuditLog, alerts: &AlertClient) -> Result<()> {
    if !config.actions.enable_disk_cleanup {
        return Ok(());
    }

    let mut max_usage = 0.0_f64;
    for path in &config.actions.cleanup_paths {
        if path.exists() {
            max_usage = max_usage.max(disk_usage_percent(path).unwrap_or(0.0));
        }
    }

    if max_usage >= config.actions.disk_alert_threshold_percent {
        let message = format!(
            "GhostHunter disk alert: usage {:.1}% exceeded alert threshold {:.1}%",
            max_usage, config.actions.disk_alert_threshold_percent
        );
        audit.log_alert("critical", &message)?;
        if alerts.should_notify_alert() {
            alerts.send("critical", &message)?;
        }
    }

    if max_usage < config.actions.disk_clean_threshold_percent {
        return Ok(());
    }

    let report = run_cleanup(config)?;
    audit.log_cleanup(&report)?;
    if alerts.should_notify_clean() {
        alerts.send("info", &format_cleanup_report(max_usage, &report))?;
    }
    Ok(())
}

fn format_cleanup_report(max_usage: f64, report: &CleanupReport) -> String {
    format!(
        "GhostHunter janitor: disk_usage={:.1}% dry_run={} candidates={} deleted={} reclaimable_mb={:.1} deleted_mb={:.1} skipped_open={} skipped_recent={}",
        max_usage,
        report.dry_run,
        report.candidates,
        report.deleted,
        report.bytes_reclaimable as f64 / 1024.0 / 1024.0,
        report.bytes_deleted as f64 / 1024.0 / 1024.0,
        report.skipped_open,
        report.skipped_recent
    )
}

fn should_alert_for_outcome(outcome: &ActionOutcome) -> bool {
    !matches!(outcome, ActionOutcome::DryRun)
}

fn parse_cli() -> Result<Cli> {
    let mut args = env::args().skip(1);
    let mut cli = Cli {
        config_path: None,
        once: false,
        dry_run: false,
        print_default_config: false,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                let path = args.next().context("--config requires a path")?;
                cli.config_path = Some(PathBuf::from(path));
            }
            "--once" => cli.once = true,
            "--dry-run" => cli.dry_run = true,
            "--print-default-config" => cli.print_default_config = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }

    Ok(cli)
}

fn print_help() {
    println!(
        "ghosthunter\n\nUSAGE:\n  ghosthunter [--config PATH] [--once] [--dry-run]\n\nFLAGS:\n  --config, -c PATH       Load TOML config from PATH\n  --once                  Run a single scan/cleanup iteration\n  --dry-run               Force dry-run mode even if config allows action\n  --print-default-config  Print a safe starter config\n"
    );
}

fn print_default_config() {
    println!(
        r##"[monitoring]
scan_interval_sec = 30
cpu_threshold_percent = 90.0
cpu_sustained_sec = 300
memory_growth_threshold_mb_per_min = 50.0
memory_leak_threshold_mb_per_hour = 50.0
memory_leak_consecutive_hours = 3
max_memory_mb = 4096.0

[actions]
dry_run = true
enable_process_healing = false
enable_memory_leak_restart = false
graceful_wait_sec = 10
enable_disk_cleanup = true
disk_clean_threshold_percent = 90.0
disk_alert_threshold_percent = 95.0
max_log_age_days = 7
cleanup_paths = ["/tmp", "/var/log", "/var/tmp"]
low_traffic_window_start = "02:00"
low_traffic_window_end = "05:00"

[alerting]
webhook_url = ""
channel = "#ops-alerts"
notify_on_kill = true
notify_on_clean = true
notify_on_alert = true

[whitelist]
safe_pids = []
safe_names = ["systemd", "sshd", "dockerd", "docker", "postgres", "nginx"]

[storage]
database_path = "/var/lib/ghosthunter/ghosthunter.sqlite3"
dump_dir = "/var/lib/ghosthunter/ghost_hunter_dumps"
"##
    );
}
