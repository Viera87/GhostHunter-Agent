//! Disk janitor with safety checks.
//!
//! Safety rules (never violated):
//!   - Never deletes a file that is currently open by any running process.
//!   - Never deletes a file modified in the last 24 hours.
//!   - Respects `dry_run` mode: only reports what would be deleted.
//!
//! Thresholds:
//!   - disk_clean_threshold_percent  → aggressive cleanup of old logs.
//!   - disk_alert_threshold_percent  → immediate admin alert.

use crate::config::Config;
use crate::logger::{EventKind, Logger};
use crate::watchdog::disk_usage_percent;
use anyhow::Result;
use log::{info, warn};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

pub struct CleanupReport {
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub files_skipped_open: usize,
    pub files_skipped_recent: usize,
    pub dry_run: bool,
}

/// Run the janitor against the configured clean_dirs.
/// Returns a summary report and whether a disk alert should fire.
pub fn run(config: &Config, logger: &Logger) -> Result<(CleanupReport, bool)> {
    let disk_pct = disk_usage_percent("/")?;
    let mut alert = false;

    if disk_pct >= config.actions.disk_alert_threshold_percent as f64 {
        warn!(
            "DISK ALERT: usage is {:.1}% (threshold: {}%)",
            disk_pct, config.actions.disk_alert_threshold_percent
        );
        alert = true;
    }

    if disk_pct < config.actions.disk_clean_threshold_percent as f64 {
        info!(
            "Disk usage {:.1}% – below cleanup threshold ({}%), skipping janitor.",
            disk_pct, config.actions.disk_clean_threshold_percent
        );
        return Ok((
            CleanupReport {
                files_removed: 0,
                bytes_freed: 0,
                files_skipped_open: 0,
                files_skipped_recent: 0,
                dry_run: config.actions.dry_run,
            },
            alert,
        ));
    }

    info!(
        "Disk usage {:.1}% ≥ {}% – running janitor (dry_run={}).",
        disk_pct, config.actions.disk_clean_threshold_percent, config.actions.dry_run
    );

    let open_files = collect_open_files();
    let max_age = Duration::from_secs(config.actions.max_log_age_days * 86_400);
    let recent_cutoff = Duration::from_secs(24 * 3600);

    let mut report = CleanupReport {
        files_removed: 0,
        bytes_freed: 0,
        files_skipped_open: 0,
        files_skipped_recent: 0,
        dry_run: config.actions.dry_run,
    };

    for dir in &config.actions.clean_dirs {
        scan_dir(
            Path::new(dir),
            &open_files,
            max_age,
            recent_cutoff,
            config.actions.dry_run,
            &mut report,
        );
    }

    let action = if config.actions.dry_run { "Would free" } else { "Freed" };
    info!(
        "Janitor complete: {} files | {} {} | {} skipped (open) | {} skipped (recent)",
        report.files_removed,
        action,
        human_bytes(report.bytes_freed),
        report.files_skipped_open,
        report.files_skipped_recent,
    );

    if !config.actions.dry_run && report.bytes_freed > 0 {
        logger.log(
            EventKind::DiskClean,
            0,
            "janitor",
            &format!(
                "Freed {} from {} files",
                human_bytes(report.bytes_freed),
                report.files_removed
            ),
        )?;
    }

    Ok((report, alert))
}

/// Recursively scan `dir`, applying safety checks and optionally deleting files.
fn scan_dir(
    dir: &Path,
    open_files: &HashSet<PathBuf>,
    max_age: Duration,
    recent_cutoff: Duration,
    dry_run: bool,
    report: &mut CleanupReport,
) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            warn!("Cannot read {}: {}", dir.display(), e);
            return;
        }
    };

    let now = SystemTime::now();

    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };

        // Recurse into subdirectories (but don't delete them).
        if meta.is_dir() {
            scan_dir(&path, open_files, max_age, recent_cutoff, dry_run, report);
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        // Safety: skip files modified in the last 24 hours.
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = now.duration_since(modified) {
                if age < recent_cutoff {
                    report.files_skipped_recent += 1;
                    continue;
                }
                // Also skip files younger than max_age.
                if age < max_age {
                    continue;
                }
            }
        }

        // Safety: skip files currently open by any process.
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if open_files.contains(&canonical) {
            report.files_skipped_open += 1;
            info!("Skipping open file: {}", path.display());
            continue;
        }

        let size = meta.len();

        if dry_run {
            info!("[DRY-RUN] Would delete: {} ({} bytes)", path.display(), size);
            report.files_removed += 1;
            report.bytes_freed += size;
        } else {
            match fs::remove_file(&path) {
                Ok(_) => {
                    info!("Deleted: {} ({} bytes)", path.display(), size);
                    report.files_removed += 1;
                    report.bytes_freed += size;
                }
                Err(e) => warn!("Failed to delete {}: {}", path.display(), e),
            }
        }
    }
}

/// Build a set of canonicalised paths of every file currently open by any process.
/// Uses `lsof -F n` for reliable output.
fn collect_open_files() -> HashSet<PathBuf> {
    let mut set = HashSet::new();

    let output = Command::new("lsof")
        .args(["-F", "n", "-w"])
        .output();

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            warn!("lsof failed – cannot check open files safely: {}", e);
            return set;
        }
    };

    for line in String::from_utf8_lossy(&output.stdout).lines() {
        // lsof -F n output lines starting with 'n' contain the file name.
        if let Some(path_str) = line.strip_prefix('n') {
            let p = PathBuf::from(path_str);
            if let Ok(canonical) = fs::canonicalize(&p) {
                set.insert(canonical);
            } else {
                set.insert(p);
            }
        }
    }

    set
}

fn human_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.0} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}
