use crate::config::Config;
use crate::models::CleanupReport;
use anyhow::{Context, Result};
use nix::sys::statvfs::statvfs;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

pub fn disk_usage_percent(path: &Path) -> Result<f64> {
    let stats = statvfs(path).with_context(|| format!("failed to statvfs {}", path.display()))?;
    let blocks = stats.blocks() as f64;
    if blocks == 0.0 {
        return Ok(0.0);
    }
    let used = blocks - stats.blocks_available() as f64;
    Ok((used / blocks) * 100.0)
}

pub fn run_cleanup(config: &Config) -> Result<CleanupReport> {
    let mut report = CleanupReport {
        dry_run: config.actions.dry_run,
        ..CleanupReport::default()
    };

    let open_files = collect_open_files();
    let now = SystemTime::now();
    let min_age = Duration::from_secs(config.actions.max_log_age_days.max(1) * 24 * 60 * 60);
    let recent_cutoff = Duration::from_secs(24 * 60 * 60);

    for root in &config.actions.cleanup_paths {
        if !root.exists() {
            continue;
        }

        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|entry| entry.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            report.scanned_files += 1;
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = metadata.modified() else {
                continue;
            };
            let Ok(age) = now.duration_since(modified) else {
                report.skipped_recent += 1;
                continue;
            };
            if age < recent_cutoff || age < min_age {
                report.skipped_recent += 1;
                continue;
            }

            let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if open_files.contains(&canonical) {
                report.skipped_open += 1;
                continue;
            }

            report.candidates += 1;
            report.bytes_reclaimable = report.bytes_reclaimable.saturating_add(metadata.len());
            if !config.actions.dry_run {
                match fs::remove_file(path) {
                    Ok(()) => {
                        report.deleted += 1;
                        report.bytes_deleted = report.bytes_deleted.saturating_add(metadata.len());
                    }
                    Err(err) => {
                        eprintln!("ghosthunter: failed to delete {}: {}", path.display(), err);
                    }
                }
            }
        }
    }

    Ok(report)
}

fn collect_open_files() -> HashSet<PathBuf> {
    let mut open = HashSet::new();
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return open;
    };

    for proc_entry in proc_dir.filter_map(|entry| entry.ok()) {
        if proc_entry
            .file_name()
            .to_string_lossy()
            .parse::<i32>()
            .is_err()
        {
            continue;
        }
        let fd_dir = proc_entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.filter_map(|entry| entry.ok()) {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if !target.is_absolute() || target.to_string_lossy().contains(" (deleted)") {
                continue;
            }
            let canonical = fs::canonicalize(&target).unwrap_or(target);
            open.insert(canonical);
        }
    }

    open
}
