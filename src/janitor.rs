use crate::alert::AlertClient;
use crate::config::Config;
use crate::store::EventStore;
use anyhow::Result;
use chrono::{Duration as ChronoDuration, Utc};
use nix::sys::statvfs::statvfs;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub struct JanitorReport {
    pub disk_percent: u8,
    pub removed_files: usize,
    pub reclaimed_bytes: u64,
}

pub fn current_disk_usage_percent(path: &Path) -> Result<u8> {
    let stats = statvfs(path)?;
    let total = stats.blocks().saturating_mul(stats.block_size() as u64);
    let available = stats
        .blocks_available()
        .saturating_mul(stats.block_size() as u64);
    if total == 0 {
        return Ok(0);
    }
    let used = total.saturating_sub(available);
    Ok(((used as f64 / total as f64) * 100.0).round() as u8)
}

pub fn maybe_cleanup(
    config: &Config,
    open_files: &HashSet<String>,
    store: &EventStore,
    alerts: &AlertClient,
) -> Result<JanitorReport> {
    let disk_percent = current_disk_usage_percent(Path::new("/"))?;
    if disk_percent < config.actions.disk_clean_threshold_percent {
        return Ok(JanitorReport {
            disk_percent,
            ..Default::default()
        });
    }

    let cutoff = Utc::now() - ChronoDuration::hours(config.actions.max_file_age_hours as i64);
    let mut report = JanitorReport {
        disk_percent,
        ..Default::default()
    };

    for root in &config.actions.cleanup_paths {
        for file in walk_files(Path::new(root)) {
            let Ok(meta) = fs::metadata(&file) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }

            if open_files.contains(file.to_string_lossy().as_ref()) {
                continue;
            }

            let modified = match meta.modified() {
                Ok(m) => chrono::DateTime::<Utc>::from(m),
                Err(_) => continue,
            };
            if modified > cutoff {
                continue;
            }

            let size = meta.len();
            if config.actions.dry_run_cleanup {
                store.log_event(
                    "JANITOR_DRY_RUN",
                    None,
                    None,
                    &format!("would_delete={} size_bytes={size}", file.display()),
                )?;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size);
                report.removed_files += 1;
                continue;
            }

            if fs::remove_file(&file).is_ok() {
                store.log_event(
                    "JANITOR_DELETE",
                    None,
                    None,
                    &format!("deleted={} size_bytes={size}", file.display()),
                )?;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size);
                report.removed_files += 1;
            }
        }
    }

    if config.alerting.notify_on_clean && report.removed_files > 0 {
        let _ = alerts.send(
            "disk_cleanup",
            &format!(
                "GhostHunter janitor removed {} files, reclaimed {:.2} MB (disk={}%)",
                report.removed_files,
                report.reclaimed_bytes as f64 / (1024.0 * 1024.0),
                report.disk_percent
            ),
        );
    }

    if config.alerting.notify_on_critical_disk
        && report.disk_percent >= config.actions.disk_critical_threshold_percent
    {
        let _ = alerts.send(
            "disk_critical",
            &format!(
                "GhostHunter critical disk pressure detected: {}% used",
                report.disk_percent
            ),
        );
    }

    Ok(report)
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}
