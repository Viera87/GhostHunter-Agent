use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub monitoring: MonitoringConfig,
    pub actions: ActionConfig,
    pub alerting: AlertingConfig,
    pub whitelist: WhitelistConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MonitoringConfig {
    pub scan_interval_sec: u64,
    pub cpu_threshold_percent: f32,
    pub memory_leak_threshold_mb_per_hour: f64,
    pub memory_growth_threshold_mb_per_min: f64,
    pub max_memory_mb: f64,
    pub cpu_hot_minutes: u64,
    pub low_traffic_hours: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActionConfig {
    pub graceful_wait_sec: u64,
    pub enable_disk_cleanup: bool,
    pub disk_clean_threshold_percent: u8,
    pub disk_critical_threshold_percent: u8,
    pub max_file_age_hours: u64,
    pub dry_run_cleanup: bool,
    pub cleanup_paths: Vec<String>,
    pub dump_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AlertingConfig {
    pub webhook_url: Option<String>,
    pub notify_on_kill: bool,
    pub notify_on_clean: bool,
    pub notify_on_critical_disk: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WhitelistConfig {
    pub safe_names: Vec<String>,
    pub safe_pids: Vec<i32>,
}

impl Config {
    pub fn from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        toml::from_str::<Config>(&raw).context("failed to parse config.toml")
    }
}
