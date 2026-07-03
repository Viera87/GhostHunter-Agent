use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub monitoring: MonitoringConfig,
    pub actions: ActionsConfig,
    pub alerting: AlertingConfig,
    pub whitelist: WhitelistConfig,
    pub storage: StorageConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MonitoringConfig {
    pub scan_interval_sec: u64,
    pub cpu_threshold_percent: f32,
    pub cpu_sustained_sec: u64,
    pub memory_growth_threshold_mb_per_min: f64,
    pub memory_leak_threshold_mb_per_hour: f64,
    pub memory_leak_consecutive_hours: u32,
    pub max_memory_mb: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ActionsConfig {
    pub dry_run: bool,
    pub enable_process_healing: bool,
    pub enable_memory_leak_restart: bool,
    pub graceful_wait_sec: u64,
    pub enable_disk_cleanup: bool,
    pub disk_clean_threshold_percent: f64,
    pub disk_alert_threshold_percent: f64,
    pub max_log_age_days: u64,
    pub cleanup_paths: Vec<PathBuf>,
    pub low_traffic_window_start: String,
    pub low_traffic_window_end: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AlertingConfig {
    pub webhook_url: Option<String>,
    pub channel: Option<String>,
    pub notify_on_kill: bool,
    pub notify_on_clean: bool,
    pub notify_on_alert: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct WhitelistConfig {
    pub safe_pids: Vec<i32>,
    pub safe_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub database_path: PathBuf,
    pub dump_dir: PathBuf,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        basic_toml::from_str(&raw)
            .with_context(|| format!("failed to parse config {}", path.display()))
    }

    pub fn is_whitelisted(&self, pid: i32, name: &str) -> bool {
        self.whitelist.safe_pids.contains(&pid)
            || self
                .whitelist
                .safe_names
                .iter()
                .any(|safe| safe == name)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            monitoring: MonitoringConfig::default(),
            actions: ActionsConfig::default(),
            alerting: AlertingConfig::default(),
            whitelist: WhitelistConfig::default(),
            storage: StorageConfig::default(),
        }
    }
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            scan_interval_sec: 30,
            cpu_threshold_percent: 90.0,
            cpu_sustained_sec: 300,
            memory_growth_threshold_mb_per_min: 50.0,
            memory_leak_threshold_mb_per_hour: 50.0,
            memory_leak_consecutive_hours: 3,
            max_memory_mb: 4096.0,
        }
    }
}

impl Default for ActionsConfig {
    fn default() -> Self {
        Self {
            dry_run: true,
            enable_process_healing: false,
            enable_memory_leak_restart: false,
            graceful_wait_sec: 10,
            enable_disk_cleanup: true,
            disk_clean_threshold_percent: 90.0,
            disk_alert_threshold_percent: 95.0,
            max_log_age_days: 7,
            cleanup_paths: vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/var/log"),
                PathBuf::from("/var/tmp"),
            ],
            low_traffic_window_start: "02:00".to_string(),
            low_traffic_window_end: "05:00".to_string(),
        }
    }
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            webhook_url: None,
            channel: None,
            notify_on_kill: true,
            notify_on_clean: true,
            notify_on_alert: true,
        }
    }
}

impl Default for WhitelistConfig {
    fn default() -> Self {
        Self {
            safe_pids: Vec::new(),
            safe_names: vec![
                "systemd".to_string(),
                "sshd".to_string(),
                "dockerd".to_string(),
            ],
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database_path: PathBuf::from("/var/lib/ghosthunter/ghosthunter.sqlite3"),
            dump_dir: PathBuf::from("/var/lib/ghosthunter/ghost_hunter_dumps"),
        }
    }
}
