use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
pub struct MonitoringConfig {
    pub scan_interval_sec: u64,
    pub cpu_threshold_percent: f32,
    pub memory_leak_threshold_mb_per_hour: f64,
    pub max_memory_mb: f64,
    pub memory_leak_consecutive_hours: u32,
    pub low_traffic_window_start: u32,
    pub low_traffic_window_end: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ActionsConfig {
    pub graceful_wait_sec: u64,
    pub enable_disk_cleanup: bool,
    pub disk_clean_threshold_percent: u8,
    pub disk_alert_threshold_percent: u8,
    pub max_log_age_days: u64,
    pub dry_run: bool,
    pub clean_dirs: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AlertingConfig {
    pub webhook_url: String,
    pub channel: String,
    pub notify_on_kill: bool,
    pub notify_on_clean: bool,
    pub notify_on_leak: bool,
    pub notify_on_disk_alert: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WhitelistConfig {
    pub safe_names: Vec<String>,
    pub safe_pids: Vec<i32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub monitoring: MonitoringConfig,
    pub actions: ActionsConfig,
    pub alerting: AlertingConfig,
    pub whitelist: WhitelistConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;
        Ok(config)
    }

    /// Returns true if the given process name or PID is whitelisted.
    pub fn is_whitelisted(&self, name: &str, pid: i32) -> bool {
        self.whitelist.safe_names.iter().any(|n| n == name)
            || self.whitelist.safe_pids.contains(&pid)
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            monitoring: MonitoringConfig {
                scan_interval_sec: 30,
                cpu_threshold_percent: 90.0,
                memory_leak_threshold_mb_per_hour: 50.0,
                max_memory_mb: 4096.0,
                memory_leak_consecutive_hours: 3,
                low_traffic_window_start: 2,
                low_traffic_window_end: 5,
            },
            actions: ActionsConfig {
                graceful_wait_sec: 10,
                enable_disk_cleanup: true,
                disk_clean_threshold_percent: 90,
                disk_alert_threshold_percent: 95,
                max_log_age_days: 7,
                dry_run: true,
                clean_dirs: vec!["/tmp".to_string(), "/var/log".to_string()],
            },
            alerting: AlertingConfig {
                webhook_url: String::new(),
                channel: "#ops-alerts".to_string(),
                notify_on_kill: true,
                notify_on_clean: true,
                notify_on_leak: true,
                notify_on_disk_alert: true,
            },
            whitelist: WhitelistConfig {
                safe_names: vec![
                    "systemd".to_string(),
                    "docker".to_string(),
                    "sshd".to_string(),
                    "ghosthunter".to_string(),
                ],
                safe_pids: vec![],
            },
        }
    }
}
