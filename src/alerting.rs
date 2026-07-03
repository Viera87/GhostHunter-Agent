//! Webhook alerting module.
//!
//! Sends JSON payloads to a configurable webhook URL (Slack, Discord,
//! PagerDuty, etc.).  If the URL is empty, alerting is silently skipped.
//!
//! All HTTP calls are synchronous and best-effort – a failure to deliver a
//! webhook must never crash the daemon.

use crate::config::Config;
use anyhow::Result;
use chrono::Utc;
use log::{info, warn};
use serde_json::json;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertKind {
    ProcessKilled,
    MemoryLeak,
    DiskCleanup,
    DiskCritical,
}

impl AlertKind {
    fn emoji(&self) -> &str {
        match self {
            AlertKind::ProcessKilled => "💀",
            AlertKind::MemoryLeak => "💧",
            AlertKind::DiskCleanup => "🧹",
            AlertKind::DiskCritical => "🚨",
        }
    }

    fn title(&self) -> &str {
        match self {
            AlertKind::ProcessKilled => "Process Killed",
            AlertKind::MemoryLeak => "Memory Leak Detected",
            AlertKind::DiskCleanup => "Disk Cleanup Performed",
            AlertKind::DiskCritical => "CRITICAL: Disk Almost Full",
        }
    }
}

pub struct Alerter {
    webhook_url: String,
    channel: String,
    notify_on_kill: bool,
    notify_on_clean: bool,
    notify_on_leak: bool,
    notify_on_disk_alert: bool,
}

impl Alerter {
    pub fn from_config(config: &Config) -> Self {
        Self {
            webhook_url: config.alerting.webhook_url.clone(),
            channel: config.alerting.channel.clone(),
            notify_on_kill: config.alerting.notify_on_kill,
            notify_on_clean: config.alerting.notify_on_clean,
            notify_on_leak: config.alerting.notify_on_leak,
            notify_on_disk_alert: config.alerting.notify_on_disk_alert,
        }
    }

    /// Send an alert for the given kind and message.
    /// Silently skips if the relevant notify flag is off, or if no URL is configured.
    pub fn send(&self, kind: AlertKind, message: &str) {
        if self.webhook_url.is_empty() {
            return;
        }

        let enabled = match &kind {
            AlertKind::ProcessKilled => self.notify_on_kill,
            AlertKind::MemoryLeak => self.notify_on_leak,
            AlertKind::DiskCleanup => self.notify_on_clean,
            AlertKind::DiskCritical => self.notify_on_disk_alert,
        };

        if !enabled {
            return;
        }

        let text = format!(
            "{} *GhostHunter | {}* — {}\n_{}_ | channel: {}",
            kind.emoji(),
            kind.title(),
            message,
            Utc::now().to_rfc3339(),
            self.channel,
        );

        let payload = json!({
            "text": text,
            "channel": self.channel,
            "username": "GhostHunter",
            "icon_emoji": ":ghost:",
        });

        match send_webhook(&self.webhook_url, &payload) {
            Ok(_) => info!("Alert sent: {:?} – {}", kind.title(), message),
            Err(e) => warn!("Alert delivery failed: {}", e),
        }
    }
}

fn send_webhook(url: &str, payload: &serde_json::Value) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;

    let resp = client.post(url).json(payload).send()?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "Webhook returned non-2xx status: {}",
            resp.status()
        );
    }

    Ok(())
}
