use crate::config::AlertingConfig;
use anyhow::{Context, Result};
use serde_json::json;
use std::process::{Command, Stdio};

pub struct AlertClient {
    config: AlertingConfig,
}

impl AlertClient {
    pub fn new(config: AlertingConfig) -> Self {
        Self { config }
    }

    pub fn send(&self, severity: &str, message: &str) -> Result<()> {
        let Some(webhook_url) = self
            .config
            .webhook_url
            .as_deref()
            .filter(|url| !url.is_empty())
        else {
            return Ok(());
        };

        let payload = json!({
            "severity": severity,
            "channel": self.config.channel,
            "text": message,
            "source": "ghosthunter",
        });

        let status = Command::new("curl")
            .arg("--fail")
            .arg("--silent")
            .arg("--show-error")
            .arg("--max-time")
            .arg("5")
            .arg("-H")
            .arg("Content-Type: application/json")
            .arg("-d")
            .arg(payload.to_string())
            .arg(webhook_url)
            .stdin(Stdio::null())
            .status()
            .context("failed to invoke curl for webhook alert")?;

        if !status.success() {
            anyhow::bail!("webhook delivery failed with status {}", status);
        }
        Ok(())
    }

    pub fn should_notify_kill(&self) -> bool {
        self.config.notify_on_kill
    }

    pub fn should_notify_clean(&self) -> bool {
        self.config.notify_on_clean
    }

    pub fn should_notify_alert(&self) -> bool {
        self.config.notify_on_alert
    }
}
