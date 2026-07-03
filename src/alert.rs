use crate::config::AlertingConfig;
use anyhow::Result;
use std::process::Command;

pub struct AlertClient {
    webhook_url: Option<String>,
}

impl AlertClient {
    pub fn new(cfg: &AlertingConfig) -> Self {
        let webhook_url = cfg.webhook_url.clone().and_then(|url| {
            if url.trim().is_empty() {
                None
            } else {
                Some(url)
            }
        });
        Self { webhook_url }
    }

    pub fn send(&self, event: &str, message: &str) -> Result<()> {
        let Some(url) = &self.webhook_url else {
            return Ok(());
        };

        let payload = format!(
            "{{\"event\":\"{}\",\"message\":\"{}\"}}",
            escape_json(event),
            escape_json(message)
        );
        let _ = Command::new("curl")
            .args([
                "-sS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                &payload,
                url,
            ])
            .output()?;
        Ok(())
    }
}

fn escape_json(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
