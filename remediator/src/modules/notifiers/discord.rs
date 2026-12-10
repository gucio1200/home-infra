use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use super::{Message, Notifier};

pub struct Discord {
    http: reqwest::Client,
    webhook: String,
}

impl Discord {
    pub fn new(webhook: String) -> Discord {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().unwrap_or_default();
        Discord { http, webhook: webhook.trim().to_string() }
    }
}

pub fn content(message: &Message) -> String {
    let mut text = format!("**{}**", message.title);
    for line in &message.lines {
        text.push('\n');
        text.push_str(line);
    }
    if let Some(url) = &message.url {
        text.push('\n');
        text.push_str(url);
    }
    text.chars().take(1900).collect()
}

#[async_trait]
impl Notifier for Discord {
    async fn send(&self, message: &Message) -> anyhow::Result<()> {
        let body = json!({"content": content(message), "allowed_mentions": {"parse": []}});
        self.http.post(&self.webhook).json(&body).send().await?.error_for_status()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_bounded() {
        let message = Message { title: "PR opened".into(), lines: vec!["x".repeat(3000)], url: Some("https://example.com/1".into()) };
        let text = content(&message);
        assert!(text.starts_with("**PR opened**\n"));
        assert_eq!(text.chars().count(), 1900);
    }
}
