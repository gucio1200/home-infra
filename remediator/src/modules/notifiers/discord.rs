use std::time::Duration;

use anyhow::Context as _;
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
        let response = self.http.post(&self.webhook).json(&body).send().await.map_err(reqwest::Error::without_url).context("send the Discord message")?;
        response.error_for_status().map_err(reqwest::Error::without_url).context("Discord refused the message")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const TOKEN: &str = "wh0-SECRET-token-value";

    fn message() -> Message {
        Message { title: "PR opened".into(), lines: vec!["Remediation sonarr".into()], url: None }
    }

    #[test]
    fn content_is_bounded() {
        let message = Message { title: "PR opened".into(), lines: vec!["x".repeat(3000)], url: Some("https://example.com/1".into()) };
        let text = content(&message);
        assert!(text.starts_with("**PR opened**\n"));
        assert_eq!(text.chars().count(), 1900);
    }

    #[tokio::test]
    async fn failed_requests_do_not_reveal_the_webhook() {
        let error = Discord::new(format!("ftp://discord.example/api/webhooks/1/{TOKEN}")).send(&message()).await.unwrap_err();
        let text = format!("{error:#}");
        assert!(text.starts_with("send the Discord message: builder error"), "{text}");
        assert!(!text.contains(TOKEN), "{text}");
    }

    #[tokio::test]
    async fn refused_messages_do_not_reveal_the_webhook() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            }
        });
        let error = Discord::new(format!("http://{address}/api/webhooks/1/{TOKEN}")).send(&message()).await.unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("Discord refused the message") && text.contains("401"), "{text}");
        assert!(!text.contains(TOKEN), "{text}");
    }
}
