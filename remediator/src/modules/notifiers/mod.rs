mod discord;

use async_trait::async_trait;
use tracing::warn;

use crate::api::{NotificationType, RemediationPolicy};
use crate::context::Context;

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub title: String,
    pub lines: Vec<String>,
    pub url: Option<String>,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn send(&self, message: &Message) -> anyhow::Result<()>;
}

pub async fn notify(ctx: &Context, policy: &RemediationPolicy, message: &Message) {
    for spec in &policy.spec.notifications {
        let result = async {
            let secret = ctx.secret_value(&spec.secret.name, &spec.secret.key).await?;
            let notifier: Box<dyn Notifier> = match spec.kind {
                NotificationType::Discord => Box::new(discord::Discord::new(secret)),
            };
            notifier.send(message).await
        }
        .await;
        if let Err(error) = result {
            warn!(error = %format!("{error:#}"), "notification was not delivered");
        }
    }
}
