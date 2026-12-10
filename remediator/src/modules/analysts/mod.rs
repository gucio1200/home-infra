mod kagent;
mod openai;
pub mod prompt;

use async_trait::async_trait;

use crate::api::{AnalystSpec, AnalystType, Decision};
use crate::context::Context;

pub struct Request {
    pub system: String,
    pub prompt: String,
    pub schema: serde_json::Value,
}

pub struct Answer {
    pub decision: Decision,
    pub model: String,
}

#[async_trait]
pub trait Analyst: Send + Sync {
    fn name(&self) -> &str;
    async fn decide(&self, request: &Request) -> anyhow::Result<Answer>;
}

pub async fn build(ctx: &Context, spec: &AnalystSpec) -> anyhow::Result<Box<dyn Analyst>> {
    let key = match &spec.credentials {
        Some(reference) => Some(ctx.secret_value(&reference.name, &reference.key).await?),
        None => None,
    };
    Ok(match spec.kind {
        AnalystType::OpenAI => Box::new(openai::OpenAi::new(spec.clone(), key)?),
        AnalystType::Kagent => Box::new(kagent::Kagent::new(spec.clone(), key)?),
    })
}
