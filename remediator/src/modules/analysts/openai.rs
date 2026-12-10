use async_trait::async_trait;

use super::{Analyst, Answer, Request};
use crate::api::AnalystSpec;

pub struct OpenAi {
    spec: AnalystSpec,
    key: Option<String>,
}

impl OpenAi {
    pub fn new(spec: AnalystSpec, key: Option<String>) -> anyhow::Result<OpenAi> {
        Ok(OpenAi { spec, key })
    }
}

#[async_trait]
impl Analyst for OpenAi {
    fn name(&self) -> &str {
        &self.spec.name
    }

    async fn decide(&self, _request: &Request) -> anyhow::Result<Answer> {
        let _ = &self.key;
        anyhow::bail!("OpenAI-compatible analyst is not implemented")
    }
}
