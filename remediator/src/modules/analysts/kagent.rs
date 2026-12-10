use async_trait::async_trait;

use super::{Analyst, Answer, Request};
use crate::api::AnalystSpec;

pub struct Kagent {
    spec: AnalystSpec,
    key: Option<String>,
}

impl Kagent {
    pub fn new(spec: AnalystSpec, key: Option<String>) -> anyhow::Result<Kagent> {
        Ok(Kagent { spec, key })
    }
}

#[async_trait]
impl Analyst for Kagent {
    fn name(&self) -> &str {
        &self.spec.name
    }

    async fn decide(&self, _request: &Request) -> anyhow::Result<Answer> {
        let _ = &self.key;
        anyhow::bail!("kagent analyst is not implemented")
    }
}
