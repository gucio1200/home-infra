use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Analyst, Answer, Request, prompt};
use crate::api::AnalystSpec;

const SCHEMA_NAME: &str = "remediation_decision";
const EXCERPT: usize = 300;

pub struct OpenAi {
    spec: AnalystSpec,
    key: Option<String>,
    model: String,
    url: reqwest::Url,
    http: reqwest::Client,
}

impl OpenAi {
    pub fn new(spec: AnalystSpec, key: Option<String>) -> anyhow::Result<OpenAi> {
        let model = spec.model.clone().filter(|model| !model.trim().is_empty()).with_context(|| format!("analyst {} has no model", spec.name))?;
        let address = format!("{}/chat/completions", spec.endpoint.trim().trim_end_matches('/'));
        let url = reqwest::Url::parse(&address).with_context(|| format!("analyst {} has an invalid endpoint", spec.name))?;
        Ok(OpenAi { key: credential(key), model, url, http: client()?, spec })
    }

    fn body(&self, request: &Request) -> Value {
        json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": SCHEMA_NAME, "strict": true, "schema": request.schema},
            },
        })
    }

    fn http_request(&self, request: &Request) -> anyhow::Result<reqwest::Request> {
        let mut builder = self.http.post(self.url.clone()).timeout(timeout(&self.spec)).json(&self.body(request));
        if let Some(key) = &self.key {
            builder = builder.bearer_auth(key);
        }
        builder.build().context("building the analyst request")
    }
}

#[async_trait]
impl Analyst for OpenAi {
    fn name(&self) -> &str {
        &self.spec.name
    }

    async fn decide(&self, request: &Request) -> anyhow::Result<Answer> {
        let body = fetch(&self.http, self.http_request(request)?).await?;
        answer(&body, &self.model)
    }
}

#[derive(Deserialize)]
struct Completion {
    #[serde(default)]
    model: String,
    #[serde(default)]
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    #[serde(default)]
    message: Option<Reply>,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct Reply {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    refusal: Option<String>,
}

fn answer(body: &str, model: &str) -> anyhow::Result<Answer> {
    let completion: Completion = serde_json::from_str(body).context("the analyst endpoint returned no chat completion")?;
    let choice = completion.choices.into_iter().next().context("the analyst answer has no choices")?;
    if choice.finish_reason.as_deref() == Some("length") {
        bail!("the analyst answer was cut off at the token limit");
    }
    let reply = choice.message.unwrap_or_default();
    if let Some(refusal) = reply.refusal.filter(|refusal| !refusal.trim().is_empty()) {
        bail!("the model refused: {}", prompt::clip(&refusal, EXCERPT));
    }
    let decision = prompt::parse(reply.content.as_deref().unwrap_or_default())?;
    let model = if completion.model.trim().is_empty() { model.to_string() } else { completion.model };
    Ok(Answer { decision, model })
}

pub(super) fn client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder().build().context("creating the HTTP client")
}

pub(super) fn credential(key: Option<String>) -> Option<String> {
    key.map(|key| key.trim().to_string()).filter(|key| !key.is_empty())
}

pub(super) fn timeout(spec: &AnalystSpec) -> Duration {
    Duration::from_secs(u64::from(spec.timeout_seconds.max(1)))
}

pub(super) async fn fetch(http: &reqwest::Client, request: reqwest::Request) -> anyhow::Result<String> {
    let seconds = request.timeout().map(Duration::as_secs).unwrap_or_default();
    let response = http.execute(request).await.map_err(|error| failure(error, seconds, "the endpoint is unreachable"))?;
    let status = response.status();
    let body = response.text().await.map_err(|error| failure(error, seconds, "the answer could not be read"))?;
    if !status.is_success() {
        bail!("the endpoint answered HTTP {status}: {}", excerpt(&body));
    }
    Ok(body)
}

fn failure(error: reqwest::Error, seconds: u64, context: &'static str) -> anyhow::Error {
    if error.is_timeout() {
        return anyhow!("no answer within {seconds} seconds");
    }
    anyhow::Error::new(error).context(context)
}

fn excerpt(body: &str) -> String {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| value.pointer("/error/message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| body.to_string());
    prompt::clip(&message.split_whitespace().collect::<Vec<_>>().join(" "), EXCERPT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ActionKind, AnalystType};

    fn spec(model: Option<&str>) -> AnalystSpec {
        AnalystSpec {
            name: "litellm".into(),
            kind: AnalystType::OpenAI,
            endpoint: "http://litellm.example:4000/v1/".into(),
            model: model.map(str::to_string),
            credentials: None,
            timeout_seconds: 120,
        }
    }

    fn request() -> Request {
        Request { system: "system rules".into(), prompt: r#"{"options":[]}"#.into(), schema: json!({"type": "object"}) }
    }

    fn body(request: &reqwest::Request) -> Value {
        serde_json::from_slice(request.body().and_then(|body| body.as_bytes()).unwrap()).unwrap()
    }

    const DECISION: &str = r#"{"option":"bump-1.2.3","action":"ImageBump","risk":"Low","breakingChanges":[],"changes":[],"exceptionDays":null,"justification":null,"rationale":"The patch release fixes the findings.","summary":"Bump to 1.2.3","upgradeNotes":["No config changes"],"evidence":["1.2.3 scans clean"]}"#;

    fn completion(content: Value, finish_reason: &str) -> String {
        json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1765400000,
            "model": "claude-sonnet-5",
            "choices": [{"index": 0, "finish_reason": finish_reason, "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020},
        })
        .to_string()
    }

    #[test]
    fn request_follows_the_chat_completions_shape() {
        let analyst = OpenAi::new(spec(Some("ha-assist")), Some(" sk-test\n".into())).unwrap();
        let built = analyst.http_request(&request()).unwrap();
        assert_eq!(built.url().as_str(), "http://litellm.example:4000/v1/chat/completions");
        assert_eq!(built.method(), reqwest::Method::POST);
        assert_eq!(built.headers()["authorization"], "Bearer sk-test");
        assert_eq!(built.timeout(), Some(&Duration::from_secs(120)));
        let body = body(&built);
        assert_eq!(body["model"], "ha-assist");
        assert_eq!(body["temperature"], 0);
        assert_eq!(body["messages"][0], json!({"role": "system", "content": "system rules"}));
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"][1]["content"], r#"{"options":[]}"#);
        let format = &body["response_format"];
        assert_eq!(format["type"], "json_schema");
        assert_eq!(format["json_schema"]["name"], "remediation_decision");
        assert_eq!(format["json_schema"]["strict"], true);
        assert_eq!(format["json_schema"]["schema"], json!({"type": "object"}));
    }

    #[test]
    fn request_without_key_has_no_authorization() {
        let analyst = OpenAi::new(spec(Some("ha-assist")), None).unwrap();
        assert!(analyst.http_request(&request()).unwrap().headers().get("authorization").is_none());
        let analyst = OpenAi::new(spec(Some("ha-assist")), Some("  ".into())).unwrap();
        assert!(analyst.http_request(&request()).unwrap().headers().get("authorization").is_none());
    }

    #[test]
    fn analyst_needs_a_model_and_a_valid_endpoint() {
        assert!(format!("{:#}", OpenAi::new(spec(None), None).err().unwrap()).contains("has no model"));
        let broken = AnalystSpec { endpoint: "not a url".into(), ..spec(Some("m")) };
        assert!(format!("{:#}", OpenAi::new(broken, None).err().unwrap()).contains("invalid endpoint"));
    }

    #[test]
    fn completion_fixture_gives_the_decision_and_model() {
        let parsed = answer(&completion(json!(DECISION), "stop"), "ha-assist").unwrap();
        assert_eq!(parsed.decision.option, "bump-1.2.3");
        assert_eq!(parsed.decision.action, ActionKind::ImageBump);
        assert_eq!(parsed.decision.upgrade_notes, ["No config changes"]);
        assert_eq!(parsed.model, "claude-sonnet-5");
        let fenced = completion(json!(format!("```json\n{DECISION}\n```")), "stop");
        assert_eq!(answer(&fenced, "ha-assist").unwrap().decision.option, "bump-1.2.3");
        let unnamed = completion(json!(DECISION), "stop").replace("claude-sonnet-5", "");
        assert_eq!(answer(&unnamed, "ha-assist").unwrap().model, "ha-assist");
    }

    #[test]
    fn bad_completions_give_clear_errors() {
        let error = |body: String| format!("{:#}", answer(&body, "m").err().unwrap());
        assert!(error(completion(Value::Null, "stop")).contains("empty answer"));
        assert!(error(completion(json!("I think you should bump."), "stop")).contains("no JSON object"));
        assert!(error(completion(json!(r#"{"option":"x"}"#), "stop")).contains("not a valid decision"));
        assert!(error(completion(json!(DECISION), "length")).contains("cut off"));
        assert!(error(json!({"choices": []}).to_string()).contains("no choices"));
        assert!(error("<html>bad gateway</html>".into()).contains("no chat completion"));
        let refused = json!({"choices": [{"message": {"content": null, "refusal": "I cannot help with that."}}]}).to_string();
        assert!(error(refused).contains("refused: I cannot help with that."));
    }

    #[test]
    fn error_excerpts_prefer_the_api_message() {
        let body = r#"{"error":{"message":"litellm.AuthenticationError: invalid key","type":"auth_error","code":"401"}}"#;
        assert_eq!(excerpt(body), "litellm.AuthenticationError: invalid key");
        assert_eq!(excerpt("Agent kagent/cve-analyst not found\n"), "Agent kagent/cve-analyst not found");
        assert_eq!(excerpt(&"x".repeat(1000)).chars().count(), EXCERPT);
    }
}
