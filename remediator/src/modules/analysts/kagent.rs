use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use super::openai::{client, credential, fetch, timeout};
use super::{Analyst, Answer, Request, prompt};
use crate::api::AnalystSpec;

pub const A2A_VERSION: &str = "0.3";
const DETAIL: usize = 300;

pub struct Kagent {
    spec: AnalystSpec,
    key: Option<String>,
    url: reqwest::Url,
    http: reqwest::Client,
}

impl Kagent {
    pub fn new(spec: AnalystSpec, key: Option<String>) -> anyhow::Result<Kagent> {
        let url = reqwest::Url::parse(spec.endpoint.trim()).with_context(|| format!("analyst {} has an invalid endpoint", spec.name))?;
        Ok(Kagent { key: credential(key), url, http: client()?, spec })
    }

    fn http_request(&self, request: &Request) -> anyhow::Result<reqwest::Request> {
        let mut builder = self.http.post(self.url.clone()).header("A2A-Version", A2A_VERSION).timeout(timeout(&self.spec)).json(&body(request, &message_id()));
        if let Some(key) = &self.key {
            builder = builder.bearer_auth(key);
        }
        builder.build().context("building the kagent request")
    }

    fn model(&self) -> String {
        let agent = self.url.path_segments().and_then(|mut segments| segments.rfind(|segment| !segment.is_empty())).unwrap_or("kagent");
        self.spec.model.clone().filter(|model| !model.trim().is_empty()).unwrap_or_else(|| agent.to_string())
    }
}

#[async_trait]
impl Analyst for Kagent {
    fn name(&self) -> &str {
        &self.spec.name
    }

    async fn decide(&self, request: &Request) -> anyhow::Result<Answer> {
        let body = fetch(&self.http, self.http_request(request)?).await?;
        let decision = prompt::parse(&reply_text(&body)?)?;
        Ok(Answer { decision, model: self.model() })
    }
}

fn body(request: &Request, id: &str) -> Value {
    let text = format!("{}\n\n{}\n\nAnswer with only JSON matching this schema: {}", request.system, request.prompt, request.schema);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "messageId": id,
                "kind": "message",
                "parts": [{"kind": "text", "text": text}],
            },
            "configuration": {"blocking": true},
        },
    })
}

fn message_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_nanos()).unwrap_or_default();
    format!("remediator-{nanos:x}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    result: Option<Reply>,
    #[serde(default)]
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    status: Option<TaskStatus>,
    #[serde(default)]
    artifacts: Vec<Artifact>,
    #[serde(default)]
    history: Vec<Message>,
    #[serde(default)]
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct TaskStatus {
    #[serde(default)]
    state: String,
    #[serde(default)]
    message: Option<Message>,
}

#[derive(Deserialize)]
struct Artifact {
    #[serde(default)]
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    role: String,
    #[serde(default)]
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct Part {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

fn text(part: &Part) -> Option<&str> {
    if !part.kind.is_empty() && part.kind != "text" {
        return None;
    }
    part.text.as_deref().filter(|text| !text.trim().is_empty())
}

fn reply_text(body: &str) -> anyhow::Result<String> {
    let envelope: Envelope = serde_json::from_str(body).context("kagent did not answer with JSON-RPC")?;
    if let Some(error) = envelope.error {
        bail!("kagent answered error {}: {}", error.code, prompt::clip(&error.message, DETAIL));
    }
    let reply = envelope.result.context("kagent answered without a result")?;
    if let Some(status) = &reply.status
        && status.state != "completed"
    {
        let detail = status.message.iter().flat_map(|message| &message.parts).filter_map(text).next_back();
        let detail = detail.map(|detail| format!(": {}", prompt::clip(detail, DETAIL))).unwrap_or_default();
        bail!("kagent task state is {}{detail}", if status.state.is_empty() { "missing" } else { status.state.as_str() });
    }
    let history = reply.history.iter().filter(|message| message.role == "agent").flat_map(|message| &message.parts);
    let status = reply.status.iter().flat_map(|status| &status.message).flat_map(|message| &message.parts);
    let artifacts = reply.artifacts.iter().flat_map(|artifact| &artifact.parts);
    history.chain(status).chain(artifacts).chain(&reply.parts).filter_map(text).next_back().map(str::to_string).context("kagent answered without text")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ActionKind, AnalystType};

    const DECISION: &str = r#"{"option":"wait","action":"Wait","risk":"Low","breakingChanges":[],"changes":[],"exceptionDays":null,"justification":null,"rationale":"No release fixes the findings yet.","summary":"Waiting for an upstream fix","upgradeNotes":[],"evidence":["latest tag has the same findings"]}"#;

    fn spec(model: Option<&str>) -> AnalystSpec {
        AnalystSpec {
            name: "kagent".into(),
            kind: AnalystType::Kagent,
            endpoint: "http://kagent.example:8083/api/a2a/kagent/cve-analyst/".into(),
            model: model.map(str::to_string),
            credentials: None,
            timeout_seconds: 600,
        }
    }

    fn request() -> Request {
        Request { system: "system rules".into(), prompt: r#"{"options":[]}"#.into(), schema: json!({"type": "object"}) }
    }

    fn rpc(result: Value) -> String {
        json!({"jsonrpc": "2.0", "id": "remediator-1", "result": result}).to_string()
    }

    fn text_part(text: &str) -> Value {
        json!({"kind": "text", "text": text})
    }

    #[test]
    fn request_carries_the_a2a_version_header() {
        let analyst = Kagent::new(spec(None), None).unwrap();
        let built = analyst.http_request(&request()).unwrap();
        assert_eq!(built.headers()["a2a-version"], "0.3");
        assert!(built.headers().get("authorization").is_none());
        assert_eq!(built.url().as_str(), "http://kagent.example:8083/api/a2a/kagent/cve-analyst/");
        assert_eq!(built.timeout(), Some(&std::time::Duration::from_secs(600)));
        let with_key = Kagent::new(spec(None), Some("token\n".into())).unwrap().http_request(&request()).unwrap();
        assert_eq!(with_key.headers()["a2a-version"], "0.3");
        assert_eq!(with_key.headers()["authorization"], "Bearer token");
    }

    #[test]
    fn request_is_a_json_rpc_message_send() {
        let built = Kagent::new(spec(None), None).unwrap().http_request(&request()).unwrap();
        let body: Value = serde_json::from_slice(built.body().and_then(|body| body.as_bytes()).unwrap()).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["method"], "message/send");
        let message = &body["params"]["message"];
        assert_eq!(message["role"], "user");
        assert_eq!(message["kind"], "message");
        assert_eq!(message["messageId"], body["id"]);
        assert!(message["messageId"].as_str().unwrap().starts_with("remediator-"));
        assert_eq!(message["parts"][0]["kind"], "text");
        let text = message["parts"][0]["text"].as_str().unwrap();
        assert_eq!(text, "system rules\n\n{\"options\":[]}\n\nAnswer with only JSON matching this schema: {\"type\":\"object\"}");
        assert_eq!(body["params"]["configuration"]["blocking"], true);
        assert_ne!(message_id(), message_id());
    }

    #[test]
    fn completed_task_answers_from_the_last_text_part() {
        let task = json!({
            "kind": "task",
            "id": "task-1",
            "contextId": "context-1",
            "status": {"state": "completed", "timestamp": "2026-12-10T10:00:00Z"},
            "history": [
                {"kind": "message", "role": "user", "messageId": "m-1", "parts": [text_part(r#"{"option":"exception"}"#)]},
                {"kind": "message", "role": "agent", "messageId": "m-2", "parts": [text_part("Checking the release notes")]},
            ],
            "artifacts": [{
                "artifactId": "artifact-1",
                "parts": [
                    {"kind": "data", "data": {"name": "search"}},
                    text_part(&format!("```json\n{DECISION}\n```")),
                ],
            }],
        });
        let text = reply_text(&rpc(task)).unwrap();
        let decision = prompt::parse(&text).unwrap();
        assert_eq!(decision.option, "wait");
        assert_eq!(decision.action, ActionKind::Wait);
    }

    #[test]
    fn agent_history_is_the_last_resort() {
        let task = json!({
            "kind": "task",
            "status": {"state": "completed"},
            "history": [
                {"role": "user", "parts": [text_part("the prompt")]},
                {"role": "agent", "parts": [text_part(DECISION)]},
            ],
        });
        assert_eq!(reply_text(&rpc(task)).unwrap(), DECISION);
        let quiet = json!({"kind": "task", "status": {"state": "completed"}, "history": [{"role": "user", "parts": [text_part("the prompt")]}]});
        assert!(format!("{:#}", reply_text(&rpc(quiet)).unwrap_err()).contains("without text"));
    }

    #[test]
    fn message_result_answers_from_its_parts() {
        let message = json!({"kind": "message", "role": "agent", "messageId": "m-9", "parts": [text_part(DECISION)]});
        assert_eq!(prompt::parse(&reply_text(&rpc(message)).unwrap()).unwrap().option, "wait");
    }

    #[test]
    fn unfinished_tasks_name_their_state() {
        for state in ["failed", "rejected", "canceled", "input-required", "auth-required", "working"] {
            let task = json!({"kind": "task", "status": {"state": state, "message": {"role": "agent", "parts": [text_part("Which namespace?")]}}});
            let error = format!("{:#}", reply_text(&rpc(task)).unwrap_err());
            assert!(error.contains(&format!("state is {state}: Which namespace?")), "{error}");
        }
        let bare = json!({"kind": "task", "status": {"state": "failed"}});
        assert_eq!(format!("{:#}", reply_text(&rpc(bare)).unwrap_err()), "kagent task state is failed");
    }

    #[test]
    fn json_rpc_errors_are_reported() {
        let body = json!({"jsonrpc": "2.0", "id": "remediator-1", "error": {"code": -32603, "message": "Internal error"}}).to_string();
        assert_eq!(format!("{:#}", reply_text(&body).unwrap_err()), "kagent answered error -32603: Internal error");
        assert!(format!("{:#}", reply_text("404 page not found").unwrap_err()).contains("did not answer with JSON-RPC"));
        assert!(format!("{:#}", reply_text(r#"{"jsonrpc":"2.0","id":"1"}"#).unwrap_err()).contains("without a result"));
    }

    #[test]
    fn model_names_the_agent_unless_configured() {
        assert_eq!(Kagent::new(spec(None), None).unwrap().model(), "cve-analyst");
        assert_eq!(Kagent::new(spec(Some("gpt-6")), None).unwrap().model(), "gpt-6");
    }
}
