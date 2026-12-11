use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use chrono::{SecondsFormat, Utc};
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::{Client, Resource};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::sync::{Mutex, RwLock, RwLockReadGuard, Semaphore};
use tracing::warn;

use crate::api::{LABEL_REMEDIATION, MANAGER, RemediationPolicy};
use crate::metrics::Metrics;
use crate::modules::Snapshot;
use crate::modules::forges::{self, Forge};
use crate::tools::image::ImageRef;
use crate::tools::scan::{self, Database, Report, Scanner, Unavailable};

#[derive(Debug)]
pub struct Error(pub anyhow::Error);

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:#}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Error {
        Error(error)
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub namespace: String,
    pub policy: String,
    pub instance: Option<String>,
    pub grype: PathBuf,
    pub grype_cache: Option<PathBuf>,
    pub workdir: PathBuf,
    pub resync: Duration,
    pub metrics_port: u16,
    pub controllers: Vec<String>,
}

impl Settings {
    pub fn from_env() -> Settings {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.trim().is_empty());
        let number = |name: &str, default: u64| var(name).and_then(|value| value.parse().ok()).unwrap_or(default);
        Settings {
            namespace: var("POD_NAMESPACE").unwrap_or_else(|| "remediator".into()),
            policy: var("POLICY").unwrap_or_else(|| "default".into()),
            instance: var("POD_NAME"),
            grype: var("GRYPE_PATH").unwrap_or_else(|| "grype".into()).into(),
            grype_cache: var("GRYPE_DB_CACHE_DIR").map(PathBuf::from),
            workdir: var("WORK_DIR").unwrap_or_else(|| "/tmp/remediator".into()).into(),
            resync: Duration::from_secs(number("RESYNC_SECONDS", 900)),
            metrics_port: number("METRICS_PORT", 8080) as u16,
            controllers: var("CONTROLLERS")
                .map(|value| value.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect())
                .unwrap_or_default(),
        }
    }

    pub fn enabled(&self, controller: &str) -> bool {
        self.controllers.is_empty() || self.controllers.iter().any(|name| name == controller)
    }
}

const SCAN_TTL: Duration = Duration::from_secs(6 * 3600);
const DATABASE_REFRESH: Duration = Duration::from_secs(6 * 3600);
const DATABASE_RETRY: Duration = Duration::from_secs(600);
const DATABASE_MISSING_RETRY: Duration = Duration::from_secs(60);
const DATABASE_TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Default)]
struct Freshness {
    updated: Option<Instant>,
    failed: Option<Instant>,
    missing: Option<String>,
}

impl Freshness {
    fn current(&self) -> bool {
        let retry = if self.missing.is_some() { DATABASE_MISSING_RETRY } else { DATABASE_RETRY };
        self.updated.is_some_and(|at| at.elapsed() < DATABASE_REFRESH) || self.failed.is_some_and(|at| at.elapsed() < retry)
    }
}

pub struct Context {
    pub client: Client,
    pub settings: Settings,
    pub recorder: Recorder,
    pub metrics: Arc<Metrics>,
    forge: Mutex<Option<(String, Arc<dyn Forge>)>>,
    snapshot: Mutex<Option<(String, Arc<Snapshot>)>>,
    scans: Mutex<HashMap<String, (Instant, Arc<Report>)>>,
    scan_slots: Semaphore,
    database: RwLock<Freshness>,
}

impl Context {
    pub fn new(client: Client, settings: Settings, metrics: Arc<Metrics>) -> Context {
        let reporter = Reporter { controller: MANAGER.into(), instance: settings.instance.clone() };
        let recorder = Recorder::new(client.clone(), reporter);
        Context {
            client,
            settings,
            recorder,
            metrics,
            forge: Mutex::new(None),
            snapshot: Mutex::new(None),
            scans: Mutex::new(HashMap::new()),
            scan_slots: Semaphore::new(2),
            database: RwLock::new(Freshness::default()),
        }
    }

    pub async fn scan(&self, policy: &RemediationPolicy, reference: &str) -> anyhow::Result<Arc<Report>> {
        let key = ImageRef::parse(reference)
            .and_then(|image| image.digest.as_ref().map(|digest| format!("{}@{digest}", image.name())))
            .unwrap_or_else(|| reference.to_string());
        if let Some((at, report)) = self.scans.lock().await.get(&key)
            && at.elapsed() < SCAN_TTL
        {
            return Ok(report.clone());
        }
        let _slot = self.scan_slots.acquire().await?;
        let _database = self.database().await?;
        let scanner = Scanner {
            binary: self.settings.grype.clone(),
            timeout: Duration::from_secs(u64::from(policy.spec.limits.scan_timeout_seconds)),
            scratch: self.scratch(),
        };
        let report = Arc::new(scanner.scan(reference).await?);
        let mut scans = self.scans.lock().await;
        scans.retain(|_, (at, _)| at.elapsed() < SCAN_TTL);
        scans.insert(key, (Instant::now(), report.clone()));
        Ok(report)
    }

    pub fn scratch(&self) -> PathBuf {
        self.settings.workdir.join("scans")
    }

    pub fn database_updater(&self) -> Database {
        Database { binary: self.settings.grype.clone(), cache: self.settings.grype_cache.clone(), timeout: DATABASE_TIMEOUT }
    }

    pub async fn prepare(&self) {
        scan::remove(&self.scratch()).await;
        self.database_updater().clean().await;
    }

    async fn database(&self) -> anyhow::Result<RwLockReadGuard<'_, Freshness>> {
        let state = self.database.read().await;
        let state = if state.current() {
            state
        } else {
            drop(state);
            let mut state = self.database.write().await;
            if !state.current() {
                let updater = self.database_updater();
                match updater.update().await {
                    Ok(()) => *state = Freshness { updated: Some(Instant::now()), ..Freshness::default() },
                    Err(error) => {
                        let cause = format!("{error:#}");
                        warn!(error = %cause, "the vulnerability database could not be updated");
                        state.failed = Some(Instant::now());
                        state.missing = (!updater.installed().await).then_some(cause);
                    }
                }
            }
            state.downgrade()
        };
        match &state.missing {
            Some(cause) => Err(Unavailable(cause.clone()).into()),
            None => Ok(state),
        }
    }

    pub fn api<K>(&self) -> Api<K>
    where
        K: Resource<Scope = NamespaceResourceScope>,
        <K as Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), &self.settings.namespace)
    }

    pub async fn policy(&self) -> anyhow::Result<RemediationPolicy> {
        self.find_policy().await?.ok_or_else(|| anyhow!("RemediationPolicy {} is missing", self.settings.policy))
    }

    pub async fn find_policy(&self) -> anyhow::Result<Option<RemediationPolicy>> {
        self.api::<RemediationPolicy>()
            .get_opt(&self.settings.policy)
            .await
            .with_context(|| format!("reading RemediationPolicy {}", self.settings.policy))
    }

    pub async fn secret_value(&self, name: &str, key: &str) -> anyhow::Result<String> {
        let secret = self.api::<Secret>().get(name).await.with_context(|| format!("secret {name} is not readable"))?;
        let bytes = secret.data.as_ref().and_then(|data| data.get(key)).ok_or_else(|| anyhow!("secret {name} has no key {key}"))?;
        String::from_utf8(bytes.0.clone()).with_context(|| format!("secret {name} key {key} is not text"))
    }

    pub async fn apply<K>(&self, object: &K) -> anyhow::Result<K>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + Serialize + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
    {
        let name = object.meta().name.clone().ok_or_else(|| anyhow!("object has no name"))?;
        Ok(self.api::<K>().patch(&name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(object)).await?)
    }

    pub async fn apply_status<K, S>(&self, name: &str, status: &S) -> anyhow::Result<()>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
        S: Serialize,
    {
        let types = Default::default();
        let body = json!({
            "apiVersion": K::api_version(&types),
            "kind": K::kind(&types),
            "metadata": {"name": name},
            "status": status,
        });
        self.api::<K>().patch_status(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
        Ok(())
    }

    pub async fn event<K>(&self, object: &K, warning: bool, reason: &str, note: &str)
    where
        K: Resource<DynamicType = ()>,
    {
        let event = Event {
            action: reason.into(),
            reason: reason.into(),
            note: Some(note.chars().take(1000).collect()),
            type_: if warning { EventType::Warning } else { EventType::Normal },
            secondary: None,
        };
        if let Err(error) = self.recorder.publish(&event, &object.object_ref(&())).await {
            warn!(error = %error, "event was not recorded");
        }
    }

    pub async fn forge(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
        Ok(self.keyed_forge(policy).await?.1)
    }

    async fn keyed_forge(&self, policy: &RemediationPolicy) -> anyhow::Result<(String, Arc<dyn Forge>)> {
        let secret = &policy.spec.repository.credentials_secret;
        let version = if secret.is_empty() {
            String::new()
        } else {
            let meta = self.api::<Secret>().get_metadata(secret).await.with_context(|| format!("secret {secret} is not readable"))?;
            meta.metadata.resource_version.unwrap_or_default()
        };
        let key = format!("{}/{}/{version}", policy.metadata.uid.clone().unwrap_or_default(), policy.metadata.generation.unwrap_or_default());
        let mut cache = self.forge.lock().await;
        if let Some((cached, forge)) = cache.as_ref()
            && *cached == key
        {
            return Ok((key, forge.clone()));
        }
        let forge = forges::build(self, policy).await?;
        *cache = Some((key.clone(), forge.clone()));
        Ok((key, forge))
    }

    pub async fn snapshot(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<Snapshot>> {
        let (key, forge) = self.keyed_forge(policy).await?;
        let sha = forge.head().await?;
        let key = format!("{key}@{sha}");
        let mut cache = self.snapshot.lock().await;
        if let Some((cached, snapshot)) = cache.as_ref()
            && *cached == key
        {
            return Ok(snapshot.clone());
        }
        let files = forge.snapshot(&sha).await?;
        let snapshot = Arc::new(Snapshot { sha, files });
        *cache = Some((key, snapshot.clone()));
        Ok(snapshot)
    }
}

pub fn child_meta<K>(owner: &K, name: &str) -> ObjectMeta
where
    K: Resource<DynamicType = ()>,
{
    ObjectMeta {
        name: Some(name.into()),
        namespace: owner.meta().namespace.clone(),
        labels: Some([(LABEL_REMEDIATION.to_string(), owner.meta().name.clone().unwrap_or_default())].into()),
        owner_references: owner.controller_owner_ref(&()).map(|reference| vec![reference]),
        ..ObjectMeta::default()
    }
}

pub fn current<K: Resource>(object: &K, observed: Option<i64>) -> bool {
    object.meta().generation.is_some() && object.meta().generation == observed
}

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}
