pub mod analysis;
pub mod patch;
pub mod policy;
pub mod proposal;
pub mod remediation;
pub mod research;
pub mod sources;
pub mod verification;

use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use kube::ResourceExt;
use kube::runtime::controller::Action;
use tracing::{info, warn};

use crate::context::{Context, Error};

pub const ALL: [&str; 8] = ["sources", "policy", "remediation", "research", "analysis", "patch", "proposal", "verification"];

pub fn error_policy<K: ResourceExt>(object: Arc<K>, error: &Error, _ctx: Arc<Context>) -> Action {
    warn!(name = %object.name_any(), error = %error, "reconcile failed");
    Action::requeue(Duration::from_secs(120))
}

pub async fn run(ctx: Arc<Context>) -> anyhow::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for name in ALL.into_iter().filter(|name| ctx.settings.enabled(name)) {
        info!(controller = name, "starting");
        let ctx = ctx.clone();
        tasks.spawn(async move {
            match name {
                "sources" => sources::run(ctx).await,
                "policy" => policy::run(ctx).await,
                "remediation" => remediation::run(ctx).await,
                "research" => research::run(ctx).await,
                "analysis" => analysis::run(ctx).await,
                "patch" => patch::run(ctx).await,
                "proposal" => proposal::run(ctx).await,
                _ => verification::run(ctx).await,
            }
            name
        });
    }
    match tasks.join_next().await {
        Some(Ok(name)) => bail!("the {name} controller stopped"),
        Some(Err(error)) => bail!("a controller stopped: {error}"),
        None => Ok(()),
    }
}
