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

use kube::ResourceExt;
use kube::runtime::controller::Action;
use tracing::{info, warn};

use crate::context::{Context, Error};

pub const ALL: [&str; 8] = ["sources", "policy", "remediation", "research", "analysis", "patch", "proposal", "verification"];

pub fn error_policy<K: ResourceExt>(object: Arc<K>, error: &Error, _ctx: Arc<Context>) -> Action {
    warn!(name = %object.name_any(), error = %error, "reconcile failed");
    Action::requeue(Duration::from_secs(120))
}

pub async fn run(ctx: Arc<Context>) {
    let mut tasks = tokio::task::JoinSet::new();
    for name in ALL.into_iter().filter(|name| ctx.settings.enabled(name)) {
        info!(controller = name, "starting");
        let ctx = ctx.clone();
        match name {
            "sources" => tasks.spawn(sources::run(ctx)),
            "policy" => tasks.spawn(policy::run(ctx)),
            "remediation" => tasks.spawn(remediation::run(ctx)),
            "research" => tasks.spawn(research::run(ctx)),
            "analysis" => tasks.spawn(analysis::run(ctx)),
            "patch" => tasks.spawn(patch::run(ctx)),
            "proposal" => tasks.spawn(proposal::run(ctx)),
            _ => tasks.spawn(verification::run(ctx)),
        };
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            warn!(error = %error, "controller stopped");
        }
    }
}
