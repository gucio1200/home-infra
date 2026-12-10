use std::sync::Arc;

use futures::StreamExt;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;

use crate::api::Patch;
use crate::context::{Context, Error};

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Patch>(), watcher::Config::default())
        .run(reconcile, super::error_policy::<Patch>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(_object: Arc<Patch>, _ctx: Arc<Context>) -> Result<Action, Error> {
    Ok(Action::await_change())
}
