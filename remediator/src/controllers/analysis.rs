use std::sync::Arc;

use futures::StreamExt;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;

use crate::api::Analysis;
use crate::context::{Context, Error};

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Analysis>(), watcher::Config::default())
        .run(reconcile, super::error_policy::<Analysis>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(_object: Arc<Analysis>, _ctx: Arc<Context>) -> Result<Action, Error> {
    Ok(Action::await_change())
}
