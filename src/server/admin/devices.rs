//! Browser-only device approval. Super API tokens have no user session either.
use super::{ApiResult, Console, ScopedPerson};
use crate::server::store::{
    devices::{Decision, Grant, Request},
    unix_now, WorkspaceId,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use std::sync::Arc;

pub async fn request(
    State(console): State<Arc<Console>>,
    _: ScopedPerson,
    Path((ws, id)): Path<(WorkspaceId, String)>,
) -> ApiResult<Json<Request>> {
    Ok(Json(console.store().device_request(ws, &id, unix_now())?))
}

pub async fn decide(
    State(console): State<Arc<Console>>,
    ScopedPerson(scoped, user): ScopedPerson,
    Path((ws, id)): Path<(WorkspaceId, String)>,
    Json(body): Json<Decision>,
) -> ApiResult<StatusCode> {
    let hostname = console
        .store()
        .decide_device(ws, &id, user, &body, unix_now())?;
    let mut target = format!("{hostname} · {id}");
    let action = if body.approve {
        if body.days == 0 {
            target.push_str(" · 仅本次");
        } else {
            target.push_str(&format!(" · {} 天", body.days));
        }
        "approve_device"
    } else {
        "deny_device"
    };
    console.audit(&scoped.actor, Some(ws), action, &target);
    if body.approve && body.days > 0 {
        console.hub.recheck_controllers();
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list(
    State(console): State<Arc<Console>>,
    ScopedPerson(scoped, _): ScopedPerson,
) -> ApiResult<Json<Vec<Grant>>> {
    Ok(Json(
        console
            .store()
            .device_grants(scoped.workspace.id, unix_now())?,
    ))
}

pub async fn revoke(
    State(console): State<Arc<Console>>,
    ScopedPerson(scoped, _): ScopedPerson,
    Path((ws, id)): Path<(WorkspaceId, String)>,
) -> ApiResult<StatusCode> {
    let hostname = console.store().revoke_device(ws, &id)?;
    console.hub.recheck_controllers();
    console.audit(
        &scoped.actor,
        Some(ws),
        "revoke_device",
        &format!("{hostname} · {id}"),
    );
    Ok(StatusCode::NO_CONTENT)
}
