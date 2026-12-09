//! The local HTTP binary cache that Nix talks to.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use compadrix_core::{StoreHash, narinfo};
use compadrix_crypto::NixKey;
use tokio_util::io::ReaderStream;
use tracing::{debug, warn};

use crate::{
    activity::{Activity, Guarded},
    peers::Peers,
};

#[derive(Debug)]
pub struct App {
    pub peers: Arc<Peers>,
    pub nix_key: NixKey,
    pub activity: Activity,
    pub identity: String,
    pub mode: String,
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/nix-cache-info", get(cache_info))
        .route("/compadrix/status", get(status))
        .route("/nar/{file}", get(nar))
        .route("/{file}", get(narinfo_handler))
        .with_state(app)
}

async fn cache_info(State(app): State<Arc<App>>) -> Response {
    let _guard = app.activity.guard();
    (
        [(header::CONTENT_TYPE, "text/x-nix-cache-info")],
        narinfo::CACHE_INFO,
    )
        .into_response()
}

async fn status(State(app): State<Arc<App>>) -> Response {
    let _guard = app.activity.guard();
    let status = app.peers.status().await;
    Json(serde_json::json!({
        "identity": app.identity,
        "mode": app.mode,
        "nix_public_key": app.nix_key.public_string(),
        "nodes": status.nodes,
        "publishers": status.publishers,
        "lighthouses": status.lighthouses,
    }))
    .into_response()
}

fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

async fn narinfo_handler(State(app): State<Arc<App>>, Path(file): Path<String>) -> Response {
    let _guard = app.activity.guard();
    let Some(hash) = file
        .strip_suffix(".narinfo")
        .and_then(|h| h.parse::<StoreHash>().ok())
    else {
        return not_found();
    };
    let Some(entry) = app.peers.lookup(hash).await else {
        return not_found();
    };
    // The entry comes from a manifest whose hybrid signature was verified;
    // vouch for it to the local Nix with the local-only key.
    let sig = app.nix_key.sign(&narinfo::fingerprint(&entry));
    debug!(path = %entry.path, "offering path to Nix");
    (
        [(header::CONTENT_TYPE, "text/x-nix-narinfo")],
        narinfo::render(&entry, &sig),
    )
        .into_response()
}

async fn nar(State(app): State<Arc<App>>, Path(file): Path<String>) -> Response {
    let guard = app.activity.guard();
    let Some(hash) = file
        .strip_suffix(".nar")
        .and_then(|h| h.parse::<StoreHash>().ok())
    else {
        return not_found();
    };
    match app.peers.open_nar(hash).await {
        Ok(Some((size, reader))) => {
            let body = Body::from_stream(ReaderStream::new(Guarded::new(reader, guard)));
            (
                [
                    (header::CONTENT_TYPE, "application/x-nix-archive".to_owned()),
                    (header::CONTENT_LENGTH, size.to_string()),
                ],
                body,
            )
                .into_response()
        }
        Ok(None) => not_found(),
        Err(e) => {
            warn!(%hash, error = %e, "could not fetch the path from any node");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}
