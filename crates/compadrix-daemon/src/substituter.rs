//! The local HTTP binary cache that Nix talks to.

use std::{
    collections::BTreeMap, future::Future, net::SocketAddr, path::PathBuf, sync::Arc, time::Instant,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, RawQuery, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use compadrix_core::{StoreHash, StorePath, narinfo};
use compadrix_crypto::NixKey;
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};

use crate::{
    activity::{Activity, Guarded},
    lighthouse::Lighthouse,
    members::Members,
    power::{StayAwake, on_battery},
    publishing::{Root, matching_pattern},
};

/// The published builds, for status: read on demand from what this member publishes.
pub type PublishedFn = Arc<dyn Fn() -> Vec<Root> + Send + Sync>;
/// Lists the copies of other members' builds held here.
pub type CopiesFn = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = Vec<crate::replicate::CopyStatus>> + Send>>
        + Send
        + Sync,
>;

/// Explains why a build here differs from what the members offer.
pub type WhyFn = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn Future<Output = crate::why::Report> + Send>>
        + Send
        + Sync,
>;

pub struct App {
    pub members: Arc<Members>,
    pub nix_key: NixKey,
    pub activity: Activity,
    pub identity: String,
    pub mode: String,
    pub started: Instant,
    pub stay_awake: StayAwake,
    pub idle_timeout_secs: Option<u64>,
    pub power_supplies: PathBuf,
    /// The socket members connect to.
    pub bind: Option<SocketAddr>,
    /// Package names published automatically (`publish`).
    pub publish: Vec<String>,
    pub published: PublishedFn,
    pub copies: CopiesFn,
    pub why: WhyFn,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("identity", &self.identity)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/nix-cache-info", get(cache_info))
        .route("/compadrix/status", get(status))
        .route("/compadrix/why", get(why))
        .route("/nar/{file}", get(nar))
        .route("/{file}", get(narinfo_handler))
        .with_state(app)
}

/// A lighthouse serves only its own status, on the same local address.
pub fn lighthouse_router(lighthouse: Arc<Lighthouse>, started: Instant) -> Router {
    Router::new().route(
        "/compadrix/status",
        get(move || async move {
            let own = lighthouse.status();
            Json(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "mode": "lighthouse",
                "uptime_secs": started.elapsed().as_secs(),
                "identity": own.identity,
                "http": own.http,
                "https": own.https,
                "quic": own.quic,
                "identity_service_ready": own.identity_service_ready,
                "open_connections": own.open_connections,
            }))
        }),
    )
}

async fn cache_info(State(app): State<Arc<App>>) -> Response {
    let _guard = app.activity.guard();
    (
        [(header::CONTENT_TYPE, "text/x-nix-cache-info")],
        narinfo::CACHE_INFO,
    )
        .into_response()
}

/// Published builds per `publish` name; explicit publishes of other names
/// count under `other`.
fn published_by_name(roots: &[Root], names: &[String]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for root in roots {
        let name = root
            .path
            .parse::<StorePath>()
            .ok()
            .and_then(|p| matching_pattern(p.name(), names).map(str::to_owned))
            .unwrap_or_else(|| "other".to_owned());
        *counts.entry(name).or_insert(0) += 1;
    }
    counts
}

/// `?live` answers at once with what is known and refreshes in the
/// background, for a view that polls. Without it the answer waits until the
/// members have been asked, for scripts that want the current truth.
async fn status(State(app): State<Arc<App>>, RawQuery(query): RawQuery) -> Response {
    let _guard = app.activity.guard();
    let live = query.is_some_and(|q| q.split('&').any(|p| p == "live" || p.starts_with("live=")));
    let status = if live {
        app.members.refresh_in_background();
        app.members.status_now()
    } else {
        app.members.status().await
    };
    let roots = (app.published)();
    let copies = (app.copies)().await;
    Json(serde_json::json!({
        "copies": copies,
        "version": env!("CARGO_PKG_VERSION"),
        "identity": app.identity,
        "mode": app.mode,
        "uptime_secs": app.started.elapsed().as_secs(),
        "nix_public_key": app.nix_key.public_string(),
        "power": {
            "on_battery": on_battery(&app.power_supplies),
            "stay_awake": app.stay_awake.as_str(),
            "idle_timeout_secs": app.idle_timeout_secs,
        },
        "network": {
            "peer_port": app.bind.map(|b| b.port()),
            "addresses": app.members.addresses(),
        },
        "reach": app.members.reach(),
        "unknown": app.members.unknown(),
        "publishing": {
            "names": app.publish,
            "builds": roots.len(),
            "by_name": published_by_name(&roots, &app.publish),
            "roots": roots.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        },
        "members": status.members,
        "lighthouses": status.lighthouses,
        "refreshed_secs_ago": status.refreshed_secs_ago,
        "refreshing": status.refreshing,
        "recent": crate::events::recent(),
    }))
    .into_response()
}

/// `?<target>`: a package name, a store path or a derivation.
async fn why(State(app): State<Arc<App>>, RawQuery(query): RawQuery) -> Response {
    let _guard = app.activity.guard();
    let target = percent_decode(&query.unwrap_or_default());
    if target.is_empty() || target.len() > 512 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json((app.why)(target).await).into_response()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        if let Some(byte) = hex {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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
    let Some(entry) = app.members.lookup(hash).await else {
        // The common case: Nix asks every cache about every path it lacks.
        debug!(%hash, "Nix asked for a path no member offers");
        return not_found();
    };
    // The entry comes from a manifest whose hybrid signature was verified;
    // vouch for it to the local Nix with the local-only key.
    let sig = app.nix_key.sign(&narinfo::fingerprint(&entry));
    info!(build = %entry.path.name(), "Nix asked for a build a member offers");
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
    match app.members.open_nar(hash).await {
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
            warn!(%hash, error = %e, "could not fetch the path from any member");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}
