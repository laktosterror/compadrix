//! What this member serves to its members: its own builds (if it publishes) and
//! any other builder's paths it holds in its store.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use compadrix_core::{Identity, StoreHash, StorePath, wire::Announcement};
use compadrix_net::{Handler, NarReader};
use compadrix_store::Store;
use tracing::{debug, info, warn};

use crate::{
    activity::{Activity, Guarded},
    members::Members,
    publishing::Publishing,
    replicate::Replicator,
};

/// How long the answer to "which of these paths do I hold" is reused.
// Short: a build fetched a moment ago should be offered to the next member
// that asks, not half a minute later.
const HAVE_TTL: Duration = Duration::from_secs(5);

type HaveCache = HashMap<Identity, (u64, Instant, Vec<StoreHash>)>;

pub struct Sharing<S> {
    publishing: Option<Arc<Publishing<S>>>,
    members: Arc<Members>,
    store: Arc<S>,
    activity: Activity,
    replicator: Arc<Replicator<S>>,
    /// Per builder: manifest version, when checked, hashes held.
    have: Mutex<HaveCache>,
}

impl<S> std::fmt::Debug for Sharing<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sharing").finish_non_exhaustive()
    }
}

impl<S: Store> Sharing<S> {
    pub fn new(
        publishing: Option<Arc<Publishing<S>>>,
        members: Arc<Members>,
        store: Arc<S>,
        activity: Activity,
        replicator: Arc<Replicator<S>>,
    ) -> Self {
        Self {
            publishing,
            members,
            store,
            activity,
            replicator,
            have: Mutex::default(),
        }
    }

    /// Which paths of `builder`'s manifest are valid in the local store.
    async fn held(&self, builder: Identity, version: u64, paths: Vec<StorePath>) -> Vec<StoreHash> {
        if let Some((v, at, held)) = self.have.lock().ok().and_then(|c| c.get(&builder).cloned())
            && v == version
            && at.elapsed() < HAVE_TTL
        {
            return held;
        }
        let held: Vec<StoreHash> = match self.store.valid_paths(&paths).await {
            Ok(valid) => valid.iter().map(StorePath::hash).collect(),
            Err(e) => {
                warn!(error = %e, "could not ask Nix which paths are in the store; sharing nothing for now");
                Vec::new()
            }
        };
        if let Ok(mut cache) = self.have.lock() {
            cache.insert(builder, (version, Instant::now(), held.clone()));
        }
        held
    }
}

impl<S: Store> Handler for Sharing<S> {
    async fn derivation(&self, hash: StoreHash, _from: Identity) -> Option<Vec<u8>> {
        let _guard = self.activity.guard();
        // Only what a build on offer here was made from, never any file.
        let own = self.publishing.as_ref().map(|p| p.manifest());
        let known = self.members.known();
        let base = own
            .iter()
            .flat_map(|m| m.entries.iter())
            .chain(known.values().flat_map(|k| k.manifest.entries.iter()))
            .filter_map(|e| e.deriver.as_deref())
            .filter_map(|d| d.rsplit('/').next())
            .find(|base| {
                base.ends_with(".drv")
                    && StorePath::from_basename(base).is_ok_and(|p| p.hash() == hash)
            })?
            .to_owned();
        tokio::fs::read(format!("{}/{base}", compadrix_core::store_path::STORE_DIR))
            .await
            .ok()
    }

    async fn connected(&self, from: Identity) {
        self.members.member_arrived(from);
    }

    async fn notified(&self, from: Identity) {
        info!(member = %self.members.name_of(&from), "member announced that its published builds changed");
        // A copy fetched here makes the held paths change: forget the cache.
        if let Ok(mut have) = self.have.lock() {
            have.clear();
        }
        // Also when no copy is made (replicate off, or on battery): the
        // next time Nix asks, the answer must include the new build.
        self.members.forget_answers().await;
        self.replicator.announced(from);
    }

    async fn announcements(&self) -> Vec<Announcement> {
        let _guard = self.activity.guard();
        let mut out = Vec::new();
        if let Some(publishing) = &self.publishing {
            let own = publishing.announcement();
            // A member that has never published has nothing to say. One
            // that withdrew its last build does: the others hold its
            // earlier list until a newer, empty one replaces it.
            if !own.have.is_empty() || publishing.manifest().version > 0 {
                out.push(own);
            }
        }
        for (id, known) in self.members.known().iter() {
            let paths = known
                .manifest
                .entries
                .iter()
                .map(|e| e.path.clone())
                .collect();
            let have = self.held(*id, known.manifest.version, paths).await;
            // Passed on even when none of it is held here: a member that
            // cannot reach the builder learns this way what it publishes
            // now, and that something was withdrawn.
            out.push(Announcement {
                have,
                ..known.announcement.clone()
            });
        }
        out
    }

    async fn nar(&self, hash: StoreHash, from: Identity) -> Option<(u64, NarReader)> {
        let guard = self.activity.guard();
        let to = self.members.name_of(&from);
        if let Some(publishing) = &self.publishing
            && let Some((size, reader)) = publishing.open(hash).await
        {
            info!(build = %publishing.name_of(hash).unwrap_or_default(), %to, bytes = size, "sending a build this member published");
            return Some((size, Box::pin(Guarded::new(reader, guard))));
        }
        // Only ever serve what a trusted builder's manifest lists.
        let known = self.members.known();
        let entry = known.values().find_map(|k| k.manifest.get(hash))?;
        let valid = self
            .store
            .valid_paths(std::slice::from_ref(&entry.path))
            .await
            .ok()?;
        if valid.is_empty() {
            debug!(build = %entry.path.name(), member = %to, "asked for a build that is no longer in the store");
            return None;
        }
        match self.store.dump(&entry.path).await {
            Ok(reader) => {
                info!(build = %entry.path.name(), %to, bytes = entry.nar_size, "sending a build this member holds a copy of");
                Some((entry.nar_size, Box::pin(Guarded::new(reader, guard))))
            }
            Err(e) => {
                warn!(path = %entry.path, error = %e, "could not read the path from the store");
                None
            }
        }
    }
}
