//! Copying announced builds.
//!
//! When another member says its published builds changed, a member that is
//! up fetches a copy of the ones it accepts and keeps them. The build then
//! stays available after its builder has gone away, and is already in the
//! store when it is needed here. Members that were away fetch on demand, as
//! always: this only ever speeds things up.

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use compadrix_core::{NodeIdentity, StorePath};
use compadrix_store::Store;
use tracing::{debug, info, warn};

use crate::{activity::Activity, peers::Peers, power::Replicate, publisher::name_matches};

#[derive(Debug, Clone)]
pub struct ReplicateSettings {
    pub policy: Replicate,
    /// Package name patterns to copy; empty means everything accepted.
    pub only: Vec<String>,
    pub power_supplies: PathBuf,
    pub state_dir: PathBuf,
}

pub struct Replicator<S> {
    store: Arc<S>,
    peers: Arc<Peers>,
    activity: Activity,
    settings: ReplicateSettings,
    /// One copy run at a time.
    running: tokio::sync::Mutex<()>,
    /// Members whose announcement arrived while a run was in progress.
    pending: Mutex<HashSet<NodeIdentity>>,
}

impl<S> std::fmt::Debug for Replicator<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replicator")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<S: Store> Replicator<S> {
    pub fn new(
        store: Arc<S>,
        peers: Arc<Peers>,
        activity: Activity,
        settings: ReplicateSettings,
    ) -> Self {
        Self {
            store,
            peers,
            activity,
            settings,
            running: tokio::sync::Mutex::new(()),
            pending: Mutex::default(),
        }
    }

    fn roots_dir(&self) -> PathBuf {
        self.settings.state_dir.join("replicas")
    }

    /// `from` announced a change. Returns at once; copying happens in the
    /// background.
    pub fn announced(self: &Arc<Self>, from: NodeIdentity) {
        if !self.settings.policy.wanted(&self.settings.power_supplies) {
            debug!("a member announced new builds; not copying (replicate is off, or on battery)");
            return;
        }
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(from);
        }
        let this = self.clone();
        tokio::spawn(async move { this.drain().await });
    }

    /// Work through the announcements received so far.
    async fn drain(&self) {
        // A run in progress picks up what was just queued.
        let Ok(_running) = self.running.try_lock() else {
            return;
        };
        // Copying is work: do not exit as idle in the middle of it.
        let _busy = self.activity.guard();
        loop {
            let next = self.pending.lock().ok().and_then(|mut p| {
                let one = p.iter().next().copied();
                if let Some(id) = one {
                    p.remove(&id);
                }
                one
            });
            let Some(from) = next else { break };
            self.copy_from(from).await;
        }
    }

    async fn copy_from(&self, from: NodeIdentity) {
        let name = self.peers.name_of(&from);
        self.peers.refresh_after_word_from(&from).await;
        let wanted: Vec<StorePath> = self
            .peers
            .accepted_from(&from)
            .into_iter()
            .map(|e| e.path)
            .filter(|p| {
                self.settings.only.is_empty() || name_matches(p.name(), &self.settings.only)
            })
            .collect();

        // Drop copies of builds the member no longer publishes.
        self.forget_withdrawn(&from, &wanted).await;

        let present: HashSet<StorePath> = match self.store.valid_paths(&wanted).await {
            Ok(valid) => valid.into_iter().collect(),
            Err(e) => {
                warn!(error = %e, "could not ask Nix which paths are in the store; not copying");
                return;
            }
        };
        for path in wanted.iter().filter(|p| !present.contains(*p)) {
            match self
                .store
                .replicate(path, &self.roots_dir().join(from.to_string()))
                .await
            {
                Ok(()) => info!(build = %path.name(), from = %name, "copied a published build"),
                Err(e) => {
                    warn!(build = %path.name(), from = %name, error = %e, "could not copy a published build");
                }
            }
        }
    }

    /// Remove the GC roots of copies that `from` has withdrawn, so they can
    /// be collected.
    async fn forget_withdrawn(&self, from: &NodeIdentity, wanted: &[StorePath]) {
        let dir = self.roots_dir().join(from.to_string());
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let base = entry.file_name().to_string_lossy().into_owned();
            let Ok(path) = StorePath::from_basename(&base) else {
                continue;
            };
            if !wanted.contains(&path) {
                debug!(build = %path.name(), "forgetting a copy of a withdrawn build");
                let _ = self.store.remove_root(&path, &dir).await;
            }
        }
    }
}
