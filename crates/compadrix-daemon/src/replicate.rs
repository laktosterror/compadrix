//! Copying announced builds.
//!
//! When another member says its published builds changed, a member that is
//! up fetches a copy of the ones it accepts and keeps them. The build then
//! stays available after its builder has gone away, and is already in the
//! store when it is needed here. Members that were away fetch on demand, as
//! always: this only ever speeds things up.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use compadrix_core::{NodeIdentity, StorePath};
use compadrix_store::Store;
use tracing::{debug, info, warn};

use crate::{
    activity::Activity,
    peers::Peers,
    power::Replicate,
    publisher::{compare_versions, name_matches, package_name, version_of},
};

#[derive(Debug, Clone)]
pub struct ReplicateSettings {
    pub policy: Replicate,
    /// Package name patterns to copy; empty means everything accepted.
    pub only: Vec<String>,
    pub power_supplies: PathBuf,
    pub state_dir: PathBuf,
}

/// One build held as a copy.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CopyStatus {
    /// Its name, such as `myapp-1.2`.
    pub build: String,
    /// The member that published it.
    pub from: String,
    /// Whether something on this machine besides compadrix refers to it.
    pub in_use: bool,
    #[serde(skip)]
    path: String,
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
    /// The names of the builds this machine publishes itself.
    own: OwnBuilds,
}

/// Lists the names of the builds this machine publishes, such as
/// `myapp-1.7`.
pub type OwnBuilds = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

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
        own: OwnBuilds,
    ) -> Self {
        Self {
            own,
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

    /// The copies held here, and whether this machine uses each one: a
    /// system generation, profile or `result` link refers to it. A copy
    /// seen in use for the first time is logged, since Nix itself says
    /// nothing when a build it needs is already there.
    pub async fn copies(&self) -> Vec<CopyStatus> {
        let roots = self.roots_dir();
        let mut copies = Vec::new();
        let Ok(mut members) = tokio::fs::read_dir(&roots).await else {
            return copies;
        };
        while let Ok(Some(member)) = members.next_entry().await {
            let Ok(identity) = member.file_name().to_string_lossy().parse::<NodeIdentity>() else {
                continue;
            };
            let from = self.peers.name_of(&identity);
            let Ok(mut links) = tokio::fs::read_dir(member.path()).await else {
                continue;
            };
            while let Ok(Some(link)) = links.next_entry().await {
                let base = link.file_name().to_string_lossy().into_owned();
                let Ok(path) = StorePath::from_basename(&base) else {
                    continue;
                };
                let in_use = self
                    .store
                    .used_elsewhere(&path, &roots)
                    .await
                    .unwrap_or(false);
                copies.push(CopyStatus {
                    build: path.name().to_owned(),
                    from: from.clone(),
                    in_use,
                    path: base,
                });
            }
        }
        copies.sort_by(|a, b| (&a.build, &a.from).cmp(&(&b.build, &b.from)));
        self.report_newly_used(&copies).await;
        copies
    }

    /// Log copies that came into use since the last look. What was already
    /// reported is kept on disk, so a restart does not repeat it.
    async fn report_newly_used(&self, copies: &[CopyStatus]) {
        let file = self.roots_dir().join("in-use.json");
        let known: HashSet<String> = tokio::fs::read(&file)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let now: HashSet<String> = copies
            .iter()
            .filter(|c| c.in_use)
            .map(|c| c.path.clone())
            .collect();
        for copy in copies
            .iter()
            .filter(|c| c.in_use && !known.contains(&c.path))
        {
            info!(
                build = %copy.build,
                from = %copy.from,
                "a copied build is now in use here: no download or build was needed"
            );
        }
        if now != known
            && let Ok(bytes) = serde_json::to_vec(&now)
        {
            let _ = tokio::fs::write(&file, bytes).await;
        }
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

    /// `from` announced a change: bring the copies in line with what the
    /// members offer now.
    async fn copy_from(&self, from: NodeIdentity) {
        self.peers.refresh_after_word_from(&from).await;
        // The latest build of each package from every member whose builds
        // are accepted. Older ones are fetched only when something asks.
        let offers: Vec<(NodeIdentity, Vec<StorePath>)> = self
            .peers
            .member_identities()
            .into_iter()
            .map(|member| {
                let latest = self
                    .peers
                    .accepted_from(&member)
                    .into_iter()
                    .filter(|e| e.latest)
                    .map(|e| e.path)
                    .filter(|p| {
                        self.settings.only.is_empty() || name_matches(p.name(), &self.settings.only)
                    })
                    .collect();
                (member, latest)
            })
            .collect();

        // Of one package, only the highest version on offer is copied: a
        // member still on an old version does not fill the others with it.
        // What this machine publishes itself counts too.
        let own = (self.own)();
        let mut highest: HashMap<String, String> = HashMap::new();
        let names = offers
            .iter()
            .flat_map(|(_, paths)| paths.iter().map(|p| p.name().to_owned()))
            .chain(own);
        for name in names {
            let version = version_of(&name).to_owned();
            highest
                .entry(package_name(&name).to_owned())
                .and_modify(|best: &mut String| {
                    if compare_versions(&version, best).is_gt() {
                        best.clone_from(&version);
                    }
                })
                .or_insert(version);
        }
        for (member, latest) in offers {
            let (wanted, older): (Vec<StorePath>, Vec<StorePath>) =
                latest.into_iter().partition(|p| {
                    highest
                        .get(package_name(p.name()))
                        .is_none_or(|best| compare_versions(version_of(p.name()), best).is_eq())
                });
            for path in &older {
                debug!(
                    build = %path.name(),
                    from = %self.peers.name_of(&member),
                    "not copying: a newer version of the package is on offer"
                );
            }
            self.sync_member(member, &wanted).await;
        }
    }

    /// Hold exactly `wanted` as copies of `member`'s builds.
    async fn sync_member(&self, from: NodeIdentity, wanted: &[StorePath]) {
        let name = self.peers.name_of(&from);
        // Drop copies of builds that are no longer wanted: withdrawn,
        // superseded, or older than what another member offers.
        self.forget_withdrawn(&from, wanted).await;

        let present: HashSet<StorePath> = match self.store.valid_paths(wanted).await {
            Ok(valid) => valid.into_iter().collect(),
            Err(e) => {
                warn!(error = %e, "could not ask Nix which paths are in the store; not copying");
                return;
            }
        };
        let pins = self.roots_dir().join(from.to_string());
        for path in wanted {
            let held = present.contains(path);
            // Already here and pinned: nothing to do. Already here without
            // a pin (it was the latest before, then not, and is again; or
            // this machine built it): only the pin is added.
            if held && pins.join(path.basename()).is_symlink() {
                continue;
            }
            match self.store.replicate(path, &pins).await {
                Ok(()) if held => {
                    debug!(build = %path.name(), from = %name, "pinned a build that was already here")
                }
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
