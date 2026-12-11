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
    time::Duration,
};

use compadrix_core::{Identity, StorePath};
use compadrix_store::Store;
use tracing::{debug, info, warn};

use crate::{
    activity::Activity,
    members::Members,
    power::Replicate,
    publishing::{compare_versions, name_matches, package_name, version_of},
};

#[derive(Debug, Clone)]
pub struct ReplicateSettings {
    pub policy: Replicate,
    /// Package name patterns to copy; empty means everything accepted.
    pub only: Vec<String>,
    pub power_supplies: PathBuf,
    pub state_dir: PathBuf,
    /// Days to keep copies of a member's builds after it was last seen.
    pub keep_days: Option<u64>,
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

/// How often, and how long apart at first, a member that announced a
/// change and then gave no answer is asked again.
const ASK_AGAIN: u8 = 4;
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(10);

pub struct Replicator<S> {
    store: Arc<S>,
    members: Arc<Members>,
    activity: Activity,
    settings: ReplicateSettings,
    /// One copy run at a time.
    running: tokio::sync::Mutex<()>,
    /// Members whose announcement arrived while a run was in progress.
    pending: Mutex<HashSet<Identity>>,
    /// The builds this machine publishes itself.
    own: OwnBuilds,
    /// The members' news the copies were last brought in line with.
    synced: std::sync::atomic::AtomicU64,
    /// Times in a row a member with news could not be asked.
    unanswered: Mutex<HashMap<Identity, u8>>,
}

/// Lists the builds this machine publishes itself.
pub type OwnBuilds = Arc<dyn Fn() -> Vec<StorePath> + Send + Sync>;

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
        members: Arc<Members>,
        activity: Activity,
        settings: ReplicateSettings,
        own: OwnBuilds,
    ) -> Self {
        Self {
            own,
            store,
            members,
            activity,
            settings,
            running: tokio::sync::Mutex::new(()),
            pending: Mutex::default(),
            synced: std::sync::atomic::AtomicU64::new(0),
            unanswered: Mutex::default(),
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
            let Ok(identity) = member.file_name().to_string_lossy().parse::<Identity>() else {
                continue;
            };
            let from = self.members.name_of(&identity);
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
    pub fn announced(self: &Arc<Self>, from: Identity) {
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

    /// What this machine publishes changed. A build it publishes itself is
    /// not held as a copy of another member's, and one it stopped
    /// publishing may be: bring the copies in line.
    pub fn own_changed(self: &Arc<Self>) {
        self.announced(self.members.me());
    }

    /// `from` said it had news and then gave no answer: its announcement
    /// must not be lost for that. Ask again a few times.
    fn ask_again(self: &Arc<Self>, from: Identity) {
        let tries = {
            let Ok(mut unanswered) = self.unanswered.lock() else {
                return;
            };
            let tries = unanswered.entry(from).or_insert(0);
            *tries += 1;
            *tries
        };
        if tries > ASK_AGAIN {
            if let Ok(mut u) = self.unanswered.lock() {
                u.remove(&from);
            }
            return;
        }
        debug!(member = %self.members.name_of(&from), tries, "a member with news gave no answer; asking again shortly");
        let this = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(ASK_AGAIN_AFTER * u32::from(tries)).await;
            this.announced(from);
        });
    }

    /// Bring the copies in line when something was learned about the
    /// members' builds that the last run did not cover: a list that came
    /// in while Nix was asking, or while a run was under way.
    pub fn follow_news(self: &Arc<Self>) {
        let this = self.clone();
        let mut news = self.members.news();
        tokio::spawn(async move {
            while news.changed().await.is_ok() {
                // A run that is learning this itself notes it in a moment.
                tokio::time::sleep(Duration::from_secs(2)).await;
                let now = *news.borrow_and_update();
                if now != this.synced.load(std::sync::atomic::Ordering::SeqCst) {
                    this.own_changed();
                }
            }
        });
    }

    /// Work through the announcements received so far.
    async fn drain(self: &Arc<Self>) {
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
    async fn copy_from(self: &Arc<Self>, from: Identity) {
        // A member that said something changed is asked by itself; the
        // others' answers stand. This machine's own changes, and a start,
        // are a reason to ask everyone.
        let learned = if from == self.members.me() {
            self.members.refresh_after_word_from(&from).await
        } else {
            match self.members.refresh_from(&from).await {
                Some(learned) => {
                    if let Ok(mut u) = self.unanswered.lock() {
                        u.remove(&from);
                    }
                    learned
                }
                None => {
                    self.ask_again(from);
                    false
                }
            }
        };
        // What follows covers everything learned up to here.
        self.synced.store(
            *self.members.news().borrow(),
            std::sync::atomic::Ordering::SeqCst,
        );
        let mut changed = false;
        // First let go of what should not be held any more, so the reason
        // is on record before the copies are brought in line below.
        self.tidy().await;
        // The latest build of each package from every member whose builds
        // are accepted. Older ones are fetched only when something asks.
        let offers: Vec<(Identity, Vec<StorePath>)> = self
            .members
            .member_identities()
            .into_iter()
            .map(|member| {
                let latest = self
                    .members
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
        let own: HashSet<StorePath> = (self.own)().into_iter().collect();
        let mut highest: HashMap<String, String> = HashMap::new();
        let names = offers
            .iter()
            .flat_map(|(_, paths)| paths.iter().map(|p| p.name().to_owned()))
            .chain(own.iter().map(|p| p.name().to_owned()));
        for name in names {
            let version = version_of(&name).to_owned();
            highest
                .entry(package_name(&name))
                .and_modify(|best: &mut String| {
                    if compare_versions(&version, best).is_gt() {
                        best.clone_from(&version);
                    }
                })
                .or_insert(version);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for (member, latest) in offers {
            // Nothing is copied on behalf of a member that has been away
            // for longer than copies are kept; it has to show up first.
            let latest = if self.gone_too_long(&member, now) {
                Vec::new()
            } else {
                latest
            };
            // A build this machine made and publishes itself is not a copy
            // of somebody else's, even when another member built the very
            // same thing: it is here, and pinned, on its own account.
            let latest: Vec<StorePath> = latest.into_iter().filter(|p| !own.contains(p)).collect();
            let (wanted, older): (Vec<StorePath>, Vec<StorePath>) =
                latest.into_iter().partition(|p| {
                    highest
                        .get(&package_name(p.name()))
                        .is_none_or(|best| compare_versions(version_of(p.name()), best).is_eq())
                });
            for path in &older {
                debug!(
                    build = %path.name(),
                    from = %self.members.name_of(&member),
                    "not copying: a newer version of the package is on offer"
                );
            }
            changed |= self.sync_member(member, &wanted).await;
        }
        // News travels member to member: one that cannot reach the builder
        // hears of a new or withdrawn build from those that can, and that a
        // build can now be had here. A member passes news on only when it
        // learned something or holds other builds than before, so it dies
        // out once everybody knows.
        if learned || changed {
            self.members.tell_others(Some(from)).await;
        }
    }

    /// Hold exactly `wanted` as copies of `member`'s builds. Returns whether
    /// anything was copied, pinned or let go.
    async fn sync_member(&self, from: Identity, wanted: &[StorePath]) -> bool {
        let name = self.members.name_of(&from);
        // Drop copies of builds that are no longer wanted: withdrawn,
        // superseded, or older than what another member offers.
        let mut changed = self.forget_withdrawn(&from, wanted).await > 0;

        let present: HashSet<StorePath> = match self.store.valid_paths(wanted).await {
            Ok(valid) => valid.into_iter().collect(),
            Err(e) => {
                warn!(error = %e, "could not ask Nix which paths are in the store; not copying");
                return changed;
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
            // Known of, but no member that can be reached holds it yet: it
            // is fetched when one of them says it does.
            if !held && !self.members.offered(path.hash()) {
                debug!(build = %path.name(), from = %name, "not copying yet: nobody reachable holds it");
                continue;
            }
            match self.store.replicate(path, &pins).await {
                Ok(()) if held => {
                    changed = true;
                    debug!(build = %path.name(), from = %name, "pinned a build that was already here");
                }
                Ok(()) => {
                    changed = true;
                    info!(build = %path.name(), from = %name, "copied a published build");
                }
                Err(e) => {
                    warn!(build = %path.name(), from = %name, error = %e, "could not copy a published build");
                }
            }
        }
        changed
    }

    /// Let go of copies nobody is answerable for any more: those of a
    /// machine that is no longer a member, and those of a member that has
    /// not been heard from for longer than copies are kept. Only this
    /// machine's pin is removed; a build it uses itself stays, held by what
    /// uses it, and Nix removes the rest at its next garbage collection.
    /// Runs whether or not copies are being made.
    pub async fn tidy(&self) {
        let members = self.members.member_identities();
        let Ok(mut dirs) = tokio::fs::read_dir(self.roots_dir()).await else {
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        while let Ok(Some(dir)) = dirs.next_entry().await {
            let Ok(identity) = dir.file_name().to_string_lossy().parse::<Identity>() else {
                continue;
            };
            let held = std::fs::read_dir(dir.path()).map_or(0, Iterator::count);
            if held == 0 {
                continue;
            }
            if !members.contains(&identity) {
                self.forget_withdrawn(&identity, &[]).await;
                info!(
                    copies = held,
                    "let go of the copies from a machine that is no longer a member"
                );
            } else if self.gone_too_long(&identity, now) {
                self.forget_withdrawn(&identity, &[]).await;
                info!(
                    member = %self.members.name_of(&identity),
                    copies = held,
                    days = self.settings.keep_days.unwrap_or(0),
                    "let go of the copies from a member that has not been seen for too long"
                );
            }
        }
    }

    /// Whether `member` has been away for longer than its copies are kept.
    fn gone_too_long(&self, member: &Identity, now: u64) -> bool {
        match (self.settings.keep_days, self.members.last_seen(member)) {
            (Some(days), Some(seen)) => now.saturating_sub(seen) > days * 86_400,
            _ => false,
        }
    }

    /// Remove the GC roots of copies that `from` has withdrawn, so they can
    /// be collected.
    async fn forget_withdrawn(&self, from: &Identity, wanted: &[StorePath]) -> usize {
        let dir = self.roots_dir().join(from.to_string());
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            return 0;
        };
        let mut dropped = 0;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let base = entry.file_name().to_string_lossy().into_owned();
            let Ok(path) = StorePath::from_basename(&base) else {
                continue;
            };
            if !wanted.contains(&path) {
                debug!(build = %path.name(), "forgetting a copy of a withdrawn build");
                let _ = self.store.remove_root(&path, &dir).await;
                dropped += 1;
            }
        }
        dropped
    }
}
