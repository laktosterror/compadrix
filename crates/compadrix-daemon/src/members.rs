//! The other members, what their builders have built, and who can serve it.
//!
//! Every member may hold any published path, so every trusted member is asked
//! what it offers. Manifests are signed by the builder that built them; a
//! member that merely passes one on does not need to be trusted for it.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use compadrix_core::{Identity, Manifest, ManifestEntry, StoreHash, StorePath, wire::Announcement};
use compadrix_net::{MemberConn, NarReader, NetError, Transport, verify_announcement};
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, error, info, warn};

use crate::{activity::Guarded, publishing::name_matches};

/// How long a fetched index is considered fresh.
const INDEX_TTL: Duration = Duration::from_secs(30);
/// How long to leave an unreachable member alone.
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// How often, and how many times, a missed announcement is tried again
/// before waiting for the member to connect by itself.
const ANNOUNCE_RETRY: Duration = Duration::from_secs(15);
const ANNOUNCE_RETRIES: usize = 4;
/// How long to wait before asking again a lighthouse that did not answer.
const LIGHTHOUSE_NO_ANSWER_RETRY: Duration = Duration::from_secs(15);
/// How long this member waits for its own connection to a lighthouse before
/// it tries to use one.
const RELAY_STARTUP_WAIT: Duration = Duration::from_secs(4);
/// How long to wait before re-checking a lighthouse that failed its proof.
const LIGHTHOUSE_RETRY: Duration = Duration::from_secs(300);
/// Budget for contacting one member during a refresh.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(4);

/// Another trusted member.
#[derive(Debug, Clone)]
pub struct MemberSpec {
    pub name: String,
    pub identity: Identity,
    pub addrs: Vec<SocketAddr>,
    /// Package name patterns accepted when built and signed by this member.
    /// Empty: nothing this member builds is accepted. `*` accepts everything.
    pub accept: Vec<String>,
}

/// A lighthouse this member may dial members through.
#[derive(Debug, Clone)]
pub struct LighthouseSpec {
    pub name: String,
    pub url: String,
    /// Pinned identity; `None` means the lighthouse is used unverified.
    pub key: Option<Identity>,
}

#[derive(Debug, Clone)]
pub struct MemberSettings {
    /// Concurrent NAR downloads.
    pub max_downloads: usize,
    /// Where to remember builders' manifests and the highest version seen.
    pub state_dir: Option<PathBuf>,
}

impl Default for MemberSettings {
    fn default() -> Self {
        Self {
            max_downloads: 4,
            state_dir: None,
        }
    }
}

/// What this member knows about another one.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MemberStatus {
    pub name: String,
    /// The compadrix version it said it runs the last time the two said
    /// hello. Members older than 1.8 do not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// It speaks another protocol version, so the two cannot work together.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub incompatible: bool,
    /// Its protocol version is lower than this machine's.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub older: bool,
    /// Its configured `cpx1…` identity.
    pub identity: String,
    pub connected: bool,
    /// `direct` or `relay`, while connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<&'static str>,
    /// The member's address on a direct path, or the lighthouse's name on a
    /// relayed one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Round-trip time on the current path, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    /// Why the last attempt to reach it failed, while not connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Seconds since that failed attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_secs_ago: Option<u64>,
    /// Store paths it could serve at the last refresh: its own builds and
    /// ones it fetched from others.
    pub offers: usize,
    /// Store paths in the newest list of builds it has published itself.
    pub publishes: usize,
    /// How many of those this member accepts (see `accept`).
    pub accepted: usize,
    /// The configured `accept` patterns for this member.
    pub accept: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LighthouseStatus {
    pub name: String,
    /// The compadrix version it said it runs when it proved its identity.
    /// Lighthouses older than 1.8 do not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub url: String,
    /// The identity pinned for it, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Whether this member holds a live connection to the lighthouse.
    pub connected: bool,
    /// Whether it is this member's home relay, the one kept connected.
    pub home_relay: bool,
    /// The most recent error connecting to it, while not connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_error: Option<String>,
    /// Whether the lighthouse proved the pinned key: `verified`,
    /// `not pinned`, `not checked yet`, `no answer` (its identity service
    /// did not respond, which is also what a wrong pinned key looks like;
    /// it will be asked again) or `mismatch` (it holds a different key and
    /// is not used).
    pub identity: &'static str,
    /// Why the identity is not verified, when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Seconds until the identity is checked again, when a check is due.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_in_secs: Option<u64>,
}

/// A machine that is not a member but was noticed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UnknownStatus {
    /// Its identity, as it would be written in the configuration.
    pub identity: String,
    /// What it calls itself; its own choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// It tried to connect and proved it holds the key. Otherwise it only
    /// announced the key on the local network.
    pub checked: bool,
    /// Where it was seen, in words.
    pub seen: String,
    pub secs_ago: u64,
    /// How many times it tried to connect.
    pub times: u32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Status {
    pub members: Vec<MemberStatus>,
    pub lighthouses: Vec<LighthouseStatus>,
    /// Seconds since the members were last asked what they offer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refreshed_secs_ago: Option<u64>,
    /// The members are being asked right now; the rest is the last snapshot.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refreshing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// No key pinned.
    Unpinned,
    Pending,
    Verified,
    /// Its identity service did not answer (yet).
    NoAnswer,
    /// It answered, but it is not the lighthouse we pinned.
    Rejected,
}

/// Turn a failed identity check into a verdict and a plain explanation.
/// `connected` is whether this member holds a connection to the lighthouse.
fn explain_failed_proof(connected: bool, error: &NetError) -> (Proof, &'static str) {
    match error {
        NetError::Untrusted => (
            Proof::Rejected,
            "it answered with a different key than the one pinned in `lighthouses.<name>.key`",
        ),
        NetError::Handshake(_) => (
            Proof::Rejected,
            "it holds the pinned key but its proof did not verify (corrupted, or a different compadrix version)",
        ),
        _ if !connected => (
            Proof::NoAnswer,
            "this member has no live connection to the lighthouse yet (still connecting, or blocked by network, DNS, certificate, or a proxy in front of it)",
        ),
        NetError::Timeout("lighthouse connect") | NetError::Connect(_) => (
            Proof::NoAnswer,
            "this member is connected to the lighthouse, but nothing with the pinned key answered through it: \
             the pinned key is not the running lighthouse's (compare with the `lighthouse ready identity=` line in its log), \
             or its identity service is not running",
        ),
        _ => (
            Proof::NoAnswer,
            "its identity service was reached but sent no usable proof (it may run a different compadrix version)",
        ),
    }
}

/// The newest verified manifest of one builder.
#[derive(Debug, Clone)]
pub struct Known {
    /// As received, with `have` cleared; can be passed on verbatim.
    pub announcement: Announcement,
    pub manifest: Arc<Manifest>,
}

type KnownMap = HashMap<Identity, Known>;

#[derive(Debug, Default)]
struct Index {
    /// Entry and the members that can serve it, in preference order.
    entries: HashMap<StoreHash, (Arc<ManifestEntry>, Vec<Identity>)>,
    offers: HashMap<Identity, usize>,
}

#[derive(Debug, Default)]
struct State {
    conns: HashMap<Identity, MemberConn>,
    failed_until: HashMap<Identity, Instant>,
    refreshed: Option<Instant>,
    /// Highest manifest version ever accepted per builder (persisted).
    seen: HashMap<String, u64>,
    /// What each member said it holds, the last time it answered.
    offers: HashMap<Identity, Vec<StoreHash>>,
    proofs: Vec<(Proof, Option<Instant>)>,
    /// Why each lighthouse's identity is not verified, if it is not.
    proof_notes: Vec<Option<String>>,
    /// When each unreachable member last failed, and why.
    errors: HashMap<Identity, (Instant, String)>,
    /// The version each lighthouse said it runs.
    lighthouse_versions: Vec<Option<String>>,
}

#[derive(Debug)]
pub struct Members {
    transport: Transport,
    me: Identity,
    members: Vec<MemberSpec>,
    lighthouses: Vec<LighthouseSpec>,
    settings: MemberSettings,
    downloads: Arc<Semaphore>,
    state: Mutex<State>,
    index: RwLock<Arc<Index>>,
    known: RwLock<Arc<KnownMap>>,
    last_status: RwLock<Option<Status>>,
    refresh_queued: AtomicBool,
    /// Counts announcements, so a retry stops when a newer one starts.
    announce_round: AtomicU64,
    /// Members (positions in `members`) not yet told about the latest change.
    unannounced: std::sync::Mutex<std::collections::HashSet<usize>>,
    /// When each member was last heard from, in Unix seconds, by identity.
    /// Kept on disk: copies of a member's builds are let go once it has
    /// been away for too long.
    last_seen: std::sync::Mutex<HashMap<String, u64>>,
    /// Goes up each time a list of builds is learned or dropped, whoever
    /// asked. The copies follow it.
    news: tokio::sync::watch::Sender<u64>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn known_file(dir: &std::path::Path, builder: &Identity) -> PathBuf {
    dir.join("known").join(format!("{builder}.bin"))
}

impl Members {
    /// `members` must not include this member itself.
    #[must_use]
    pub fn new(
        transport: Transport,
        members: Vec<MemberSpec>,
        lighthouses: Vec<LighthouseSpec>,
        settings: MemberSettings,
    ) -> Self {
        let seen = settings
            .state_dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("seen-versions.json")).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let proofs: Vec<(Proof, Option<Instant>)> = lighthouses
            .iter()
            .map(|l| {
                (
                    if l.key.is_some() {
                        Proof::Pending
                    } else {
                        Proof::Unpinned
                    },
                    None,
                )
            })
            .collect();
        // Until a pinned lighthouse has proven itself, do not dial through it.
        for lighthouse in lighthouses.iter().filter(|l| l.key.is_some()) {
            transport.set_relay_trusted(&lighthouse.url, false);
        }
        let this = Self {
            downloads: Arc::new(Semaphore::new(settings.max_downloads.max(1))),
            me: transport.identity(),
            transport,
            members,
            lighthouses,
            settings,
            state: Mutex::new(State {
                seen,
                proof_notes: vec![None; proofs.len()],
                lighthouse_versions: vec![None; proofs.len()],
                proofs,
                ..State::default()
            }),
            index: RwLock::default(),
            known: RwLock::default(),
            last_status: RwLock::default(),
            refresh_queued: AtomicBool::new(false),
            announce_round: AtomicU64::new(0),
            unannounced: std::sync::Mutex::default(),
            last_seen: std::sync::Mutex::default(),
            news: tokio::sync::watch::Sender::new(0),
        };
        this.load_known();
        this.load_last_seen();
        this
    }

    fn index(&self) -> Arc<Index> {
        self.index.read().map(|i| i.clone()).unwrap_or_default()
    }

    /// The newest verified manifest of every builder this member knows.
    /// These can be passed on to other members.
    #[must_use]
    pub fn known(&self) -> Arc<KnownMap> {
        self.known.read().map(|k| k.clone()).unwrap_or_default()
    }

    fn accepts_from(&self, builder: &Identity) -> bool {
        self.members
            .iter()
            .any(|p| p.identity == *builder && !p.accept.is_empty())
    }

    /// Restore manifests remembered from earlier runs, so this member can
    /// re-share right after starting. Files of members that are no longer
    /// trusted builders are removed.
    fn load_known(&self) {
        let Some(dir) = self.settings.state_dir.as_ref().map(|d| d.join("known")) else {
            return;
        };
        let Ok(files) = std::fs::read_dir(&dir) else {
            return;
        };
        let mut known = KnownMap::new();
        for file in files.flatten() {
            let loaded = std::fs::read(file.path())
                .ok()
                .and_then(|bytes| postcard::from_bytes::<Announcement>(&bytes).ok())
                .filter(|a| self.accepts_from(&a.builder))
                .and_then(|a| verify_announcement(&a).ok().map(|m| (a, m)));
            match loaded {
                Some((announcement, manifest)) => {
                    known.insert(
                        announcement.builder,
                        Known {
                            announcement,
                            manifest: Arc::new(manifest),
                        },
                    );
                }
                None => {
                    let _ = std::fs::remove_file(file.path());
                }
            }
        }
        if let Ok(mut slot) = self.known.write() {
            *slot = Arc::new(known);
        }
    }

    /// `member` answered and its own list was not among what it sent: it
    /// publishes nothing. A current member says so with an empty signed
    /// list; one on 1.8 just leaves its list out once the last build is
    /// withdrawn. Forget the list known, and do not take it back from
    /// another member that still passes it on.
    fn publishes_nothing(
        &self,
        member: &MemberSpec,
        known: &mut KnownMap,
        seen: &mut HashMap<String, u64>,
        adopted: &mut bool,
    ) {
        let Some(old) = known.remove(&member.identity) else {
            return;
        };
        info!(member = %member.name, "member no longer publishes anything");
        seen.insert(
            member.identity.to_string(),
            old.manifest.version.saturating_add(1),
        );
        *adopted = true;
        if let Some(dir) = &self.settings.state_dir {
            let _ = std::fs::remove_file(known_file(dir, &member.identity));
            if let Ok(bytes) = serde_json::to_vec(seen) {
                let _ = std::fs::write(dir.join("seen-versions.json"), bytes);
            }
        }
    }

    fn persist(&self, known: &Known, seen: &HashMap<String, u64>) {
        let Some(dir) = &self.settings.state_dir else {
            return;
        };
        let write = || -> std::io::Result<()> {
            let file = known_file(dir, &known.announcement.builder);
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let bytes = postcard::to_stdvec(&known.announcement).map_err(std::io::Error::other)?;
            std::fs::write(file.with_extension("tmp"), bytes)?;
            std::fs::rename(file.with_extension("tmp"), &file)?;
            let seen_file = dir.join("seen-versions.json");
            std::fs::write(seen_file.with_extension("tmp"), serde_json::to_vec(seen)?)?;
            std::fs::rename(seen_file.with_extension("tmp"), seen_file)
        };
        if let Err(e) = write() {
            warn!(error = %e, "could not save a member's list of builds; it will be fetched again after a restart");
        }
    }

    /// The connection to the lighthouse at `url` was lost. Whatever answers
    /// there next has to prove itself again: it may have been restarted on
    /// another version, or be another machine altogether.
    pub async fn lighthouse_lost(&self, url: &str) {
        let mut state = self.state.lock().await;
        for (i, lighthouse) in self.lighthouses.iter().enumerate() {
            let same = lighthouse.url.trim_end_matches('/') == url.trim_end_matches('/');
            if same && state.proofs[i].0 == Proof::Verified {
                state.proofs[i] = (Proof::Pending, None);
                state.lighthouse_versions[i] = None;
                self.transport.set_relay_trusted(url, false);
            }
        }
    }

    /// Ask the lighthouses that have not proven themselves, now.
    pub async fn recheck_lighthouses(&self) {
        let mut state = self.state.lock().await;
        self.check_lighthouses(&mut state).await;
    }

    /// Ask pinned lighthouses to prove their identity (once per connection
    /// to them, with retries for failures).
    async fn check_lighthouses(&self, state: &mut State) {
        for (i, lighthouse) in self.lighthouses.iter().enumerate() {
            let Some(key) = &lighthouse.key else { continue };
            let (proof, retry_at) = state.proofs[i];
            let due = match proof {
                Proof::Pending => true,
                Proof::NoAnswer | Proof::Rejected => retry_at.is_none_or(|t| t <= Instant::now()),
                Proof::Verified | Proof::Unpinned => false,
            };
            if !due {
                continue;
            }
            if !self.transport.relay_connected(&lighthouse.url) {
                self.transport.wait_online(RELAY_STARTUP_WAIT).await;
            }
            let outcome = match self.transport.verify_lighthouse(&lighthouse.url, key).await {
                Ok(version) => {
                    info!(
                        lighthouse = %lighthouse.name,
                        version = version.as_deref().unwrap_or("unknown"),
                        "lighthouse proved its identity"
                    );
                    state.lighthouse_versions[i] = version;
                    Proof::Verified
                }
                Err(e) => {
                    let connected = self.transport.relay_connected(&lighthouse.url);
                    let (outcome, reason) = explain_failed_proof(connected, &e);
                    // Say so when it first fails and whenever the reason
                    // changes, not on every retry.
                    if state.proof_notes[i].as_deref() != Some(reason) {
                        if outcome == Proof::Rejected {
                            error!(lighthouse = %lighthouse.name, url = %lighthouse.url, error = %e,
                                "lighthouse identity NOT verified, it will not be used: {reason}");
                        } else {
                            warn!(lighthouse = %lighthouse.name, url = %lighthouse.url, error = %e,
                                "lighthouse identity not verified yet, not dialing through it: {reason}");
                        }
                    }
                    state.proof_notes[i] = Some(reason.to_owned());
                    outcome
                }
            };
            if outcome == Proof::Verified {
                state.proof_notes[i] = None;
            }
            self.transport
                .set_relay_trusted(&lighthouse.url, outcome == Proof::Verified);
            let retry = match outcome {
                Proof::NoAnswer => Some(Instant::now() + LIGHTHOUSE_NO_ANSWER_RETRY),
                Proof::Rejected => Some(Instant::now() + LIGHTHOUSE_RETRY),
                _ => None,
            };
            state.proofs[i] = (outcome, retry);
        }
    }

    async fn conn(&self, state: &mut State, spec: &MemberSpec) -> Result<MemberConn, NetError> {
        // The member hands back a live connection in either direction, or
        // dials.
        let conn = self
            .transport
            .connect(&spec.identity, &spec.addrs, true)
            .await?;
        state.conns.insert(spec.identity, conn.clone());
        Ok(conn)
    }

    /// Take in one announcement from `from`. Returns the hashes that member
    /// offers, if the announcement is acceptable.
    fn absorb(
        &self,
        from: &MemberSpec,
        announcement: Announcement,
        known: &mut KnownMap,
        seen: &mut HashMap<String, u64>,
        // Set when a list newer than the one known is taken in.
        adopted: &mut bool,
    ) -> Option<Vec<StoreHash>> {
        let builder = announcement.builder;
        if builder == self.me {
            // Someone re-sharing our own builds; nothing to learn.
            return None;
        }
        if !self.accepts_from(&builder) {
            debug!(from = %from.name, "ignored builds signed by a member nothing is accepted from");
            return None;
        }
        // Unchanged manifests need no second signature check.
        if known
            .get(&builder)
            .is_some_and(|k| k.announcement.manifest == announcement.manifest)
        {
            return Some(announcement.have);
        }
        let manifest = match verify_announcement(&announcement) {
            Ok(manifest) => manifest,
            Err(e) => {
                warn!(from = %from.name, error = %e, "ignored a manifest with an invalid signature");
                return None;
            }
        };
        let key = builder.to_string();
        let highest = seen.get(&key).copied().unwrap_or(0);
        if manifest.version < highest {
            // An older manifest (a slow re-sharer, or a replay). Never adopt
            // it, but the member may still hold paths the current one lists.
            debug!(from = %from.name, got = manifest.version, highest, "kept the newer manifest already known");
            return Some(announcement.have);
        }
        if manifest.version > highest || !known.contains_key(&builder) {
            let builder_name = self
                .members
                .iter()
                .find(|p| p.identity == builder)
                .map_or("?", |p| p.name.as_str());
            info!(member = %builder_name, paths = manifest.entries.len(), via = %from.name,
                "learned what a member publishes");
            seen.insert(key, manifest.version);
            let have = announcement.have.clone();
            let entry = Known {
                announcement: Announcement {
                    have: Vec::new(),
                    ..announcement
                },
                manifest: Arc::new(manifest),
            };
            self.persist(&entry, seen);
            known.insert(builder, entry);
            *adopted = true;
            return Some(have);
        }
        Some(announcement.have)
    }

    /// Ask every member what it offers, if the index is stale. Concurrent
    /// callers share one refresh. Returns whether a newer list of builds
    /// was learned from anyone.
    async fn refresh(&self) -> bool {
        let mut state = self.state.lock().await;
        if state.refreshed.is_some_and(|t| t.elapsed() < INDEX_TTL) {
            return false;
        }
        let mut adopted = false;
        // Right after start the connection to a lighthouse is still being
        // set up; dialing through it before then cannot work.
        if state.refreshed.is_none() && !self.lighthouses.is_empty() {
            self.transport.wait_online(RELAY_STARTUP_WAIT).await;
        }
        self.check_lighthouses(&mut state).await;
        let now = Instant::now();
        let mut known = (*self.known()).clone();
        let mut seen = std::mem::take(&mut state.seen);
        for spec in &self.members {
            if state
                .failed_until
                .get(&spec.identity)
                .is_some_and(|t| *t > now)
            {
                continue;
            }
            let fetch = async {
                let conn = self.conn(&mut state, spec).await?;
                conn.announcements().await
            };
            let result = match tokio::time::timeout(REFRESH_TIMEOUT, fetch).await {
                Ok(r) => r,
                Err(_) => Err(NetError::Timeout("asking the member")),
            };
            match result {
                Ok(announcements) => {
                    self.saw(&spec.identity);
                    state.errors.remove(&spec.identity);
                    if state.failed_until.remove(&spec.identity).is_some() {
                        info!(member = %spec.name, "member is reachable again");
                    }
                    let mut have = Vec::new();
                    if !announcements.iter().any(|a| a.builder == spec.identity) {
                        self.publishes_nothing(spec, &mut known, &mut seen, &mut adopted);
                    }
                    for announcement in announcements {
                        if let Some(h) =
                            self.absorb(spec, announcement, &mut known, &mut seen, &mut adopted)
                        {
                            have.extend(h);
                        }
                    }
                    state.offers.insert(spec.identity, have);
                }
                Err(e) => {
                    state.offers.remove(&spec.identity);
                    // Closed, not only forgotten: a connection left half
                    // open after a network change gets in the way of the
                    // next attempt.
                    if let Some(stale) = state.conns.remove(&spec.identity) {
                        stale.close();
                    }
                    state
                        .errors
                        .insert(spec.identity, (Instant::now(), e.to_string()));
                    // Say so once, not on every retry.
                    if state
                        .failed_until
                        .insert(spec.identity, now + RETRY_AFTER)
                        .is_none()
                    {
                        info!(member = %spec.name, error = %e, "member is unreachable");
                    } else {
                        debug!(member = %spec.name, error = %e, "member is still unreachable");
                    }
                }
            }
        }
        state.seen = seen;
        self.publish_index(&state.offers, known);
        state.refreshed = Some(Instant::now());
        if adopted {
            self.news.send_modify(|n| *n += 1);
        }
        adopted
    }

    /// Ask one member, which has just said that something changed there,
    /// and take in what it answers. Returns whether a newer list of builds
    /// was learned. The other members are not asked: their answers stand.
    pub async fn refresh_from(&self, member: &Identity) -> Option<bool> {
        let Some(spec) = self.members.iter().find(|p| p.identity == *member) else {
            return Some(false);
        };
        let mut state = self.state.lock().await;
        let mut known = (*self.known()).clone();
        let mut seen = std::mem::take(&mut state.seen);
        let mut asked = true;
        let mut adopted = false;
        let fetch = async {
            let conn = self.conn(&mut state, spec).await?;
            conn.announcements().await
        };
        match tokio::time::timeout(REFRESH_TIMEOUT, fetch).await {
            Ok(Ok(announcements)) => {
                self.saw(&spec.identity);
                state.errors.remove(&spec.identity);
                state.failed_until.remove(&spec.identity);
                let mut have = Vec::new();
                if !announcements.iter().any(|a| a.builder == spec.identity) {
                    self.publishes_nothing(spec, &mut known, &mut seen, &mut adopted);
                }
                for announcement in announcements {
                    if let Some(h) =
                        self.absorb(spec, announcement, &mut known, &mut seen, &mut adopted)
                    {
                        have.extend(h);
                    }
                }
                state.offers.insert(spec.identity, have);
            }
            // The caller asks again. A connection that gave no answer may
            // be half open after a network change: start afresh next time.
            failed => {
                asked = false;
                if let Some(stale) = state.conns.remove(&spec.identity) {
                    stale.close();
                }
                match failed {
                    Ok(Err(e)) => {
                        debug!(member = %spec.name, error = %e, "could not ask a member that had news");
                    }
                    _ => {
                        debug!(member = %spec.name, "a member that had news did not answer in time")
                    }
                }
            }
        }
        state.seen = seen;
        self.publish_index(&state.offers, known);
        if adopted {
            self.news.send_modify(|n| *n += 1);
        }
        asked.then_some(adopted)
    }

    /// Follow what is learned about the members' builds: the value changes
    /// each time a list is taken in or dropped.
    pub fn news(&self) -> tokio::sync::watch::Receiver<u64> {
        self.news.subscribe()
    }

    /// Put together who can supply what, from the members' latest answers
    /// and the lists of builds known, and make both current.
    fn publish_index(&self, offers: &HashMap<Identity, Vec<StoreHash>>, known: KnownMap) {
        let mut index = Index::default();
        // In configuration order, so the first member listed is tried first.
        let offers: Vec<(Identity, &Vec<StoreHash>)> = self
            .members
            .iter()
            .filter_map(|p| offers.get(&p.identity).map(|have| (p.identity, have)))
            .collect();
        for (member, have) in &offers {
            index.offers.insert(*member, have.len());
        }
        // Builders in configuration order too, so the choice below does not
        // change from one run to the next.
        let accepted = self
            .members
            .iter()
            .filter_map(|p| Some((p, known.get(&p.identity)?)))
            .flat_map(|(p, k)| {
                // Only the packages this member accepts from that builder,
                // strictly by name: a path is not let in for being a
                // dependency.
                k.manifest
                    .entries
                    .iter()
                    .filter(|e| name_matches(e.path.name(), &p.accept))
                    .map(|e| (p.identity, e))
            });
        // Paths whose entry can be served by the member that signed it.
        let mut from_builder: std::collections::HashSet<StoreHash> =
            std::collections::HashSet::new();
        for (builder, entry) in accepted {
            let hash = entry.path.hash();
            let mut sources: Vec<Identity> = offers
                .iter()
                .filter(|(_, have)| have.contains(&hash))
                .map(|(member, _)| *member)
                .collect();
            // A path nobody reachable holds is, right now, not available.
            if sources.is_empty() {
                continue;
            }
            // Two members can build the same path with different contents
            // when a build is not reproducible. The contents must match
            // the entry, so the member that signed it is asked first, and
            // of two entries for a path one whose builder can be asked is
            // preferred.
            let reachable = sources.iter().position(|s| *s == builder);
            if let Some(at) = reachable {
                let first = sources.remove(at);
                sources.insert(0, first);
            }
            if index.entries.contains_key(&hash)
                && (reachable.is_none() || from_builder.contains(&hash))
            {
                continue;
            }
            if reachable.is_some() {
                from_builder.insert(hash);
            }
            index
                .entries
                .insert(hash, (Arc::new(entry.clone()), sources));
        }
        if let Ok(mut slot) = self.known.write() {
            *slot = Arc::new(known);
        }
        if let Ok(mut slot) = self.index.write() {
            *slot = Arc::new(index);
        }
    }

    /// Whether some member that can be reached holds this build right now.
    #[must_use]
    pub fn offered(&self, hash: StoreHash) -> bool {
        self.index().entries.contains_key(&hash)
    }

    /// Tell the other members that something changed here: a newer list of
    /// builds was learned, or other builds are held now. One attempt each;
    /// a member that is away asks by itself when it is back.
    pub async fn tell_others(self: &Arc<Self>, except: Option<Identity>) {
        let targets: Vec<usize> = (0..self.members.len())
            .filter(|&i| Some(self.members[i].identity) != except)
            // Only to members that are connected: this is news, not a
            // reason to go looking for anyone.
            .filter(|&i| self.transport.existing(&self.members[i].identity).is_some())
            .collect();
        if !targets.is_empty() {
            let _ = self.announce_to(targets).await;
        }
    }

    /// Ask every member again right away, whatever the age of the index.
    pub async fn refresh_now(&self) {
        self.state.lock().await.refreshed = None;
        self.refresh().await;
    }

    /// What the members offer changed: ask them again at the next lookup
    /// instead of answering from the remembered list.
    pub async fn forget_answers(&self) {
        self.state.lock().await.refreshed = None;
    }

    /// Refresh after `member` got in touch. It is evidently up, so it is
    /// asked even if an earlier attempt to reach it failed a moment ago.
    pub async fn refresh_after_word_from(&self, member: &Identity) -> bool {
        {
            let mut state = self.state.lock().await;
            state.failed_until.remove(member);
            state.refreshed = None;
        }
        self.refresh().await
    }

    /// Note that `member` was heard from just now.
    pub fn saw(&self, member: &Identity) {
        let now = unix_now();
        let Ok(mut seen) = self.last_seen.lock() else {
            return;
        };
        let before = seen.insert(member.to_string(), now);
        // Written down at most hourly per member: days matter, not seconds.
        if before.is_none_or(|t| now.saturating_sub(t) >= 3600) {
            self.write_last_seen(&seen);
        }
    }

    /// When `member` was last heard from, in Unix seconds.
    #[must_use]
    pub fn last_seen(&self, member: &Identity) -> Option<u64> {
        self.last_seen
            .lock()
            .ok()?
            .get(&member.to_string())
            .copied()
    }

    /// Read when members were last heard from. One that has no record yet
    /// (a new member, or the first start with this version) counts as seen
    /// now, so nothing is let go before its time.
    fn load_last_seen(&self) {
        let stored: HashMap<String, u64> = self
            .settings
            .state_dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("last-seen.json")).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let now = unix_now();
        let Ok(mut seen) = self.last_seen.lock() else {
            return;
        };
        *seen = self
            .members
            .iter()
            .map(|p| {
                let id = p.identity.to_string();
                let at = stored.get(&id).copied().unwrap_or(now);
                (id, at)
            })
            .collect();
        if *seen != stored {
            self.write_last_seen(&seen);
        }
    }

    fn write_last_seen(&self, seen: &HashMap<String, u64>) {
        if let Some(dir) = &self.settings.state_dir
            && let Ok(bytes) = serde_json::to_vec(seen)
        {
            let _ = std::fs::write(dir.join("last-seen.json"), bytes);
        }
    }

    /// Members whose latest accepted build has the same name and version
    /// as `path` but is another build: made from other inputs.
    #[must_use]
    pub fn same_name_elsewhere(&self, path: &StorePath) -> Vec<(String, StorePath)> {
        self.known()
            .iter()
            .filter_map(|(builder, known)| {
                let spec = self.members.iter().find(|p| p.identity == *builder)?;
                known
                    .manifest
                    .entries
                    .iter()
                    .find(|e| {
                        e.latest
                            && e.path != *path
                            && e.path.name() == path.name()
                            && name_matches(e.path.name(), &spec.accept)
                    })
                    .map(|e| (spec.name.clone(), e.path.clone()))
            })
            .collect()
    }

    /// This machine's own identity.
    #[must_use]
    pub const fn me(&self) -> Identity {
        self.me
    }

    /// Ask `member` for the derivation one of its builds was made from.
    pub async fn derivation(
        &self,
        member: &Identity,
        hash: StoreHash,
    ) -> Result<Option<Vec<u8>>, NetError> {
        let Some(spec) = self.members.iter().find(|p| p.identity == *member) else {
            return Ok(None);
        };
        let conn = {
            let mut state = self.state.lock().await;
            self.conn(&mut state, spec).await?
        };
        conn.derivation(hash).await
    }

    /// Every configured member.
    #[must_use]
    pub fn member_identities(&self) -> Vec<Identity> {
        self.members.iter().map(|p| p.identity).collect()
    }

    /// The builds `builder` currently publishes that this member accepts.
    #[must_use]
    pub fn accepted_from(&self, builder: &Identity) -> Vec<ManifestEntry> {
        let Some(spec) = self.members.iter().find(|p| p.identity == *builder) else {
            return Vec::new();
        };
        self.known().get(builder).map_or_else(Vec::new, |known| {
            known
                .manifest
                .entries
                .iter()
                .filter(|e| name_matches(e.path.name(), &spec.accept))
                .cloned()
                .collect()
        })
    }

    /// The configured name of a member.
    #[must_use]
    pub fn name_of(&self, member: &Identity) -> String {
        self.members
            .iter()
            .find(|p| p.identity == *member)
            .map_or_else(|| "?".to_owned(), |p| p.name.clone())
    }

    /// Tell every member that can be reached right now that this member's
    /// published builds changed. Members that are away find out when they
    /// next ask. Returns how many were told.
    pub async fn announce_change(self: &Arc<Self>) -> usize {
        // Members on other networks are reached through a lighthouse, which
        // must have proven itself first. This member may not have had a
        // reason to check yet.
        {
            let mut state = self.state.lock().await;
            if !self.lighthouses.is_empty() {
                self.transport.wait_online(RELAY_STARTUP_WAIT).await;
            }
            self.check_lighthouses(&mut state).await;
        }
        let round = self.announce_round.fetch_add(1, Ordering::SeqCst) + 1;
        let missed = self.announce_to((0..self.members.len()).collect()).await;
        let told = self.members.len() - missed.len();
        self.set_unannounced(round, &missed);
        if !missed.is_empty() {
            // A member that was out of reach just now (a network change, a
            // restart) is tried a few more times. After that this member
            // stops trying: one that comes back connects to this one, and
            // is told then (see `member_arrived`).
            let this = Arc::clone(self);
            tokio::spawn(async move {
                for _ in 0..ANNOUNCE_RETRIES {
                    tokio::time::sleep(ANNOUNCE_RETRY).await;
                    // A newer change has its own announcement.
                    if this.announce_round.load(Ordering::SeqCst) != round {
                        return;
                    }
                    let waiting = this.unannounced();
                    if waiting.is_empty() {
                        return;
                    }
                    let missed = this.announce_to(waiting.clone()).await;
                    this.set_unannounced(round, &missed);
                    if missed.len() < waiting.len() {
                        info!(
                            members = waiting.len() - missed.len(),
                            "announced the change to members that came back"
                        );
                    }
                }
                let waiting = this.unannounced();
                if !waiting.is_empty() {
                    debug!(
                        members = waiting.len(),
                        "some members are away; they are told when they connect"
                    );
                }
            });
        }
        told
    }

    /// A member connected to this one. If it missed the last announcement
    /// because it was away, it is told now.
    pub fn member_arrived(self: &Arc<Self>, member: Identity) {
        let Some(i) = self.members.iter().position(|p| p.identity == member) else {
            return;
        };
        self.saw(&member);
        let round = self.announce_round.load(Ordering::SeqCst);
        // Taken off the list first, so two connections in a row announce once.
        let was_waiting = self
            .unannounced
            .lock()
            .is_ok_and(|mut waiting| waiting.remove(&i));
        if !was_waiting {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if this.announce_to(vec![i]).await.is_empty() {
                info!(member = %this.members[i].name, "announced the change to a member that came back");
            } else if this.announce_round.load(Ordering::SeqCst) == round
                && let Ok(mut waiting) = this.unannounced.lock()
            {
                waiting.insert(i);
            }
        });
    }

    fn unannounced(&self) -> Vec<usize> {
        self.unannounced
            .lock()
            .map(|waiting| waiting.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Record who still has to be told, unless a newer change took over.
    fn set_unannounced(&self, round: u64, missed: &[usize]) {
        if self.announce_round.load(Ordering::SeqCst) == round
            && let Ok(mut waiting) = self.unannounced.lock()
        {
            *waiting = missed.iter().copied().collect();
        }
    }

    /// Announce to the members at these positions in `members`, all at once;
    /// returns the ones that could not be told.
    async fn announce_to(self: &Arc<Self>, targets: Vec<usize>) -> Vec<usize> {
        let mut attempts = tokio::task::JoinSet::new();
        for i in targets {
            let this = Arc::clone(self);
            attempts.spawn(async move {
                let spec = &this.members[i];
                let attempt = async {
                    // Dialed without holding the state: one member that
                    // does not answer must not hold up the others.
                    let conn = this
                        .transport
                        .connect(&spec.identity, &spec.addrs, true)
                        .await?;
                    this.state
                        .lock()
                        .await
                        .conns
                        .insert(spec.identity, conn.clone());
                    conn.notify().await
                };
                let error = match tokio::time::timeout(REFRESH_TIMEOUT, attempt).await {
                    Ok(Ok(())) => return None,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "timed out".to_owned(),
                };
                debug!(member = %spec.name, error, "could not announce a new build");
                if let Some(stale) = this.state.lock().await.conns.remove(&spec.identity) {
                    stale.close();
                }
                Some(i)
            });
        }
        let mut missed = Vec::new();
        while let Some(outcome) = attempts.join_next().await {
            if let Ok(Some(i)) = outcome {
                missed.push(i);
            }
        }
        missed.sort_unstable();
        missed
    }

    /// Find the verified manifest entry for a store hash that some
    /// reachable member can serve.
    pub async fn lookup(&self, hash: StoreHash) -> Option<Arc<ManifestEntry>> {
        self.refresh().await;
        self.index()
            .entries
            .get(&hash)
            .map(|(entry, _)| entry.clone())
    }

    /// Open the NAR stream for a store hash from any member that offers it.
    pub async fn open_nar(&self, hash: StoreHash) -> Result<Option<(u64, NarReader)>, NetError> {
        self.refresh().await;
        let Some((entry, sources)) = self.index().entries.get(&hash).cloned() else {
            return Ok(None);
        };
        let permit = self
            .downloads
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| NetError::Stream("download pool closed".into()))?;

        let mut last_error = None;
        for source in sources {
            let Some(spec) = self.members.iter().find(|s| s.identity == source) else {
                continue;
            };
            let attempt = async {
                let conn = {
                    let mut state = self.state.lock().await;
                    self.conn(&mut state, spec).await?
                };
                conn.nar(hash).await
            };
            match attempt.await {
                // Never read more than the signed manifest promised.
                Ok(Some((size, reader))) if size == entry.nar_size => {
                    info!(path = %entry.path.name(), from = %spec.name, bytes = size, "fetching");
                    return Ok(Some((size, Box::pin(Guarded::new(reader, permit)))));
                }
                Ok(Some((size, _))) => {
                    warn!(member = %spec.name, size, expected = entry.nar_size,
                        "member offered a path with the wrong size; trying another");
                }
                Ok(None) => debug!(member = %spec.name, %hash, "member no longer has the path"),
                Err(e) => {
                    debug!(member = %spec.name, error = %e, "could not fetch from this member; trying another");
                    last_error = Some(e);
                }
            }
        }
        last_error.map_or(Ok(None), Err)
    }

    /// The direct addresses this member advertises to others.
    #[must_use]
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.transport.direct_addrs()
    }

    /// Machines that are not members but were noticed, newest first.
    #[must_use]
    pub fn unknown(&self) -> Vec<UnknownStatus> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.transport
            .unknown()
            .into_iter()
            // One that has since been added as a member, or is this
            // machine itself, is no longer unknown.
            .filter(|u| {
                u.identity != self.me.to_string()
                    && !self
                        .members
                        .iter()
                        .any(|p| p.identity.to_string() == u.identity)
            })
            .map(|u| UnknownStatus {
                seen: match (u.path.as_str(), &u.addr) {
                    ("lan", Some(addr)) => format!("on the local network, {addr}"),
                    ("lan", None) => "on the local network".to_owned(),
                    ("relay", Some(url)) => {
                        format!("knocked through {}", self.lighthouse_name(url))
                    }
                    (_, Some(addr)) => format!("knocked from {addr}"),
                    (_, None) => "knocked".to_owned(),
                },
                secs_ago: now.saturating_sub(u.last_seen),
                identity: u.identity,
                name: u.name,
                version: u.version,
                checked: u.checked,
                times: u.times,
            })
            .collect()
    }

    /// What this machine found out about its own network.
    #[must_use]
    pub fn reach(&self) -> compadrix_net::Reach {
        self.transport.reach()
    }

    /// The name of the lighthouse at `url`, for showing relayed paths.
    fn lighthouse_name(&self, url: &str) -> String {
        let norm = |u: &str| u.trim_end_matches('/').to_owned();
        self.lighthouses
            .iter()
            .find(|l| norm(&l.url) == norm(url))
            .map_or_else(|| url.to_owned(), |l| l.name.clone())
    }

    /// The current state, after asking the members again if the last
    /// answers are old. Can take seconds when members are unreachable.
    pub async fn status(&self) -> Status {
        self.refresh().await;
        let state = self.state.lock().await;
        let status = self.build_status(&state);
        self.remember(&status);
        status
    }

    /// The state as far as it is known right now, without waiting for
    /// anything. While the members are being asked, this is the last
    /// snapshot, marked as refreshing.
    #[must_use]
    pub fn status_now(&self) -> Status {
        if let Ok(state) = self.state.try_lock() {
            let status = self.build_status(&state);
            self.remember(&status);
            return status;
        }
        let last = self.last_status.read().ok().and_then(|s| s.clone());
        let mut status = last.unwrap_or_else(|| Status {
            members: Vec::new(),
            lighthouses: Vec::new(),
            refreshed_secs_ago: None,
            refreshing: true,
        });
        status.refreshing = true;
        status
    }

    /// Ask the members again in the background if the answers are old.
    /// Returns at once; at most one such refresh runs at a time.
    pub fn refresh_in_background(self: &Arc<Self>) {
        if self.refresh_queued.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            this.refresh().await;
            this.refresh_queued.store(false, Ordering::SeqCst);
        });
    }

    fn remember(&self, status: &Status) {
        if let Ok(mut slot) = self.last_status.write() {
            *slot = Some(status.clone());
        }
    }

    fn build_status(&self, state: &State) -> Status {
        let index = self.index();
        let known = self.known();
        let now = Instant::now();
        let secs = |d: Duration| d.as_secs();
        Status {
            members: self
                .members
                .iter()
                .map(|spec| {
                    let published = known.get(&spec.identity).map(|k| &k.manifest.entries);
                    let said = self.transport.member_version(&spec.identity);
                    // In either direction: the member may have connected
                    // to this one without this one asking it anything yet.
                    let conn = self.transport.existing(&spec.identity);
                    let conn = conn.as_ref();
                    let path = conn.and_then(MemberConn::path);
                    let error = conn
                        .is_none()
                        .then(|| state.errors.get(&spec.identity))
                        .flatten();
                    MemberStatus {
                        name: spec.name.clone(),
                        version: said.as_ref().and_then(|v| v.software.clone()),
                        incompatible: said.as_ref().is_some_and(|v| !v.compatible()),
                        older: said
                            .as_ref()
                            .is_some_and(|v| v.protocol < compadrix_core::wire::PROTOCOL_VERSION),
                        identity: spec.identity.to_string(),
                        connected: conn.is_some(),
                        path: path
                            .as_ref()
                            .map(|p| if p.direct { "direct" } else { "relay" }),
                        via: path.as_ref().map(|p| {
                            if p.direct {
                                p.addr.clone()
                            } else {
                                self.lighthouse_name(&p.addr)
                            }
                        }),
                        rtt_ms: path
                            .as_ref()
                            .map(|p| u64::try_from(p.rtt.as_millis()).unwrap_or(u64::MAX)),
                        last_error: error.map(|(_, e)| e.clone()),
                        last_attempt_secs_ago: error.map(|(at, _)| secs(now.duration_since(*at))),
                        offers: index.offers.get(&spec.identity).copied().unwrap_or(0),
                        publishes: published.map_or(0, Vec::len),
                        accepted: published.map_or(0, |entries| {
                            entries
                                .iter()
                                .filter(|e| name_matches(e.path.name(), &spec.accept))
                                .count()
                        }),
                        accept: spec.accept.clone(),
                    }
                })
                .collect(),
            lighthouses: self
                .lighthouses
                .iter()
                .zip(state.proofs.iter().zip(&state.proof_notes))
                .zip(&state.lighthouse_versions)
                .map(|((l, ((proof, retry_at), note)), version)| {
                    let relay = self.transport.relay_state(&l.url);
                    LighthouseStatus {
                        version: version.clone(),
                        reason: note.clone(),
                        name: l.name.clone(),
                        url: l.url.clone(),
                        key: l.key.map(|k| k.to_string()),
                        connected: relay.connected,
                        home_relay: relay.home,
                        relay_error: relay.last_error,
                        identity: match proof {
                            Proof::Unpinned => "not pinned",
                            Proof::Pending => "not checked yet",
                            Proof::Verified => "verified",
                            Proof::NoAnswer => "no answer",
                            Proof::Rejected => "mismatch",
                        },
                        retry_in_secs: retry_at.map(|t| secs(t.saturating_duration_since(now))),
                    }
                })
                .collect(),
            refreshed_secs_ago: state.refreshed.map(|t| secs(now.duration_since(t))),
            refreshing: false,
        }
    }

    /// Ask the members that are not connected, whether or not an earlier
    /// attempt just failed. Returns whether every member is connected now.
    pub async fn greet(&self) -> bool {
        {
            let mut state = self.state.lock().await;
            state.failed_until.clear();
            state.refreshed = None;
        }
        self.refresh().await;
        self.members
            .iter()
            .all(|p| self.transport.existing(&p.identity).is_some())
    }

    /// Start over with every member: after this machine's network changed,
    /// connections made before may linger without working.
    pub async fn reconnect(&self) {
        {
            let mut state = self.state.lock().await;
            for conn in state.conns.values() {
                conn.close();
            }
            state.conns.clear();
            state.failed_until.clear();
            state.refreshed = None;
        }
        self.refresh().await;
    }

    /// Drop all member connections.
    pub async fn close(&self) {
        let mut state = self.state.lock().await;
        for conn in state.conns.values() {
            conn.close();
        }
        state.conns.clear();
    }
}
