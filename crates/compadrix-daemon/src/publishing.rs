//! Publishing state: which store paths this member shares, and the signed
//! manifest describing them.
//!
//! The source of truth is a list of *roots* (the build outputs that were
//! published). The manifest is derived from it: the union of the roots'
//! closures, minus everything available upstream.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result};
use compadrix_core::{
    Manifest, ManifestEntry, StoreHash, StorePath,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_net::NarReader;
use compadrix_store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::UnixListener,
};
use tracing::{debug, error, info, warn};

/// Whether `name` matches a `*` wildcard pattern (`*` matches any run of
/// characters, including none).
fn glob_matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    // `split` always yields at least one part.
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            // The last part must reach the end of the name.
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    // No `*` at all: handled by the caller.
    rest.is_empty()
}

/// The first pattern a store path name belongs to.
///
/// A plain pattern matches the name itself or the name followed by
/// `-<something>` (version, output): `myapp` matches `myapp-0.3.1`.
/// A pattern containing `*` is a wildcard over the whole name; `*` alone
/// matches everything.
#[must_use]
pub fn matching_pattern<'a>(name: &str, patterns: &'a [String]) -> Option<&'a str> {
    patterns.iter().map(String::as_str).find(|p| {
        if p.contains('*') {
            return glob_matches(p, name);
        }
        !p.is_empty()
            && name
                .strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    })
}

/// A store path name in three parts: what comes before the version, the
/// version, and what comes after it. The version starts at the first dash
/// followed by a digit, as Nix splits names, and ends at the next dash
/// followed by a letter: `mylib-0.8.3-fish-completions` is `mylib`, `0.8.3`
/// and `fish-completions`; `myapp-unstable-2026-01-02` is `myapp-unstable`
/// and `2026-01-02`.
fn split_name(name: &str) -> (&str, &str, &str) {
    let bytes = name.as_bytes();
    let dash_then = |from: usize, digit: bool| {
        (from..bytes.len().saturating_sub(1))
            .find(|&i| bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() == digit)
    };
    let Some(start) = dash_then(0, true) else {
        return (name, "", "");
    };
    match dash_then(start + 1, false) {
        Some(end) => (&name[..start], &name[start + 1..end], &name[end + 1..]),
        None => (&name[..start], &name[start + 1..], ""),
    }
}

/// The package a store path name belongs to: the name without its version.
/// What follows the version stays part of it, so a build's extras
/// (`mylib-0.8.3-fish-completions` is `mylib-fish-completions`) are
/// packages of their own and not newer versions of the build itself. When
/// in doubt this keeps two names apart, which costs a copy and loses none.
#[must_use]
pub fn package_name(name: &str) -> String {
    match split_name(name) {
        (before, _, "") => before.to_owned(),
        (before, _, after) => format!("{before}-{after}"),
    }
}

/// The version in a store path name. Empty when the name carries none.
#[must_use]
pub fn version_of(name: &str) -> &str {
    split_name(name).1
}

/// The published builds as far as their pins tell: one link per build in
/// the `gcroots` directory, named after the store path, aged by the link.
fn roots_from_pins(dir: &std::path::Path) -> Vec<Root> {
    let Ok(links) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut roots: Vec<Root> = links
        .flatten()
        .filter_map(|link| {
            let base = link.file_name().to_string_lossy().into_owned();
            let path = StorePath::from_basename(&base).ok()?;
            let published_at = link
                .path()
                .symlink_metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or_else(unix_now, |d| d.as_secs());
            Some(Root {
                path: path.to_string(),
                published_at,
            })
        })
        .collect();
    roots.sort_by(|a, b| a.path.cmp(&b.path));
    roots
}

/// Order two versions the way Nix does (`builtins.compareVersions`):
/// component by component, numbers by value, `pre` before anything, and a
/// number after a word.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn components(v: &str) -> Vec<&str> {
        let bytes = v.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'.' || bytes[i] == b'-' {
                i += 1;
                continue;
            }
            let digits = bytes[i].is_ascii_digit();
            let start = i;
            while i < bytes.len()
                && bytes[i] != b'.'
                && bytes[i] != b'-'
                && bytes[i].is_ascii_digit() == digits
            {
                i += 1;
            }
            out.push(&v[start..i]);
        }
        out
    }
    fn number(c: &str) -> Option<u128> {
        (!c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
            .then(|| c.parse().unwrap_or(u128::MAX))
    }
    let (a, b) = (components(a), components(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(""),
            b.get(i).copied().unwrap_or(""),
        );
        let order = match (number(x), number(y)) {
            _ if x == y => Ordering::Equal,
            (Some(x), Some(y)) => x.cmp(&y),
            (None, Some(_)) if x.is_empty() => Ordering::Less,
            (Some(_), None) if y.is_empty() => Ordering::Greater,
            _ if x == "pre" => Ordering::Less,
            _ if y == "pre" => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            _ => x.cmp(y),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    Ordering::Equal
}

#[must_use]
pub fn name_matches(name: &str, patterns: &[String]) -> bool {
    matching_pattern(name, patterns).is_some()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A published build output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Root {
    pub path: String,
    /// Unix seconds.
    pub published_at: u64,
}

#[derive(Debug, Clone)]
pub struct PublishSettings {
    /// Package name patterns published automatically by the build hook.
    pub patterns: Vec<String>,
    /// Paths signed by a key with one of these names are upstream.
    pub upstream_keys: Vec<String>,
    /// Binary caches to ask whether an unsigned path is upstream.
    pub upstream_caches: Vec<String>,
    /// Keep only the newest N roots per package; `None` keeps everything.
    pub keep_generations: Option<usize>,
    /// Also share the paths a published build depends on that have other
    /// names and are not available upstream.
    pub publish_dependencies: bool,
    pub state_dir: PathBuf,
}

#[derive(Debug)]
struct Current {
    manifest: Manifest,
    signed: SignedManifest,
    roots: Vec<Root>,
}

pub struct Publishing<S> {
    store: Arc<S>,
    secret: Arc<SecretIdentity>,
    settings: PublishSettings,
    current: RwLock<Arc<Current>>,
    /// Remembered answers from upstream caches.
    upstream_cache: Mutex<HashMap<StoreHash, bool>>,
    /// Signalled whenever the published builds change.
    changed: Arc<tokio::sync::Notify>,
    /// Serialises changes.
    write_lock: tokio::sync::Mutex<()>,
}

impl<S> std::fmt::Debug for Publishing<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publishing")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn sign(secret: &SecretIdentity, manifest: Manifest, roots: Vec<Root>) -> Arc<Current> {
    let bytes = manifest.encode();
    let signature = secret.sign(DOMAIN_MANIFEST, &bytes);
    Arc::new(Current {
        manifest,
        signed: SignedManifest { bytes, signature },
        roots,
    })
}

impl<S: Store> Publishing<S> {
    /// Load persisted state (if any) from the state directory.
    pub fn load(
        store: Arc<S>,
        secret: Arc<SecretIdentity>,
        settings: PublishSettings,
    ) -> Result<Self> {
        let manifest_file = settings.state_dir.join("manifest.bin");
        let manifest = match std::fs::read(&manifest_file) {
            // Written by another version, or damaged: it is derived data,
            // rebuilt from the list of published builds at startup.
            Ok(bytes) => Manifest::decode(&bytes).unwrap_or_else(|e| {
                info!(error = %e, "the stored manifest cannot be read; rebuilding it");
                // Its version is lost with it. Versions follow the clock,
                // but several changes within one second run ahead of it, so
                // start a little ahead: members ignore a version that is
                // lower than one they have seen.
                Manifest {
                    version: unix_now() + 60,
                    entries: Vec::new(),
                }
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Manifest::default(),
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", manifest_file.display()));
            }
        };
        let roots_file = settings.state_dir.join("roots.json");
        let roots: Vec<Root> = match std::fs::read(&roots_file) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(roots) => roots,
                // A damaged list must not keep the whole member from
                // starting: it would stop fetching too. Every published
                // build is also pinned by a link in `gcroots`, so the list
                // is put together again from those.
                Err(e) => {
                    let aside = roots_file.with_extension("json.damaged");
                    let _ = std::fs::rename(&roots_file, &aside);
                    let recovered = roots_from_pins(&settings.state_dir.join("gcroots"));
                    error!(
                        error = %e,
                        kept = %aside.display(),
                        recovered = recovered.len(),
                        "the list of published builds was unreadable; rebuilt it from the pinned builds"
                    );
                    recovered
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", roots_file.display())),
        };
        debug!(
            version = manifest.version,
            paths = manifest.entries.len(),
            builds = roots.len(),
            "loaded what this member publishes"
        );
        Ok(Self {
            current: RwLock::new(sign(&secret, manifest, roots)),
            store,
            secret,
            settings,
            upstream_cache: Mutex::default(),
            changed: Arc::default(),
            write_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn current(&self) -> Arc<Current> {
        match self.current.read() {
            Ok(c) => c.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    #[must_use]
    pub fn manifest(&self) -> Manifest {
        self.current().manifest.clone()
    }

    /// Fires each time the published builds change.
    #[must_use]
    pub fn changed(&self) -> Arc<tokio::sync::Notify> {
        self.changed.clone()
    }

    #[must_use]
    pub fn roots(&self) -> Vec<Root> {
        self.current().roots.clone()
    }

    fn roots_dir(&self) -> PathBuf {
        self.settings.state_dir.join("gcroots")
    }

    /// Whether a path can be had from an upstream cache.
    async fn is_upstream(&self, info: &compadrix_store::PathInfo) -> bool {
        if self
            .settings
            .upstream_keys
            .iter()
            .any(|k| info.signed_by(k))
        {
            return true;
        }
        if self.settings.upstream_caches.is_empty() {
            return false;
        }
        let hash = info.path.hash();
        if let Some(known) = self
            .upstream_cache
            .lock()
            .ok()
            .and_then(|c| c.get(&hash).copied())
        {
            return known;
        }
        let mut available = false;
        for cache in &self.settings.upstream_caches {
            match self.store.available_in(cache, &info.path).await {
                Ok(true) => {
                    available = true;
                    break;
                }
                Ok(false) => {}
                // Offline or cache down: publish rather than lose the build.
                Err(e) => {
                    debug!(%cache, error = %e, "could not ask the upstream cache; treating the path as not upstream")
                }
            }
        }
        if let Ok(mut cache) = self.upstream_cache.lock() {
            cache.insert(hash, available);
        }
        available
    }

    /// Derive the manifest entries from a set of roots. Roots that are no
    /// longer valid in the store are dropped from `roots`.
    async fn entries_for(&self, roots: &mut Vec<Root>) -> Result<Vec<ManifestEntry>> {
        let mut entries: HashMap<StoreHash, ManifestEntry> = HashMap::new();
        let mut kept = Vec::with_capacity(roots.len());
        let latest = self.latest_of(roots);
        for root in roots.drain(..) {
            let Ok(path) = root.path.parse::<StorePath>() else {
                warn!(path = %root.path, "ignoring an unreadable entry in the list of published builds");
                continue;
            };
            let closure = match self.store.closure(&path).await {
                Ok(closure) => closure,
                Err(StoreError::NotFound(_)) => {
                    warn!(%path, "a published build is no longer in the store; it is no longer shared");
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            for info in closure {
                // Of a build's closure, share the build itself and the
                // paths that carry one of the published names. Everything
                // else it depends on (sources, toolchains, libraries) is
                // only shared when asked for: those have other names, and
                // members only accept the names they list anyway.
                let named =
                    info.path == path || name_matches(info.path.name(), &self.settings.patterns);
                if !(named || self.settings.publish_dependencies)
                    || entries.contains_key(&info.path.hash())
                    || self.is_upstream(&info).await
                {
                    continue;
                }
                entries.insert(
                    info.path.hash(),
                    ManifestEntry {
                        path: info.path,
                        nar_hash: info.nar_hash,
                        nar_size: info.nar_size,
                        references: info.references,
                        deriver: info.deriver,
                        latest: false,
                    },
                );
            }
            if latest.contains(&root.path)
                && let Some(entry) = entries.get_mut(&path.hash())
            {
                entry.latest = true;
            }
            kept.push(root);
        }
        *roots = kept;
        let mut entries: Vec<_> = entries.into_values().collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    /// The package a published build belongs to: its name without the
    /// version. `myapp-1.2` and `myapp-1.3` are one package; `myapp-tools-1.0`
    /// is another, even though the `publish` name `myapp` covers both.
    fn package_of(&self, root: &Root) -> String {
        let name = root.path.parse::<StorePath>().map(|p| p.name().to_owned());
        package_name(&name.unwrap_or_default())
    }

    /// The newest published build of each package.
    fn latest_of(&self, roots: &[Root]) -> HashSet<String> {
        let mut newest: HashMap<String, &Root> = HashMap::new();
        for root in roots {
            let slot = newest.entry(self.package_of(root)).or_insert(root);
            // The later path wins a tie, so the answer does not depend on
            // the order of the list.
            if (root.published_at, &root.path) > (slot.published_at, &slot.path) {
                *slot = root;
            }
        }
        newest.into_values().map(|r| r.path.clone()).collect()
    }

    /// Apply the generation limit: per package, keep the newest N roots.
    /// Returns the roots that were dropped.
    fn prune(&self, roots: &mut Vec<Root>) -> Vec<Root> {
        let Some(keep) = self.settings.keep_generations else {
            return Vec::new();
        };
        let group = |root: &Root| self.package_of(root);
        // Newest first; stable for equal timestamps.
        roots.sort_by_key(|root| std::cmp::Reverse(root.published_at));
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut dropped = Vec::new();
        roots.retain(|root| {
            let count = seen.entry(group(root)).or_insert(0);
            *count += 1;
            if *count > keep.max(1) {
                dropped.push(root.clone());
                false
            } else {
                true
            }
        });
        dropped
    }

    /// Persist and announce a new root set. Returns the manifest size change.
    async fn commit(&self, mut roots: Vec<Root>) -> Result<(usize, usize)> {
        let old = self.current();
        let entries = self.entries_for(&mut roots).await?;
        roots.sort_by(|a, b| a.path.cmp(&b.path));

        let added = entries
            .iter()
            .filter(|e| old.manifest.get(e.path.hash()).is_none())
            .count();
        let removed = old
            .manifest
            .entries
            .iter()
            .filter(|e| !entries.iter().any(|n| n.path == e.path))
            .count();
        if added == 0 && removed == 0 && roots == old.roots {
            return Ok((0, 0));
        }

        // Versions never go backwards, even if the state directory is lost:
        // they track wall-clock time.
        let manifest = Manifest {
            version: (old.manifest.version + 1).max(unix_now()),
            entries,
        };

        let dir = &self.settings.state_dir;
        let write = |name: &'static str, bytes: Vec<u8>| async move {
            let tmp = dir.join(format!("{name}.tmp"));
            tokio::fs::write(&tmp, bytes).await?;
            tokio::fs::rename(&tmp, dir.join(name)).await
        };
        write("roots.json", serde_json::to_vec_pretty(&roots)?).await?;
        write("manifest.bin", manifest.encode()).await?;

        debug!(
            builds = roots.len(),
            paths = manifest.entries.len(),
            added,
            removed,
            "published builds changed"
        );
        let signed = sign(&self.secret, manifest, roots);
        match self.current.write() {
            Ok(mut slot) => *slot = signed,
            Err(poisoned) => *poisoned.into_inner() = signed,
        }
        self.changed.notify_one();
        Ok((added, removed))
    }

    /// Recompute what is shared from the published builds, for example
    /// after the settings changed or a build was garbage-collected.
    pub async fn reconcile(&self) -> Result<()> {
        let _write = self.write_lock.lock().await;
        let roots = self.current().roots.clone();
        let (added, removed) = self.commit(roots).await?;
        if added > 0 || removed > 0 {
            info!(
                added,
                removed, "updated what is shared to match the settings"
            );
        }
        Ok(())
    }

    /// Publish `path` and the non-upstream part of its closure.
    ///
    /// Unless `force` is set, paths whose name does not match the configured
    /// patterns are ignored. Returns the number of newly published paths.
    pub async fn publish(&self, path: &StorePath, force: bool) -> Result<usize> {
        if !force && !name_matches(path.name(), &self.settings.patterns) {
            return Ok(0);
        }
        let _write = self.write_lock.lock().await;

        let mut roots = self.current().roots.clone();
        let text = path.to_string();
        if roots.iter().any(|r| r.path == text) {
            return Ok(0);
        }
        // Root first, so the closure cannot be collected while we work.
        self.store.add_root(path, &self.roots_dir()).await?;
        // Strictly later than everything published before, so "newest"
        // is never a tie between two builds made in the same second.
        let newest = roots.iter().map(|r| r.published_at).max().unwrap_or(0);
        roots.push(Root {
            path: text,
            published_at: unix_now().max(newest + 1),
        });
        let dropped = self.prune(&mut roots);

        let (added, _) = self.commit(roots).await?;
        info!(build = %path.name(), new_paths = added, "published");
        for root in dropped {
            if let Ok(old) = root.path.parse::<StorePath>() {
                info!(path = %old.name(), "stopped sharing an old build (keepGenerations)");
                let _ = self.store.remove_root(&old, &self.roots_dir()).await;
            }
        }
        Ok(added)
    }

    /// Stop publishing. `what` is a store path or a package name; a name
    /// removes every root of that package. Returns the number of roots removed.
    pub async fn unpublish(&self, what: &str) -> Result<usize> {
        let _write = self.write_lock.lock().await;
        let mut roots = self.current().roots.clone();
        let wanted = [what.to_owned()];
        let wanted = &wanted[..];
        let (gone, kept): (Vec<Root>, Vec<Root>) = roots.drain(..).partition(|root| {
            root.path == what
                || root
                    .path
                    .parse::<StorePath>()
                    .is_ok_and(|p| name_matches(p.name(), wanted))
        });
        if gone.is_empty() {
            return Ok(0);
        }
        self.commit(kept).await?;
        info!(target = %what, builds = gone.len(), "unpublished");
        for root in &gone {
            if let Ok(path) = root.path.parse::<StorePath>() {
                let _ = self.store.remove_root(&path, &self.roots_dir()).await;
            }
        }
        Ok(gone.len())
    }
}

impl<S: Store> Publishing<S> {
    /// This member's own manifest, as announced to members.
    #[must_use]
    pub fn announcement(&self) -> Announcement {
        let current = self.current();
        Announcement {
            builder: self.secret.identity(),
            mldsa87_public: self.secret.mldsa87_public().to_vec(),
            manifest: current.signed.clone(),
            have: current
                .manifest
                .entries
                .iter()
                .map(|e| e.path.hash())
                .collect(),
        }
    }

    /// Name of a path this member published, for logging.
    #[must_use]
    pub fn name_of(&self, hash: StoreHash) -> Option<String> {
        self.current()
            .manifest
            .get(hash)
            .map(|e| e.path.name().to_owned())
    }

    /// Open the NAR of a path this member published.
    pub async fn open(&self, hash: StoreHash) -> Option<(u64, NarReader)> {
        // Only ever serve what the manifest lists.
        let current = self.current();
        let entry = current.manifest.get(hash)?;
        match self.store.dump(&entry.path).await {
            Ok(reader) => Some((entry.nar_size, reader)),
            Err(e) => {
                warn!(path = %entry.path, error = %e, "could not read a published path from the store");
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookOp {
    /// Publish `out_paths` (subject to name patterns unless `force`).
    #[default]
    Publish,
    /// Unpublish `out_paths` (store paths or package names).
    Unpublish,
    /// List published roots.
    List,
}

/// A request on the hook socket: one JSON line.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HookRequest {
    #[serde(default)]
    pub op: HookOp,
    #[serde(default)]
    pub out_paths: Vec<String>,
    /// Publish regardless of name patterns (`compadrix publish`).
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HookReply {
    /// Newly published store paths.
    #[serde(default)]
    pub published: usize,
    /// Roots removed by an unpublish.
    #[serde(default)]
    pub unpublished: usize,
    #[serde(default)]
    pub roots: Vec<Root>,
    #[serde(default)]
    pub entries: usize,
    #[serde(default)]
    pub errors: Vec<String>,
}

async fn handle_hook<S: Store>(
    publishing: &Publishing<S>,
    request: &HookRequest,
    built: &BuiltFn,
) -> HookReply {
    let mut reply = HookReply::default();
    for raw in &request.out_paths {
        let result = match request.op {
            HookOp::Publish => match raw.parse::<StorePath>() {
                Ok(path) => {
                    // From the build hook: this machine has just built it.
                    if !request.force {
                        built(&path);
                    }
                    publishing
                        .publish(&path, request.force)
                        .await
                        .map(|n| reply.published += n)
                }
                Err(e) => Err(e.into()),
            },
            HookOp::Unpublish => publishing
                .unpublish(raw)
                .await
                .map(|n| reply.unpublished += n),
            HookOp::List => Ok(()),
        };
        if let Err(e) = result {
            warn!(target = %raw, error = format!("{e:#}"), "could not {}", match request.op {
                HookOp::Publish => "publish",
                HookOp::Unpublish => "unpublish",
                HookOp::List => "list",
            });
            reply.errors.push(format!("{raw}: {e:#}"));
        }
    }
    reply.roots = publishing.roots();
    reply.entries = publishing.manifest().entries.len();
    reply
}

/// Told of every path this machine builds, whatever its name.
pub type BuiltFn = Arc<dyn Fn(&StorePath) + Send + Sync>;

/// Serve the hook socket until the task is cancelled.
pub async fn serve_hook_socket<S: Store>(
    listener: UnixListener,
    publishing: Arc<Publishing<S>>,
    activity: crate::activity::Activity,
    built: BuiltFn,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let publishing = publishing.clone();
        let built = built.clone();
        // A build finishing is activity: stay up until it is handled.
        let guard = activity.guard();
        tokio::spawn(async move {
            let _guard = guard;
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            // Bound the request size.
            let mut reader = tokio::io::AsyncReadExt::take(BufReader::new(read), 1024 * 1024);
            if reader.read_line(&mut line).await.is_err() {
                return;
            }
            let Ok(request) = serde_json::from_str::<HookRequest>(&line) else {
                debug!("ignored a malformed request on the hook socket");
                return;
            };
            let reply = handle_hook(&publishing, &request, &built).await;
            if let Ok(mut text) = serde_json::to_string(&reply) {
                text.push('\n');
                // The post-build hook does not wait for the reply.
                let _ = write.write_all(text.as_bytes()).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use compadrix_store::{MemoryStore, PathInfo};

    use super::*;

    #[test]
    fn pattern_matching() {
        let p = vec!["myapp".to_owned(), "mytool".to_owned()];
        assert!(name_matches("myapp", &p));
        assert!(name_matches("myapp-0.3.1", &p));
        assert!(name_matches("mytool-deps-0.1.0", &p));
        assert!(!name_matches("myappx-1.0", &p));
        assert!(!name_matches("my-myapp", &p));
        assert!(!name_matches("glibc-2.44", &p));
        assert!(!name_matches("anything", &[String::new()]));

        // Wildcards.
        let all = vec!["*".to_owned()];
        assert!(name_matches("glibc-2.44", &all) && name_matches("x", &all));
        let globs = vec![
            "myt*".to_owned(),
            "*-deps-*".to_owned(),
            "lib*-1.0".to_owned(),
        ];
        assert!(name_matches("mytool-1.0", &globs));
        assert!(name_matches("myapp-deps-0.3", &globs));
        assert!(name_matches("libfoo-1.0", &globs));
        assert!(!name_matches("libfoo-1.0.1", &globs));
        assert!(!name_matches("myapp-0.3", &globs));
        assert!(!name_matches("cat", &globs));
        // A wildcard pattern is exact about the rest of the name.
        assert!(!name_matches("myapp-0.3", &["myapp*x".to_owned()]));
        assert!(name_matches("myapp-0.3", &["myapp*".to_owned()]));
    }

    const V1: &str = "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-myapp-0.1.0";
    const V2: &str = "/nix/store/80v5n8kdfxhrgn0rfy5g7rda17702pj4-myapp-0.2.0";
    const V3: &str = "/nix/store/rwq5g353fxhrgn0rfy5g7rda17702pj4-myapp-0.3.0";
    const DEP: &str = "/nix/store/chx9ymlffxhrgn0rfy5g7rda17702pj4-myapp-deps-1";
    const LIB: &str = "/nix/store/1cvjfxhrgn0rfy5g7rda17702pj4r3hv-openssl-3.5";
    const MYTOOL: &str = "/nix/store/1j3cfxhrgn0rfy5g7rda17702pj4r3hv-mytool-1.0";

    fn info(path: &str, refs: &[&str]) -> PathInfo {
        PathInfo {
            path: path.parse().unwrap(),
            nar_hash: [1; 32],
            nar_size: 0,
            references: refs.iter().map(|r| r.parse().unwrap()).collect(),
            deriver: None,
            signatures: vec![],
        }
    }

    fn setup(
        tag: &str,
        keep: Option<usize>,
    ) -> (Arc<MemoryStore>, Publishing<MemoryStore>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("cpx-pub-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(MemoryStore::new());
        store.insert(info(V1, &[DEP, LIB]), b"v1".to_vec());
        store.insert(info(V2, &[DEP, LIB]), b"v2".to_vec());
        store.insert(info(V3, &[LIB]), b"v3".to_vec());
        store.insert(info(DEP, &[]), b"dep".to_vec());
        store.insert(info(LIB, &[]), b"lib".to_vec());
        store.insert(info(MYTOOL, &[]), b"mytool".to_vec());
        // LIB has no upstream signature, but the upstream cache has it.
        store.mark_upstream(LIB.parse().unwrap());
        let publishing = Publishing::load(
            store.clone(),
            Arc::new(SecretIdentity::from_master([1; 32])),
            PublishSettings {
                patterns: vec!["myapp".into(), "mytool".into()],
                upstream_keys: vec!["cache.nixos.org-1".into()],
                upstream_caches: vec!["https://cache.example".into()],
                keep_generations: keep,
                publish_dependencies: false,
                state_dir: dir.clone(),
            },
        )
        .unwrap();
        (store, publishing, dir)
    }

    fn names(p: &Publishing<MemoryStore>) -> Vec<String> {
        let mut names: Vec<String> = p
            .manifest()
            .entries
            .iter()
            .map(|e| e.path.name().to_owned())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn publish_unpublish_and_upstream_cache_check() {
        let (store, p, dir) = setup("basic", None);
        assert_eq!(p.publish(&V1.parse().unwrap(), false).await.unwrap(), 2);
        // LIB is excluded because the upstream cache has it.
        assert_eq!(names(&p), ["myapp-0.1.0", "myapp-deps-1"]);
        let v1 = p.manifest().version;
        assert!(v1 >= unix_now() - 5, "versions track wall-clock time");

        let latest = |p: &Publishing<MemoryStore>| -> Vec<String> {
            let mut names: Vec<String> = p
                .manifest()
                .entries
                .iter()
                .filter(|e| e.latest)
                .map(|e| e.path.name().to_owned())
                .collect();
            names.sort();
            names
        };
        // The build is the latest of its package; what it brings along is not.
        assert_eq!(latest(&p), ["myapp-0.1.0"]);

        // V2 shares DEP: only one new path.
        assert_eq!(p.publish(&V2.parse().unwrap(), false).await.unwrap(), 1);
        assert!(p.manifest().version > v1);
        // A newer build of the same package takes over as the latest.
        assert_eq!(names(&p), ["myapp-0.1.0", "myapp-0.2.0", "myapp-deps-1"]);
        assert_eq!(latest(&p), ["myapp-0.2.0"]);

        // Removing V1 keeps DEP, which V2 still needs.
        assert_eq!(p.unpublish(V1).await.unwrap(), 1);
        assert_eq!(names(&p), ["myapp-0.2.0", "myapp-deps-1"]);
        assert!(!store.roots().contains(&V1.parse().unwrap()));

        // Unpublishing by package name removes everything of that package.
        assert_eq!(p.unpublish("myapp").await.unwrap(), 1);
        assert!(p.manifest().entries.is_empty());
        assert!(store.roots().is_empty());
        assert_eq!(p.unpublish("myapp").await.unwrap(), 0);

        // State survives a reload, and the version does not go back.
        p.publish(&MYTOOL.parse().unwrap(), false).await.unwrap();
        let version = p.manifest().version;
        let reloaded = Publishing::load(
            Arc::new(MemoryStore::new()),
            Arc::new(SecretIdentity::from_master([1; 32])),
            p.settings.clone(),
        )
        .unwrap();
        assert_eq!(reloaded.manifest().version, version);
        assert_eq!(reloaded.roots().len(), 1);

        // A manifest written by another version (here: cut short) does not
        // stop the daemon. It is rebuilt from the list of published builds,
        // with a version that still only goes up.
        let bytes = std::fs::read(dir.join("manifest.bin")).unwrap();
        std::fs::write(dir.join("manifest.bin"), &bytes[..bytes.len() - 1]).unwrap();
        let upgraded = Publishing::load(
            store,
            Arc::new(SecretIdentity::from_master([1; 32])),
            p.settings.clone(),
        )
        .unwrap();
        assert!(upgraded.manifest().entries.is_empty());
        assert_eq!(upgraded.roots().len(), 1);
        upgraded.reconcile().await.unwrap();
        assert_eq!(names(&upgraded), ["mytool-1.0"]);
        assert!(upgraded.manifest().entries.iter().all(|e| e.latest));
        assert!(upgraded.manifest().version >= version);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn dependencies_with_other_names_are_not_shared_by_default() {
        const SRC: &str = "/nix/store/2a2qfxhrgn0rfy5g7rda17702pj4r3hv-crate-serde-1.0.tar.gz";
        const APP: &str = "/nix/store/08yrfxhrgn0rfy5g7rda17702pj4r3hv-myapp-1.0.0";
        let (store, p, dir) = setup("deps", None);
        store.insert(info(SRC, &[]), b"src".to_vec());
        // The build depends on its own artifacts (same name) and on a
        // fetched source (another name); neither is upstream.
        store.insert(info(APP, &[DEP, SRC]), b"app".to_vec());

        p.publish(&APP.parse().unwrap(), false).await.unwrap();
        assert_eq!(names(&p), ["myapp-1.0.0", "myapp-deps-1"]);

        // A path published by hand is shared whatever its name.
        p.publish(&SRC.parse().unwrap(), true).await.unwrap();
        assert!(names(&p).contains(&"crate-serde-1.0.tar.gz".to_owned()));
        p.unpublish(SRC).await.unwrap();

        // With dependencies switched on, the whole non-upstream closure is.
        let mut settings = p.settings.clone();
        settings.publish_dependencies = true;
        let all = Publishing::load(
            store,
            Arc::new(SecretIdentity::from_master([1; 32])),
            settings,
        )
        .unwrap();
        assert_eq!(
            names(&all),
            ["myapp-1.0.0", "myapp-deps-1"],
            "unchanged until recomputed"
        );
        all.reconcile().await.unwrap();
        assert_eq!(
            names(&all),
            ["crate-serde-1.0.tar.gz", "myapp-1.0.0", "myapp-deps-1"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_damaged_list_is_rebuilt_from_the_pins() {
        let (_store, p, dir) = setup("damaged", None);
        p.publish(&V1.parse().unwrap(), false).await.unwrap();
        // The real store keeps a link per published build; the test store
        // does not, so one is put there by hand.
        let pins = dir.join("gcroots");
        std::fs::create_dir_all(&pins).unwrap();
        let v1: StorePath = V1.parse().unwrap();
        std::os::unix::fs::symlink(V1, pins.join(v1.basename())).unwrap();
        std::fs::write(pins.join("not-a-store-path"), b"x").unwrap();
        std::fs::write(dir.join("roots.json"), b"\x00\xffnot json").unwrap();

        let reloaded = Publishing::load(
            Arc::new(MemoryStore::new()),
            Arc::new(SecretIdentity::from_master([1; 32])),
            p.settings.clone(),
        )
        .expect("a damaged list must not stop the daemon");
        let roots: Vec<String> = reloaded.roots().into_iter().map(|r| r.path).collect();
        assert_eq!(roots, [V1.to_owned()]);
        assert!(
            dir.join("roots.json.damaged").exists(),
            "the bad file is kept"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn versions_compare_like_nix() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        assert_eq!(version_of("myapp-1.7"), "1.7");
        assert_eq!(version_of("myapp-tools-0.1.0"), "0.1.0");
        assert_eq!(version_of("myapp"), "");
        for (a, b, want) in [
            ("1.7", "1.3", Greater),
            ("1.10", "1.9", Greater),
            ("1.0", "1.0", Equal),
            ("2.3", "2.3.1", Less),
            ("2.3pre1", "2.3", Less),
            ("2.3a", "2.3", Greater),
            ("2.3pre1", "2.3a", Less),
            ("2026-01-02", "2025-12-31", Greater),
            ("", "0.1", Less),
        ] {
            assert_eq!(compare_versions(a, b), want, "{a} vs {b}");
            assert_eq!(compare_versions(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn package_names_drop_the_version() {
        assert_eq!(package_name("myapp-0.1.0"), "myapp");
        assert_eq!(package_name("myapp-tools-0.1.0"), "myapp-tools");
        assert_eq!(package_name("myapp-deps-1"), "myapp-deps");
        assert_eq!(
            package_name("my-app2-unstable-2026-01-01"),
            "my-app2-unstable"
        );
        assert_eq!(package_name("myapp"), "myapp");
        assert_eq!(package_name("myapp-"), "myapp-");
        // What follows the version is part of the package, not of the
        // version: a build and its extras are different packages.
        assert_eq!(
            package_name("mylib-0.8.3-fish-completions"),
            "mylib-fish-completions"
        );
        assert_eq!(version_of("mylib-0.8.3-fish-completions"), "0.8.3");
        assert_eq!(package_name("mylib-0.8.3"), "mylib");
        assert_eq!(package_name("myapp-1.0-rc1"), "myapp-rc1");
        assert_eq!(version_of("myapp-unstable-2026-01-02"), "2026-01-02");
    }

    #[tokio::test]
    async fn keeps_only_newest_generations_per_package() {
        let (store, p, dir) = setup("prune", Some(2));
        for (i, path) in [V1, V2, V3, MYTOOL].iter().enumerate() {
            p.publish(&path.parse().unwrap(), false).await.unwrap();
            // Distinct timestamps without sleeping: rewrite published_at.
            let mut roots = p.roots();
            for root in &mut roots {
                if root.path == *path {
                    root.published_at = 1000 + i as u64;
                }
            }
            let current = p.current();
            *p.current.write().unwrap() = sign(&p.secret, current.manifest.clone(), roots);
        }
        let roots: Vec<String> = p.roots().into_iter().map(|r| r.path).collect();
        assert!(
            !roots.contains(&V1.to_owned()),
            "oldest myapp generation pruned"
        );
        assert!(roots.contains(&V2.to_owned()) && roots.contains(&V3.to_owned()));
        assert!(
            roots.contains(&MYTOOL.to_owned()),
            "other packages are unaffected"
        );
        assert!(!store.roots().contains(&V1.parse().unwrap()));
        assert!(!names(&p).contains(&"myapp-0.1.0".to_owned()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
