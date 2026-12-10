//! Access to the local Nix store.
//!
//! v1 shells out to the `nix` CLI, which works on both single-user and
//! daemon installs. Tests use [`MemoryStore`].

mod memory;
mod nix_cli;

use std::{future::Future, path::Path, pin::Pin};

use compadrix_core::StorePath;
use tokio::io::AsyncRead;

pub use memory::MemoryStore;
pub use nix_cli::NixCli;

/// Metadata of a valid store path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    pub path: StorePath,
    pub nar_hash: [u8; 32],
    pub nar_size: u64,
    pub references: Vec<StorePath>,
    pub deriver: Option<String>,
    /// `name:base64` signatures recorded by Nix.
    pub signatures: Vec<String>,
}

impl PathInfo {
    /// Whether the path carries a signature from a key named `key_name`.
    #[must_use]
    pub fn signed_by(&self, key_name: &str) -> bool {
        self.signatures
            .iter()
            .any(|s| s.split_once(':').is_some_and(|(n, _)| n == key_name))
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("failed to run {0}: {1}")]
    Spawn(&'static str, #[source] std::io::Error),
    #[error("{command} failed: {stderr}")]
    Command {
        command: &'static str,
        stderr: String,
    },
    #[error("unexpected output from nix: {0}")]
    Parse(String),
    #[error("path is not valid in the store: {0}")]
    NotFound(StorePath),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A stream of NAR bytes.
pub type NarReader = Pin<Box<dyn AsyncRead + Send>>;

pub trait Store: Send + Sync + 'static {
    /// Path info for `path` and its whole closure.
    fn closure(
        &self,
        path: &StorePath,
    ) -> impl Future<Output = Result<Vec<PathInfo>, StoreError>> + Send;

    /// Stream the NAR serialisation of `path`.
    fn dump(&self, path: &StorePath) -> impl Future<Output = Result<NarReader, StoreError>> + Send;

    /// Register a GC root for `path` inside `roots_dir`.
    fn add_root(
        &self,
        path: &StorePath,
        roots_dir: &Path,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Remove the GC root created by [`Store::add_root`].
    fn remove_root(
        &self,
        path: &StorePath,
        roots_dir: &Path,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Bring `path` into the local store through Nix's configured
    /// substituters and keep it with a GC root inside `roots_dir`.
    fn replicate(
        &self,
        path: &StorePath,
        roots_dir: &Path,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The subset of `paths` that is valid in the local store.
    fn valid_paths(
        &self,
        paths: &[StorePath],
    ) -> impl Future<Output = Result<Vec<StorePath>, StoreError>> + Send;

    /// Whether the binary cache at `cache_url` already has `path`.
    fn available_in(
        &self,
        cache_url: &str,
        path: &StorePath,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Whether anything besides the GC roots inside `own_roots` keeps
    /// `path` alive: a system generation, a profile, a `result` link.
    fn used_elsewhere(
        &self,
        path: &StorePath,
        own_roots: &Path,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}
