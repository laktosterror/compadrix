//! The publisher manifest: the exact set of store paths a node shares.

use serde::{Deserialize, Serialize};

use crate::store_path::{StoreHash, StorePath};

/// Upper bound on entries accepted from a peer.
pub const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: StorePath,
    /// SHA-256 of the NAR serialisation.
    pub nar_hash: [u8; 32],
    pub nar_size: u64,
    pub references: Vec<StorePath>,
    /// Deriver as a full store path or basename, if known.
    pub deriver: Option<String>,
    /// The newest build of its package on the publisher. Members copy
    /// these unasked; everything else is fetched only when needed.
    pub latest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Manifest {
    /// Monotonically increasing per publisher.
    pub version: u64,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    #[error("malformed manifest: {0}")]
    Decode(#[from] postcard::Error),
    #[error("manifest has too many entries ({0})")]
    TooLarge(usize),
}

impl Manifest {
    /// Canonical bytes; this is what gets signed.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let m: Self = postcard::from_bytes(bytes)?;
        if m.entries.len() > MAX_ENTRIES {
            return Err(ManifestError::TooLarge(m.entries.len()));
        }
        Ok(m)
    }

    #[must_use]
    pub fn get(&self, hash: StoreHash) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.path.hash() == hash)
    }
}
