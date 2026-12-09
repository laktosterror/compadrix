//! Validated Nix store paths.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::nix32;

/// The store directory compadrix supports.
pub const STORE_DIR: &str = "/nix/store";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StorePathError {
    #[error("not inside {STORE_DIR}: {0}")]
    WrongStoreDir(String),
    #[error("invalid store path hash: {0}")]
    BadHash(String),
    #[error("invalid store path name: {0}")]
    BadName(String),
}

/// The 20-byte hash part of a store path (32 nix32 characters).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StoreHash(pub [u8; 20]);

impl fmt::Display for StoreHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&nix32::encode(&self.0))
    }
}

impl fmt::Debug for StoreHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StoreHash({self})")
    }
}

impl FromStr for StoreHash {
    type Err = StorePathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        nix32::decode::<20>(s)
            .map(Self)
            .ok_or_else(|| StorePathError::BadHash(s.to_owned()))
    }
}

/// A store path: `/nix/store/<hash>-<name>`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StorePath {
    hash: StoreHash,
    name: String,
}

impl StorePath {
    /// Parse a basename (`<hash>-<name>`).
    pub fn from_basename(base: &str) -> Result<Self, StorePathError> {
        let (hash, name) = base
            .split_at_checked(32)
            .ok_or_else(|| StorePathError::BadHash(base.to_owned()))?;
        let hash: StoreHash = hash.parse()?;
        let name = name
            .strip_prefix('-')
            .ok_or_else(|| StorePathError::BadName(base.to_owned()))?;
        let valid = !name.is_empty()
            && name.len() <= 211
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b));
        if !valid {
            return Err(StorePathError::BadName(base.to_owned()));
        }
        Ok(Self {
            hash,
            name: name.to_owned(),
        })
    }

    #[must_use]
    pub const fn hash(&self) -> StoreHash {
        self.hash
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `<hash>-<name>`
    #[must_use]
    pub fn basename(&self) -> String {
        format!("{}-{}", self.hash, self.name)
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{STORE_DIR}/{}-{}", self.hash, self.name)
    }
}

impl fmt::Debug for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StorePath({self})")
    }
}

impl FromStr for StorePath {
    type Err = StorePathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let base = s
            .strip_prefix(STORE_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .filter(|r| !r.contains('/'))
            .ok_or_else(|| StorePathError::WrongStoreDir(s.to_owned()))?;
        Self::from_basename(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-glibc-2.44-57";

    #[test]
    fn parse_roundtrip() {
        let p: StorePath = P.parse().unwrap();
        assert_eq!(p.name(), "glibc-2.44-57");
        assert_eq!(p.hash().to_string(), "r3hvhzl5fxhrgn0rfy5g7rda17702pj4");
        assert_eq!(p.to_string(), P);
    }

    #[test]
    fn rejects_bad() {
        for bad in [
            "/tmp/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-x",
            "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4",
            "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-",
            "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-a/b",
            "/nix/store/e3hvhzl5fxhrgn0rfy5g7rda17702pj4-x",
            "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-a b",
            "/nix/store/short-x",
        ] {
            assert!(bad.parse::<StorePath>().is_err(), "{bad}");
        }
    }
}
