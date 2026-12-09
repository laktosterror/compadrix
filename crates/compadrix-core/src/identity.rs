//! The `cpx1…` node identity string.
//!
//! `cpx1 || base32( ed25519_pk[32] || sha3-256(mldsa87_pk)[32] )`

use std::{fmt, str::FromStr};

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "cpx1";

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeIdentity {
    /// Ed25519 public key; also the iroh endpoint id.
    pub ed25519: [u8; 32],
    /// SHA3-256 of the encoded ML-DSA-87 public key.
    pub pq_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid compadrix identity (expected `cpx1…`)")]
pub struct IdentityParseError;

impl fmt::Display for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&self.ed25519);
        raw[32..].copy_from_slice(&self.pq_hash);
        write!(
            f,
            "{PREFIX}{}",
            BASE32_NOPAD.encode(&raw).to_ascii_lowercase()
        )
    }
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.to_string();
        write!(f, "NodeIdentity({}…)", &s[..16])
    }
}

impl FromStr for NodeIdentity {
    type Err = IdentityParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let body = s.strip_prefix(PREFIX).ok_or(IdentityParseError)?;
        if body.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(IdentityParseError);
        }
        let raw = BASE32_NOPAD
            .decode(body.to_ascii_uppercase().as_bytes())
            .map_err(|_| IdentityParseError)?;
        let raw: [u8; 64] = raw.try_into().map_err(|_| IdentityParseError)?;
        let mut id = Self {
            ed25519: [0; 32],
            pq_hash: [0; 32],
        };
        id.ed25519.copy_from_slice(&raw[..32]);
        id.pq_hash.copy_from_slice(&raw[32..]);
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let id = NodeIdentity {
            ed25519: [7; 32],
            pq_hash: [9; 32],
        };
        let s = id.to_string();
        assert!(s.starts_with("cpx1"));
        assert_eq!(s.len(), 4 + 103);
        assert_eq!(s.parse::<NodeIdentity>().unwrap(), id);
    }

    #[test]
    fn rejects() {
        assert!("cpx2abc".parse::<NodeIdentity>().is_err());
        assert!("cpx1abc".parse::<NodeIdentity>().is_err());
        let s = NodeIdentity {
            ed25519: [7; 32],
            pq_hash: [9; 32],
        }
        .to_string();
        assert!(s.to_ascii_uppercase().parse::<NodeIdentity>().is_err());
    }
}
