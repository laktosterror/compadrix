//! A node's long-term hybrid signing identity.

use std::{
    fmt, fs,
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

use compadrix_core::{NodeIdentity, wire::HybridSignature};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use ml_dsa::{
    EncodedVerifyingKey, MlDsa87, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
    signature::{Keypair as _, Verifier as _},
};
use sha2::Sha256;
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

const ED25519_LABEL: &[u8] = b"compadrix/v1/ed25519";
const MLDSA_LABEL: &[u8] = b"compadrix/v1/ml-dsa-87";

/// Size of an encoded ML-DSA-87 public key.
pub const MLDSA87_PUBLIC_LEN: usize = 2592;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    #[error("malformed public key or signature")]
    Malformed,
    #[error("ML-DSA-87 public key does not match identity fingerprint")]
    FingerprintMismatch,
    #[error("Ed25519 signature invalid")]
    Ed25519,
    #[error("ML-DSA-87 signature invalid")]
    MlDsa87,
}

/// The secret half of a node identity. Everything is derived from a
/// 32-byte master seed, which is the only thing stored on disk.
pub struct SecretIdentity {
    master: Zeroizing<[u8; 32]>,
    ed25519: ed25519_dalek::SigningKey,
    mldsa87: Box<MlDsaSigningKey<MlDsa87>>,
    mldsa87_public: Vec<u8>,
    identity: NodeIdentity,
}

impl fmt::Debug for SecretIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretIdentity")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

fn derive(master: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = Hkdf::<Sha256>::new(Some(b"compadrix"), master).expand(label, &mut out[..]);
    out
}

/// SHA3-256 fingerprint of an encoded ML-DSA-87 public key.
#[must_use]
pub fn pq_fingerprint(mldsa87_public: &[u8]) -> [u8; 32] {
    Sha3_256::digest(mldsa87_public).into()
}

fn signed_bytes(domain: &str, msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + domain.len() + msg.len());
    out.extend_from_slice(b"compadrix/v1/");
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(msg);
    out
}

impl SecretIdentity {
    #[must_use]
    pub fn from_master(master: [u8; 32]) -> Self {
        let master = Zeroizing::new(master);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&derive(&master, ED25519_LABEL));
        let mldsa87 = Box::new(MlDsaSigningKey::<MlDsa87>::from_seed(
            &(*derive(&master, MLDSA_LABEL)).into(),
        ));
        let mldsa87_public = mldsa87.verifying_key().encode().to_vec();
        let identity = NodeIdentity {
            ed25519: ed25519.verifying_key().to_bytes(),
            pq_hash: pq_fingerprint(&mldsa87_public),
        };
        Self {
            master,
            ed25519,
            mldsa87,
            mldsa87_public,
            identity,
        }
    }

    pub fn generate() -> io::Result<Self> {
        let mut master = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut master[..]).map_err(io::Error::other)?;
        Ok(Self::from_master(*master))
    }

    /// Load the master seed from `path`, creating it (mode 0600) if missing.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let master: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "identity file must be 32 bytes")
                })?;
                Ok(Self::from_master(master))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = Self::generate()?;
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                f.write_all(&id.master[..])?;
                f.sync_all()?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    #[must_use]
    pub const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// Ed25519 secret seed, for the iroh endpoint key.
    #[must_use]
    pub fn ed25519_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.ed25519.to_bytes())
    }

    #[must_use]
    pub fn mldsa87_public(&self) -> &[u8] {
        &self.mldsa87_public
    }

    /// Sign `msg` under `domain` with both keys.
    #[must_use]
    pub fn sign(&self, domain: &str, msg: &[u8]) -> HybridSignature {
        let bytes = signed_bytes(domain, msg);
        HybridSignature {
            ed25519: self.ed25519.sign(&bytes).to_bytes().to_vec(),
            mldsa87: self.mldsa87.sign(&bytes).encode().to_vec(),
        }
    }
}

/// Verify a hybrid signature against a pinned identity. The full ML-DSA-87
/// public key is supplied by the peer and checked against the fingerprint.
pub fn verify(
    identity: &NodeIdentity,
    mldsa87_public: &[u8],
    domain: &str,
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), VerifyError> {
    if pq_fingerprint(mldsa87_public) != identity.pq_hash {
        return Err(VerifyError::FingerprintMismatch);
    }
    let bytes = signed_bytes(domain, msg);

    let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&identity.ed25519)
        .map_err(|_| VerifyError::Malformed)?;
    let ed_sig =
        ed25519_dalek::Signature::from_slice(&sig.ed25519).map_err(|_| VerifyError::Malformed)?;
    ed_key
        .verify_strict(&bytes, &ed_sig)
        .map_err(|_| VerifyError::Ed25519)?;

    let pq_key_bytes = EncodedVerifyingKey::<MlDsa87>::try_from(mldsa87_public)
        .map_err(|_| VerifyError::Malformed)?;
    let pq_key = MlDsaVerifyingKey::<MlDsa87>::decode(&pq_key_bytes);
    let pq_sig = MlDsaSignature::<MlDsa87>::try_from(sig.mldsa87.as_slice())
        .map_err(|_| VerifyError::Malformed)?;
    pq_key
        .verify(&bytes, &pq_sig)
        .map_err(|_| VerifyError::MlDsa87)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_from_master() {
        let a = SecretIdentity::from_master([1; 32]);
        let b = SecretIdentity::from_master([1; 32]);
        let c = SecretIdentity::from_master([2; 32]);
        assert_eq!(a.identity(), b.identity());
        assert_ne!(a.identity(), c.identity());
        assert_eq!(a.mldsa87_public().len(), MLDSA87_PUBLIC_LEN);
    }

    #[test]
    fn sign_verify() {
        let a = SecretIdentity::from_master([1; 32]);
        let sig = a.sign("test", b"hello");
        verify(&a.identity(), a.mldsa87_public(), "test", b"hello", &sig).unwrap();
    }

    #[test]
    fn rejects_tampering() {
        let a = SecretIdentity::from_master([1; 32]);
        let b = SecretIdentity::from_master([2; 32]);
        let sig = a.sign("test", b"hello");
        let id = a.identity();
        let pk = a.mldsa87_public();

        assert!(verify(&id, pk, "test", b"hellO", &sig).is_err());
        assert!(verify(&id, pk, "other", b"hello", &sig).is_err());
        assert!(matches!(
            verify(&id, b.mldsa87_public(), "test", b"hello", &sig),
            Err(VerifyError::FingerprintMismatch)
        ));
        assert!(verify(&b.identity(), b.mldsa87_public(), "test", b"hello", &sig).is_err());

        // Each half is required on its own.
        let other = b.sign("test", b"hello");
        let mut bad_ed = sig.clone();
        bad_ed.ed25519 = other.ed25519.clone();
        assert!(matches!(
            verify(&id, pk, "test", b"hello", &bad_ed),
            Err(VerifyError::Ed25519)
        ));
        let mut bad_pq = sig.clone();
        bad_pq.mldsa87 = other.mldsa87;
        assert!(matches!(
            verify(&id, pk, "test", b"hello", &bad_pq),
            Err(VerifyError::MlDsa87)
        ));
    }

    #[test]
    fn load_or_create_persists() {
        let dir = std::env::temp_dir().join(format!("cpx-id-{}", std::process::id()));
        let path = dir.join("identity.key");
        let _ = fs::remove_dir_all(&dir);
        let a = SecretIdentity::load_or_create(&path).unwrap();
        let b = SecretIdentity::load_or_create(&path).unwrap();
        assert_eq!(a.identity(), b.identity());
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
