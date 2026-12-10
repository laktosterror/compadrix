//! Cryptography for compadrix.
//!
//! * Signatures: Ed25519 **and** ML-DSA-87 — both must verify.
//! * Key establishment: the X25519MLKEM768 hybrid TLS 1.3 group ([`kx`]).
//! * Fingerprints: SHA3-256.

pub mod identity;
pub mod kx;
pub mod nix_key;

pub use identity::{SecretIdentity, VerifyError, verify};
pub use nix_key::NixKey;
