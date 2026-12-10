//! Transport for compadrix: iroh QUIC with an X25519 + ML-KEM-1024 key
//! exchange, a hybrid Ed25519 + ML-DSA-87 handshake bound to the TLS
//! session, and a small request/response protocol.

mod frame;
mod handshake;
mod lan;
mod node;
mod pin;
mod rpc;

use std::{pin::Pin, sync::Arc};

use compadrix_core::{
    Manifest,
    wire::{Announcement, DOMAIN_MANIFEST},
};

use rustls::crypto::CryptoProvider;
use tokio::io::AsyncRead;

pub use node::{Node, NodeConfig, PathInfo, PeerConn, RelaySpec, RelayState, Role};
pub use rpc::Handler;

/// A stream of NAR bytes.
pub type NarReader = Pin<Box<dyn AsyncRead + Send>>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetError {
    #[error("failed to set up endpoint: {0}")]
    Bind(String),
    #[error("failed to connect: {0}")]
    Connect(String),
    #[error("peer is not in the trusted node set")]
    Untrusted,
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("stream error: {0}")]
    Stream(String),
    #[error("frame too large ({got} > {max} bytes)")]
    FrameTooLarge { got: usize, max: usize },
    #[error("malformed message: {0}")]
    Decode(#[from] postcard::Error),
    #[error("manifest rejected: {0}")]
    Manifest(String),
    #[error("timed out: {0}")]
    Timeout(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The TLS provider used for every connection: ring primitives with only
/// hybrid post-quantum key exchange. X25519 + ML-KEM-1024 is preferred, so two
/// compadrix ends always use it; the standard X25519MLKEM768 follows as a
/// fallback for peers without the private group. There is no classical-only
/// group, so a connection is post-quantum or fails.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    // ring has no built-in post-quantum groups; we supply our own below.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        compadrix_crypto::kx::X25519_MLKEM1024,
        compadrix_crypto::kx::X25519_MLKEM768,
    ];
    Arc::new(provider)
}

/// Check an announcement's hybrid signature against the publisher identity
/// it names, and decode the manifest. The caller decides whether that
/// publisher is one it accepts builds from.
pub fn verify_announcement(announcement: &Announcement) -> Result<Manifest, NetError> {
    compadrix_crypto::verify(
        &announcement.publisher,
        &announcement.mldsa87_public,
        DOMAIN_MANIFEST,
        &announcement.manifest.bytes,
        &announcement.manifest.signature,
    )
    .map_err(|e| NetError::Manifest(e.to_string()))?;
    Manifest::decode(&announcement.manifest.bytes).map_err(|e| NetError::Manifest(e.to_string()))
}
