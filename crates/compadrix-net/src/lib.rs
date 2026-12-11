//! Transport for compadrix: iroh QUIC with the X25519MLKEM768 key
//! exchange, a hybrid Ed25519 + ML-DSA-87 handshake bound to the TLS
//! session, and a small request/response protocol.

mod frame;
mod handshake;
mod lan;
mod pin;
mod rpc;
mod transport;
mod unknown;

use std::{pin::Pin, sync::Arc};

use compadrix_core::Identity;
use compadrix_core::{
    Manifest,
    wire::{Announcement, DOMAIN_MANIFEST},
};

use rustls::crypto::CryptoProvider;
use tokio::io::AsyncRead;

pub use rpc::Handler;
pub use transport::{
    MemberConn, PathInfo, Reach, RelayEvent, RelaySpec, RelayState, Role, Transport,
    TransportConfig,
};
pub use unknown::Unknown;

/// A stream of NAR bytes.
pub type NarReader = Pin<Box<dyn AsyncRead + Send>>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetError {
    #[error("failed to set up endpoint: {0}")]
    Bind(String),
    #[error("failed to connect: {0}")]
    Connect(String),
    #[error("not one of the configured members")]
    Untrusted,
    /// A member that hung up on this machine's hello.
    #[error(
        "it turned this machine away: it does not list this machine as a member, \
         or it runs an older compadrix that cannot work with this one"
    )]
    Refused,
    /// A machine that proved who it is, but is not a member.
    #[error("not a member")]
    Unknown {
        identity: Identity,
        name: Option<String>,
        software: Option<String>,
    },
    #[error("handshake failed: {0}")]
    Handshake(String),
    /// A trusted member that speaks another protocol version.
    #[error("incompatible version: {}", describe_incompatible(.software.as_deref(), *.protocol))]
    Incompatible {
        software: Option<String>,
        protocol: u16,
    },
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
/// the standard hybrid post-quantum key exchange, X25519MLKEM768. There is
/// no other group, classical or not, so a connection uses it or fails.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    // ring has no built-in post-quantum groups; we supply our own below.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![compadrix_crypto::kx::X25519_MLKEM768];
    Arc::new(provider)
}

/// Check an announcement's hybrid signature against the builder identity
/// it names, and decode the manifest. The caller decides whether that
/// builder is one it accepts builds from.
pub fn verify_announcement(announcement: &Announcement) -> Result<Manifest, NetError> {
    compadrix_crypto::verify(
        &announcement.builder,
        &announcement.mldsa87_public,
        DOMAIN_MANIFEST,
        &announcement.manifest.bytes,
        &announcement.manifest.signature,
    )
    .map_err(|e| NetError::Manifest(e.to_string()))?;
    Manifest::decode(&announcement.manifest.bytes).map_err(|e| NetError::Manifest(e.to_string()))
}

/// What a member said it runs when it said hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberVersion {
    /// Its compadrix version, if it said (1.8 and later do).
    pub software: Option<String>,
    /// What it calls itself, if it said (1.9 and later do).
    pub name: Option<String>,
    /// The protocol version it speaks.
    pub protocol: u16,
}

impl MemberVersion {
    /// Whether it speaks the same protocol as this build.
    #[must_use]
    pub const fn compatible(&self) -> bool {
        self.protocol == compadrix_core::wire::PROTOCOL_VERSION
    }
}

fn describe_incompatible(software: Option<&str>, protocol: u16) -> String {
    let ours = compadrix_core::wire::PROTOCOL_VERSION;
    let theirs = software.map_or_else(
        || {
            if protocol < ours {
                "an older compadrix".to_owned()
            } else {
                "another compadrix".to_owned()
            }
        },
        |v| format!("compadrix {v}"),
    );
    format!(
        "it runs {theirs} (protocol {protocol}), this machine speaks protocol {ours}; update all members together"
    )
}
