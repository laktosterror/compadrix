//! Wire messages for ALPN `compadrix/1`.
//!
//! The ALPN names the transport and stays the same, so members of any
//! version can say hello. Whether they can work together is decided by
//! [`PROTOCOL_VERSION`] in the hello.
//!
//! Every message is a postcard-encoded value in a `u32` little-endian
//! length-prefixed frame. The first bidirectional stream of a connection
//! carries the mutual [`Hello`] exchange; every later stream carries one
//! [`Request`] and its response.

use serde::{Deserialize, Serialize};

use crate::store_path::StoreHash;

pub const ALPN: &[u8] = b"compadrix/1";
pub const PROTOCOL_VERSION: u16 = 2;

/// TLS exporter label used to bind the hybrid handshake to the session.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-compadrix-v1";

/// Signature domains.
pub const DOMAIN_HELLO_DIAL: &str = "hello-dial";
pub const DOMAIN_HELLO_ACCEPT: &str = "hello-accept";
pub const DOMAIN_MANIFEST: &str = "manifest";

/// Frame size limits.
pub const MAX_HELLO_FRAME: usize = 16 * 1024;
pub const MAX_REQUEST_FRAME: usize = 1024;
pub const MAX_MANIFEST_FRAME: usize = 64 * 1024 * 1024;

/// An Ed25519 + ML-DSA-87 signature pair. Both must verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519: Vec<u8>,
    pub mldsa87: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
    /// Encoded ML-DSA-87 public key (2592 bytes).
    pub mldsa87_public: Vec<u8>,
    /// Signature over the session's exported keying material.
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Reply: one `Vec<Announcement>` frame.
    Announcements,
    /// Reply: one [`NarHeader`] frame, then (if found) the zstd-compressed
    /// NAR until the stream ends.
    Nar { hash: StoreHash },
    /// "My list of published builds changed." A hint, so members that are
    /// up can fetch a copy right away. Reply: an empty frame.
    Notify,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    /// `Manifest::encode()` bytes.
    pub bytes: Vec<u8>,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NarHeader {
    Found { nar_size: u64 },
    NotFound,
}

/// ALPN on which a lighthouse proves its identity to nodes that pin its key.
pub const ALPN_LIGHTHOUSE: &[u8] = b"compadrix-lighthouse/0";
pub const DOMAIN_LIGHTHOUSE: &str = "lighthouse";

/// What a node tells a peer about one publisher's packages.
///
/// A node announces its own manifest (if it publishes) and re-announces the
/// manifests of other publishers whose paths it holds. The manifest is
/// signed by its publisher, so the node passing it on need not be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// The node that built and signed the manifest.
    pub publisher: crate::NodeIdentity,
    /// The publisher's encoded ML-DSA-87 public key.
    pub mldsa87_public: Vec<u8>,
    pub manifest: SignedManifest,
    /// The manifest's paths the announcing node can serve right now.
    /// Unsigned: a wrong claim only costs a failed download.
    pub have: Vec<StoreHash>,
}
