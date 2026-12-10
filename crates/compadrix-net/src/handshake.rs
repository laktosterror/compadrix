//! Mutual hybrid authentication on the first stream of a connection.
//!
//! iroh has already authenticated the peer's Ed25519 key in TLS. Here each
//! side additionally proves possession of its ML-DSA-87 key (and Ed25519 key
//! again) by signing keying material exported from this exact TLS session,
//! so the proof cannot be replayed on another connection.

use std::{collections::HashMap, time::Duration};

use compadrix_core::{
    NodeIdentity,
    wire::{
        DOMAIN_HELLO_ACCEPT, DOMAIN_HELLO_DIAL, EXPORTER_LABEL, Hello, MAX_HELLO_FRAME,
        PROTOCOL_VERSION,
    },
};
use compadrix_crypto::{SecretIdentity, identity::pq_fingerprint};
use iroh::endpoint::Connection;

use crate::{NetError, frame};

const TIMEOUT: Duration = Duration::from_secs(10);

/// An authenticated peer.
#[derive(Debug, Clone)]
pub(crate) struct Authenticated {
    pub identity: NodeIdentity,
    /// The compadrix version the other side says it runs.
    pub software: Option<String>,
    /// The protocol version it speaks; not necessarily ours.
    pub protocol: u16,
}

impl Authenticated {
    /// Fails when the other side speaks another protocol version.
    fn compatible(self, ours: u16) -> Result<Self, NetError> {
        if self.protocol == ours {
            Ok(self)
        } else {
            Err(NetError::Incompatible {
                software: self.software,
                protocol: self.protocol,
            })
        }
    }
}

/// The version of this build, sent along with every hello.
const SOFTWARE: &str = env!("CARGO_PKG_VERSION");

/// Write a hello followed by this build's version. The version trails the
/// message, so a reader that does not know about it reads the hello alone.
async fn write_hello<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    hello: &Hello,
) -> Result<(), NetError> {
    let mut bytes = postcard::to_stdvec(hello)?;
    bytes.extend(postcard::to_stdvec(SOFTWARE)?);
    frame::write_bytes(w, &bytes).await
}

/// Read a hello and the version after it, if the sender added one.
async fn read_hello<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(Hello, Option<String>), NetError> {
    let bytes = frame::read_bytes(r, MAX_HELLO_FRAME).await?;
    let (hello, rest) = postcard::take_from_bytes::<Hello>(&bytes)?;
    Ok((hello, software_in(rest)))
}

/// The version string in the bytes after a hello. It is not signed and only
/// shown to the user, so anything unusual is dropped.
fn software_in(rest: &[u8]) -> Option<String> {
    let text: String = postcard::from_bytes(rest).ok()?;
    let plain = !text.is_empty()
        && text.len() <= 32
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'));
    plain.then_some(text)
}

fn exported(conn: &Connection) -> Result<[u8; 32], NetError> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, EXPORTER_LABEL, b"")
        .map_err(|e| NetError::Handshake(format!("keying material export failed: {e:?}")))?;
    Ok(ekm)
}

fn hello(secret: &SecretIdentity, domain: &str, ekm: &[u8; 32], protocol: u16) -> Hello {
    Hello {
        version: protocol,
        mldsa87_public: secret.mldsa87_public().to_vec(),
        signature: secret.sign(domain, ekm),
    }
}

fn check(
    conn: &Connection,
    trusted: &HashMap<NodeIdentity, String>,
    (hello, software): &(Hello, Option<String>),
    domain: &str,
    ekm: &[u8; 32],
) -> Result<Authenticated, NetError> {
    let identity = NodeIdentity {
        ed25519: *conn.remote_id().as_bytes(),
        pq_hash: pq_fingerprint(&hello.mldsa87_public),
    };
    if !trusted.contains_key(&identity) {
        return Err(NetError::Untrusted);
    }
    compadrix_crypto::verify(
        &identity,
        &hello.mldsa87_public,
        domain,
        ekm,
        &hello.signature,
    )
    .map_err(|e| NetError::Handshake(e.to_string()))?;
    Ok(Authenticated {
        identity,
        software: software.clone(),
        protocol: hello.version,
    })
}

/// Whether any trusted identity uses this Ed25519 key. Cheap pre-filter.
pub(crate) fn ed25519_trusted(conn: &Connection, trusted: &HashMap<NodeIdentity, String>) -> bool {
    let remote = *conn.remote_id().as_bytes();
    trusted.keys().any(|id| id.ed25519 == remote)
}

pub(crate) async fn dial(
    conn: &Connection,
    secret: &SecretIdentity,
    trusted: &HashMap<NodeIdentity, String>,
    protocol: u16,
) -> Result<Authenticated, NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        write_hello(&mut send, &hello(secret, DOMAIN_HELLO_DIAL, &ekm, protocol)).await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        let theirs = read_hello(&mut recv).await?;
        check(conn, trusted, &theirs, DOMAIN_HELLO_ACCEPT, &ekm)?.compatible(protocol)
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("handshake"))?
}

pub(crate) async fn accept(
    conn: &Connection,
    secret: &SecretIdentity,
    trusted: &HashMap<NodeIdentity, String>,
    protocol: u16,
) -> Result<Authenticated, NetError> {
    if !ed25519_trusted(conn, trusted) {
        return Err(NetError::Untrusted);
    }
    let ekm = exported(conn)?;
    let run = async {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        let theirs = read_hello(&mut recv).await?;
        // Verify before revealing anything signed by us.
        let peer = check(conn, trusted, &theirs, DOMAIN_HELLO_DIAL, &ekm)?;
        // A trusted member on another protocol version still gets our
        // hello, so both sides can say which version the other runs.
        write_hello(
            &mut send,
            &hello(secret, DOMAIN_HELLO_ACCEPT, &ekm, protocol),
        )
        .await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        if peer.protocol != protocol {
            // Let it read the hello before the connection goes away.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), conn.closed()).await;
        }
        peer.compatible(protocol)
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("handshake"))?
}

/// Lighthouse side: prove our identity on a fresh unidirectional stream.
pub(crate) async fn lighthouse_prove(
    conn: &Connection,
    secret: &SecretIdentity,
) -> Result<(), NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        write_hello(
            &mut send,
            &hello(
                secret,
                compadrix_core::wire::DOMAIN_LIGHTHOUSE,
                &ekm,
                PROTOCOL_VERSION,
            ),
        )
        .await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        // Keep the connection until the node has read the proof and hung up.
        conn.closed().await;
        Ok(())
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("lighthouse proof"))?
}

/// Node side: check that the lighthouse holds the pinned hybrid identity.
/// Returns the version it says it runs, if it said.
pub(crate) async fn lighthouse_verify(
    conn: &Connection,
    pinned: &NodeIdentity,
) -> Result<Option<String>, NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let mut recv = conn
            .accept_uni()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        let (theirs, software) = read_hello(&mut recv).await?;
        let identity = NodeIdentity {
            ed25519: *conn.remote_id().as_bytes(),
            pq_hash: pq_fingerprint(&theirs.mldsa87_public),
        };
        if identity != *pinned {
            return Err(NetError::Untrusted);
        }
        compadrix_crypto::verify(
            pinned,
            &theirs.mldsa87_public,
            compadrix_core::wire::DOMAIN_LIGHTHOUSE,
            &ekm,
            &theirs.signature,
        )
        .map_err(|e| NetError::Handshake(e.to_string()))?;
        Ok(software)
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("lighthouse proof"))?
}
