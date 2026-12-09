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
}

fn exported(conn: &Connection) -> Result<[u8; 32], NetError> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, EXPORTER_LABEL, b"")
        .map_err(|e| NetError::Handshake(format!("keying material export failed: {e:?}")))?;
    Ok(ekm)
}

fn hello(secret: &SecretIdentity, domain: &str, ekm: &[u8; 32]) -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        mldsa87_public: secret.mldsa87_public().to_vec(),
        signature: secret.sign(domain, ekm),
    }
}

fn check(
    conn: &Connection,
    trusted: &HashMap<NodeIdentity, String>,
    hello: &Hello,
    domain: &str,
    ekm: &[u8; 32],
) -> Result<Authenticated, NetError> {
    if hello.version != PROTOCOL_VERSION {
        return Err(NetError::Handshake(format!(
            "unsupported version {}",
            hello.version
        )));
    }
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
    Ok(Authenticated { identity })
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
) -> Result<Authenticated, NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        frame::write(&mut send, &hello(secret, DOMAIN_HELLO_DIAL, &ekm)).await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        let theirs: Hello = frame::read(&mut recv, MAX_HELLO_FRAME).await?;
        check(conn, trusted, &theirs, DOMAIN_HELLO_ACCEPT, &ekm)
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("handshake"))?
}

pub(crate) async fn accept(
    conn: &Connection,
    secret: &SecretIdentity,
    trusted: &HashMap<NodeIdentity, String>,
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
        let theirs: Hello = frame::read(&mut recv, MAX_HELLO_FRAME).await?;
        // Verify before revealing anything signed by us.
        let peer = check(conn, trusted, &theirs, DOMAIN_HELLO_DIAL, &ekm)?;
        frame::write(&mut send, &hello(secret, DOMAIN_HELLO_ACCEPT, &ekm)).await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        Ok(peer)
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
        frame::write(
            &mut send,
            &hello(secret, compadrix_core::wire::DOMAIN_LIGHTHOUSE, &ekm),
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
pub(crate) async fn lighthouse_verify(
    conn: &Connection,
    pinned: &NodeIdentity,
) -> Result<(), NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let mut recv = conn
            .accept_uni()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        let theirs: Hello = frame::read(&mut recv, MAX_HELLO_FRAME).await?;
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
        .map_err(|e| NetError::Handshake(e.to_string()))
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("lighthouse proof"))?
}
