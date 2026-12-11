//! Mutual hybrid authentication on the first stream of a connection.
//!
//! iroh has already authenticated the member's Ed25519 key in TLS. Here each
//! side additionally proves possession of its ML-DSA-87 key (and Ed25519 key
//! again) by signing keying material exported from this exact TLS session,
//! so the proof cannot be replayed on another connection.

use std::{collections::HashMap, time::Duration};

use compadrix_core::{
    Identity,
    wire::{
        DOMAIN_HELLO_ACCEPT, DOMAIN_HELLO_DIAL, EXPORTER_LABEL, Hello, MAX_HELLO_FRAME,
        PROTOCOL_VERSION,
    },
};
use compadrix_crypto::{SecretIdentity, identity::pq_fingerprint};
use iroh::endpoint::Connection;

use crate::{NetError, frame};

const TIMEOUT: Duration = Duration::from_secs(10);

/// An authenticated member.
#[derive(Debug, Clone)]
pub(crate) struct Authenticated {
    pub identity: Identity,
    /// The compadrix version the other side says it runs.
    pub software: Option<String>,
    /// What it calls itself.
    pub name: Option<String>,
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
    name: Option<&str>,
) -> Result<(), NetError> {
    let mut bytes = postcard::to_stdvec(hello)?;
    bytes.extend(postcard::to_stdvec(SOFTWARE)?);
    // What this machine calls itself, for the other side to show.
    bytes.extend(postcard::to_stdvec(name.unwrap_or(""))?);
    frame::write_bytes(w, &bytes).await
}

/// A hello and what came after it.
pub(crate) struct Said {
    hello: Hello,
    software: Option<String>,
    name: Option<String>,
}

/// Read a hello and the version after it, if the sender added one.
async fn read_hello<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<Said, NetError> {
    let bytes = frame::read_bytes(r, MAX_HELLO_FRAME).await?;
    let (hello, rest) = postcard::take_from_bytes::<Hello>(&bytes)?;
    // Each of the two is there or not, depending on the sender's version.
    let (software, rest) = match postcard::take_from_bytes::<String>(rest) {
        Ok((text, rest)) => (plain(text, 32), rest),
        Err(_) => (None, &[][..]),
    };
    let name = postcard::from_bytes::<String>(rest)
        .ok()
        .and_then(|text| plain(text, 63));
    Ok(Said {
        hello,
        software,
        name,
    })
}

/// A version or a name sent along with a hello. Neither is signed and both
/// are only shown to the user, so anything unusual is dropped.
pub(crate) fn plain(text: String, max: usize) -> Option<String> {
    let fine = !text.is_empty()
        && text.len() <= max
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'));
    fine.then_some(text)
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
    trusted: &HashMap<Identity, String>,
    said: &Said,
    domain: &str,
    ekm: &[u8; 32],
) -> Result<Authenticated, NetError> {
    let hello = &said.hello;
    let identity = Identity {
        ed25519: *conn.remote_id().as_bytes(),
        pq_hash: pq_fingerprint(&hello.mldsa87_public),
    };
    // The signature shows the other side holds both keys of that identity,
    // whether or not it is one of ours.
    let proven = compadrix_crypto::verify(
        &identity,
        &hello.mldsa87_public,
        domain,
        ekm,
        &hello.signature,
    );
    if !trusted.contains_key(&identity) {
        return Err(match proven {
            // Not a member, but it is who it says it is: worth telling the
            // user, who may want to add it.
            Ok(()) => NetError::Unknown {
                identity,
                name: said.name.clone(),
                software: said.software.clone(),
            },
            Err(_) => NetError::Untrusted,
        });
    }
    proven.map_err(|e| NetError::Handshake(e.to_string()))?;
    Ok(Authenticated {
        identity,
        software: said.software.clone(),
        name: said.name.clone(),
        protocol: hello.version,
    })
}

/// Whether any trusted identity uses this Ed25519 key. Cheap pre-filter.
pub(crate) fn ed25519_trusted(conn: &Connection, trusted: &HashMap<Identity, String>) -> bool {
    let remote = *conn.remote_id().as_bytes();
    trusted.keys().any(|id| id.ed25519 == remote)
}

pub(crate) async fn dial(
    conn: &Connection,
    secret: &SecretIdentity,
    trusted: &HashMap<Identity, String>,
    protocol: u16,
    name: Option<&str>,
) -> Result<Authenticated, NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        write_hello(
            &mut send,
            &hello(secret, DOMAIN_HELLO_DIAL, &ekm, protocol),
            name,
        )
        .await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        let theirs = read_hello(&mut recv).await?;
        check(conn, trusted, &theirs, DOMAIN_HELLO_ACCEPT, &ekm)
            // Whoever answered is not the member that was dialed.
            .map_err(|e| match e {
                NetError::Unknown { .. } => NetError::Untrusted,
                other => other,
            })?
            .compatible(protocol)
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("handshake"))?
}

pub(crate) async fn accept(
    conn: &Connection,
    secret: &SecretIdentity,
    trusted: &HashMap<Identity, String>,
    protocol: u16,
    name: Option<&str>,
    // Whether to look at the hello of a machine that is not a member, to
    // learn who knocked. Nothing is ever sent back to one.
    hear_strangers: bool,
) -> Result<Authenticated, NetError> {
    if !hear_strangers && !ed25519_trusted(conn, trusted) {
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
        let member =
            check(conn, trusted, &theirs, DOMAIN_HELLO_DIAL, &ekm).map_err(|e| match e {
                // A member's transport key with other signing keys is not a
                // newcomer.
                NetError::Unknown { .. } if ed25519_trusted(conn, trusted) => NetError::Untrusted,
                other => other,
            })?;
        // A trusted member on another protocol version still gets our
        // hello, so both sides can say which version the other runs.
        write_hello(
            &mut send,
            &hello(secret, DOMAIN_HELLO_ACCEPT, &ekm, protocol),
            name,
        )
        .await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        if member.protocol != protocol {
            // Let it read the hello before the connection goes away.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), conn.closed()).await;
        }
        member.compatible(protocol)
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
            // Anyone may ask a lighthouse for its proof: no name for them.
            None,
        )
        .await?;
        send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
        // Keep the connection until the member has read the proof and hung up.
        conn.closed().await;
        Ok(())
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| NetError::Timeout("lighthouse proof"))?
}

/// Transport side: check that the lighthouse holds the pinned hybrid identity.
/// Returns the version it says it runs, if it said.
pub(crate) async fn lighthouse_verify(
    conn: &Connection,
    pinned: &Identity,
) -> Result<Option<String>, NetError> {
    let ekm = exported(conn)?;
    let run = async {
        let mut recv = conn
            .accept_uni()
            .await
            .map_err(|e| NetError::Stream(e.to_string()))?;
        let said = read_hello(&mut recv).await?;
        let (theirs, software) = (said.hello, said.software);
        let identity = Identity {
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
