//! X25519 + ML-KEM-1024 hybrid key exchange for TLS 1.3 (rustls).
//!
//! Share layout follows X25519MLKEM768: the ML-KEM part first, then X25519.
//! There is no IANA codepoint for this combination, so a private-use
//! `NamedGroup` is used; both ends must run compadrix.

use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024,
    kem::{Decapsulate as _, Encapsulate as _, Generate as _, KeyExport as _, TryKeyInit as _},
};
use rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup},
};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

const MLKEM_EK_LEN: usize = 1568;
const MLKEM_CT_LEN: usize = 1568;
const X25519_LEN: usize = 32;

/// Private-use TLS group id for X25519MLKEM1024.
pub const GROUP: NamedGroup = NamedGroup::Unknown(0xFE42);

/// The hybrid group, ready to be put in a rustls `CryptoProvider`.
pub static X25519_MLKEM1024: &dyn SupportedKxGroup = &X25519MlKem1024;

#[derive(Debug)]
struct X25519MlKem1024;

struct Active {
    mlkem: DecapsulationKey1024,
    x25519: EphemeralSecret,
    share: Vec<u8>,
}

fn bad_share() -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

fn x25519_peer(bytes: &[u8]) -> Result<PublicKey, Error> {
    <[u8; X25519_LEN]>::try_from(bytes)
        .map(PublicKey::from)
        .map_err(|_| bad_share())
}

fn combine(mlkem: &[u8], x25519: &[u8]) -> SharedSecret {
    let mut secret = Zeroizing::new(Vec::with_capacity(mlkem.len() + x25519.len()));
    secret.extend_from_slice(mlkem);
    secret.extend_from_slice(x25519);
    SharedSecret::from(secret.as_slice())
}

impl SupportedKxGroup for X25519MlKem1024 {
    // Client side: send `ek || x25519_pk`.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mlkem = DecapsulationKey1024::generate();
        let x25519 = EphemeralSecret::random();
        let mut share = mlkem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(Box::new(Active {
            mlkem,
            x25519,
            share,
        }))
    }

    // Server side: reply `ct || x25519_pk`.
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer.len() != MLKEM_EK_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let (ek, peer_x) = peer.split_at(MLKEM_EK_LEN);
        let ek = EncapsulationKey1024::new_from_slice(ek).map_err(|_| bad_share())?;
        let (ct, mlkem_secret) = ek.encapsulate();

        let x25519 = EphemeralSecret::random();
        let x_public = PublicKey::from(&x25519);
        let x_secret = x25519.diffie_hellman(&x25519_peer(peer_x)?);
        if !x_secret.was_contributory() {
            return Err(bad_share());
        }

        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(x_public.as_bytes());
        Ok(CompletedKeyExchange {
            group: GROUP,
            pub_key,
            secret: combine(&mlkem_secret, x_secret.as_bytes()),
        })
    }

    fn name(&self) -> NamedGroup {
        GROUP
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != MLKEM_CT_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let (ct, peer_x) = peer.split_at(MLKEM_CT_LEN);
        let mlkem_secret = self.mlkem.decapsulate_slice(ct).map_err(|_| bad_share())?;
        let x_secret = self.x25519.diffie_hellman(&x25519_peer(peer_x)?);
        if !x_secret.was_contributory() {
            return Err(bad_share());
        }
        Ok(combine(&mlkem_secret, x_secret.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        GROUP
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let client = X25519_MLKEM1024.start().unwrap();
        assert_eq!(client.pub_key().len(), MLKEM_EK_LEN + X25519_LEN);
        let server = X25519_MLKEM1024
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.pub_key.len(), MLKEM_CT_LEN + X25519_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes().len(), 64);
    }

    #[test]
    fn rejects_bad_shares() {
        assert!(X25519_MLKEM1024.start_and_complete(&[0u8; 10]).is_err());
        // all-zero X25519 share is non-contributory
        let client = X25519_MLKEM1024.start().unwrap();
        let mut share = client.pub_key().to_vec();
        share[MLKEM_EK_LEN..].fill(0);
        assert!(X25519_MLKEM1024.start_and_complete(&share).is_err());
        assert!(client.complete(&[0u8; 5]).is_err());
    }
}
