//! X25519 + ML-KEM hybrid key exchange for TLS 1.3 (rustls).
//!
//! Two groups share one implementation and the X25519MLKEM768 share layout:
//! the ML-KEM part first, then X25519.
//!
//! * [`X25519_MLKEM1024`] is preferred. There is no IANA codepoint for this
//!   combination, so a private-use `NamedGroup` is used; both ends must run
//!   compadrix.
//! * [`X25519_MLKEM768`] is the standard group (IANA `0x11EC`), offered as a
//!   fallback for TLS peers that support it but not the private group. Two
//!   compadrix ends always settle on ML-KEM-1024, and TLS 1.3's signed
//!   transcript keeps an attacker from forcing the fallback without
//!   breaking X25519MLKEM768 itself.

use ml_kem::{
    DecapsulationKey768, DecapsulationKey1024, EncapsulationKey768, EncapsulationKey1024,
    kem::{Decapsulate as _, Encapsulate as _, Generate as _, KeyExport as _, TryKeyInit as _},
};
use rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup},
};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

const X25519_LEN: usize = 32;

/// Private-use TLS group id for X25519MLKEM1024.
pub const GROUP: NamedGroup = NamedGroup::Unknown(0xFE42);

/// IANA TLS group id for X25519MLKEM768.
pub const GROUP_MLKEM768: NamedGroup = NamedGroup::X25519MLKEM768;

/// The preferred hybrid group, ready to be put in a rustls `CryptoProvider`.
pub static X25519_MLKEM1024: &dyn SupportedKxGroup = &X25519MlKem1024;

/// The standard hybrid group, offered after [`X25519_MLKEM1024`].
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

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

macro_rules! hybrid_group {
    ($group:ident, $active:ident, $dk:ty, $ek:ty, $ek_len:expr, $ct_len:expr, $name:expr) => {
        #[derive(Debug)]
        struct $group;

        struct $active {
            mlkem: $dk,
            x25519: EphemeralSecret,
            share: Vec<u8>,
        }

        impl $group {
            const EK_LEN: usize = $ek_len;
            const CT_LEN: usize = $ct_len;
        }

        impl SupportedKxGroup for $group {
            // Client side: send `ek || x25519_pk`.
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                let mlkem = <$dk>::generate();
                let x25519 = EphemeralSecret::random();
                let mut share = mlkem.encapsulation_key().to_bytes().to_vec();
                share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
                Ok(Box::new($active {
                    mlkem,
                    x25519,
                    share,
                }))
            }

            // Server side: reply `ct || x25519_pk`.
            fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
                if peer.len() != Self::EK_LEN + X25519_LEN {
                    return Err(bad_share());
                }
                let (ek, peer_x) = peer.split_at(Self::EK_LEN);
                let ek = <$ek>::new_from_slice(ek).map_err(|_| bad_share())?;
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
                    group: $name,
                    pub_key,
                    secret: combine(&mlkem_secret, x_secret.as_bytes()),
                })
            }

            fn name(&self) -> NamedGroup {
                $name
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        impl ActiveKeyExchange for $active {
            fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
                if peer.len() != $group::CT_LEN + X25519_LEN {
                    return Err(bad_share());
                }
                let (ct, peer_x) = peer.split_at($group::CT_LEN);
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
                $name
            }
        }
    };
}

hybrid_group!(
    X25519MlKem1024,
    Active1024,
    DecapsulationKey1024,
    EncapsulationKey1024,
    1568,
    1568,
    GROUP
);
hybrid_group!(
    X25519MlKem768,
    Active768,
    DecapsulationKey768,
    EncapsulationKey768,
    1184,
    1088,
    GROUP_MLKEM768
);

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(group: &dyn SupportedKxGroup, ek_len: usize, ct_len: usize) {
        let client = group.start().unwrap();
        assert_eq!(client.pub_key().len(), ek_len + X25519_LEN);
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), ct_len + X25519_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes().len(), 64);
    }

    fn rejects_bad_shares(group: &dyn SupportedKxGroup, ek_len: usize) {
        assert!(group.start_and_complete(&[0u8; 10]).is_err());
        // all-zero X25519 share is non-contributory
        let client = group.start().unwrap();
        let mut share = client.pub_key().to_vec();
        share[ek_len..].fill(0);
        assert!(group.start_and_complete(&share).is_err());
        assert!(client.complete(&[0u8; 5]).is_err());
    }

    #[test]
    fn roundtrip_1024() {
        roundtrip(X25519_MLKEM1024, 1568, 1568);
    }

    #[test]
    fn roundtrip_768() {
        roundtrip(X25519_MLKEM768, 1184, 1088);
    }

    #[test]
    fn rejects_bad_shares_1024() {
        rejects_bad_shares(X25519_MLKEM1024, 1568);
    }

    #[test]
    fn rejects_bad_shares_768() {
        rejects_bad_shares(X25519_MLKEM768, 1184);
    }

    #[test]
    fn groups_differ() {
        assert_ne!(X25519_MLKEM1024.name(), X25519_MLKEM768.name());
        assert_eq!(u16::from(X25519_MLKEM768.name()), 0x11EC);
    }
}
