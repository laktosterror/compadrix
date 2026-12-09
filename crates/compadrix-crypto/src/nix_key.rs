//! The local-only Ed25519 key that signs narinfos for the local Nix.
//!
//! Nix only understands Ed25519 narinfo signatures. This key never leaves the
//! machine: it only vouches for entries whose hybrid manifest signature the
//! daemon has already verified.

use std::{
    fmt, fs,
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

use data_encoding::BASE64;
use ed25519_dalek::{Signer as _, SigningKey};
use zeroize::Zeroizing;

pub struct NixKey {
    name: String,
    key: SigningKey,
}

impl fmt::Debug for NixKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NixKey")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl NixKey {
    pub fn generate(name: &str) -> io::Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(io::Error::other)?;
        Ok(Self {
            name: name.to_owned(),
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// Parse Nix's secret key format: `name:base64(seed || public)`.
    pub fn parse_secret(text: &str) -> io::Result<Self> {
        let (name, b64) = text
            .trim()
            .split_once(':')
            .ok_or_else(|| invalid("missing key name"))?;
        let raw = Zeroizing::new(
            BASE64
                .decode(b64.as_bytes())
                .map_err(|_| invalid("bad base64 in key"))?,
        );
        let seed: [u8; 32] = raw
            .get(..32)
            .filter(|_| raw.len() == 64)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| invalid("secret key must be 64 bytes"))?;
        Ok(Self {
            name: name.to_owned(),
            key: SigningKey::from_bytes(&seed),
        })
    }

    fn secret_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}:{}",
            self.name,
            BASE64.encode(&self.key.to_keypair_bytes())
        ))
    }

    /// Load from `path` or create a new key named `name` (mode 0600).
    pub fn load_or_create(path: &Path, name: &str) -> io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse_secret(&Zeroizing::new(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate(name)?;
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                f.write_all(key.secret_string().as_bytes())?;
                f.sync_all()?;
                Ok(key)
            }
            Err(e) => Err(e),
        }
    }

    /// `name:base64(public)` — the value for `trusted-public-keys`.
    #[must_use]
    pub fn public_string(&self) -> String {
        format!(
            "{}:{}",
            self.name,
            BASE64.encode(self.key.verifying_key().as_bytes())
        )
    }

    /// Sign a narinfo fingerprint; returns the `Sig:` value.
    #[must_use]
    pub fn sign(&self, fingerprint: &str) -> String {
        let sig = self.key.sign(fingerprint.as_bytes());
        format!("{}:{}", self.name, BASE64.encode(&sig.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, VerifyingKey};

    use super::*;

    #[test]
    fn roundtrip_and_verify() {
        let key = NixKey::generate("compadrix-test-1").unwrap();
        let again = NixKey::parse_secret(&key.secret_string()).unwrap();
        assert_eq!(key.public_string(), again.public_string());

        let sig = key.sign("1;/nix/store/x;sha256:y;1;");
        let (name, b64) = sig.split_once(':').unwrap();
        assert_eq!(name, "compadrix-test-1");
        let sig = Signature::from_slice(&BASE64.decode(b64.as_bytes()).unwrap()).unwrap();
        let (_, pk) = key
            .public_string()
            .split_once(':')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .unwrap();
        let pk: [u8; 32] = BASE64.decode(pk.as_bytes()).unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&pk)
            .unwrap()
            .verify_strict(b"1;/nix/store/x;sha256:y;1;", &sig)
            .unwrap();
    }
}
