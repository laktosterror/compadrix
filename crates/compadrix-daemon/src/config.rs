//! Daemon configuration. Rendered as JSON by the NixOS module.

use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

use compadrix_core::Identity;
use serde::{Deserialize, Deserializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// A member: fetches builds, re-shares what it holds, and publishes its own
    /// builds of the packages named in `publish`.
    Member,
    /// Relay / hole-punch coordinator. Knows nothing about members.
    Lighthouse,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub state_dir: PathBuf,
    /// Local substituter address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// UDP socket for member traffic.
    #[serde(default)]
    pub bind: Option<SocketAddr>,
    /// The other members this one trusts, by name. (`members` is the old name
    /// of this key and is still read.)
    #[serde(default, alias = "nodes")]
    pub members: BTreeMap<String, MemberEntry>,
    #[serde(default)]
    pub lighthouses: BTreeMap<String, LighthouseEntry>,
    /// Package name patterns this member publishes (`*` is a wildcard).
    #[serde(default)]
    pub publish: Vec<String>,
    /// Paths signed by a key with one of these names are available upstream
    /// and are not published.
    #[serde(default = "default_upstream_keys")]
    pub upstream_keys: Vec<String>,
    /// Binary caches asked whether a path without an upstream signature is
    /// nevertheless available upstream.
    #[serde(default = "default_upstream_caches")]
    pub upstream_caches: Vec<String>,
    /// Also share the paths a published build depends on that have other
    /// names and are not available upstream.
    #[serde(default)]
    pub publish_dependencies: bool,
    /// Keep only the newest N published generations per package.
    #[serde(default)]
    pub keep_generations: Option<usize>,
    /// Concurrent NAR downloads.
    #[serde(default = "default_max_downloads")]
    pub max_downloads: usize,
    /// When to fetch a copy of builds other members announce.
    #[serde(default)]
    pub replicate: crate::power::Replicate,
    /// Package name patterns to copy. Empty: everything accepted.
    #[serde(default)]
    pub replicate_only: Vec<String>,
    /// Days to keep copies of a member's builds after it was last seen.
    /// `None` keeps them for as long as the member lists them.
    #[serde(default = "default_keep_copies_days")]
    pub keep_copies_days: Option<u64>,
    /// When to keep running although idle.
    #[serde(default)]
    pub stay_awake: crate::power::StayAwake,
    /// Where the kernel lists power supplies.
    #[serde(default = "default_power_supplies")]
    pub power_supplies: PathBuf,
    /// Exit after this many idle seconds, when `stay_awake` allows it.
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub mdns: bool,
    /// Unix socket for `compadrix hook` / `compadrix publish`.
    #[serde(default)]
    pub hook_socket: Option<PathBuf>,
    /// Lighthouse mode settings.
    #[serde(default)]
    pub lighthouse: Option<LighthouseConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberEntry {
    #[serde(deserialize_with = "identity_from_str")]
    pub key: Identity,
    /// Package name patterns accepted when built and signed by this member
    /// (`*` is a wildcard). Empty: its builds are not accepted.
    #[serde(default)]
    pub accept: Vec<String>,
    /// Known direct addresses (optional; mDNS and lighthouses also work).
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LighthouseEntry {
    pub url: String,
    /// Pinned identity of the lighthouse. When set, the lighthouse must
    /// prove it before members are dialed through it.
    #[serde(default, deserialize_with = "optional_identity_from_str")]
    pub key: Option<Identity>,
    /// File holding the shared access token, if the lighthouse requires one.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Extra CA certificate (PEM) to trust for this lighthouse.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LighthouseConfig {
    /// Plain HTTP listener (relay without TLS, or ACME/redirect port).
    #[serde(default = "default_lighthouse_http")]
    pub http_bind: SocketAddr,
    #[serde(default)]
    pub tls: Option<LighthouseTls>,
    /// Relay rate limit per member in bytes per second.
    #[serde(default)]
    pub rate_limit_bytes_per_sec: Option<u32>,
    /// Require this shared token (read from the file) from every member.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Bytes each source address may move per UTC day, both directions.
    #[serde(default)]
    pub quota_bytes_per_day: Option<u64>,
    /// Concurrent connections allowed per source address.
    #[serde(default = "default_connections_per_ip")]
    pub max_connections_per_ip: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LighthouseTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default = "default_lighthouse_https")]
    pub https_bind: SocketAddr,
    /// QUIC address discovery socket.
    #[serde(default = "default_lighthouse_quic")]
    pub quic_bind: SocketAddr,
}

fn identity_from_str<'de, D: Deserializer<'de>>(d: D) -> Result<Identity, D::Error> {
    String::deserialize(d)?
        .parse()
        .map_err(serde::de::Error::custom)
}

fn optional_identity_from_str<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Identity>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|s| s.parse().map_err(serde::de::Error::custom))
        .transpose()
}

fn default_upstream_caches() -> Vec<String> {
    vec!["https://cache.nixos.org".to_owned()]
}
const fn default_max_downloads() -> usize {
    4
}
#[allow(clippy::unnecessary_wraps)]
const fn default_connections_per_ip() -> Option<u32> {
    Some(16)
}
fn default_power_supplies() -> PathBuf {
    PathBuf::from("/sys/class/power_supply")
}
fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 37515))
}
fn default_upstream_keys() -> Vec<String> {
    vec!["cache.nixos.org-1".to_owned()]
}
const fn default_true() -> bool {
    true
}
fn default_keep_copies_days() -> Option<u64> {
    Some(30)
}
fn default_lighthouse_http() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 80))
}
fn default_lighthouse_https() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 443))
}
fn default_lighthouse_quic() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 7842))
}

impl Config {
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    #[must_use]
    pub fn hook_socket(&self) -> PathBuf {
        self.hook_socket
            .clone()
            .unwrap_or_else(|| self.state_dir.join("hook.sock"))
    }
}

/// Read a secret from a file, trimming surrounding whitespace.
pub fn read_secret_file(path: &std::path::Path) -> std::io::Result<String> {
    let text = std::fs::read_to_string(path)?;
    let text = text.trim();
    if text.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "secret file is empty",
        ));
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_rejects_unknown() {
        let id = Identity {
            ed25519: [1; 32],
            pq_hash: [2; 32],
        };
        let json = format!(
            r#"{{"mode":"member","state_dir":"/var/lib/compadrix",
                "members":{{"desktop":{{"key":"{id}","accept":["myapp","*-deps"]}}}},
                "lighthouses":{{"vps":{{"url":"https://lh.example.net"}}}}}}"#
        );
        let cfg = Config::from_json(&json).unwrap();
        assert_eq!(cfg.mode, Mode::Member);
        assert_eq!(cfg.members["desktop"].key, id);
        assert_eq!(cfg.listen.port(), 37515);
        assert!(cfg.mdns);

        assert!(Config::from_json(r#"{"mode":"member","state_dir":"/x","bogus":1}"#).is_err());
        assert!(
            Config::from_json(r#"{"mode":"member","state_dir":"/x","nodes":{"a":{"key":"nope"}}}"#)
                .is_err()
        );
    }
}
