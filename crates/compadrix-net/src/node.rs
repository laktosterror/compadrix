//! A compadrix network node.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_compression::tokio::bufread::ZstdDecoder;
use compadrix_core::{
    NodeIdentity, StoreHash,
    wire::{ALPN, ALPN_LIGHTHOUSE, Announcement, MAX_MANIFEST_FRAME, NarHeader, Request},
};
use compadrix_crypto::SecretIdentity;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    Watcher as _,
    endpoint::{Connection, presets},
    tls::CaTlsConfig,
};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt as _, BufReader};
use tracing::{debug, info, warn};

use crate::{Handler, NarReader, NetError, crypto_provider, frame, handshake, rpc};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A lighthouse relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySpec {
    pub url: String,
    /// Shared access token, if the lighthouse requires one.
    pub token: Option<String>,
}

impl RelaySpec {
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: None,
        }
    }
}

/// The live state of this endpoint's connection to a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayState {
    /// Whether a connection to the relay is established right now.
    pub connected: bool,
    /// Whether the relay is this endpoint's home relay. Only the home relay
    /// is kept connected; others are used only when a peer needs them.
    pub home: bool,
    /// The most recent connection error, while not connected.
    pub last_error: Option<String>,
}

/// The network path a peer connection currently uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// `true` for a direct IP path, `false` through a relay.
    pub direct: bool,
    /// The peer's IP address and port, or the relay URL.
    pub addr: String,
    pub rtt: Duration,
}

/// What kind of connections an endpoint accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Dial only.
    Client,
    /// Accept peers and serve a [`Handler`].
    Peer,
    /// Accept anyone, only to prove the lighthouse identity.
    Lighthouse,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub secret: Arc<SecretIdentity>,
    /// Trusted identities and their configured names.
    pub trusted: HashMap<NodeIdentity, String>,
    pub role: Role,
    /// Socket to bind. `None` picks an ephemeral port on all interfaces.
    pub bind: Option<SocketAddr>,
    /// Lighthouses to use as relays.
    pub relays: Vec<RelaySpec>,
    /// Extra trusted TLS root certificates (DER) for lighthouses, in addition
    /// to the built-in WebPKI roots.
    pub extra_roots: Vec<Vec<u8>>,
    /// Trust exactly this TLS certificate (DER) for relays, whatever its
    /// name. Overrides `extra_roots`.
    pub pinned_relay_cert: Option<Vec<u8>>,
    /// Find and announce peers on the LAN with mDNS.
    pub mdns: bool,
}

#[derive(Debug, Clone)]
pub struct Node {
    endpoint: Endpoint,
    secret: Arc<SecretIdentity>,
    trusted: Arc<HashMap<NodeIdentity, String>>,
    /// Relays to include when dialing; lighthouses that failed their
    /// identity check are removed.
    relays: Arc<RwLock<Vec<RelayUrl>>>,
    /// Signalled when the set of network interfaces changed.
    network_changed: Arc<tokio::sync::Notify>,
}

fn parse_relay(url: &str) -> Result<RelayUrl, NetError> {
    url.parse::<RelayUrl>()
        .map_err(|e| NetError::Bind(format!("bad lighthouse URL {url}: {e}")))
}

impl Node {
    pub async fn bind(config: NodeConfig) -> Result<Self, NetError> {
        let bind_err = |e: &dyn std::fmt::Display| NetError::Bind(e.to_string());

        let mut urls = Vec::new();
        let mut relay_configs = Vec::new();
        for spec in &config.relays {
            let url = parse_relay(&spec.url)?;
            let mut relay = RelayConfig::from(url.clone());
            if let Some(token) = &spec.token {
                relay = relay.with_auth_token(token.clone());
            }
            urls.push(url);
            relay_configs.push(relay);
        }
        let relay_mode = if relay_configs.is_empty() {
            RelayMode::Disabled
        } else {
            RelayMode::Custom(RelayMap::from_iter(relay_configs))
        };

        let mut builder = Endpoint::builder(presets::Empty)
            .crypto_provider(crypto_provider())
            .secret_key(SecretKey::from_bytes(&config.secret.ed25519_seed()))
            .relay_mode(relay_mode);
        if let Some(der) = config.pinned_relay_cert.clone() {
            builder = builder.ca_tls_config(CaTlsConfig::custom_server_cert_verifier(Arc::new(
                move |provider| {
                    Ok(Arc::new(crate::pin::PinnedCert {
                        der: der.clone(),
                        provider,
                    }))
                },
            )));
        } else if !config.extra_roots.is_empty() {
            let roots = config.extra_roots.iter().cloned().map(CertificateDer::from);
            builder = builder.ca_tls_config(CaTlsConfig::embedded().with_extra_roots(roots));
        }
        builder = match config.role {
            Role::Client => builder,
            Role::Peer => builder.alpns(vec![ALPN.to_vec()]),
            Role::Lighthouse => builder.alpns(vec![ALPN_LIGHTHOUSE.to_vec()]),
        };
        if let Some(addr) = config.bind {
            builder = builder.bind_addr(addr).map_err(|e| bind_err(&e))?;
        }
        // Built here, not by the endpoint, so discoveries can be reported.
        let mut mdns = None;
        if config.mdns {
            let own_id = SecretKey::from_bytes(&config.secret.ed25519_seed()).public();
            match crate::lan::LanLookup::spawn(own_id) {
                Ok((lookup, events)) => {
                    builder = builder.address_lookup(lookup);
                    mdns = Some(events);
                }
                Err(e) => warn!(error = %e, "local network discovery (mDNS) is unavailable"),
            }
        }
        let endpoint = builder.bind().await.map_err(|e| bind_err(&e))?;
        let network_changed = Arc::new(tokio::sync::Notify::new());
        if let Some(events) = mdns {
            tokio::spawn(report_local_discoveries(
                events,
                config.trusted.clone(),
                endpoint.clone(),
                network_changed.clone(),
            ));
        }
        debug!(identity = %config.secret.identity(), sockets = ?endpoint.bound_sockets(), "endpoint bound");

        Ok(Self {
            endpoint,
            secret: config.secret,
            trusted: Arc::new(config.trusted),
            relays: Arc::new(RwLock::new(urls)),
            network_changed,
        })
    }

    /// Resolves each time the set of network interfaces has changed (a
    /// network joined or left). Only reported while mDNS is on.
    pub async fn network_changed(&self) {
        self.network_changed.notified().await;
    }

    /// Addresses this node is reachable on (for tests and status).
    #[must_use]
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    #[must_use]
    pub fn identity(&self) -> NodeIdentity {
        self.secret.identity()
    }

    fn dial_relays(&self) -> Vec<RelayUrl> {
        self.relays.read().map(|r| r.clone()).unwrap_or_default()
    }

    /// Wait (briefly) until this endpoint has connected to a lighthouse
    /// relay. Right after start that takes a few seconds; dialing through
    /// the relay before then fails. Returns whether it is connected.
    pub async fn wait_online(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, self.endpoint.online())
            .await
            .is_ok()
    }

    /// Whether this endpoint currently holds a live connection to the
    /// lighthouse relay at `url`. Being the configured home relay is not
    /// enough: the connection must be established.
    #[must_use]
    pub fn relay_connected(&self, url: &str) -> bool {
        self.relay_state(url).connected
    }

    /// The live state of the connection to the relay at `url`.
    #[must_use]
    pub fn relay_state(&self, url: &str) -> RelayState {
        let not_home = RelayState {
            connected: false,
            home: false,
            last_error: None,
        };
        let Ok(url) = parse_relay(url) else {
            return not_home;
        };
        self.endpoint
            .home_relay_status()
            .get()
            .into_iter()
            .find(|s| *s.url() == url)
            .map_or(not_home, |s| RelayState {
                connected: s.is_connected(),
                home: true,
                last_error: s.last_error().map(|e| e.to_string()),
            })
    }

    /// Whether any home relay connection is established right now.
    #[must_use]
    pub fn online(&self) -> bool {
        self.endpoint
            .home_relay_status()
            .get()
            .iter()
            .any(iroh::endpoint::RelayStatus::is_connected)
    }

    /// The direct addresses this endpoint advertises: its bound sockets and
    /// any public address learned from a lighthouse.
    #[must_use]
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.addr().ip_addrs().copied().collect()
    }

    /// Start or stop dialing peers through the lighthouse at `url`.
    pub fn set_relay_trusted(&self, url: &str, trusted: bool) {
        let (Ok(url), Ok(mut relays)) = (parse_relay(url), self.relays.write()) else {
            return;
        };
        relays.retain(|r| *r != url);
        if trusted {
            relays.push(url);
        }
    }

    /// Connect to a trusted peer and run the hybrid handshake.
    ///
    /// `addrs` are known direct addresses; mDNS is used in addition when
    /// configured, and lighthouse relays when `use_relay` is set.
    pub async fn connect(
        &self,
        peer: &NodeIdentity,
        addrs: &[SocketAddr],
        use_relay: bool,
    ) -> Result<PeerConn, NetError> {
        if !self.trusted.contains_key(peer) {
            return Err(NetError::Untrusted);
        }
        let id =
            EndpointId::from_bytes(&peer.ed25519).map_err(|e| NetError::Connect(e.to_string()))?;
        let mut addr = EndpointAddr::new(id);
        for a in addrs {
            addr = addr.with_ip_addr(*a);
        }
        if use_relay {
            for relay in self.dial_relays() {
                addr = addr.with_relay_url(relay);
            }
        }

        let name = self.trusted.get(peer).cloned().unwrap_or_default();
        debug!(
            member = %name,
            known_addresses = addrs.len(),
            lighthouses = if use_relay { self.dial_relays().len() } else { 0 },
            "connecting"
        );
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(addr, ALPN))
            .await
            .map_err(|_| NetError::Timeout("connect"))?
            .map_err(|e| NetError::Connect(e.to_string()))?;

        match handshake::dial(&conn, &self.secret, &self.trusted).await {
            Ok(auth) if auth.identity == *peer => {
                let conn = PeerConn {
                    conn,
                    identity: auth.identity,
                };
                info!(member = %name, path = %describe_path(conn.path().as_ref()), "connected");
                tokio::spawn(report_path_changes(conn.clone(), name));
                Ok(conn)
            }
            Ok(_) => {
                conn.close(1u32.into(), b"wrong identity");
                Err(NetError::Handshake(
                    "peer authenticated as a different identity".into(),
                ))
            }
            Err(e) => {
                conn.close(1u32.into(), b"handshake failed");
                Err(e)
            }
        }
    }

    /// Accept connections and serve `handler` until the endpoint closes.
    pub async fn serve<H: Handler>(&self, handler: Arc<H>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let (secret, trusted, handler) =
                (self.secret.clone(), self.trusted.clone(), handler.clone());
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(conn) => conn,
                    Err(e) => {
                        debug!(error = %e, "incoming connection did not complete");
                        return;
                    }
                };
                match handshake::accept(&conn, &secret, &trusted).await {
                    Ok(peer) => {
                        let name = trusted.get(&peer.identity).cloned().unwrap_or_default();
                        info!(member = %name, "member connected to this one");
                        rpc::serve_connection(conn, peer.identity, handler).await;
                    }
                    // Anyone can reach the socket; strangers are routine.
                    Err(NetError::Untrusted) => {
                        debug!("turned away a connection from an unknown key");
                        conn.close(1u32.into(), b"rejected");
                    }
                    Err(e) => {
                        warn!(error = %e, "a known node failed to authenticate");
                        conn.close(1u32.into(), b"rejected");
                    }
                }
            });
        }
    }

    /// Lighthouse side: prove this endpoint's hybrid identity to anyone who
    /// asks, until the endpoint closes. Reveals nothing but public keys.
    pub async fn serve_lighthouse_identity(&self) {
        while let Some(incoming) = self.endpoint.accept().await {
            let secret = self.secret.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                match handshake::lighthouse_prove(&conn, &secret).await {
                    Ok(()) => debug!("proved this lighthouse's identity to a member"),
                    Err(e) => {
                        warn!(error = %e, "a member asked for the identity proof but it could not be delivered")
                    }
                }
                conn.close(0u32.into(), b"done");
            });
        }
    }

    /// Check that the lighthouse at `url` holds the pinned identity, by
    /// reaching its endpoint through that relay and verifying a hybrid
    /// signature bound to the session.
    pub async fn verify_lighthouse(
        &self,
        url: &str,
        pinned: &NodeIdentity,
    ) -> Result<(), NetError> {
        let id = EndpointId::from_bytes(&pinned.ed25519)
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let addr = EndpointAddr::new(id).with_relay_url(parse_relay(url)?);
        let conn = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(addr, ALPN_LIGHTHOUSE),
        )
        .await
        .map_err(|_| NetError::Timeout("lighthouse connect"))?
        .map_err(|e| NetError::Connect(e.to_string()))?;
        let result = handshake::lighthouse_verify(&conn, pinned).await;
        conn.close(0u32.into(), b"done");
        result
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// How a connection currently reaches the other side, for log lines.
fn describe_path(path: Option<&PathInfo>) -> String {
    match path {
        Some(p) if p.direct => format!("direct {}", p.addr),
        Some(p) => format!("via relay {}", p.addr),
        None => "not established yet".to_owned(),
    }
}

/// Say when a connection changes between the relay and a direct path. A
/// connection through a lighthouse usually becomes direct within seconds;
/// if it never does, something blocks UDP between the two members.
async fn report_path_changes(conn: PeerConn, name: String) {
    let mut last = conn.path().map(|p| p.direct);
    let mut checks = 0u32;
    while conn.is_alive() {
        // Often at first, when the path is still settling, then rarely.
        let wait = if checks < 12 { 5 } else { 60 };
        tokio::time::sleep(Duration::from_secs(wait)).await;
        checks += 1;
        let now = conn.path();
        let direct = now.as_ref().map(|p| p.direct);
        if direct != last && direct.is_some() {
            info!(member = %name, path = %describe_path(now.as_ref()), "connection path changed");
            last = direct;
        }
        if checks == 12 && last == Some(false) {
            info!(member = %name,
                "still connected through the relay after a minute: no direct path (UDP may be blocked on one side)");
        }
    }
    debug!(member = %name, "connection closed");
}

/// Say which members are found on the local network, and when they go.
async fn report_local_discoveries(
    mut events: tokio::sync::mpsc::Receiver<crate::lan::LanEvent>,
    trusted: HashMap<NodeIdentity, String>,
    endpoint: Endpoint,
    network_changed: Arc<tokio::sync::Notify>,
) {
    use crate::lan::LanEvent;
    let name_of = |id: &EndpointId| {
        trusted
            .iter()
            .find(|(identity, _)| identity.ed25519 == *id.as_bytes())
            .map(|(_, name)| name.clone())
    };
    // What was last reported per member, to stay quiet about repeats.
    let mut seen: HashMap<EndpointId, Vec<SocketAddr>> = HashMap::new();
    while let Some(event) = events.recv().await {
        match event {
            LanEvent::Found { id, mut addrs } => {
                addrs.sort();
                match name_of(&id) {
                    Some(name) => {
                        if seen.get(&id) != Some(&addrs) {
                            info!(member = %name, addresses = ?addrs, "found a member on the local network (mDNS)");
                            seen.insert(id, addrs);
                        }
                    }
                    None => debug!(
                        "mDNS saw a compadrix node that is not one of the configured members"
                    ),
                }
            }
            // Have the endpoint look at its paths again right away.
            LanEvent::NetworkChanged => {
                endpoint.network_change().await;
                network_changed.notify_waiters();
            }
            LanEvent::Gone { id } => {
                if seen.remove(&id).is_some()
                    && let Some(name) = name_of(&id)
                {
                    info!(member = %name, "member is no longer seen on the local network (mDNS)");
                }
            }
        }
    }
}

/// An authenticated connection to a peer.
#[derive(Debug, Clone)]
pub struct PeerConn {
    conn: Connection,
    identity: NodeIdentity,
}

impl PeerConn {
    #[must_use]
    pub const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// Whether the underlying connection is still open.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    /// The path the connection currently sends data on.
    #[must_use]
    pub fn path(&self) -> Option<PathInfo> {
        let paths = self.conn.paths();
        let path = paths.iter().find(iroh::endpoint::Path::is_selected)?;
        Some(PathInfo {
            direct: path.is_ip(),
            addr: path.remote_addr().to_string(),
            rtt: path.rtt(),
        })
    }

    /// Ask the peer what it offers. The announcements are **unverified**:
    /// check each with [`crate::verify_announcement`].
    pub async fn announcements(&self) -> Result<Vec<Announcement>, NetError> {
        let run = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|e| NetError::Stream(e.to_string()))?;
            frame::write(&mut send, &Request::Announcements).await?;
            send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
            frame::read(&mut recv, MAX_MANIFEST_FRAME).await
        };
        tokio::time::timeout(REQUEST_TIMEOUT, run)
            .await
            .map_err(|_| NetError::Timeout("announcements"))?
    }

    /// Tell the peer that this member's list of published builds changed.
    pub async fn notify(&self) -> Result<(), NetError> {
        let run = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|e| NetError::Stream(e.to_string()))?;
            frame::write(&mut send, &Request::Notify).await?;
            send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
            frame::read::<_, ()>(&mut recv, 16).await
        };
        tokio::time::timeout(REQUEST_TIMEOUT, run)
            .await
            .map_err(|_| NetError::Timeout("notify"))?
    }

    /// Open a NAR. Returns the decompressed stream, capped at the size the
    /// peer announced, or `None` if the peer does not publish `hash`.
    pub async fn nar(&self, hash: StoreHash) -> Result<Option<(u64, NarReader)>, NetError> {
        let run = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|e| NetError::Stream(e.to_string()))?;
            frame::write(&mut send, &Request::Nar { hash }).await?;
            send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
            let header: NarHeader = frame::read(&mut recv, 64).await?;
            Ok::<_, NetError>((header, recv))
        };
        let (header, recv) = tokio::time::timeout(REQUEST_TIMEOUT, run)
            .await
            .map_err(|_| NetError::Timeout("nar request"))??;
        match header {
            NarHeader::NotFound => Ok(None),
            NarHeader::Found { nar_size } => {
                let reader = ZstdDecoder::new(BufReader::new(recv)).take(nar_size);
                Ok(Some((nar_size, Box::pin(reader))))
            }
        }
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"done");
    }
}
