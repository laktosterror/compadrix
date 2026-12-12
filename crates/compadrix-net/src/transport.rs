//! A compadrix network member.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_compression::tokio::bufread::ZstdDecoder;
use compadrix_core::{
    Identity, StoreHash,
    wire::{
        ALPN, ALPN_LIGHTHOUSE, Announcement, MAX_DERIVATION_FRAME, MAX_MANIFEST_FRAME, NarHeader,
        Request,
    },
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

/// Starts answering a member's requests on a connection.
#[derive(Clone)]
struct ServeOn(Arc<dyn Fn(Connection, Identity) + Send + Sync>);

impl std::fmt::Debug for ServeOn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServeOn")
    }
}

/// The connection to the relay at this URL was established (`true`) or
/// lost (`false`).
pub type RelayEvent = (String, bool);
type RelayEvents = Arc<std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<RelayEvent>>>>;

/// Report every change of the connections to the home relays as it
/// happens. Looking now and then would miss a lighthouse that restarts
/// quickly, and it has to prove its identity again after that.
async fn watch_relays(endpoint: Endpoint, events: tokio::sync::mpsc::UnboundedSender<RelayEvent>) {
    let mut status = endpoint.home_relay_status();
    let mut connected: HashMap<String, bool> = HashMap::new();
    loop {
        let now: HashMap<String, bool> = status
            .get()
            .iter()
            .map(|s| (s.url().to_string(), s.is_connected()))
            .collect();
        for (url, up) in &now {
            if connected.get(url).copied().unwrap_or(false) != *up
                && events.send((url.clone(), *up)).is_err()
            {
                return;
            }
        }
        // A relay that is no longer listed is one that is not connected.
        for (url, was) in &connected {
            if *was && !now.contains_key(url) && events.send((url.clone(), false)).is_err() {
                return;
            }
        }
        connected = now;
        if status.updated().await.is_err() {
            return;
        }
    }
}

/// What this endpoint found out about its own network by probing the
/// lighthouses. `None` fields were not determined.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Reach {
    /// Whether a probe has completed at all.
    pub checked: bool,
    /// A UDP probe over IPv4 / IPv6 got an answer from a lighthouse.
    pub udp_v4: bool,
    pub udp_v6: bool,
    /// The address this machine is seen from, per family.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_v4: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_v6: Option<SocketAddr>,
    /// The router shows a different address to different lighthouses, which
    /// defeats hole punching. Known only with two lighthouses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_varies: Option<bool>,
    /// A captive portal seems to intercept traffic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captive_portal: Option<bool>,
    /// Local addresses used for finding members on this network (mDNS).
    pub local_discovery: Vec<std::net::Ipv4Addr>,
}

/// The live state of this endpoint's connection to a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayState {
    /// Whether a connection to the relay is established right now.
    pub connected: bool,
    /// Whether the relay is this endpoint's home relay. Only the home relay
    /// is kept connected; others are used only when a member needs them.
    pub home: bool,
    /// The most recent connection error, while not connected.
    pub last_error: Option<String>,
}

/// The network path a member connection currently uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// `true` for a direct IP path, `false` through a relay.
    pub direct: bool,
    /// The member's IP address and port, or the relay URL.
    pub addr: String,
    pub rtt: Duration,
}

/// What kind of connections an endpoint accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Dial only.
    Outbound,
    /// Accept members and serve a [`Handler`].
    Member,
    /// Accept anyone, only to prove the lighthouse identity.
    Lighthouse,
}

#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub secret: Arc<SecretIdentity>,
    /// Trusted identities and their configured names.
    pub trusted: HashMap<Identity, String>,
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
    /// Find and announce members on the LAN with mDNS.
    pub mdns: bool,
}

#[derive(Debug, Clone)]
pub struct Transport {
    endpoint: Endpoint,
    secret: Arc<SecretIdentity>,
    trusted: Arc<HashMap<Identity, String>>,
    /// Relays to include when dialing; lighthouses that failed their
    /// identity check are removed.
    relays: Arc<RwLock<Vec<RelayUrl>>>,
    /// Signalled when the set of network interfaces changed.
    network_changed: Arc<tokio::sync::Notify>,
    /// What each member said it runs, in either direction.
    versions: Arc<RwLock<HashMap<Identity, crate::MemberVersion>>>,
    /// The live connection to each member. One connection serves both
    /// directions, whichever side opened it; the newest one wins.
    live: Arc<RwLock<HashMap<Identity, MemberConn>>>,
    /// Starts serving requests on a connection; set by [`Transport::serve`].
    serve_on: Arc<std::sync::OnceLock<ServeOn>>,
    /// Machines that are not members but were noticed.
    unknown: Arc<crate::unknown::UnknownList>,
    /// Members already reported as turned away, to say it once.
    turned_away: Arc<std::sync::Mutex<std::collections::HashSet<Identity>>>,
    /// What this machine calls itself in hellos.
    name: Arc<RwLock<Option<String>>>,
    /// Connections to lighthouses coming and going, for whoever takes them.
    relay_events: RelayEvents,
    /// Whether members are looked for on the local network.
    mdns: bool,
    /// The protocol version said in hellos; only tests change it.
    protocol: Arc<std::sync::atomic::AtomicU16>,
}

fn parse_relay(url: &str) -> Result<RelayUrl, NetError> {
    url.parse::<RelayUrl>()
        .map_err(|e| NetError::Bind(format!("bad lighthouse URL {url}: {e}")))
}

impl Transport {
    pub async fn bind(config: TransportConfig) -> Result<Self, NetError> {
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
            Role::Outbound => builder,
            Role::Member => builder.alpns(vec![ALPN.to_vec()]),
            Role::Lighthouse => builder.alpns(vec![ALPN_LIGHTHOUSE.to_vec()]),
        };
        if let Some(addr) = config.bind {
            builder = builder.bind_addr(addr).map_err(|e| bind_err(&e))?;
        }
        let mdns_on = config.mdns;
        // Built here, not by the endpoint, so discoveries can be reported.
        let mut mdns = None;
        if config.mdns {
            let own_id = SecretKey::from_bytes(&config.secret.ed25519_seed()).public();
            match crate::lan::LanLookup::spawn(own_id, config.secret.identity().to_string()) {
                Ok((lookup, events)) => {
                    builder = builder.address_lookup(lookup.clone());
                    mdns = Some((lookup, events));
                }
                Err(e) => warn!(error = %e, "local network discovery (mDNS) is unavailable"),
            }
        }
        let endpoint = builder.bind().await.map_err(|e| bind_err(&e))?;
        let network_changed = Arc::new(tokio::sync::Notify::new());
        let unknown = Arc::new(crate::unknown::UnknownList::default());
        let (relay_tx, relay_rx) = tokio::sync::mpsc::unbounded_channel();
        let relay_events: RelayEvents = Arc::new(std::sync::Mutex::new(Some(relay_rx)));
        if !matches!(config.role, Role::Lighthouse) {
            tokio::spawn(watch_relays(endpoint.clone(), relay_tx));
        }
        let mut lookup = None;
        if let Some((mdns, events)) = mdns {
            tokio::spawn(report_local_discoveries(
                events,
                config.trusted.clone(),
                unknown.clone(),
            ));
            lookup = Some(mdns);
        }
        if !matches!(config.role, Role::Lighthouse) {
            tokio::spawn(watch_network(
                endpoint.clone(),
                network_changed.clone(),
                lookup,
            ));
        }
        debug!(identity = %config.secret.identity(), sockets = ?endpoint.bound_sockets(), "endpoint bound");

        Ok(Self {
            endpoint,
            secret: config.secret,
            trusted: Arc::new(config.trusted),
            relays: Arc::new(RwLock::new(urls)),
            network_changed,
            versions: Arc::default(),
            live: Arc::default(),
            serve_on: Arc::default(),
            unknown,
            turned_away: Arc::default(),
            name: Arc::default(),
            relay_events,
            mdns: mdns_on,
            protocol: Arc::new(std::sync::atomic::AtomicU16::new(
                compadrix_core::wire::PROTOCOL_VERSION,
            )),
        })
    }

    /// Pretend to speak another protocol version. For tests.
    #[doc(hidden)]
    pub fn speak_protocol(&self, version: u16) {
        self.protocol
            .store(version, std::sync::atomic::Ordering::Relaxed);
    }

    /// The stream of lighthouse connections coming and going. There is one;
    /// the first caller gets it.
    #[must_use]
    pub fn relay_events(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<RelayEvent>> {
        self.relay_events.lock().ok()?.take()
    }

    /// Machines that are not members but were noticed: they tried to
    /// connect and proved their key, or announced it on the local network.
    #[must_use]
    pub fn unknown(&self) -> Vec<crate::Unknown> {
        self.unknown.list()
    }

    /// Put back what was noticed before a restart.
    pub fn restore_unknown(&self, list: Vec<crate::Unknown>) {
        self.unknown.restore(list);
    }

    /// What this machine calls itself to the members it talks to, such as
    /// its host name. Shown to them next to its key; nothing depends on it.
    pub fn set_name(&self, name: &str) {
        if let Ok(mut slot) = self.name.write() {
            *slot = handshake::plain(name.to_owned(), 63);
        }
    }

    fn own_name(&self) -> Option<String> {
        self.name.read().ok().and_then(|n| n.clone())
    }

    /// The live connection to `member`, if there is one, whichever side
    /// opened it.
    #[must_use]
    pub fn existing(&self, member: &Identity) -> Option<MemberConn> {
        self.live
            .read()
            .ok()?
            .get(member)
            .filter(|c| c.is_alive())
            .cloned()
    }

    /// Answer requests with `handler`, on connections members open to this
    /// member and on the ones it opens itself. Call before the first
    /// [`Transport::connect`]; [`Transport::serve`] then accepts connections.
    pub fn set_handler<H: Handler>(&self, handler: Arc<H>) {
        let serve = ServeOn(Arc::new(move |conn, member| {
            tokio::spawn(rpc::serve_connection(conn, member, handler.clone()));
        }));
        let _ = self.serve_on.set(serve);
    }

    /// What probing the lighthouses says about this machine's network.
    #[must_use]
    pub fn reach(&self) -> Reach {
        let local_discovery = if self.mdns {
            crate::lan::interfaces().into_iter().collect()
        } else {
            Vec::new()
        };
        let Some(report) = self.endpoint.net_report().get() else {
            return Reach {
                local_discovery,
                ..Reach::default()
            };
        };
        Reach {
            checked: true,
            udp_v4: report.udp_v4,
            udp_v6: report.udp_v6,
            public_v4: report.global_v4.map(SocketAddr::V4),
            public_v6: report.global_v6.map(SocketAddr::V6),
            address_varies: report.mapping_varies_by_dest_ipv4,
            captive_portal: report.captive_portal,
            local_discovery,
        }
    }

    /// What a member said it runs the last time it said hello, whether
    /// it could then be worked with or not.
    #[must_use]
    pub fn member_version(&self, member: &Identity) -> Option<crate::MemberVersion> {
        self.versions.read().ok()?.get(member).cloned()
    }

    /// Resolves each time the set of network interfaces has changed (a
    /// network joined or left).
    pub async fn network_changed(&self) {
        self.network_changed.notified().await;
    }

    /// Addresses this member is reachable on (for tests and status).
    #[must_use]
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    #[must_use]
    pub fn identity(&self) -> Identity {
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

    /// Start or stop dialing members through the lighthouse at `url`.
    pub fn set_relay_trusted(&self, url: &str, trusted: bool) {
        let (Ok(url), Ok(mut relays)) = (parse_relay(url), self.relays.write()) else {
            return;
        };
        relays.retain(|r| *r != url);
        if trusted {
            relays.push(url);
        }
    }

    /// Connect to a trusted member and run the hybrid handshake.
    ///
    /// `addrs` are known direct addresses; mDNS is used in addition when
    /// configured, and lighthouse relays when `use_relay` is set.
    pub async fn connect(
        &self,
        member: &Identity,
        addrs: &[SocketAddr],
        use_relay: bool,
    ) -> Result<MemberConn, NetError> {
        if !self.trusted.contains_key(member) {
            return Err(NetError::Untrusted);
        }
        // A connection the member opened to this member serves as well.
        if let Some(conn) = self.existing(member) {
            return Ok(conn);
        }
        let id = EndpointId::from_bytes(&member.ed25519)
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let mut addr = EndpointAddr::new(id);
        for a in addrs {
            addr = addr.with_ip_addr(*a);
        }
        if use_relay {
            for relay in self.dial_relays() {
                addr = addr.with_relay_url(relay);
            }
        }

        let name = self.trusted.get(member).cloned().unwrap_or_default();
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

        let protocol = self.protocol.load(std::sync::atomic::Ordering::Relaxed);
        let outcome = handshake::dial(
            &conn,
            &self.secret,
            &self.trusted,
            protocol,
            self.own_name().as_deref(),
        )
        .await;
        // The member dialed is the one that answered: its transport key is
        // checked by the connection itself.
        remember_version(&self.versions, *member, &outcome);
        match outcome {
            Ok(auth) if auth.identity == *member => {
                let conn = MemberConn {
                    conn,
                    identity: auth.identity,
                    software: auth.software,
                };
                info!(member = %name, path = %describe_path(conn.path().as_ref()), "connected");
                tokio::spawn(report_path_changes(conn.clone(), name));
                if let Ok(mut live) = self.live.write() {
                    live.insert(*member, conn.clone());
                }
                // The member may ask over this connection too.
                if let Some(serve) = self.serve_on.get() {
                    (serve.0)(conn.conn.clone(), *member);
                }
                Ok(conn)
            }
            Ok(_) => {
                conn.close(1u32.into(), b"wrong identity");
                Err(NetError::Handshake(
                    "member authenticated as a different identity".into(),
                ))
            }
            Err(e) => {
                // The other side hung up on the hello without answering.
                // It says "rejected" for a machine it does not list and,
                // in versions before 1.8, also for a protocol it does not
                // speak; from here the two cannot be told apart.
                let refused = matches!(
                    conn.close_reason(),
                    Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
                        if &close.reason[..] == b"rejected"
                );
                conn.close(1u32.into(), b"handshake failed");
                Err(if refused && !matches!(e, NetError::Incompatible { .. }) {
                    NetError::Refused
                } else {
                    e
                })
            }
        }
    }

    /// Accept connections and serve `handler` until the endpoint closes.
    pub async fn serve<H: Handler>(&self, handler: Arc<H>) {
        self.set_handler(handler.clone());
        while let Some(incoming) = self.endpoint.accept().await {
            let (secret, trusted, handler) =
                (self.secret.clone(), self.trusted.clone(), handler.clone());
            let versions = self.versions.clone();
            let live = self.live.clone();
            let (unknown, turned_away) = (self.unknown.clone(), self.turned_away.clone());
            let own_name = self.own_name();
            let protocol = self.protocol.load(std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(conn) => conn,
                    Err(e) => {
                        debug!(error = %e, "incoming connection did not complete");
                        return;
                    }
                };
                // A machine that is not a member gets a hearing, within
                // limits: it may be a newcomer the user wants to add.
                let stranger = !handshake::ed25519_trusted(&conn, &trusted);
                let outcome = handshake::accept(
                    &conn,
                    &secret,
                    &trusted,
                    protocol,
                    own_name.as_deref(),
                    stranger && unknown.may_hear(),
                )
                .await;
                // Whoever holds this transport key and passed the check, or
                // was told apart only by its protocol version, is a member.
                if let Some(id) = trusted
                    .keys()
                    .find(|id| id.ed25519 == *conn.remote_id().as_bytes())
                {
                    remember_version(&versions, *id, &outcome);
                }
                match outcome {
                    Ok(member) => {
                        let name = trusted.get(&member.identity).cloned().unwrap_or_default();
                        if let Ok(mut told) = turned_away.lock() {
                            told.remove(&member.identity);
                        }
                        info!(member = %name, "member connected to this one");
                        // This member asks the member over the same connection.
                        if let Ok(mut live) = live.write() {
                            live.insert(
                                member.identity,
                                MemberConn {
                                    conn: conn.clone(),
                                    identity: member.identity,
                                    software: member.software.clone(),
                                },
                            );
                        }
                        handler.connected(member.identity).await;
                        rpc::serve_connection(conn, member.identity, handler).await;
                    }
                    // Anyone can reach the socket; strangers are routine.
                    Err(NetError::Untrusted) => {
                        debug!("turned away a connection from an unknown key");
                        conn.close(1u32.into(), b"rejected");
                    }
                    Err(NetError::Unknown {
                        identity,
                        name,
                        software,
                    }) => {
                        let path = MemberConn {
                            conn: conn.clone(),
                            identity,
                            software: None,
                        }
                        .path();
                        let at = crate::unknown::now();
                        let new = unknown.note(crate::Unknown {
                            identity: identity.to_string(),
                            name: name.clone(),
                            version: software,
                            checked: true,
                            path: match &path {
                                Some(p) if !p.direct => "relay",
                                _ => "direct",
                            }
                            .to_owned(),
                            addr: path.map(|p| p.addr),
                            first_seen: at,
                            last_seen: at,
                            times: 1,
                        });
                        if new {
                            info!(
                                name = name.as_deref().unwrap_or("(none)"),
                                key = %identity,
                                "a machine that is not a member tried to connect (`compadrix seen` lists them)"
                            );
                        }
                        conn.close(1u32.into(), b"rejected");
                    }
                    Err(e @ NetError::Incompatible { .. }) => {
                        let member = trusted
                            .iter()
                            .find(|(id, _)| id.ed25519 == *conn.remote_id().as_bytes());
                        // Said once per member, not on each of its attempts.
                        let first = member.is_none_or(|(id, _)| {
                            turned_away.lock().is_ok_and(|mut told| told.insert(*id))
                        });
                        let name = member.map(|(_, name)| name.clone()).unwrap_or_default();
                        if first {
                            warn!(member = %name, reason = %e, "turned a member away");
                        } else {
                            debug!(member = %name, "turned the member away again");
                        }
                        conn.close(1u32.into(), b"incompatible");
                    }
                    Err(e) => {
                        warn!(error = %e, "a member failed to authenticate");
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
        pinned: &Identity,
    ) -> Result<Option<String>, NetError> {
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

/// Keep what a hello told us about the other side's version.
fn remember_version(
    versions: &RwLock<HashMap<Identity, crate::MemberVersion>>,
    member: Identity,
    outcome: &Result<handshake::Authenticated, NetError>,
) {
    let said = match outcome {
        Ok(auth) => crate::MemberVersion {
            name: auth.name.clone(),
            software: auth.software.clone(),
            protocol: auth.protocol,
        },
        Err(NetError::Incompatible { software, protocol }) => crate::MemberVersion {
            name: None,
            software: software.clone(),
            protocol: *protocol,
        },
        // Nothing verified was said.
        Err(_) => return,
    };
    if let Ok(mut versions) = versions.write() {
        versions.insert(member, said);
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
async fn report_path_changes(conn: MemberConn, name: String) {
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

/// How often the set of network interfaces is looked at.
const NETWORK_CHECK: Duration = Duration::from_secs(15);

/// Notice when a network is joined or left (Wi-Fi coming up, a cable, a
/// dock): have the endpoint look at its paths again, move local discovery
/// to the new interfaces, and let the daemon reconnect to the members.
async fn watch_network(
    endpoint: Endpoint,
    changed: Arc<tokio::sync::Notify>,
    lookup: Option<crate::lan::LanLookup>,
) {
    let mut known = crate::lan::interfaces();
    let mut check = tokio::time::interval(NETWORK_CHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !endpoint.is_closed() {
        check.tick().await;
        let Ok(current) = tokio::task::spawn_blocking(crate::lan::interfaces).await else {
            continue;
        };
        if current == known {
            continue;
        }
        debug!(before = ?known, now = ?current, "network interfaces changed");
        known = current.clone();
        if let Some(lookup) = &lookup {
            lookup.set_interfaces(current);
        }
        endpoint.network_change().await;
        changed.notify_waiters();
    }
}

/// Say which members are found on the local network, and when they go.
async fn report_local_discoveries(
    mut events: tokio::sync::mpsc::Receiver<crate::lan::LanEvent>,
    trusted: HashMap<Identity, String>,
    unknown: Arc<crate::unknown::UnknownList>,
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
            LanEvent::Found {
                id,
                mut addrs,
                identity,
            } => {
                addrs.sort();
                match name_of(&id) {
                    Some(name) => {
                        if seen.get(&id) != Some(&addrs) {
                            info!(member = %name, addresses = ?addrs, "found a member on the local network (mDNS)");
                            seen.insert(id, addrs);
                        }
                    }
                    None => {
                        // Other software uses the same mDNS service; only a
                        // record that carries a compadrix identity matching
                        // its transport key is a compadrix machine.
                        let claimed = identity
                            .as_deref()
                            .and_then(|text| text.parse::<Identity>().ok())
                            .filter(|claimed| claimed.ed25519 == *id.as_bytes());
                        let Some(claimed) = claimed else { continue };
                        let at = crate::unknown::now();
                        let new = unknown.note(crate::Unknown {
                            identity: claimed.to_string(),
                            name: None,
                            version: None,
                            checked: false,
                            path: "lan".to_owned(),
                            // An address on a network shared with this
                            // machine says most about where it is.
                            addr: addrs
                                .iter()
                                .find(|a| matches!(a.ip(), std::net::IpAddr::V4(ip) if ip.is_private()))
                                .or(addrs.first())
                                .map(|a| a.ip().to_string()),
                            first_seen: at,
                            last_seen: at,
                            times: 0,
                        });
                        if new {
                            info!(
                                key = %claimed,
                                "a machine that is not a member is on the local network (`compadrix seen` lists them)"
                            );
                        }
                    }
                }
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

/// An authenticated connection to a member.
#[derive(Debug, Clone)]
pub struct MemberConn {
    conn: Connection,
    identity: Identity,
    software: Option<String>,
}

impl MemberConn {
    #[must_use]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// The compadrix version the other side says it runs.
    #[must_use]
    pub fn software(&self) -> Option<&str> {
        self.software.as_deref()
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

    /// Ask the member what it offers. The announcements are **unverified**:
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

    /// Ask the member for the derivation a build it offers was made from.
    /// `None` when it does not have it. A member older than 1.9.3 does not
    /// know the question and closes the stream, which reads as an error.
    pub async fn derivation(&self, hash: StoreHash) -> Result<Option<Vec<u8>>, NetError> {
        let run = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|e| NetError::Stream(e.to_string()))?;
            frame::write(&mut send, &Request::Derivation { hash }).await?;
            send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
            frame::read(&mut recv, MAX_DERIVATION_FRAME).await
        };
        tokio::time::timeout(REQUEST_TIMEOUT, run)
            .await
            .map_err(|_| NetError::Timeout("derivation"))?
    }

    /// Tell the member that this member's list of published builds changed.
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
    /// member announced, or `None` if the member does not publish `hash`.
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
