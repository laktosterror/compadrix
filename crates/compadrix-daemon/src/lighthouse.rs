//! The lighthouse: an iroh relay that helps nodes find each other, punch
//! through NAT, and (as a fallback) forwards their end-to-end encrypted
//! packets. It has no node configuration and never sees plaintext.
//!
//! Layout: the relay listens on loopback only. Public sockets belong to the
//! metering proxy ([`crate::meter`]), which enforces per-source limits.
//! A small endpoint registered with the relay proves the lighthouse's own
//! hybrid identity to nodes that pin it.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
};

use anyhow::{Context as _, Result};
use compadrix_core::NodeIdentity;
use compadrix_crypto::SecretIdentity;
use compadrix_net::{Node, NodeConfig, RelaySpec, Role};
use iroh_relay::server::{
    Access, AccessControl, CertConfig, ClientRateLimit, ClientRequest, QuicConfig, RelayConfig,
    Server, ServerConfig, TlsConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio::{net::TcpListener, task::JoinSet};
use tracing::{info, warn};

use crate::{
    IDENTITY_FILE,
    config::{LighthouseConfig, LighthouseTls, read_secret_file},
    meter::{self, Limits, Meter},
};

fn tls_server_config(tls: &LighthouseTls) -> Result<rustls::ServerConfig> {
    let certs = CertificateDer::pem_file_iter(&tls.cert)
        .with_context(|| format!("reading {}", tls.cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", tls.cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .with_context(|| format!("reading {}", tls.key.display()))?;
    // Same hybrid groups as nodes: ML-KEM-1024 with compadrix peers,
    // X25519MLKEM768 with clients that only support the standard group.
    rustls::ServerConfig::builder_with_provider(compadrix_net::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 unavailable")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid certificate or key")
}

/// Admits every client, or only those presenting the shared token.
#[derive(Debug)]
struct TokenGate(Option<String>);

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl AccessControl for TokenGate {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        match &self.0 {
            None => Access::Allow,
            Some(expected) => {
                let given = request.auth_token().unwrap_or_default();
                if constant_time_eq(given.as_bytes(), expected.as_bytes()) {
                    Access::Allow
                } else {
                    Access::Deny {
                        reason: Some("missing or wrong access token".into()),
                    }
                }
            }
        }
    }
}

/// A running lighthouse.
#[derive(Debug)]
pub struct Lighthouse {
    server: Server,
    node: Node,
    tasks: JoinSet<()>,
    identity: NodeIdentity,
    http_addr: SocketAddr,
    https_addr: Option<SocketAddr>,
    meter: Arc<Meter>,
}

/// What `compadrix status` shows on a lighthouse.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LighthouseOwnStatus {
    pub identity: String,
    pub http: SocketAddr,
    pub https: Option<SocketAddr>,
    pub quic: Option<SocketAddr>,
    /// Whether the identity endpoint is registered with the relay, so
    /// members that pin this lighthouse can verify it.
    pub identity_service_ready: bool,
    /// Connections open through the public sockets right now. Behind a
    /// reverse proxy these include its pooled keep-alive connections.
    pub open_connections: u64,
}

impl Lighthouse {
    /// The lighthouse's view of itself, for `compadrix status`.
    #[must_use]
    pub fn status(&self) -> LighthouseOwnStatus {
        LighthouseOwnStatus {
            identity: self.identity.to_string(),
            http: self.http_addr,
            https: self.https_addr,
            quic: self.server.quic_addr(),
            identity_service_ready: self.node.online(),
            open_connections: self.meter.open_connections(),
        }
    }

    /// The identity nodes can pin (`lighthouses.<name>.key`).
    #[must_use]
    pub const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// Public plain-HTTP address.
    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Public HTTPS address, when TLS is configured.
    #[must_use]
    pub const fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.tasks.shutdown().await;
        self.node.close().await;
        self.server.shutdown().await.context("stopping relay")
    }
}

fn loopback_listener() -> Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Start the lighthouse. Its identity lives in `state_dir`.
pub async fn spawn(config: &LighthouseConfig, state_dir: &Path) -> Result<Lighthouse> {
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("creating {}", state_dir.display()))?;
    let secret = Arc::new(
        SecretIdentity::load_or_create(&state_dir.join(IDENTITY_FILE))
            .context("loading lighthouse identity")?,
    );
    let token = config
        .token_file
        .as_deref()
        .map(|f| read_secret_file(f).with_context(|| format!("reading {}", f.display())))
        .transpose()?;

    // The relay proper, on loopback.
    let mut relay = RelayConfig::from_http_listener(loopback_listener()?)?;
    relay.access = Arc::new(TokenGate(token.clone()));
    if let Some(rate) = config.rate_limit_bytes_per_sec.and_then(NonZeroU32::new) {
        relay.limits.client_rx = Some(ClientRateLimit::new(rate));
    }
    let mut server = ServerConfig::default();
    let mut tls_cert = None;
    if let Some(tls) = &config.tls {
        let server_config = tls_server_config(tls)?;
        tls_cert = CertificateDer::pem_file_iter(&tls.cert)
            .ok()
            .and_then(|mut certs| certs.next())
            .and_then(Result::ok)
            .map(|c| c.to_vec());
        relay.tls = Some(TlsConfig::from_https_listener(
            loopback_listener()?,
            CertConfig::Manual { server_config },
        )?);
        server.quic = Some(QuicConfig::new(tls.quic_bind));
    }
    server.relay = Some(relay);
    let server = Server::spawn(server)
        .await
        .context("starting relay server")?;
    let inner_http = server.http_addr().context("relay has no HTTP listener")?;
    // With TLS on, the relay protocol is only served over HTTPS; reach it on
    // loopback and pin our own certificate, since its name cannot match.
    let (own_relay, own_cert) = match (&tls_cert, server.https_addr()) {
        (Some(der), Some(https)) => (format!("https://{https}"), Some(der.clone())),
        _ => (format!("http://{inner_http}"), None),
    };

    // Public sockets: the metering proxy.
    let meter = Arc::new(Meter::new(Limits {
        quota_bytes_per_day: config.quota_bytes_per_day,
        max_connections_per_ip: config.max_connections_per_ip,
    }));
    let mut tasks = JoinSet::new();
    let http = TcpListener::bind(config.http_bind)
        .await
        .with_context(|| format!("binding {}", config.http_bind))?;
    let http_addr = http.local_addr()?;
    tasks.spawn(meter::serve(http, inner_http, meter.clone()));
    let mut https_addr = None;
    if let (Some(tls), Some(inner_https)) = (&config.tls, server.https_addr()) {
        let https = TcpListener::bind(tls.https_bind)
            .await
            .with_context(|| format!("binding {}", tls.https_bind))?;
        https_addr = Some(https.local_addr()?);
        tasks.spawn(meter::serve(https, inner_https, meter.clone()));
    }

    // The identity endpoint, registered with our own relay over loopback.
    let node = Node::bind(NodeConfig {
        secret: secret.clone(),
        trusted: HashMap::new(),
        role: Role::Lighthouse,
        bind: None,
        relays: vec![RelaySpec {
            url: own_relay,
            token,
        }],
        extra_roots: vec![],
        pinned_relay_cert: own_cert,
        mdns: false,
    })
    .await
    .context("starting lighthouse identity endpoint")?;
    let proving = node.clone();
    tasks.spawn(async move { proving.serve_lighthouse_identity().await });
    // Members that pin this lighthouse can only verify it once this endpoint
    // has registered with the relay; say clearly whether that happened.
    let registering = node.clone();
    tasks.spawn(async move {
        if registering
            .wait_online(std::time::Duration::from_secs(20))
            .await
        {
            info!("identity service ready: members that pin this lighthouse can verify it");
        } else {
            warn!(
                "identity service could not register with the relay: \
                 members that pin this lighthouse will not be able to verify it"
            );
        }
    });

    info!(
        identity = %secret.identity(),
        http = %http_addr,
        https = ?https_addr,
        quic = ?server.quic_addr(),
        "lighthouse ready"
    );
    Ok(Lighthouse {
        server,
        node,
        tasks,
        identity: secret.identity(),
        http_addr,
        https_addr,
        meter,
    })
}
