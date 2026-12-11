//! Members that know nothing about each other's addresses meet through a
//! lighthouse that has no member configuration.

use std::{
    collections::HashMap,
    io::Cursor,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use compadrix_core::{
    Identity, Manifest, StoreHash,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::{
    config::{LighthouseConfig, LighthouseTls},
    lighthouse::{self, Lighthouse},
    members::{LighthouseSpec, MemberSettings, MemberSpec, Members},
};
use compadrix_net::{
    Handler, MemberConn, NarReader, NetError, RelaySpec, Role, Transport, TransportConfig,
    verify_announcement,
};

async fn version_of(conn: &MemberConn) -> u64 {
    let announcements = conn.announcements().await.unwrap();
    verify_announcement(&announcements[0]).unwrap().version
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cpx-lh-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EmptyBuilder(Arc<SecretIdentity>);

impl Handler for EmptyBuilder {
    async fn announcements(&self) -> Vec<Announcement> {
        let bytes = Manifest {
            version: 9,
            entries: vec![],
        }
        .encode();
        let signature = self.0.sign(DOMAIN_MANIFEST, &bytes);
        vec![Announcement {
            builder: self.0.identity(),
            mldsa87_public: self.0.mldsa87_public().to_vec(),
            manifest: SignedManifest { bytes, signature },
            have: vec![],
        }]
    }
    async fn nar(&self, _hash: StoreHash, _from: Identity) -> Option<(u64, NarReader)> {
        Some((0, Box::pin(Cursor::new(Vec::new()))))
    }

    async fn notified(&self, _from: Identity) {}
}

fn plain_config() -> LighthouseConfig {
    LighthouseConfig {
        http_bind: "127.0.0.1:0".parse().unwrap(),
        tls: None,
        rate_limit_bytes_per_sec: Some(1 << 20),
        token_file: None,
        quota_bytes_per_day: Some(1 << 30),
        max_connections_per_ip: Some(64),
    }
}

async fn transport(
    me: &Arc<SecretIdentity>,
    other: &Arc<SecretIdentity>,
    role: Role,
    relay: RelaySpec,
    extra_roots: Vec<Vec<u8>>,
) -> Transport {
    Transport::bind(TransportConfig {
        secret: me.clone(),
        trusted: HashMap::from([(other.identity(), "member".to_owned())]),
        role,
        bind: Some("127.0.0.1:0".parse().unwrap()),
        relays: vec![relay],
        extra_roots,
        pinned_relay_cert: None,
        mdns: false,
    })
    .await
    .unwrap()
}

fn serve(builder: &Transport, secret: &Arc<SecretIdentity>) {
    let serving = builder.clone();
    let handler = Arc::new(EmptyBuilder(secret.clone()));
    tokio::spawn(async move { serving.serve(handler).await });
}

/// Dial with no address information: the lighthouse is the only way.
/// Registration with the relay takes a moment, so retry briefly.
async fn dial_via_relay(laptop: &Transport, member: &Identity) -> Result<MemberConn, NetError> {
    let mut last = NetError::Timeout("never tried");
    for _ in 0..10 {
        match laptop.connect(member, &[], true).await {
            Ok(conn) => return Ok(conn),
            Err(e) => {
                last = e;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    Err(last)
}

async fn retry_verify(laptop: &Transport, url: &str, key: &Identity) -> Result<(), NetError> {
    let mut last = NetError::Timeout("never tried");
    for _ in 0..10 {
        match laptop.verify_lighthouse(url, key).await {
            Ok(version) => {
                // The lighthouse says which version it runs.
                assert_eq!(version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
                return Ok(());
            }
            Err(e @ (NetError::Untrusted | NetError::Handshake(_))) => return Err(e),
            Err(e) => {
                last = e;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    Err(last)
}

fn secrets() -> (Arc<SecretIdentity>, Arc<SecretIdentity>) {
    (
        Arc::new(SecretIdentity::from_master([11; 32])),
        Arc::new(SecretIdentity::from_master([12; 32])),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_meet_and_verify_pinned_lighthouse() {
    let dir = TempDir::new("plain");
    let lh: Lighthouse = lighthouse::spawn(&plain_config(), &dir.0).await.unwrap();
    let url = format!("http://{}", lh.http_addr());
    let (builder_secret, laptop_secret) = secrets();

    let builder = transport(
        &builder_secret,
        &laptop_secret,
        Role::Member,
        RelaySpec::new(&url),
        vec![],
    )
    .await;
    serve(&builder, &builder_secret);
    let laptop = transport(
        &laptop_secret,
        &builder_secret,
        Role::Outbound,
        RelaySpec::new(&url),
        vec![],
    )
    .await;

    let conn = dial_via_relay(&laptop, &builder_secret.identity())
        .await
        .unwrap();
    assert_eq!(version_of(&conn).await, 9);
    conn.close();

    // The lighthouse proves the identity it printed…
    retry_verify(&laptop, &url, &lh.identity()).await.unwrap();
    // …and cannot pass for a different pinned key, neither a wholly
    // different one nor one that only differs in the ML-DSA half.
    let other = SecretIdentity::from_master([99; 32]).identity();
    assert!(laptop.verify_lighthouse(&url, &other).await.is_err());
    let half = Identity {
        ed25519: lh.identity().ed25519,
        pq_hash: other.pq_hash,
    };
    assert!(matches!(
        retry_verify(&laptop, &url, &half).await,
        Err(NetError::Untrusted)
    ));

    laptop.close().await;
    builder.close().await;
    lh.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn token_is_required_when_configured() {
    let dir = TempDir::new("token");
    let token_file = dir.0.join("token");
    std::fs::write(&token_file, "s3cret-token\n").unwrap();
    let config = LighthouseConfig {
        token_file: Some(token_file),
        ..plain_config()
    };
    let lh = lighthouse::spawn(&config, &dir.0).await.unwrap();
    let url = format!("http://{}", lh.http_addr());
    let (builder_secret, laptop_secret) = secrets();
    let with_token = RelaySpec {
        url: url.clone(),
        token: Some("s3cret-token".into()),
    };

    let builder = transport(
        &builder_secret,
        &laptop_secret,
        Role::Member,
        with_token.clone(),
        vec![],
    )
    .await;
    serve(&builder, &builder_secret);

    // Without the token the relay turns the laptop away: no route.
    let stranger = transport(
        &laptop_secret,
        &builder_secret,
        Role::Outbound,
        RelaySpec::new(&url),
        vec![],
    )
    .await;
    assert!(
        stranger
            .connect(&builder_secret.identity(), &[], true)
            .await
            .is_err()
    );
    stranger.close().await;

    let laptop = transport(
        &laptop_secret,
        &builder_secret,
        Role::Outbound,
        with_token,
        vec![],
    )
    .await;
    let conn = dial_via_relay(&laptop, &builder_secret.identity())
        .await
        .unwrap();
    assert_eq!(version_of(&conn).await, 9);

    conn.close();
    laptop.close().await;
    builder.close().await;
    lh.shutdown().await.unwrap();
}

fn self_signed(dir: &Path) -> (LighthouseTls, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let (cert_file, key_file) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_file, cert.cert.pem()).unwrap();
    std::fs::write(&key_file, cert.signing_key.serialize_pem()).unwrap();
    let tls = LighthouseTls {
        cert: cert_file,
        key: key_file,
        https_bind: "127.0.0.1:0".parse().unwrap(),
        quic_bind: "127.0.0.1:0".parse().unwrap(),
    };
    (tls, cert.cert.der().to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_lighthouse_with_hybrid_key_exchange() {
    let dir = TempDir::new("tls");
    let (tls, root) = self_signed(&dir.0);
    let config = LighthouseConfig {
        tls: Some(tls),
        ..plain_config()
    };
    let lh = lighthouse::spawn(&config, &dir.0).await.unwrap();
    // HTTPS through the metering proxy. Members offer only hybrid post-quantum
    // group (see kx.rs).
    let url = format!("https://{}", lh.https_addr().unwrap());
    let (builder_secret, laptop_secret) = secrets();

    let builder = transport(
        &builder_secret,
        &laptop_secret,
        Role::Member,
        RelaySpec::new(&url),
        vec![root.clone()],
    )
    .await;
    serve(&builder, &builder_secret);
    let laptop = transport(
        &laptop_secret,
        &builder_secret,
        Role::Outbound,
        RelaySpec::new(&url),
        vec![root],
    )
    .await;

    let conn = dial_via_relay(&laptop, &builder_secret.identity())
        .await
        .unwrap();
    assert_eq!(version_of(&conn).await, 9);
    retry_verify(&laptop, &url, &lh.identity()).await.unwrap();
    conn.close();
    laptop.close().await;

    // Without the CA the certificate is not trusted, so there is no route.
    let untrusting = transport(
        &laptop_secret,
        &builder_secret,
        Role::Outbound,
        RelaySpec::new(&url),
        vec![],
    )
    .await;
    assert!(
        untrusting
            .connect(&builder_secret.identity(), &[], true)
            .await
            .is_err()
    );
    untrusting.close().await;

    builder.close().await;
    lh.shutdown().await.unwrap();
}

async fn members_for(
    laptop: Transport,
    builder: &Arc<SecretIdentity>,
    url: &str,
    key: Option<Identity>,
) -> Members {
    Members::new(
        laptop,
        vec![MemberSpec {
            accept: vec!["*".into()],
            name: "pub".into(),
            identity: builder.identity(),
            addrs: vec![],
        }],
        vec![LighthouseSpec {
            name: "vps".into(),
            url: url.to_owned(),
            key,
        }],
        MemberSettings::default(),
    )
}

async fn connected(members: &Members) -> (bool, String) {
    // The first refresh may race the builder's relay registration.
    for _ in 0..3 {
        let status = members.status().await;
        let (builders, lighthouses) = (status.members, status.lighthouses);
        if builders[0].connected {
            return (true, lighthouses[0].identity.to_owned());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let status = members.status().await;
    let (builders, lighthouses) = (status.members, status.lighthouses);
    (builders[0].connected, lighthouses[0].identity.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn pinned_lighthouse_policy() {
    let dir = TempDir::new("policy");
    let lh = lighthouse::spawn(&plain_config(), &dir.0).await.unwrap();
    let url = format!("http://{}", lh.http_addr());
    let (builder_secret, laptop_secret) = secrets();
    let builder = transport(
        &builder_secret,
        &laptop_secret,
        Role::Member,
        RelaySpec::new(&url),
        vec![],
    )
    .await;
    serve(&builder, &builder_secret);
    let fresh = || {
        transport(
            &laptop_secret,
            &builder_secret,
            Role::Outbound,
            RelaySpec::new(&url),
            vec![],
        )
    };
    // Let the builder register with the relay.
    let probe = fresh().await;
    dial_via_relay(&probe, &builder_secret.identity())
        .await
        .unwrap()
        .close();
    probe.close().await;

    // Correct pin: verified, then used.
    let members = members_for(fresh().await, &builder_secret, &url, Some(lh.identity())).await;
    assert_eq!(connected(&members).await, (true, "verified".to_owned()));
    members.close().await;

    // Wrong pin: the lighthouse is rejected and never dialed through.
    let wrong = SecretIdentity::from_master([77; 32]).identity();
    let members = members_for(fresh().await, &builder_secret, &url, Some(wrong)).await;
    let status = members.status().await;
    let (builders, lighthouses) = (status.members, status.lighthouses);
    assert!(!builders[0].connected);
    assert!(
        matches!(lighthouses[0].identity, "mismatch" | "no answer"),
        "{}",
        lighthouses[0].identity
    );
    members.close().await;

    builder.close().await;
    lh.shutdown().await.unwrap();
}
