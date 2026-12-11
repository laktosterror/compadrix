//! Two in-process nodes over real QUIC on localhost.

use std::{collections::HashMap, io::Cursor, net::SocketAddr, sync::Arc};

use compadrix_core::{
    Manifest, ManifestEntry, NodeIdentity, StoreHash,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_net::{Handler, NarReader, NetError, Node, NodeConfig, Role, verify_announcement};
use tokio::io::AsyncReadExt as _;

struct TestHandler {
    secret: Arc<SecretIdentity>,
    manifest: Manifest,
    nar: Vec<u8>,
    /// Sign with this identity instead (to simulate a forged manifest).
    forge_with: Option<Arc<SecretIdentity>>,
}

impl Handler for TestHandler {
    async fn announcements(&self) -> Vec<Announcement> {
        let bytes = self.manifest.encode();
        let signer = self.forge_with.as_ref().unwrap_or(&self.secret);
        let signature = signer.sign(DOMAIN_MANIFEST, &bytes);
        vec![Announcement {
            publisher: self.secret.identity(),
            mldsa87_public: self.secret.mldsa87_public().to_vec(),
            manifest: SignedManifest { bytes, signature },
            have: self
                .manifest
                .entries
                .iter()
                .map(|e| e.path.hash())
                .collect(),
        }]
    }

    async fn nar(&self, hash: StoreHash, _from: NodeIdentity) -> Option<(u64, NarReader)> {
        self.manifest.get(hash)?;
        Some((
            self.nar.len() as u64,
            Box::pin(Cursor::new(self.nar.clone())),
        ))
    }

    async fn notified(&self, _from: NodeIdentity) {}
}

fn manifest(nar: &[u8]) -> Manifest {
    Manifest {
        version: 3,
        entries: vec![ManifestEntry {
            path: "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-myapp-0.1.0"
                .parse()
                .unwrap(),
            nar_hash: [5; 32],
            nar_size: nar.len() as u64,
            references: vec![],
            deriver: None,
            latest: true,
        }],
    }
}

async fn node(
    secret: &Arc<SecretIdentity>,
    trusted: &[&Arc<SecretIdentity>],
    accept: bool,
) -> Node {
    let trusted: HashMap<NodeIdentity, String> = trusted
        .iter()
        .enumerate()
        .map(|(i, s)| (s.identity(), format!("node{i}")))
        .collect();
    Node::bind(NodeConfig {
        secret: secret.clone(),
        trusted,
        role: if accept { Role::Peer } else { Role::Client },
        bind: Some("127.0.0.1:0".parse().unwrap()),
        relays: vec![],
        extra_roots: vec![],
        pinned_relay_cert: None,
        mdns: false,
    })
    .await
    .unwrap()
}

fn spawn_publisher(node: &Node, handler: TestHandler) -> Vec<SocketAddr> {
    let addrs = node.local_addrs();
    let node = node.clone();
    tokio::spawn(async move { node.serve(Arc::new(handler)).await });
    addrs
}

#[tokio::test(flavor = "multi_thread")]
async fn manifest_and_nar_roundtrip() {
    let pub_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let nar: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();

    let publisher = node(&pub_secret, &[&cli_secret], true).await;
    let addrs = spawn_publisher(
        &publisher,
        TestHandler {
            secret: pub_secret.clone(),
            manifest: manifest(&nar),
            nar: nar.clone(),
            forge_with: None,
        },
    );
    let client = node(&cli_secret, &[&pub_secret], false).await;

    let conn = client
        .connect(&pub_secret.identity(), &addrs, true)
        .await
        .unwrap();
    // Each side learned which version the other runs.
    assert_eq!(conn.software(), Some(env!("CARGO_PKG_VERSION")));
    let said = client.peer_version(&pub_secret.identity()).unwrap();
    assert!(said.compatible());
    assert_eq!(said.software.as_deref(), Some(env!("CARGO_PKG_VERSION")));

    let announcements = conn.announcements().await.unwrap();
    assert_eq!(announcements.len(), 1);
    assert_eq!(announcements[0].publisher, pub_secret.identity());
    let got = verify_announcement(&announcements[0]).unwrap();
    assert_eq!(got, manifest(&nar));

    let hash = got.entries[0].path.hash();
    let (size, mut reader) = conn.nar(hash).await.unwrap().unwrap();
    assert_eq!(size, nar.len() as u64);
    let mut body = Vec::new();
    reader.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, nar);

    assert!(conn.nar(StoreHash([9; 20])).await.unwrap().is_none());

    conn.close();
    client.close().await;
    publisher.close().await;
}

/// One connection serves both directions: the member that was dialed asks
/// over the connection the other one opened, without dialing back.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_used_in_both_directions() {
    let a_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let b_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let handler = |secret: &Arc<SecretIdentity>, nar: &[u8]| TestHandler {
        secret: secret.clone(),
        manifest: manifest(nar),
        nar: nar.to_vec(),
        forge_with: None,
    };
    let a = node(&a_secret, &[&b_secret], true).await;
    let a_addrs = spawn_publisher(&a, handler(&a_secret, b"from a"));
    // B answers requests too, but nobody is given its address.
    let b = node(&b_secret, &[&a_secret], false).await;
    b.set_handler(Arc::new(handler(&b_secret, b"from b")));

    assert!(a.existing(&b_secret.identity()).is_none());
    let to_a = b
        .connect(&a_secret.identity(), &a_addrs, true)
        .await
        .unwrap();
    assert_eq!(
        to_a.announcements().await.unwrap()[0].publisher,
        a_secret.identity()
    );

    // A reaches B over that same connection: it has no address to dial.
    let mut to_b = None;
    for _ in 0..50 {
        to_b = a.existing(&b_secret.identity());
        if to_b.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(to_b.is_some(), "the accepted connection is known to A");
    let to_b = a.connect(&b_secret.identity(), &[], false).await.unwrap();
    let from_b = to_b.announcements().await.unwrap();
    assert_eq!(from_b[0].publisher, b_secret.identity());
    // And B, asked to connect again, reuses it instead of dialing.
    let again = b.connect(&a_secret.identity(), &[], false).await.unwrap();
    assert!(again.is_alive());

    a.close().await;
    b.close().await;
}

/// Two members that trust each other but speak different protocol
/// versions do not work together, and each can say what the other runs.
#[tokio::test(flavor = "multi_thread")]
async fn another_protocol_version_is_incompatible_and_named() {
    let pub_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let publisher = node(&pub_secret, &[&cli_secret], true).await;
    let addrs = spawn_publisher(
        &publisher,
        TestHandler {
            secret: pub_secret.clone(),
            manifest: manifest(b"x"),
            nar: b"x".to_vec(),
            forge_with: None,
        },
    );
    let client = node(&cli_secret, &[&pub_secret], false).await;
    let theirs = compadrix_core::wire::PROTOCOL_VERSION + 1;
    client.speak_protocol(theirs);

    let err = client
        .connect(&pub_secret.identity(), &addrs, true)
        .await
        .unwrap_err();
    // The dialing side is told, with the version the other one runs.
    match &err {
        NetError::Incompatible { software, protocol } => {
            assert_eq!(software.as_deref(), Some(env!("CARGO_PKG_VERSION")));
            assert_eq!(*protocol, compadrix_core::wire::PROTOCOL_VERSION);
        }
        other => panic!("expected an incompatible version, got {other}"),
    }
    assert!(err.to_string().contains("update all members together"));

    // The accepting side remembers what the dialer said too.
    let mut said = None;
    for _ in 0..50 {
        said = publisher.peer_version(&cli_secret.identity());
        if said.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let said = said.expect("the accepting side saw the hello");
    assert!(!said.compatible());
    assert_eq!(said.protocol, theirs);
    assert_eq!(said.software.as_deref(), Some(env!("CARGO_PKG_VERSION")));

    client.close().await;
    publisher.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_client_is_rejected() {
    let pub_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let stranger = Arc::new(SecretIdentity::from_master([3; 32]));

    // Publisher trusts only `cli_secret`.
    let publisher = node(&pub_secret, &[&cli_secret], true).await;
    let addrs = spawn_publisher(
        &publisher,
        TestHandler {
            secret: pub_secret.clone(),
            manifest: manifest(b"x"),
            nar: b"x".to_vec(),
            forge_with: None,
        },
    );
    let client = node(&stranger, &[&pub_secret], false).await;
    client.set_name("new-laptop");
    assert!(publisher.unknown().is_empty());
    for _ in 0..2 {
        assert!(
            client
                .connect(&pub_secret.identity(), &addrs, true)
                .await
                .is_err()
        );
    }
    // It learned nothing about the publisher.
    assert!(client.peer_version(&pub_secret.identity()).is_none());

    // The publisher noted who knocked: the key, proven by a signature, and
    // what the machine calls itself. One entry, however often it tries.
    let mut seen = Vec::new();
    for _ in 0..50 {
        seen = publisher.unknown();
        if seen.first().is_some_and(|u| u.times == 2) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(seen.len(), 1, "{seen:?}");
    let knock = &seen[0];
    assert_eq!(knock.identity, stranger.identity().to_string());
    assert_eq!(knock.name.as_deref(), Some("new-laptop"));
    assert_eq!(knock.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert!(
        knock.checked && knock.path == "direct" && knock.times == 2,
        "{knock:?}"
    );

    client.close().await;
    publisher.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn same_ed25519_wrong_mldsa_is_rejected() {
    // The client pins an identity with the publisher's real Ed25519 key but a
    // different ML-DSA fingerprint: TLS succeeds, the hybrid handshake must not.
    let pub_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let other = SecretIdentity::from_master([4; 32]);

    let publisher = node(&pub_secret, &[&cli_secret], true).await;
    let addrs = spawn_publisher(
        &publisher,
        TestHandler {
            secret: pub_secret.clone(),
            manifest: manifest(b"x"),
            nar: b"x".to_vec(),
            forge_with: None,
        },
    );

    let pinned = NodeIdentity {
        ed25519: pub_secret.identity().ed25519,
        pq_hash: other.identity().pq_hash,
    };
    let client = Node::bind(NodeConfig {
        secret: cli_secret.clone(),
        trusted: HashMap::from([(pinned, "publisher".to_owned())]),
        role: Role::Client,
        bind: Some("127.0.0.1:0".parse().unwrap()),
        relays: vec![],
        extra_roots: vec![],
        pinned_relay_cert: None,
        mdns: false,
    })
    .await
    .unwrap();
    let err = client.connect(&pinned, &addrs, true).await.unwrap_err();
    assert!(matches!(err, NetError::Untrusted), "{err}");

    client.close().await;
    publisher.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_manifest_is_rejected() {
    let pub_secret = Arc::new(SecretIdentity::from_master([1; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([2; 32]));
    let forger = Arc::new(SecretIdentity::from_master([5; 32]));

    let publisher = node(&pub_secret, &[&cli_secret], true).await;
    let addrs = spawn_publisher(
        &publisher,
        TestHandler {
            secret: pub_secret.clone(),
            manifest: manifest(b"x"),
            nar: b"x".to_vec(),
            forge_with: Some(forger),
        },
    );
    let client = node(&cli_secret, &[&pub_secret], false).await;
    let conn = client
        .connect(&pub_secret.identity(), &addrs, true)
        .await
        .unwrap();
    let announcements = conn.announcements().await.unwrap();
    assert!(matches!(
        verify_announcement(&announcements[0]),
        Err(NetError::Manifest(_))
    ));

    client.close().await;
    publisher.close().await;
}
