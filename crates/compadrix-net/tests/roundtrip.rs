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
    assert!(
        client
            .connect(&pub_secret.identity(), &addrs, true)
            .await
            .is_err()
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
