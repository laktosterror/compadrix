//! Client-side policy: manifest rollback protection across restarts.

use std::{
    collections::HashMap,
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use compadrix_core::{
    Manifest, ManifestEntry, NodeIdentity, StoreHash, StorePath,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::peers::{PeerSettings, PeerSpec, Peers};
use compadrix_net::{Handler, NarReader, Node, NodeConfig, Role};

const A: &str = "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-myapp-0.1.0";
const B: &str = "/nix/store/80v5n8kdfxhrgn0rfy5g7rda17702pj4-mytool-0.1.0";
/// Only listed by manifest versions other than 100.
const C: &str = "/nix/store/rwq5g353fxhrgn0rfy5g7rda17702pj4-mylib-0.1.0";

struct Versioned {
    secret: Arc<SecretIdentity>,
    version: Arc<AtomicU64>,
}

fn entry(path: &str) -> ManifestEntry {
    ManifestEntry {
        path: path.parse().unwrap(),
        nar_hash: [3; 32],
        nar_size: 4,
        references: vec![],
        deriver: None,
        latest: true,
    }
}

impl Handler for Versioned {
    async fn announcements(&self) -> Vec<Announcement> {
        let version = self.version.load(Ordering::SeqCst);
        let manifest = Manifest {
            version,
            entries: if version == 100 {
                vec![entry(A), entry(B)]
            } else {
                vec![entry(A), entry(B), entry(C)]
            },
        };
        let bytes = manifest.encode();
        let signature = self.secret.sign(DOMAIN_MANIFEST, &bytes);
        vec![Announcement {
            publisher: self.secret.identity(),
            mldsa87_public: self.secret.mldsa87_public().to_vec(),
            manifest: SignedManifest { bytes, signature },
            have: vec![hash(A), hash(B), hash(C)],
        }]
    }
    async fn nar(&self, _hash: StoreHash, _from: NodeIdentity) -> Option<(u64, NarReader)> {
        Some((4, Box::pin(Cursor::new(b"data".to_vec()))))
    }

    async fn notified(&self, _from: NodeIdentity) {}
}

struct Setup {
    publisher: Node,
    pub_secret: Arc<SecretIdentity>,
    cli_secret: Arc<SecretIdentity>,
    addrs: Vec<SocketAddr>,
    version: Arc<AtomicU64>,
    /// What the client accepts from the publisher.
    accept: Vec<String>,
}

async fn bind(me: &Arc<SecretIdentity>, other: &Arc<SecretIdentity>, role: Role) -> Node {
    Node::bind(NodeConfig {
        secret: me.clone(),
        trusted: HashMap::from([(other.identity(), "peer".to_owned())]),
        role,
        bind: Some("127.0.0.1:0".parse().unwrap()),
        relays: vec![],
        extra_roots: vec![],
        pinned_relay_cert: None,
        mdns: false,
    })
    .await
    .unwrap()
}

async fn setup(seed: u8) -> Setup {
    let pub_secret = Arc::new(SecretIdentity::from_master([seed; 32]));
    let cli_secret = Arc::new(SecretIdentity::from_master([seed + 1; 32]));
    let publisher = bind(&pub_secret, &cli_secret, Role::Peer).await;
    let version = Arc::new(AtomicU64::new(100));
    let handler = Arc::new(Versioned {
        secret: pub_secret.clone(),
        version: version.clone(),
    });
    let serving = publisher.clone();
    tokio::spawn(async move { serving.serve(handler).await });
    let addrs = publisher.local_addrs();
    Setup {
        publisher,
        pub_secret,
        cli_secret,
        addrs,
        version,
        accept: vec!["*".into()],
    }
}

async fn peers(s: &Setup, settings: PeerSettings) -> Peers {
    Peers::new(
        bind(&s.cli_secret, &s.pub_secret, Role::Client).await,
        vec![PeerSpec {
            accept: s.accept.clone(),
            name: "pub".into(),
            identity: s.pub_secret.identity(),
            addrs: s.addrs.clone(),
        }],
        vec![],
        settings,
    )
}

fn hash(path: &str) -> StoreHash {
    path.parse::<StorePath>().unwrap().hash()
}

#[tokio::test(flavor = "multi_thread")]
async fn manifest_rollback_is_rejected_across_restarts() {
    let s = setup(21).await;
    let state_dir: PathBuf = std::env::temp_dir().join(format!("cpx-seen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let settings = PeerSettings {
        state_dir: Some(state_dir.clone()),
        ..PeerSettings::default()
    };

    // First daemon lifetime: version 100 is accepted and remembered on disk.
    let first = peers(&s, settings.clone()).await;
    assert!(first.lookup(hash(A)).await.is_some());
    first.close().await;
    let seen: HashMap<String, u64> =
        serde_json::from_slice(&std::fs::read(state_dir.join("seen-versions.json")).unwrap())
            .unwrap();
    assert_eq!(seen[&s.pub_secret.identity().to_string()], 100);

    // "Restart": someone replays an older manifest that lists another path.
    // It is not adopted; the remembered version 100 stays in force.
    s.version.store(99, Ordering::SeqCst);
    let second = peers(&s, settings.clone()).await;
    assert!(
        second.lookup(hash(C)).await.is_none(),
        "rolled-back manifest must be ignored"
    );
    assert!(second.lookup(hash(A)).await.is_some());
    second.close().await;

    // A newer one is accepted.
    s.version.store(101, Ordering::SeqCst);
    let third = peers(&s, settings).await;
    assert!(third.lookup(hash(C)).await.is_some());
    third.close().await;

    s.publisher.close().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_accepted_package_names_are_fetched() {
    // The publisher offers myapp (A), mytool (B) and, from version 101,
    // mylib (C).
    let mut s = setup(41).await;
    s.version.store(101, Ordering::SeqCst);

    // Plain names and a wildcard pattern; mylib is not accepted.
    s.accept = vec!["myapp".into(), "myt*".into()];
    let some = peers(&s, PeerSettings::default()).await;
    assert!(some.lookup(hash(A)).await.is_some());
    assert!(
        some.lookup(hash(B)).await.is_some(),
        "`myt*` should match mytool"
    );
    assert!(
        some.lookup(hash(C)).await.is_none(),
        "mylib is not accepted"
    );
    assert!(some.open_nar(hash(C)).await.unwrap().is_none());
    some.close().await;

    // `*` accepts everything the publisher signs.
    s.accept = vec!["*".into()];
    let all = peers(&s, PeerSettings::default()).await;
    assert!(all.lookup(hash(C)).await.is_some());
    all.close().await;

    // An empty list accepts nothing from that node.
    s.accept = vec![];
    let none = peers(&s, PeerSettings::default()).await;
    assert!(none.lookup(hash(A)).await.is_none());
    none.close().await;

    s.publisher.close().await;
}
