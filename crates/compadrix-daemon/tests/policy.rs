//! What a member that fetches enforces: a builder's list cannot be rolled back, also across restarts.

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
    Identity, Manifest, ManifestEntry, StoreHash, StorePath,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::members::{MemberSettings, MemberSpec, Members};
use compadrix_net::{Handler, NarReader, Role, Transport, TransportConfig};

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
        // As a 1.8 member does once its last build is withdrawn: no list.
        if version == 0 {
            return Vec::new();
        }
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
            builder: self.secret.identity(),
            mldsa87_public: self.secret.mldsa87_public().to_vec(),
            manifest: SignedManifest { bytes, signature },
            have: vec![hash(A), hash(B), hash(C)],
        }]
    }
    async fn nar(&self, _hash: StoreHash, _from: Identity) -> Option<(u64, NarReader)> {
        Some((4, Box::pin(Cursor::new(b"data".to_vec()))))
    }

    async fn notified(&self, _from: Identity) {}
}

struct Setup {
    builder: Transport,
    builder_secret: Arc<SecretIdentity>,
    laptop_secret: Arc<SecretIdentity>,
    addrs: Vec<SocketAddr>,
    version: Arc<AtomicU64>,
    /// What the laptop accepts from the builder.
    accept: Vec<String>,
}

async fn bind(me: &Arc<SecretIdentity>, other: &Arc<SecretIdentity>, role: Role) -> Transport {
    Transport::bind(TransportConfig {
        secret: me.clone(),
        trusted: HashMap::from([(other.identity(), "member".to_owned())]),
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
    let builder_secret = Arc::new(SecretIdentity::from_master([seed; 32]));
    let laptop_secret = Arc::new(SecretIdentity::from_master([seed + 1; 32]));
    let builder = bind(&builder_secret, &laptop_secret, Role::Member).await;
    let version = Arc::new(AtomicU64::new(100));
    let handler = Arc::new(Versioned {
        secret: builder_secret.clone(),
        version: version.clone(),
    });
    let serving = builder.clone();
    tokio::spawn(async move { serving.serve(handler).await });
    let addrs = builder.local_addrs();
    Setup {
        builder,
        builder_secret,
        laptop_secret,
        addrs,
        version,
        accept: vec!["*".into()],
    }
}

async fn members(s: &Setup, settings: MemberSettings) -> Members {
    Members::new(
        bind(&s.laptop_secret, &s.builder_secret, Role::Outbound).await,
        vec![MemberSpec {
            accept: s.accept.clone(),
            name: "pub".into(),
            identity: s.builder_secret.identity(),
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
    let settings = MemberSettings {
        state_dir: Some(state_dir.clone()),
        ..MemberSettings::default()
    };

    // First daemon lifetime: version 100 is accepted and remembered on disk.
    let first = members(&s, settings.clone()).await;
    assert!(first.lookup(hash(A)).await.is_some());
    first.close().await;
    let seen: HashMap<String, u64> =
        serde_json::from_slice(&std::fs::read(state_dir.join("seen-versions.json")).unwrap())
            .unwrap();
    assert_eq!(seen[&s.builder_secret.identity().to_string()], 100);

    // "Restart": someone replays an older manifest that lists another path.
    // It is not adopted; the remembered version 100 stays in force.
    s.version.store(99, Ordering::SeqCst);
    let second = members(&s, settings.clone()).await;
    assert!(
        second.lookup(hash(C)).await.is_none(),
        "rolled-back manifest must be ignored"
    );
    assert!(second.lookup(hash(A)).await.is_some());
    second.close().await;

    // A newer one is accepted.
    s.version.store(101, Ordering::SeqCst);
    let third = members(&s, settings).await;
    assert!(third.lookup(hash(C)).await.is_some());
    third.close().await;

    s.builder.close().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_sends_no_list_publishes_nothing() {
    let s = setup(61).await;
    let builder = s.builder_secret.identity();
    let members = members(&s, MemberSettings::default()).await;
    assert!(members.lookup(hash(A)).await.is_some());
    assert_eq!(members.accepted_from(&builder).len(), 2);

    // The member answers, and its own list is not in the answer.
    s.version.store(0, Ordering::SeqCst);
    assert_eq!(
        members.refresh_from(&builder).await,
        Some(true),
        "this is news"
    );
    assert!(members.accepted_from(&builder).is_empty());
    assert_eq!(
        members.refresh_from(&builder).await,
        Some(false),
        "and only once"
    );

    // The list it had before is not taken back; a newer one is.
    s.version.store(100, Ordering::SeqCst);
    assert_eq!(members.refresh_from(&builder).await, Some(false));
    assert!(members.accepted_from(&builder).is_empty());
    s.version.store(101, Ordering::SeqCst);
    assert_eq!(members.refresh_from(&builder).await, Some(true));
    assert_eq!(members.accepted_from(&builder).len(), 3);

    members.close().await;
    s.builder.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_accepted_package_names_are_fetched() {
    // The builder offers myapp (A), mytool (B) and, from version 101,
    // mylib (C).
    let mut s = setup(41).await;
    s.version.store(101, Ordering::SeqCst);

    // Plain names and a wildcard pattern; mylib is not accepted.
    s.accept = vec!["myapp".into(), "myt*".into()];
    let some = members(&s, MemberSettings::default()).await;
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

    // `*` accepts everything the builder signs.
    s.accept = vec!["*".into()];
    let all = members(&s, MemberSettings::default()).await;
    assert!(all.lookup(hash(C)).await.is_some());
    all.close().await;

    // An empty list accepts nothing from that member.
    s.accept = vec![];
    let none = members(&s, MemberSettings::default()).await;
    assert!(none.lookup(hash(A)).await.is_none());
    none.close().await;

    s.builder.close().await;
}
