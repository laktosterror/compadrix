//! Members that know two lighthouses: reaching a member that is connected
//! to the other one, and carrying on when one lighthouse goes away.

use std::{
    collections::HashMap,
    io::Cursor,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use compadrix_core::{
    Manifest, NodeIdentity, StoreHash,
    wire::{Announcement, DOMAIN_MANIFEST, SignedManifest},
};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::{config::LighthouseConfig, lighthouse};
use compadrix_net::{Handler, NarReader, NetError, Node, NodeConfig, PeerConn, RelaySpec, Role};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cpx-2lh-{}-{tag}", std::process::id()));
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

struct Empty(Arc<SecretIdentity>);

impl Handler for Empty {
    async fn announcements(&self) -> Vec<Announcement> {
        let bytes = Manifest {
            version: 1,
            entries: vec![],
        }
        .encode();
        let signature = self.0.sign(DOMAIN_MANIFEST, &bytes);
        vec![Announcement {
            publisher: self.0.identity(),
            mldsa87_public: self.0.mldsa87_public().to_vec(),
            manifest: SignedManifest { bytes, signature },
            have: vec![],
        }]
    }
    async fn nar(&self, _hash: StoreHash, _from: NodeIdentity) -> Option<(u64, NarReader)> {
        Some((0, Box::pin(Cursor::new(Vec::new()))))
    }
    async fn notified(&self, _from: NodeIdentity) {}
}

fn lighthouse_config() -> LighthouseConfig {
    LighthouseConfig {
        http_bind: "127.0.0.1:0".parse().unwrap(),
        tls: None,
        rate_limit_bytes_per_sec: None,
        token_file: None,
        quota_bytes_per_day: None,
        max_connections_per_ip: None,
    }
}

async fn member(
    me: &Arc<SecretIdentity>,
    others: &[&Arc<SecretIdentity>],
    relays: &[&str],
) -> Node {
    let node = Node::bind(NodeConfig {
        secret: me.clone(),
        trusted: others
            .iter()
            .map(|o| (o.identity(), "peer".to_owned()))
            .collect::<HashMap<_, _>>(),
        role: Role::Peer,
        bind: Some("127.0.0.1:0".parse().unwrap()),
        relays: relays.iter().map(|u| RelaySpec::new(*u)).collect(),
        extra_roots: vec![],
        pinned_relay_cert: None,
        mdns: false,
    })
    .await
    .unwrap();
    let serving = node.clone();
    let handler = Arc::new(Empty(me.clone()));
    tokio::spawn(async move { serving.serve(handler).await });
    node
}

/// Dial with no address information, retrying for up to `limit`.
async fn dial(from: &Node, to: &NodeIdentity, limit: Duration) -> Result<PeerConn, NetError> {
    let start = Instant::now();
    loop {
        match from.connect(to, &[], true).await {
            Ok(conn) => return Ok(conn),
            Err(e) if start.elapsed() > limit => return Err(e),
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

fn secret(seed: u8) -> Arc<SecretIdentity> {
    Arc::new(SecretIdentity::from_master([seed; 32]))
}

#[tokio::test(flavor = "multi_thread")]
async fn reaches_members_on_either_lighthouse() {
    let (dir_a, dir_b) = (TempDir::new("cross-a"), TempDir::new("cross-b"));
    let lh_a = lighthouse::spawn(&lighthouse_config(), &dir_a.0)
        .await
        .unwrap();
    let lh_b = lighthouse::spawn(&lighthouse_config(), &dir_b.0)
        .await
        .unwrap();
    let (url_a, url_b) = (
        format!("http://{}", lh_a.http_addr()),
        format!("http://{}", lh_b.http_addr()),
    );

    // `x` knows both lighthouses and is connected to one of them. `on_a`
    // and `on_b` are each connected to exactly one, so whichever `x` chose,
    // one of them is on the other lighthouse.
    let (x, on_a, on_b) = (secret(51), secret(52), secret(53));
    let node_x = member(&x, &[&on_a, &on_b], &[&url_a, &url_b]).await;
    let node_a = member(&on_a, &[&x], &[&url_a]).await;
    let node_b = member(&on_b, &[&x], &[&url_b]).await;

    let limit = Duration::from_secs(20);
    let to_a = dial(&node_x, &on_a.identity(), limit).await;
    let to_b = dial(&node_x, &on_b.identity(), limit).await;
    assert!(
        to_a.is_ok(),
        "member on lighthouse A unreachable: {:?}",
        to_a.err().map(|e| e.to_string())
    );
    assert!(
        to_b.is_ok(),
        "member on lighthouse B unreachable: {:?}",
        to_b.err().map(|e| e.to_string())
    );
    assert_eq!(to_a.unwrap().announcements().await.unwrap().len(), 1);
    assert_eq!(to_b.unwrap().announcements().await.unwrap().len(), 1);

    for node in [node_x, node_a, node_b] {
        node.close().await;
    }
    lh_a.shutdown().await.unwrap();
    lh_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn carries_on_when_one_lighthouse_goes_away() {
    let (dir_a, dir_b) = (TempDir::new("fail-a"), TempDir::new("fail-b"));
    let lh_a = lighthouse::spawn(&lighthouse_config(), &dir_a.0)
        .await
        .unwrap();
    let lh_b = lighthouse::spawn(&lighthouse_config(), &dir_b.0)
        .await
        .unwrap();
    let (url_a, url_b) = (
        format!("http://{}", lh_a.http_addr()),
        format!("http://{}", lh_b.http_addr()),
    );

    // Both members know both lighthouses.
    let (x, y) = (secret(61), secret(62));
    let node_x = member(&x, &[&y], &[&url_a, &url_b]).await;
    let node_y = member(&y, &[&x], &[&url_a, &url_b]).await;
    // No connection is made beforehand: the members must not know a direct
    // way to each other, or the test would pass without any lighthouse.
    assert!(node_x.wait_online(Duration::from_secs(10)).await);
    assert!(node_y.wait_online(Duration::from_secs(10)).await);
    eprintln!(
        "before: x on A = {}, y on A = {}",
        node_x.relay_connected(&url_a),
        node_y.relay_connected(&url_a)
    );

    // Lighthouse A disappears. The members must find each other through B,
    // without being restarted.
    lh_a.shutdown().await.unwrap();
    let start = Instant::now();
    let again = dial(&node_x, &y.identity(), Duration::from_secs(90)).await;
    eprintln!(
        "reconnected after losing a lighthouse in {:?}",
        start.elapsed()
    );
    assert!(
        again.is_ok(),
        "no route after losing one lighthouse: {:?}",
        again.err().map(|e| e.to_string())
    );

    node_x.close().await;
    node_y.close().await;
    lh_b.shutdown().await.unwrap();
}
