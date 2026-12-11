//! A builder daemon and a laptop daemon, in-process, over real QUIC and
//! real HTTP on localhost.

use std::{
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use compadrix_core::{Identity, StorePath};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::{IDENTITY_FILE, config::Config, publishing::HookReply, run};
use compadrix_store::{MemoryStore, PathInfo};
use data_encoding::BASE64;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpStream, UnixStream},
};
use tokio_util::sync::CancellationToken;

const APP: &str = "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-myapp-0.3.1";
const DEPS: &str = "/nix/store/80v5n8kdfxhrgn0rfy5g7rda17702pj4-myapp-deps-0.3.1";
const GLIBC: &str = "/nix/store/rwq5g353fxhrgn0rfy5g7rda17702pj4-glibc-2.44";
const OTHER: &str = "/nix/store/chx9ymlffxhrgn0rfy5g7rda17702pj4-secret-project-1.0";

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cpx-e2e-{}-{tag}", std::process::id()));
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

fn identity(dir: &Path) -> Identity {
    SecretIdentity::load_or_create(&dir.join(IDENTITY_FILE))
        .unwrap()
        .identity()
}

fn free_tcp() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn free_udp() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn info(path: &str, refs: &[&str], sigs: &[&str]) -> PathInfo {
    PathInfo {
        path: path.parse().unwrap(),
        nar_hash: [7; 32],
        nar_size: 0,
        references: refs.iter().map(|r| r.parse().unwrap()).collect(),
        deriver: None,
        signatures: sigs.iter().map(ToString::to_string).collect(),
    }
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    assert!(
        !head.to_ascii_lowercase().contains("chunked"),
        "unexpected chunked body: {head}"
    );
    (status, raw[split + 4..].to_vec())
}

async fn wait_for(addr: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("daemon did not start listening on {addr}");
}

async fn hook(socket: &Path, paths: &[&str], force: bool) -> HookReply {
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut stream = UnixStream::connect(socket).await.unwrap();
    let request = serde_json::json!({ "out_paths": paths, "force": force });
    stream
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn publish_and_substitute() {
    let builder_dir = TempDir::new("pub");
    let laptop_dir = TempDir::new("cli");
    let (builder_id, laptop_id) = (identity(&builder_dir.0), identity(&laptop_dir.0));
    let (builder_quic, laptop_quic) = (free_udp(), free_udp());
    let (builder_http, laptop_http) = (free_tcp(), free_tcp());

    // One shared member list, exactly as the NixOS module would render it.
    let members = serde_json::json!({
        "desktop": { "key": builder_id.to_string(), "accept": ["myapp"], "addrs": [builder_quic] },
        "laptop":  { "key": laptop_id.to_string(), "addrs": [laptop_quic] },
    });
    let builder_cfg = Config::from_json(
        &serde_json::json!({
            "mode": "member", "state_dir": builder_dir.0, "listen": builder_http, "bind": builder_quic,
            "members": members, "publish": ["myapp"], "mdns": false,
        })
        .to_string(),
    )
    .unwrap();
    let laptop_cfg = Config::from_json(
        &serde_json::json!({
            "mode": "member", "state_dir": laptop_dir.0, "listen": laptop_http, "bind": laptop_quic,
            "members": members, "mdns": false, "replicate": "always",
        })
        .to_string(),
    )
    .unwrap();

    let app_nar: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let store = Arc::new(MemoryStore::new());
    store.insert(info(APP, &[APP, DEPS, GLIBC], &[]), app_nar.clone());
    store.insert(info(DEPS, &[GLIBC], &[]), b"deps".to_vec());
    store.insert(
        info(GLIBC, &[], &["cache.nixos.org-1:AAAA"]),
        b"glibc".to_vec(),
    );
    store.insert(info(OTHER, &[], &[]), b"private".to_vec());

    let cancel = CancellationToken::new();
    let hook_socket = builder_cfg.hook_socket();
    let builder_task = tokio::spawn(run(builder_cfg, store, cancel.clone()));
    let laptop_store = Arc::new(MemoryStore::new());
    let laptop_task = tokio::spawn(run(laptop_cfg, laptop_store.clone(), cancel.clone()));
    wait_for(builder_http).await;
    wait_for(laptop_http).await;

    let app: StorePath = APP.parse().unwrap();

    // A build of an unrelated package is ignored by the hook…
    assert_eq!(hook(&hook_socket, &[OTHER], false).await.published, 0);
    // …a matching one publishes its closure minus upstream paths.
    let reply = hook(&hook_socket, &[APP], false).await;
    assert_eq!((reply.published, reply.errors.len()), (2, 0));
    // Publishing again is a no-op.
    assert_eq!(hook(&hook_socket, &[APP], false).await.published, 0);

    // The laptop is up, so it is told and takes a copy of what it accepts
    // from the desktop without its Nix ever asking. It asks for the build,
    // the latest of its package; Nix brings what the build depends on.
    let wanted: std::collections::HashSet<StorePath> =
        [APP].iter().map(|p| p.parse().unwrap()).collect();
    for _ in 0..100 {
        if laptop_store.replicated() == wanted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        laptop_store.replicated(),
        wanted,
        "the laptop should copy the published build"
    );

    // Poll: the laptop index is cached for a short while once fetched.
    let mut narinfo = String::new();
    for _ in 0..80 {
        let (status, body) = http_get(laptop_http, &format!("/{}.narinfo", app.hash())).await;
        if status == 200 {
            narinfo = String::from_utf8(body).unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        narinfo.contains(&format!("StorePath: {APP}\n")),
        "{narinfo}"
    );
    assert!(narinfo.contains("Compression: none\n"));
    assert!(narinfo.contains(&format!("NarSize: {}\n", app_nar.len())));

    // The narinfo is signed by the laptop's local-only key, as advertised in
    // the nix.conf snippet it wrote.
    let conf = std::fs::read_to_string(laptop_dir.0.join("nix.conf")).unwrap();
    let public = conf
        .trim()
        .strip_prefix("extra-trusted-public-keys = ")
        .unwrap();
    let (key_name, key_b64) = public.split_once(':').unwrap();
    let sig_line = narinfo
        .lines()
        .find_map(|l| l.strip_prefix("Sig: "))
        .unwrap();
    let (sig_name, sig_b64) = sig_line.split_once(':').unwrap();
    assert_eq!(sig_name, key_name);
    let key: [u8; 32] = BASE64
        .decode(key_b64.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let sig =
        ed25519_dalek::Signature::from_slice(&BASE64.decode(sig_b64.as_bytes()).unwrap()).unwrap();
    let nar_hash = narinfo
        .lines()
        .find_map(|l| l.strip_prefix("NarHash: "))
        .unwrap();
    let fingerprint = format!("1;{APP};{nar_hash};{};{DEPS},{APP},{GLIBC}", app_nar.len());
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(fingerprint.as_bytes(), &sig)
        .unwrap();

    // The NAR arrives intact through QUIC + zstd + HTTP.
    let (status, body) = http_get(laptop_http, &format!("/nar/{}.nar", app.hash())).await;
    assert_eq!(status, 200);
    assert_eq!(body, app_nar);

    // Upstream and unpublished paths are not available.
    for path in [GLIBC, OTHER] {
        let hash = path.parse::<StorePath>().unwrap().hash();
        assert_eq!(
            http_get(laptop_http, &format!("/{hash}.narinfo")).await.0,
            404
        );
        assert_eq!(
            http_get(laptop_http, &format!("/nar/{hash}.nar")).await.0,
            404
        );
    }

    let (status, body) = http_get(laptop_http, "/nix-cache-info").await;
    assert_eq!(status, 200);
    assert!(String::from_utf8(body).unwrap().contains("Priority: 50"));

    cancel.cancel();
    builder_task.await.unwrap().unwrap();
    laptop_task.await.unwrap().unwrap();

    // The manifest survives a restart.
    assert!(builder_dir.0.join("manifest.bin").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn laptop_exits_when_idle() {
    let dir = TempDir::new("idle");
    let http = free_tcp();
    let cfg = Config::from_json(
        &serde_json::json!({
            "mode": "member", "state_dir": dir.0, "listen": http,
            "mdns": false, "idle_timeout_secs": 1, "stay_awake": "never",
        })
        .to_string(),
    )
    .unwrap();
    let task = tokio::spawn(run(
        cfg,
        Arc::new(MemoryStore::new()),
        CancellationToken::new(),
    ));
    wait_for(http).await;
    assert_eq!(http_get(http, "/nix-cache-info").await.0, 200);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("did not exit")
        .unwrap()
        .unwrap();
}

fn write_supply(root: &Path, name: &str, files: &[(&str, &str)]) {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, content) in files {
        std::fs::write(dir.join(file), format!("{content}\n")).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stays_up_on_mains_and_exits_on_battery() {
    let dir = TempDir::new("power");
    let supplies = dir.0.join("power_supply");
    write_supply(
        &supplies,
        "BAT0",
        &[("type", "Battery"), ("status", "Charging")],
    );
    write_supply(&supplies, "AC", &[("type", "Mains"), ("online", "1")]);

    let http = free_tcp();
    let cfg = Config::from_json(
        &serde_json::json!({
            "mode": "member", "state_dir": dir.0.join("state"), "listen": http,
            "mdns": false, "idle_timeout_secs": 1, "power_supplies": supplies,
        })
        .to_string(),
    )
    .unwrap();
    let mut task = tokio::spawn(run(
        cfg,
        Arc::new(MemoryStore::new()),
        CancellationToken::new(),
    ));
    wait_for(http).await;

    // Plugged in: idle for well over the timeout, still running.
    assert!(
        tokio::time::timeout(Duration::from_secs(4), &mut task)
            .await
            .is_err(),
        "must stay up while on mains power"
    );
    assert_eq!(http_get(http, "/nix-cache-info").await.0, 200);

    // Unplugged: it leaves once idle.
    write_supply(
        &supplies,
        "BAT0",
        &[("type", "Battery"), ("status", "Discharging")],
    );
    write_supply(&supplies, "AC", &[("type", "Mains"), ("online", "0")]);
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("did not exit on battery")
        .unwrap()
        .unwrap();
}

/// The member-to-member part: a member that fetched a build serves it to another
/// member after the builder has gone away.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_reshares_what_it_fetched() {
    let (builder_dir, a_dir, b_dir) = (
        TempDir::new("p2p-pub"),
        TempDir::new("p2p-a"),
        TempDir::new("p2p-b"),
    );
    let (builder_id, a_id, b_id) = (
        identity(&builder_dir.0),
        identity(&a_dir.0),
        identity(&b_dir.0),
    );
    let (builder_quic, a_quic) = (free_udp(), free_udp());
    let (builder_http, a_http, b_http) = (free_tcp(), free_tcp(), free_tcp());

    let members = serde_json::json!({
        "desktop": { "key": builder_id.to_string(), "accept": ["myapp"], "addrs": [builder_quic] },
        "laptop-a": { "key": a_id.to_string(), "addrs": [a_quic] },
        "laptop-b": { "key": b_id.to_string() },
    });
    let config = |mode: &str, dir: &Path, http: SocketAddr, quic: Option<SocketAddr>| {
        Config::from_json(
            &serde_json::json!({
                "mode": mode, "state_dir": dir, "listen": http, "bind": quic,
                "members": members, "publish": ["myapp"], "mdns": false,
                "upstream_caches": [],
            })
            .to_string(),
        )
        .unwrap()
    };

    let nar: Vec<u8> = (0..150_000u32).map(|i| (i % 249) as u8).collect();
    let builder_store = Arc::new(MemoryStore::new());
    builder_store.insert(info(APP, &[], &[]), nar.clone());
    let a_store = Arc::new(MemoryStore::new());

    let builder_cfg = config("member", &builder_dir.0, builder_http, Some(builder_quic));
    let hook_socket = builder_cfg.hook_socket();
    let builder_cancel = CancellationToken::new();
    let cancel = CancellationToken::new();
    let builder_task = tokio::spawn(run(builder_cfg, builder_store, builder_cancel.clone()));
    let a_task = tokio::spawn(run(
        config("member", &a_dir.0, a_http, Some(a_quic)),
        a_store.clone(),
        cancel.clone(),
    ));
    wait_for(builder_http).await;
    wait_for(a_http).await;
    assert_eq!(hook(&hook_socket, &[APP], false).await.published, 1);

    // Laptop A fetches from the desktop…
    let app: StorePath = APP.parse().unwrap();
    let narinfo = format!("/{}.narinfo", app.hash());
    // The desktop tells A a moment after publishing; until then A answers
    // from what it learned when it started.
    let mut found = 0;
    for _ in 0..50 {
        found = http_get(a_http, &narinfo).await.0;
        if found == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(found, 200);
    let (status, body) = http_get(a_http, &format!("/nar/{}.nar", app.hash())).await;
    assert_eq!((status, &body), (200, &nar));
    // …and Nix adds the path to A's store.
    a_store.insert(info(APP, &[], &[]), nar.clone());

    // The desktop goes away.
    builder_cancel.cancel();
    builder_task.await.unwrap().unwrap();

    // Laptop B has never talked to the desktop. It gets the build from A,
    // still under the desktop's signature.
    let b_task = tokio::spawn(run(
        config("member", &b_dir.0, b_http, None),
        Arc::new(MemoryStore::new()),
        cancel.clone(),
    ));
    wait_for(b_http).await;
    // A notices within a few seconds that it now holds the build, and B
    // asks again once what it learned at startup is no longer fresh.
    let (mut status, mut body) = (0, Vec::new());
    for _ in 0..80 {
        (status, body) = http_get(b_http, &narinfo).await;
        if status == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(status, 200, "B should learn of the build through A");
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains(&format!("StorePath: {APP}\n"))
    );
    let (status, body) = http_get(b_http, &format!("/nar/{}.nar", app.hash())).await;
    assert_eq!((status, body), (200, nar));

    cancel.cancel();
    a_task.await.unwrap().unwrap();
    b_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn no_copies_when_replication_is_off() {
    let (builder_dir, laptop_dir) = (TempDir::new("norep-pub"), TempDir::new("norep-cli"));
    let (builder_id, laptop_id) = (identity(&builder_dir.0), identity(&laptop_dir.0));
    let (builder_quic, laptop_quic) = (free_udp(), free_udp());
    let (builder_http, laptop_http) = (free_tcp(), free_tcp());
    let members = serde_json::json!({
        "desktop": { "key": builder_id.to_string(), "accept": ["*"], "addrs": [builder_quic] },
        "laptop":  { "key": laptop_id.to_string(), "addrs": [laptop_quic] },
    });
    let config = |dir: &Path, http: SocketAddr, quic: SocketAddr, replicate: &str| {
        Config::from_json(
            &serde_json::json!({
                "mode": "member", "state_dir": dir, "listen": http, "bind": quic,
                "members": members, "publish": ["myapp"], "mdns": false,
                "upstream_caches": [], "replicate": replicate,
            })
            .to_string(),
        )
        .unwrap()
    };
    let builder_store = Arc::new(MemoryStore::new());
    builder_store.insert(info(APP, &[], &[]), b"app".to_vec());
    let laptop_store = Arc::new(MemoryStore::new());

    let builder_cfg = config(&builder_dir.0, builder_http, builder_quic, "off");
    let hook_socket = builder_cfg.hook_socket();
    let cancel = CancellationToken::new();
    let builder_task = tokio::spawn(run(builder_cfg, builder_store, cancel.clone()));
    let laptop_task = tokio::spawn(run(
        config(&laptop_dir.0, laptop_http, laptop_quic, "off"),
        laptop_store.clone(),
        cancel.clone(),
    ));
    wait_for(builder_http).await;
    wait_for(laptop_http).await;

    assert_eq!(hook(&hook_socket, &[APP], false).await.published, 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        laptop_store.replicated().is_empty(),
        "replicate = off must not copy"
    );

    // Fetching on demand still works.
    let app: StorePath = APP.parse().unwrap();
    assert_eq!(
        http_get(laptop_http, &format!("/{}.narinfo", app.hash()))
            .await
            .0,
        200
    );

    cancel.cancel();
    builder_task.await.unwrap().unwrap();
    laptop_task.await.unwrap().unwrap();
}

const OLD: &str = "/nix/store/1v3n8kdfxhrgn0rfy5g7rda17702pj4a-myapp-1.3";
const NEW: &str = "/nix/store/1v7n8kdfxhrgn0rfy5g7rda17702pj4a-myapp-1.7";

/// A member still on an old version of a package does not fill the others
/// with it: only the highest version on offer is copied. The old build can
/// still be fetched when something asks for it.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_version_is_not_copied_when_a_newer_one_is_on_offer() {
    let dirs = [
        TempDir::new("ver-old"),
        TempDir::new("ver-desk"),
        TempDir::new("ver-laptop"),
    ];
    let ids: Vec<Identity> = dirs.iter().map(|d| identity(&d.0)).collect();
    let quic = [free_udp(), free_udp(), free_udp()];
    let http = [free_tcp(), free_tcp(), free_tcp()];
    let members = serde_json::json!({
        "oldpc":  { "key": ids[0].to_string(), "accept": ["myapp"], "addrs": [quic[0]] },
        "desk":   { "key": ids[1].to_string(), "accept": ["myapp"], "addrs": [quic[1]] },
        "laptop": { "key": ids[2].to_string(), "addrs": [quic[2]] },
    });
    let config = |i: usize| {
        Config::from_json(
            &serde_json::json!({
                "mode": "member", "state_dir": dirs[i].0, "listen": http[i], "bind": quic[i],
                "members": members, "publish": ["myapp"], "mdns": false,
                "upstream_caches": [], "replicate": "always",
            })
            .to_string(),
        )
        .unwrap()
    };
    let stores: Vec<Arc<MemoryStore>> = (0..3).map(|_| Arc::new(MemoryStore::new())).collect();
    stores[0].insert(info(OLD, &[], &[]), b"old".to_vec());
    stores[1].insert(info(NEW, &[], &[]), b"new".to_vec());
    let hooks = [config(0).hook_socket(), config(1).hook_socket()];

    let cancel = CancellationToken::new();
    let tasks: Vec<_> = (0..3)
        .map(|i| tokio::spawn(run(config(i), stores[i].clone(), cancel.clone())))
        .collect();
    for addr in http {
        wait_for(addr).await;
    }
    let (old, new): (StorePath, StorePath) = (OLD.parse().unwrap(), NEW.parse().unwrap());
    let copied = |i: usize, path: &StorePath| stores[i].replicated().contains(path);

    // The desk publishes 1.7; the others take a copy.
    assert_eq!(hook(&hooks[1], &[NEW], false).await.published, 1);
    for _ in 0..100 {
        if copied(0, &new) && copied(2, &new) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(copied(0, &new) && copied(2, &new), "1.7 is copied");

    // The old machine publishes 1.3. Nobody copies it: the laptop sees 1.7
    // on offer, and the desk publishes 1.7 itself.
    assert_eq!(hook(&hooks[0], &[OLD], false).await.published, 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !copied(2, &old),
        "the laptop must not copy the older version"
    );
    assert!(
        !copied(1, &old),
        "nor the member that publishes the newer one"
    );

    // It is still there for whoever asks for exactly that build.
    let mut found = 0;
    for _ in 0..50 {
        found = http_get(http[2], &format!("/{}.narinfo", old.hash()))
            .await
            .0;
        if found == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(found, 200);

    cancel.cancel();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
}
