//! The compadrix daemon.

pub mod activity;
pub mod config;
pub mod events;
pub mod lighthouse;
pub mod members;
pub mod meter;
pub mod monitor;
pub mod power;
pub mod publishing;
pub mod replicate;
pub mod share;
pub mod substituter;
pub mod why;

use std::{collections::HashMap, os::unix::fs::PermissionsExt as _, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, bail};
use compadrix_crypto::{NixKey, SecretIdentity};
use compadrix_net::{RelaySpec, Role, Transport, TransportConfig};
use compadrix_store::Store;
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use tokio::net::{TcpListener, UnixListener};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    activity::Activity,
    config::{Config, Mode, read_secret_file},
    members::{LighthouseSpec, MemberSettings, MemberSpec, Members},
    publishing::{PublishSettings, Publishing},
    replicate::{ReplicateSettings, Replicator},
    share::Sharing,
    substituter::App,
};

/// File name of the member identity seed inside the state directory.
pub const IDENTITY_FILE: &str = "identity.key";

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .unwrap_or_else(|| "local".to_owned())
}

/// The substituter listener and, when the service manager passes one, the
/// hook socket. Sockets come from systemd if socket-activated (TCP first,
/// then the hook's Unix socket); otherwise the substituter is bound here.
fn listeners(config: &Config) -> Result<(TcpListener, Option<UnixListener>)> {
    let mut fds = listenfd::ListenFd::from_env();
    let tcp = match fds
        .take_tcp_listener(0)
        .context("inherited socket 0 is not TCP")?
    {
        Some(l) => {
            debug!("using sockets passed by the service manager");
            l
        }
        None => std::net::TcpListener::bind(config.listen)
            .with_context(|| format!("binding {}", config.listen))?,
    };
    tcp.set_nonblocking(true)?;
    let hook = if fds.len() > 1 {
        fds.take_unix_listener(1)
            .context("inherited socket 1 is not a Unix socket")?
    } else {
        None
    };
    let hook = match hook {
        Some(l) => {
            l.set_nonblocking(true)?;
            Some(UnixListener::from_std(l)?)
        }
        None => None,
    };
    Ok((TcpListener::from_std(tcp)?, hook))
}

async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}

/// Create (or load) everything a member keeps in its state directory: the
/// identity seed, the local-only Nix signing key, and the `nix.conf` snippet
/// that makes Nix trust that key.
///
/// When the snippet is written for the first time a `nix.conf.new` marker is
/// left next to it, so the service manager knows the Nix daemon must reload.
pub fn init_state(state_dir: &std::path::Path) -> Result<(SecretIdentity, NixKey)> {
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("creating {}", state_dir.display()))?;
    let secret = SecretIdentity::load_or_create(&state_dir.join(IDENTITY_FILE))
        .context("loading this machine's identity")?;
    let nix_key = NixKey::load_or_create(
        &state_dir.join("nix-key.secret"),
        &format!("compadrix-{}-1", hostname()),
    )
    .context("loading local Nix signing key")?;

    let nix_conf = state_dir.join("nix.conf");
    let wanted = format!("extra-trusted-public-keys = {}\n", nix_key.public_string());
    if std::fs::read_to_string(&nix_conf).ok().as_deref() != Some(wanted.as_str()) {
        std::fs::write(&nix_conf, wanted)?;
        std::fs::set_permissions(&nix_conf, std::fs::Permissions::from_mode(0o644))?;
        std::fs::write(state_dir.join("nix.conf.new"), "")?;
    }
    Ok((secret, nix_key))
}

/// Lighthouse relays, their tokens and any extra CA roots, from the config.
fn relay_setup(config: &Config) -> Result<(Vec<RelaySpec>, Vec<Vec<u8>>)> {
    let mut relays = Vec::new();
    let mut roots = Vec::new();
    for (name, lighthouse) in &config.lighthouses {
        let token = lighthouse
            .token_file
            .as_deref()
            .map(|f| {
                read_secret_file(f)
                    .with_context(|| format!("reading token of lighthouse {name}: {}", f.display()))
            })
            .transpose()?;
        relays.push(RelaySpec {
            url: lighthouse.url.clone(),
            token,
        });
        if let Some(ca) = &lighthouse.ca_file {
            for cert in CertificateDer::pem_file_iter(ca)
                .with_context(|| format!("reading CA of lighthouse {name}: {}", ca.display()))?
            {
                roots.push(
                    cert.with_context(|| format!("parsing {}", ca.display()))?
                        .to_vec(),
                );
            }
        }
    }
    Ok((relays, roots))
}

/// Run the daemon until a shutdown signal, `cancel`, or idle timeout.
pub async fn run<S: Store>(config: Config, store: Arc<S>, cancel: CancellationToken) -> Result<()> {
    if config.mode == Mode::Lighthouse {
        let settings = config
            .lighthouse
            .as_ref()
            .context("lighthouse mode needs `lighthouse` settings")?;
        let started = std::time::Instant::now();
        let lighthouse = Arc::new(lighthouse::spawn(settings, &config.state_dir).await?);
        // `compadrix status` on the lighthouse itself. Optional: a busy port
        // must not keep the relay from running.
        let status_server = match TcpListener::bind(config.listen).await {
            Ok(listener) => {
                let stop = cancel.clone();
                let router = substituter::lighthouse_router(lighthouse.clone(), started);
                Some(tokio::spawn(async move {
                    let _ = axum::serve(listener, router)
                        .with_graceful_shutdown(async move { stop.cancelled().await })
                        .await;
                }))
            }
            Err(e) => {
                warn!(addr = %config.listen, error = %e, "status listener unavailable; `compadrix status` will not work here");
                None
            }
        };
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
        tokio::select! {
            () = shutdown_signal() => {}
            () = cancel.cancelled() => {}
        }
        info!("lighthouse stopping");
        cancel.cancel();
        if let Some(server) = status_server {
            let _ = server.await;
        }
        return Arc::into_inner(lighthouse)
            .context("lighthouse still in use at shutdown")?
            .shutdown()
            .await;
    }

    let (secret, nix_key) = init_state(&config.state_dir)?;
    let secret = Arc::new(secret);
    let me = secret.identity();
    debug!(identity = %me, "starting member");

    // A member ignores its own entry, so one shared member list works everywhere.
    let others: Vec<_> = config.members.iter().filter(|(_, n)| n.key != me).collect();
    let trusted: HashMap<_, _> = others
        .iter()
        .map(|(name, n)| (n.key, (*name).clone()))
        .collect();
    if trusted.len() != others.len() {
        bail!("two members share the same key");
    }

    // Every member accepts members: whatever it holds, it shares.
    let (relays, extra_roots) = relay_setup(&config)?;
    let transport = Transport::bind(TransportConfig {
        secret: secret.clone(),
        trusted,
        role: Role::Member,
        bind: config.bind,
        relays,
        extra_roots,
        pinned_relay_cert: None,
        mdns: config.mdns,
    })
    .await?;
    // What this machine calls itself to the members it talks to.
    if let Ok(host) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        transport.set_name(host.trim());
    }
    // Machines that are not members but were noticed, kept across restarts
    // so a newcomer's key can be copied later.
    let seen_file = config.state_dir.join("seen.json");
    if let Some(list) = std::fs::read(&seen_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    {
        transport.restore_unknown(list);
    }

    let member_count = others.len();
    let member_specs = others
        .iter()
        .map(|(name, n)| MemberSpec {
            name: (*name).clone(),
            identity: n.key,
            addrs: n.addrs.clone(),
            accept: n.accept.clone(),
        })
        .collect();
    let lighthouses = config
        .lighthouses
        .iter()
        .map(|(name, l)| LighthouseSpec {
            name: name.clone(),
            url: l.url.clone(),
            key: l.key,
        })
        .collect();
    let members = Arc::new(Members::new(
        transport.clone(),
        member_specs,
        lighthouses,
        MemberSettings {
            max_downloads: config.max_downloads,
            state_dir: Some(config.state_dir.clone()),
        },
    ));
    let activity = Activity::default();
    let mut tasks = tokio::task::JoinSet::new();
    let (listener, hook_listener) = listeners(&config)?;

    // Every member can publish: automatically for the packages in `publish`,
    // or explicitly with `compadrix publish`.
    // Filled in once the part that keeps copies exists, further down.
    let copying: Arc<std::sync::OnceLock<Arc<Replicator<S>>>> = Arc::default();
    let publishing = {
        let publishing = Arc::new(Publishing::load(
            store.clone(),
            secret.clone(),
            PublishSettings {
                patterns: config.publish.clone(),
                upstream_keys: config.upstream_keys.clone(),
                upstream_caches: config.upstream_caches.clone(),
                keep_generations: config.keep_generations,
                publish_dependencies: config.publish_dependencies,
                state_dir: config.state_dir.clone(),
            },
        )?);
        let hook_listener = match hook_listener {
            Some(listener) => listener,
            None => {
                let socket = config.hook_socket();
                let _ = std::fs::remove_file(&socket);
                let listener = UnixListener::bind(&socket)
                    .with_context(|| format!("binding {}", socket.display()))?;
                // Builds run as other users (root under the nix-daemon).
                std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))?;
                listener
            }
        };
        // Bring what is shared in line with the current settings: a change to
        // `publish`, or a build that has since been garbage-collected.
        let (reconciling, busy) = (publishing.clone(), activity.clone());
        tasks.spawn(async move {
            let _guard = busy.guard();
            if let Err(e) = reconciling.reconcile().await {
                tracing::warn!(
                    error = format!("{e:#}"),
                    "could not recompute what is shared"
                );
            }
        });
        // Building something a member already has under the same name and
        // version means the two machines evaluate it differently. Nix says
        // nothing about that; it just builds. Say it here.
        let asking = members.clone();
        let built: publishing::BuiltFn = Arc::new(move |path| {
            for (member, theirs) in asking.same_name_elsewhere(path) {
                info!(
                    build = %path.name(),
                    %member,
                    here = %short_hash(path),
                    theirs = %short_hash(&theirs),
                    "built here although a member has a build with the same name and version: \
                     the inputs differ, so theirs could not be used (the same flake.lock on \
                     both machines gives the same build)"
                );
            }
        });
        tasks.spawn(publishing::serve_hook_socket(
            hook_listener,
            publishing.clone(),
            activity.clone(),
            built,
        ));
        // Tell the members that are up whenever the published builds
        // change, so they can take a copy while this one is still here.
        let (changed, announcing, busy) = (publishing.changed(), members.clone(), activity.clone());
        let copying = copying.clone();
        tasks.spawn(async move {
            loop {
                changed.notified().await;
                let _guard = busy.guard();
                // What this machine publishes decides what it holds as
                // copies of others' builds: look at those again.
                if let Some(replicator) = copying.get() {
                    replicator.own_changed();
                }
                let told = announcing.announce_change().await;
                if told > 0 {
                    info!(
                        members = told,
                        "announced the change to the members that are up"
                    );
                }
            }
        });
        Some(publishing)
    };

    let published: substituter::PublishedFn = match &publishing {
        Some(p) => {
            let p = p.clone();
            Arc::new(move || p.roots())
        }
        None => Arc::new(Vec::new),
    };
    let replicator = Arc::new(Replicator::new(
        store.clone(),
        members.clone(),
        activity.clone(),
        ReplicateSettings {
            policy: config.replicate,
            only: config.replicate_only.clone(),
            power_supplies: config.power_supplies.clone(),
            state_dir: config.state_dir.clone(),
            keep_days: config.keep_copies_days,
        },
        {
            // The names of this machine's own published builds.
            let published = published.clone();
            Arc::new(move || {
                published()
                    .iter()
                    .filter_map(|root| root.path.parse::<compadrix_core::StorePath>().ok())
                    .collect()
            })
        },
    ));
    let _ = copying.set(replicator.clone());
    replicator.follow_news();
    // Copies are let go when their member has been away too long or is no
    // longer one: looked at shortly after start and a few times a day.
    let tidying = replicator.clone();
    tasks.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        loop {
            tidying.tidy().await;
            tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
        }
    });
    let copies: substituter::CopiesFn = {
        let replicator = replicator.clone();
        Arc::new(move || {
            let replicator = replicator.clone();
            Box::pin(async move { replicator.copies().await })
        })
    };
    tasks.spawn(
        monitor::Monitor {
            transport: transport.clone(),
            lighthouses: config
                .lighthouses
                .iter()
                .map(|(name, l)| (name.clone(), l.url.clone()))
                .collect(),
            power_supplies: config.power_supplies.clone(),
            stay_awake: config.stay_awake,
        }
        .run(),
    );
    let sharing = Arc::new(Sharing::new(
        publishing,
        members.clone(),
        store.clone(),
        activity.clone(),
        replicator,
    ));
    // Registered before anything dials: requests are answered on
    // connections this member opens as well as on ones opened to it.
    transport.set_handler(sharing.clone());
    let serving = transport.clone();
    tasks.spawn(async move { serving.serve(sharing).await });

    // A network joined or left: connect to the members afresh.
    let (changing, reconnecting, busy) = (transport.clone(), members.clone(), activity.clone());
    tasks.spawn(async move {
        loop {
            changing.network_changed().await;
            let _guard = busy.guard();
            info!("this machine's network changed: connecting to the members again");
            reconnecting.reconnect().await;
        }
    });

    // A lighthouse proves its identity once per connection to it. When the
    // connection is lost, the proof goes with it; when it is back, whatever
    // answers there is asked again.
    if let Some(mut relay_events) = transport.relay_events() {
        let proving = members.clone();
        tasks.spawn(async move {
            while let Some((url, connected)) = relay_events.recv().await {
                if connected {
                    proving.recheck_lighthouses().await;
                } else {
                    proving.lighthouse_lost(&url).await;
                }
            }
            std::future::pending().await
        });
    }

    // Write down who was noticed, when that changed.
    let noticing = transport.clone();
    tasks.spawn(async move {
        let mut written = noticing.unknown();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            let now = noticing.unknown();
            if now != written
                && let Ok(bytes) = serde_json::to_vec(&now)
                && tokio::fs::write(&seen_file, bytes).await.is_ok()
            {
                written = now;
            }
        }
    });

    // Say hello to the members. One that published while this machine was
    // away learns it is back, and tells it what is new. Right after start
    // some may not be found yet (local discovery takes a moment, a
    // lighthouse is still connecting), so the ones not reached are tried a
    // few more times, then left until something needs them.
    let (greeting, greeted) = (members.clone(), copying.clone());
    tokio::spawn(async move {
        for wait in [0, 15, 30, 60, 120] {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            let everyone = greeting.greet().await;
            // Bring the copies in line with what the members offer now. A
            // copy that was cut short (a crash, a power cut, a build that
            // went missing from the store) is fetched again this way.
            if let Some(replicator) = greeted.get() {
                replicator.own_changed();
            }
            if everyone {
                break;
            }
        }
    });

    let why: substituter::WhyFn = {
        let (store, members) = (store.clone(), members.clone());
        Arc::new(move |target: String| {
            let (store, members) = (store.clone(), members.clone());
            Box::pin(async move { why::explain(&*store, &members, &target).await })
        })
    };
    let app = Arc::new(App {
        members: members.clone(),
        nix_key,
        activity: activity.clone(),
        identity: me.to_string(),
        mode: format!("{:?}", config.mode).to_lowercase(),
        started: std::time::Instant::now(),
        stay_awake: config.stay_awake,
        idle_timeout_secs: config.idle_timeout_secs,
        power_supplies: config.power_supplies.clone(),
        bind: config.bind,
        publish: config.publish.clone(),
        published,
        copies,
        why,
    });
    info!(
        substituter = %listener.local_addr().map_or_else(|_| config.listen.to_string(), |a| a.to_string()),
        members = member_count,
        lighthouses = config.lighthouses.len(),
        publishes = %if config.publish.is_empty() { "nothing".to_owned() } else { config.publish.join(", ") },
        "member ready"
    );

    let stop = cancel.clone();
    let server = axum::serve(listener, substituter::router(app))
        .with_graceful_shutdown(async move { stop.cancelled().await });
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

    // On mains power the member stays up and shares; on battery it leaves
    // once nothing has happened for a while.
    let idle = async {
        let Some(limit) = config.idle_timeout_secs.map(Duration::from_secs) else {
            return std::future::pending().await;
        };
        loop {
            let tick = limit
                .min(Duration::from_secs(5))
                .max(Duration::from_millis(100));
            tokio::time::sleep(tick).await;
            if activity.idle_for().is_some_and(|idle| idle >= limit)
                && config.stay_awake.may_exit(&config.power_supplies)
            {
                return;
            }
        }
    };

    let served = tokio::select! {
        result = server => result.context("substituter server failed"),
        () = shutdown_signal() => { info!("stopping"); Ok(()) }
        () = idle => { info!("idle; exiting until Nix or a build needs this member again"); Ok(()) }
        () = cancel.cancelled() => Ok(()),
    };

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    cancel.cancel();
    tasks.shutdown().await;
    members.close().await;
    if tokio::time::timeout(Duration::from_secs(3), transport.close())
        .await
        .is_err()
    {
        debug!("member connections did not close within the time limit");
    }
    served
}

/// The first characters of a store path's hash, enough to tell two builds
/// of the same name apart in a log line.
fn short_hash(path: &compadrix_core::StorePath) -> String {
    path.basename().chars().take(8).collect()
}
