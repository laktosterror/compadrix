//! A metering TCP proxy in front of the lighthouse's relay.
//!
//! The relay itself only offers a rate limit per member. This proxy adds
//! what a publicly reachable lighthouse needs to stay cheap: a cap on
//! concurrent connections and a daily byte quota, both per source address.
//! It forwards opaque bytes (TLS passes through untouched).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    /// Bytes per source per UTC day, both directions combined.
    pub quota_bytes_per_day: Option<u64>,
    pub max_connections_per_ip: Option<u32>,
}

/// A source address: an IPv4 address or an IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source([u8; 8], bool);

impl From<IpAddr> for Source {
    fn from(ip: IpAddr) -> Self {
        let mut key = [0u8; 8];
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                key[..4].copy_from_slice(&v4.octets());
                Self(key, false)
            }
            IpAddr::V6(v6) => {
                key.copy_from_slice(&v6.octets()[..8]);
                Self(key, true)
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Usage {
    day: u64,
    bytes: u64,
    connections: u32,
}

#[derive(Debug, Default)]
pub struct Meter {
    limits: Limits,
    usage: Mutex<HashMap<Source, Usage>>,
}

fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

impl Meter {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            usage: Mutex::default(),
        }
    }

    fn over_quota(&self, usage: &Usage) -> bool {
        self.limits
            .quota_bytes_per_day
            .is_some_and(|q| usage.bytes >= q)
    }

    /// Connections open through the proxy right now, from all sources.
    #[must_use]
    pub fn open_connections(&self) -> u64 {
        self.usage.lock().map_or(0, |all| {
            all.values().map(|u| u64::from(u.connections)).sum()
        })
    }

    /// Register a new connection; `false` if the source is over a limit.
    pub fn admit(&self, source: Source, day: u64) -> bool {
        let Ok(mut all) = self.usage.lock() else {
            return false;
        };
        // Forget idle sources from previous days.
        all.retain(|_, u| u.day == day || u.connections > 0);
        let usage = all.entry(source).or_default();
        if usage.day != day {
            (usage.day, usage.bytes) = (day, 0);
        }
        if self.over_quota(usage)
            || self
                .limits
                .max_connections_per_ip
                .is_some_and(|max| usage.connections >= max)
        {
            return false;
        }
        usage.connections += 1;
        true
    }

    pub fn release(&self, source: Source) {
        if let Ok(mut all) = self.usage.lock()
            && let Some(usage) = all.get_mut(&source)
        {
            usage.connections = usage.connections.saturating_sub(1);
        }
    }

    /// Account `bytes`; `false` once the source has used up its quota.
    pub fn record(&self, source: Source, bytes: u64, day: u64) -> bool {
        let Ok(mut all) = self.usage.lock() else {
            return false;
        };
        let usage = all.entry(source).or_default();
        if usage.day != day {
            (usage.day, usage.bytes) = (day, 0);
        }
        usage.bytes = usage.bytes.saturating_add(bytes);
        !self.over_quota(usage)
    }
}

async fn pump(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    meter: &Meter,
    source: Source,
) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if !meter.record(source, n as u64, today()) {
                    info!(
                        ?source,
                        "source used up its daily quota; refusing it until tomorrow"
                    );
                    break;
                }
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown().await;
}

async fn forward(inbound: TcpStream, upstream: SocketAddr, meter: Arc<Meter>, source: Source) {
    let Ok(server) = TcpStream::connect(upstream).await else {
        warn!(%upstream, "the relay is not answering on its internal address");
        return;
    };
    let _ = inbound.set_nodelay(true);
    let _ = server.set_nodelay(true);
    let (inbound_read, inbound_write) = inbound.into_split();
    let (server_read, server_write) = server.into_split();
    // When either direction ends (or runs out of quota), drop both.
    tokio::select! {
        () = pump(inbound_read, server_write, &meter, source) => {}
        () = pump(server_read, inbound_write, &meter, source) => {}
    }
}

/// Accept on `listener` and forward to `upstream` until cancelled.
pub async fn serve(listener: TcpListener, upstream: SocketAddr, meter: Arc<Meter>) {
    loop {
        let Ok((inbound, member)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        };
        let source = Source::from(member.ip());
        if !meter.admit(source, today()) {
            debug!(%member, "refused a connection: source is over its quota or connection limit");
            continue;
        }
        let meter = meter.clone();
        tokio::spawn(async move {
            forward(inbound, upstream, meter.clone(), source).await;
            meter.release(source);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(s: &str) -> Source {
        Source::from(s.parse::<IpAddr>().unwrap())
    }

    #[test]
    fn sources_group_ipv6_by_64() {
        assert_eq!(src("2001:db8:1:2::1"), src("2001:db8:1:2:ffff::9"));
        assert_ne!(src("2001:db8:1:3::1"), src("2001:db8:1:2::1"));
        assert_eq!(src("::ffff:192.0.2.1"), src("192.0.2.1"));
        assert_ne!(src("192.0.2.1"), src("192.0.2.2"));
    }

    #[test]
    fn connection_cap_and_quota() {
        let meter = Meter::new(Limits {
            quota_bytes_per_day: Some(100),
            max_connections_per_ip: Some(2),
        });
        let (a, b) = (src("192.0.2.1"), src("192.0.2.2"));
        assert!(meter.admit(a, 1) && meter.admit(a, 1));
        assert!(!meter.admit(a, 1), "third concurrent connection refused");
        assert!(meter.admit(b, 1), "other sources unaffected");
        meter.release(a);
        assert!(meter.admit(a, 1));

        assert!(meter.record(a, 60, 1));
        assert!(!meter.record(a, 60, 1), "quota exceeded");
        meter.release(a);
        assert!(!meter.admit(a, 1), "no new connections once over quota");
        assert!(meter.record(b, 10, 1));

        // A new day resets the quota.
        assert!(meter.admit(a, 2));
        assert!(meter.record(a, 60, 2));
    }

    #[tokio::test]
    async fn proxy_forwards_and_cuts_off_at_quota() {
        // Echo backend.
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let meter = Arc::new(Meter::new(Limits {
            quota_bytes_per_day: Some(1000),
            max_connections_per_ip: Some(4),
        }));
        tokio::spawn(serve(front, backend_addr, meter));

        let mut conn = TcpStream::connect(front_addr).await.unwrap();
        conn.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        // Push past the quota: the proxy hangs up.
        let _ = conn.write_all(&[0u8; 2000]).await;
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.read_to_end(&mut rest),
        )
        .await
        .expect("connection should be closed at quota");
        assert!(rest.len() < 2000);

        // …and refuses the source for the rest of the day.
        let mut again = TcpStream::connect(front_addr).await.unwrap();
        let mut one = [0u8; 1];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), again.read(&mut one))
            .await
            .expect("refused connection should close");
        assert!(matches!(closed, Ok(0) | Err(_)));
    }
}
