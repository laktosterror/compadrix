//! Reports changes in the things a member depends on: its power source,
//! its connection to each lighthouse, and whether it has a public address.
//! Each change is logged once, when it happens.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::{Duration, Instant},
};

use compadrix_net::Transport;
use tracing::{info, warn};

use crate::power::{StayAwake, on_battery};

const EVERY: Duration = Duration::from_secs(10);
/// How long to wait before calling something missing.
const PATIENCE: Duration = Duration::from_secs(30);

/// Whether an address is one other networks could reach.
#[must_use]
pub fn is_public(addr: &SocketAddr) -> bool {
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                // Carrier-grade NAT, also used by overlay VPNs.
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80)
        }
    }
}

#[derive(Debug)]
pub struct Monitor {
    pub transport: Transport,
    /// `(name, url)` of every configured lighthouse.
    pub lighthouses: Vec<(String, String)>,
    pub power_supplies: PathBuf,
    pub stay_awake: StayAwake,
}

impl Monitor {
    /// Watch until cancelled.
    pub async fn run(self) {
        let started = Instant::now();
        let mut battery: Option<bool> = None;
        // Per lighthouse: connected, and whether its absence was reported.
        let mut relays: Vec<(bool, bool)> = vec![(false, false); self.lighthouses.len()];
        let mut public: Option<SocketAddr> = None;
        let mut reported_no_public = false;

        loop {
            tokio::time::sleep(EVERY).await;

            let now_battery = on_battery(&self.power_supplies);
            if battery.is_some_and(|was| was != now_battery) && self.stay_awake == StayAwake::OnAc {
                if now_battery {
                    info!("now on battery: this member will exit when idle");
                } else {
                    info!("now on mains power: this member stays up and shares");
                }
            }
            battery = Some(now_battery);

            let mut any_connected = false;
            for ((name, url), (was, reported)) in self.lighthouses.iter().zip(relays.iter_mut()) {
                let connected = self.transport.relay_connected(url);
                any_connected |= connected;
                if connected && !*was {
                    info!(lighthouse = %name, "connected to lighthouse");
                    *reported = false;
                } else if !connected && *was {
                    warn!(lighthouse = %name, "lost the connection to lighthouse");
                } else if !connected && !*reported && started.elapsed() > PATIENCE {
                    // With several lighthouses only one is kept connected.
                    if self.lighthouses.len() == 1 {
                        warn!(lighthouse = %name, %url, "cannot reach lighthouse");
                    }
                    *reported = true;
                }
                *was = connected;
            }

            let now_public = self.transport.direct_addrs().into_iter().find(is_public);
            match (now_public, public) {
                (Some(addr), previous) if previous != Some(addr) => {
                    info!(address = %addr, "public address discovered");
                    reported_no_public = false;
                }
                (None, _)
                    if any_connected && !reported_no_public && started.elapsed() > PATIENCE =>
                {
                    warn!(
                        "no public address discovered: UDP to the lighthouse is not getting through \
                         (firewall, VPN or security software); members on other networks can only \
                         be reached through the relay"
                    );
                    reported_no_public = true;
                }
                _ => {}
            }
            public = now_public;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        let is = |s: &str| is_public(&s.parse().unwrap());
        assert!(is("185.209.199.93:33315"));
        assert!(is("[2a01:4f8::1]:1"));
        for local in [
            "192.168.0.35:37516",
            "10.0.0.1:1",
            "100.79.86.43:37516", // overlay VPN / carrier-grade NAT
            "127.0.0.1:1",
            "169.254.1.1:1",
            "[fe80::1]:1",
            "[fd00::1]:1",
            "[::1]:1",
        ] {
            assert!(!is(local), "{local}");
        }
    }
}
