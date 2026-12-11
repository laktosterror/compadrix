//! Finding members on the local network with mDNS.
//!
//! Announces and listens on every network interface that can carry
//! multicast, not only the one the default route points at, and follows
//! interfaces as they come and go (Wi-Fi joining late, a cable plugged in).
//! A machine whose default route is a VPN is still found on its LAN.
//!
//! Speaks the same records as iroh's own mDNS lookup.

use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use iroh::{
    EndpointId,
    address_lookup::{AddressLookup, EndpointData, EndpointInfo, Error, Item},
};
use swarm_discovery::{Discoverer, DropGuard, IpClass, Peer};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Service name shared with iroh's mDNS lookup.
const SERVICE: &str = "irohv1";
/// TXT attribute carrying a compadrix member's full identity.
const IDENTITY_ATTRIBUTE: &str = "cpx";
/// TXT attribute carrying a peer's relay.
const RELAY_ATTRIBUTE: &str = "relay";
/// Where an address came from, as iroh reports it.
const PROVENANCE: &str = "mdns";
/// How often peers are asked for (the library's interactive pace).
const CADENCE: Duration = Duration::from_millis(700);
/// How often lookups that got no answer are cleared away.
const TIDY: Duration = Duration::from_secs(15);
/// How long a lookup waits for a peer that has not been seen yet.
const LOOKUP_WAIT: Duration = Duration::from_secs(10);

/// What happened on the local network.
#[derive(Debug, Clone)]
pub enum LanEvent {
    /// A peer was found, or its addresses changed.
    Found {
        id: EndpointId,
        addrs: Vec<SocketAddr>,
        /// The full identity it announces for itself, if it does. A claim:
        /// only the transport key in it is known to be its own.
        identity: Option<String>,
    },
    /// A peer said goodbye.
    Gone { id: EndpointId },
}

enum Msg {
    Peer(String, Peer),
    Resolve(EndpointId, mpsc::Sender<Result<Item, Error>>),
    Publish(EndpointData),
    Interfaces(BTreeSet<Ipv4Addr>),
}

/// mDNS address lookup for an iroh endpoint.
#[derive(Debug, Clone)]
pub struct LanLookup {
    tx: mpsc::UnboundedSender<Msg>,
    _task: Arc<AbortOnDrop>,
}

#[derive(Debug)]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LanLookup {
    /// Start announcing and listening. Must be called inside a tokio
    /// runtime. Events start flowing at once, so nothing found early is
    /// missed.
    pub fn spawn(
        own: EndpointId,
        identity: String,
    ) -> Result<(Self, mpsc::Receiver<LanEvent>), String> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (events_tx, events_rx) = mpsc::channel(64);
        let interfaces = interfaces();
        let callback_tx = tx.clone();
        let guard = Discoverer::new_interactive(SERVICE.to_string(), peer_name(&own))
            .with_cadence(CADENCE)
            // IPv4 only: the library can follow interfaces for IPv4, but
            // sends IPv6 on one fixed interface, which goes deaf when that
            // link drops. IPv6 addresses are still announced.
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(interfaces.iter().copied().collect())
            .with_callback(move |name, peer| {
                let _ = callback_tx.send(Msg::Peer(name.to_string(), peer.clone()));
            })
            .spawn(&tokio::runtime::Handle::current())
            .map_err(|e| e.to_string())?;
        report_interfaces(&interfaces);
        let task = tokio::spawn(run(own, identity, guard, interfaces, rx, events_tx));
        Ok((
            Self {
                tx,
                _task: Arc::new(AbortOnDrop(task)),
            },
            events_rx,
        ))
    }

    /// Use this set of interfaces from now on.
    pub fn set_interfaces(&self, interfaces: BTreeSet<Ipv4Addr>) {
        let _ = self.tx.send(Msg::Interfaces(interfaces));
    }
}

impl AddressLookup for LanLookup {
    fn publish(&self, data: &EndpointData) {
        let _ = self.tx.send(Msg::Publish(data.clone()));
    }

    fn resolve(
        &self,
        id: EndpointId,
    ) -> Option<Pin<Box<dyn futures_core::Stream<Item = Result<Item, Error>> + Send + 'static>>>
    {
        let (tx, rx) = mpsc::channel(8);
        let _ = self.tx.send(Msg::Resolve(id, tx));
        Some(Box::pin(Answers(rx)))
    }
}

struct Answers(mpsc::Receiver<Result<Item, Error>>);

impl futures_core::Stream for Answers {
    type Item = Result<Item, Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

struct Waiter {
    id: EndpointId,
    tx: mpsc::Sender<Result<Item, Error>>,
    until: Instant,
}

async fn run(
    own: EndpointId,
    identity: String,
    guard: DropGuard,
    mut interfaces: BTreeSet<Ipv4Addr>,
    mut rx: mpsc::UnboundedReceiver<Msg>,
    events: mpsc::Sender<LanEvent>,
) {
    let mut known: HashMap<EndpointId, Item> = HashMap::new();
    let mut waiters: Vec<Waiter> = Vec::new();
    let mut tidy = tokio::time::interval(TIDY);
    tidy.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                None => return,
                Some(Msg::Publish(data)) => announce(&guard, &data, &identity),
                Some(Msg::Interfaces(current)) => {
                    for gone in interfaces.difference(&current) {
                        guard.remove_interface_v4(*gone);
                    }
                    for new in current.difference(&interfaces) {
                        guard.add_interface_v4(*new);
                    }
                    report_interfaces(&current);
                    interfaces = current;
                }
                Some(Msg::Resolve(id, tx)) => {
                    if let Some(item) = known.get(&id) {
                        let _ = tx.try_send(Ok(item.clone()));
                    }
                    waiters.push(Waiter { id, tx, until: Instant::now() + LOOKUP_WAIT });
                }
                Some(Msg::Peer(name, peer)) => {
                    let Some(id) = parse_peer_name(&name) else {
                        debug!(name, "mDNS record with a name that is not an endpoint id");
                        continue;
                    };
                    if id == own {
                        continue;
                    }
                    if peer.is_expiry() {
                        if known.remove(&id).is_some() {
                            let _ = events.try_send(LanEvent::Gone { id });
                        }
                        continue;
                    }
                    let item = item_of(id, &peer);
                    for waiter in waiters.iter().filter(|w| w.id == id) {
                        let _ = waiter.tx.try_send(Ok(item.clone()));
                    }
                    let changed = known
                        .get(&id)
                        .is_none_or(|old| old.endpoint_info() != item.endpoint_info());
                    if changed {
                        let addrs = item.endpoint_info().to_endpoint_addr().ip_addrs().copied().collect();
                        let identity = peer
                            .txt_attribute(IDENTITY_ATTRIBUTE)
                            .flatten()
                            .map(str::to_owned);
                        let _ = events.try_send(LanEvent::Found { id, addrs, identity });
                    }
                    known.insert(id, item);
                }
            },
            _ = tidy.tick() => {
                let now = Instant::now();
                waiters.retain(|w| w.until > now && !w.tx.is_closed());
            }
        }
    }
}

/// Replace what this machine announces about itself.
fn announce(guard: &DropGuard, data: &EndpointData, identity: &str) {
    guard.remove_all();
    // The full identity, so a newcomer's key can be read off the network
    // by the people who will add it. It is a public key.
    if let Err(e) =
        guard.set_txt_attribute(IDENTITY_ATTRIBUTE.to_string(), Some(identity.to_owned()))
    {
        debug!(error = ?e, "could not announce the identity over mDNS");
    }
    let mut by_port: HashMap<u16, Vec<std::net::IpAddr>> = HashMap::new();
    for addr in data.ip_addrs() {
        by_port.entry(addr.port()).or_default().push(addr.ip());
    }
    for (port, addrs) in by_port {
        guard.add(port, addrs);
    }
    if let Some(relay) = data.relay_urls().next()
        && let Err(e) =
            guard.set_txt_attribute(RELAY_ATTRIBUTE.to_string(), Some(relay.to_string()))
    {
        warn!(error = ?e, "could not announce the relay over mDNS");
    }
}

fn item_of(id: EndpointId, peer: &Peer) -> Item {
    let addrs: BTreeSet<SocketAddr> = peer
        .addrs()
        .iter()
        .map(|(ip, port)| SocketAddr::new(*ip, *port))
        .collect();
    let mut data = EndpointData::from(addrs);
    if let Some(Some(relay)) = peer.txt_attribute(RELAY_ATTRIBUTE)
        && let Ok(url) = relay.parse()
    {
        data.add_relay_url(url);
    }
    Item::new(EndpointInfo::from_parts(id, data), PROVENANCE, None)
}

/// An endpoint id as an mDNS instance name: lowercase unpadded base32.
fn peer_name(id: &EndpointId) -> String {
    data_encoding::BASE32_NOPAD
        .encode(id.as_bytes())
        .to_ascii_lowercase()
}

fn parse_peer_name(name: &str) -> Option<EndpointId> {
    let bytes = data_encoding::BASE32_NOPAD
        .decode(name.to_ascii_uppercase().as_bytes())
        .ok()?;
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    EndpointId::from_bytes(&bytes).ok()
}

/// IPv4 addresses of the interfaces of a local network: up, able to carry
/// multicast, and neither loopback nor a tunnel.
pub fn interfaces() -> BTreeSet<Ipv4Addr> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && i.is_multicast() && !i.is_loopback() && !i.is_tun())
        .flat_map(|i| i.ipv4_addrs())
        .filter(|a| !a.is_loopback() && !a.is_unspecified())
        .collect()
}

fn report_interfaces(interfaces: &BTreeSet<Ipv4Addr>) {
    if interfaces.is_empty() {
        info!("local network discovery (mDNS): no usable interface yet, using the default route");
    } else {
        info!(addresses = ?interfaces, "local network discovery (mDNS) is active on these addresses");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_names_round_trip() {
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let name = peer_name(&id);
        assert_eq!(name, name.to_ascii_lowercase());
        assert_eq!(parse_peer_name(&name), Some(id));
        assert_eq!(parse_peer_name("not-an-id"), None);
    }
}
