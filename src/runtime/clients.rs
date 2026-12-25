//! Which clients a server admits, and what it keeps of the quiet ones.
use super::*;
use std::{collections::HashSet, sync::RwLock};

/// Decides whether a client may connect. It runs once for each connecting
/// client, off the network task, so it may wait.
pub type AllowClient =
    Arc<dyn Fn([u8; 32]) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// A set of client keys that can change while a server runs. An empty set allows
/// nobody. Clones share the same set.
///
/// Removing a key does not disconnect its client; call
/// [`Server::disconnect_client`] as well.
#[derive(Clone, Default, Debug)]
pub struct KeySet(Arc<RwLock<HashSet<[u8; 32]>>>);

impl KeySet {
    pub fn add(&self, key: [u8; 32]) {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key);
    }
    pub fn remove(&self, key: &[u8; 32]) {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key)
    }
    /// The value for [`ServerConfig::allow_client`] that allows this set.
    pub fn allow_client(&self) -> AllowClient {
        let keys = self.clone();
        Arc::new(move |key| {
            let allowed = keys.contains(&key);
            Box::pin(async move { allowed })
        })
    }
}
impl FromIterator<[u8; 32]> for KeySet {
    fn from_iter<T: IntoIterator<Item = [u8; 32]>>(keys: T) -> Self {
        Self(Arc::new(RwLock::new(keys.into_iter().collect())))
    }
}

pub(super) const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_DORMANT: usize = 16 * 1024;
const MAX_PENDING_ADMISSIONS: usize = 256;

/// The keys of a client that went quiet. The server cannot tell whether such a
/// client is gone, and a client introduces itself only once, so these are enough
/// to take it back when it sends again.
pub(super) struct DormantClient {
    disco_key: [u8; 32],
    instance: MeowInstance,
    since: Instant,
}

pub(super) struct Admission {
    pub key: [u8; 32],
    pub disco_key: [u8; 32],
    pub instance: MeowInstance,
    /// The packet that woke a dormant client; `None` for a meow.
    pub packet: Option<Vec<u8>>,
}

impl Actor {
    pub(super) async fn meow(&mut self, key: [u8; 32], disco_key: [u8; 32], id: MeowInstance) {
        let Some(peer) = self.peers.get_mut(&key) else {
            self.request_admission(Admission {
                key,
                disco_key,
                instance: id,
                packet: None,
            })
            .await;
            return;
        };
        if peer.instance != id {
            // Another process now uses this key, so the old direct path may
            // lead nowhere.
            tracing::debug!("client restarted; resetting its path");
            peer.instance = id;
            peer.direct = None;
            peer.candidates.clear();
            self.probes.retain(|_, (owner, _, _)| *owner != key);
            self.advertise_to(key).await;
        }
        self.send_meowed(key);
    }

    fn send_meowed(&self, key: [u8; 32]) {
        let _ = self
            .relay
            .outgoing
            .try_send((key, protocol::encode_meowed()));
    }

    async fn request_admission(&mut self, admission: Admission) {
        let hook = self.config.as_ref().and_then(|c| c.allow_client.clone());
        let Some(hook) = hook else {
            self.admit(admission).await;
            return;
        };
        if self.pending_admissions.len() >= MAX_PENDING_ADMISSIONS
            || !self.pending_admissions.insert(admission.key)
        {
            return;
        }
        let commands = self.command_tx.clone();
        tokio::spawn(async move {
            let key = admission.key;
            let allowed = tokio::spawn(async move { hook(key).await })
                .await
                .unwrap_or(false);
            let _ = commands
                .send(Command::Admission {
                    key,
                    admission: allowed.then_some(admission),
                })
                .await;
        });
    }

    pub(super) async fn admit(&mut self, admission: Admission) {
        let Admission {
            key,
            disco_key,
            instance,
            packet,
        } = admission;
        self.dormant.remove(&key);
        self.add_peer(key, disco_key, instance);
        if !self.peers.contains_key(&key) {
            return;
        }
        match packet {
            None => self.send_meowed(key),
            Some(packet) => {
                let handshake = packet.first() == Some(&1);
                self.peer_packet(key, packet, None).await;
                if !handshake {
                    // The client still uses keys that are gone here, and would
                    // wait many seconds before it renews them.
                    self.start_handshake(key).await;
                }
            }
        }
        self.advertise_to(key).await;
    }

    async fn start_handshake(&mut self, key: [u8; 32]) {
        let mut buf = vec![0; 2048];
        if let Some(peer) = self.peers.get_mut(&key)
            && let TunnResult::WriteToNetwork(packet) =
                peer.tunnel.format_handshake_initiation(&mut buf, false)
        {
            let packet = packet.to_vec();
            self.send_packet(key, packet).await;
        }
    }

    /// Take back a client that was set aside, now that it sends again.
    pub(super) async fn wake_dormant(&mut self, key: [u8; 32], packet: Vec<u8>) {
        if let Some(client) = self.dormant.remove(&key) {
            self.request_admission(Admission {
                key,
                disco_key: client.disco_key,
                instance: client.instance,
                packet: Some(packet),
            })
            .await;
        }
    }

    pub(super) fn disconnect_client(&mut self, key: &[u8; 32]) -> bool {
        if self.server.is_some() {
            return false;
        }
        let dormant = self.dormant.remove(key).is_some();
        let Some(_) = self.remove_peer(key) else {
            return dormant;
        };
        let address = protocol::tc_addr_for_key(key);
        for link in &self.links {
            if link.flow.1.addr == address.into() {
                self.sockets.get_mut::<tcp::Socket>(link.socket).abort();
            }
        }
        self.udp_flows
            .retain(|(_, remote), _| remote.ip() != IpAddr::V6(address));
        true
    }

    fn remove_peer(&mut self, key: &[u8; 32]) -> Option<Peer> {
        let peer = self.peers.remove(key)?;
        self.addresses.remove(&protocol::tc_addr_for_key(key));
        self.probes.retain(|_, (owner, _, _)| owner != key);
        Some(peer)
    }

    pub(super) fn sweep_idle_clients(&mut self) {
        if self.config.is_none() || self.last_sweep.elapsed() < self.client_idle_timeout / 4 {
            return;
        }
        let now = Instant::now();
        self.last_sweep = now;
        let busy: HashSet<IpAddr> = self
            .links
            .iter()
            .map(|link| link.flow.1.addr.into())
            .chain(self.udp_flows.keys().map(|(_, remote)| remote.ip()))
            .collect();
        let mut idle = Vec::new();
        for (key, peer) in &mut self.peers {
            let received = peer.tunnel.authenticated_packets();
            if received != peer.received || busy.contains(&protocol::tc_addr_for_key(key).into()) {
                peer.received = received;
                peer.last_busy = now;
            } else if now - peer.last_busy >= self.client_idle_timeout {
                idle.push(*key);
            }
        }
        for key in idle {
            let Some(peer) = self.remove_peer(&key) else {
                continue;
            };
            if self.dormant.len() >= MAX_DORMANT
                && let Some(oldest) = self
                    .dormant
                    .iter()
                    .min_by_key(|(_, client)| client.since)
                    .map(|(key, _)| *key)
            {
                self.dormant.remove(&oldest);
            }
            self.dormant.insert(
                key,
                DormantClient {
                    disco_key: peer.disco_key,
                    instance: peer.instance,
                    since: now,
                },
            );
        }
    }

    pub(super) fn connection_info(&self, local: SocketAddr, remote: SocketAddr) -> ConnectionInfo {
        describe_connection(&self.addresses, &self.peers, &self.region, local, remote)
    }
}

pub(super) fn describe_connection(
    addresses: &HashMap<Ipv6Addr, [u8; 32]>,
    peers: &HashMap<[u8; 32], Peer>,
    region: &Region,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> ConnectionInfo {
    let peer_key = match remote_addr.ip() {
        IpAddr::V6(ip) => addresses.get(&ip).copied().unwrap_or_default(),
        IpAddr::V4(_) => [0; 32],
    };
    ConnectionInfo {
        peer_key,
        remote_addr,
        local_addr,
        direct_endpoint: peers.get(&peer_key).and_then(Peer::direct_endpoint),
        derp_region_code: region.region_code.clone(),
    }
}
