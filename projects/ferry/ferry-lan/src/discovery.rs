//! LocalSend v2 UDP discovery framing, peer registry, and async socket helpers.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};

use chrono::{DateTime, Duration, Utc};
use ferry_proto::{
    DeviceAnnouncement, FerryError, FingerprintTrustStore, DEFAULT_MULTICAST_ADDR, DEFAULT_PORT,
    MAX_ANNOUNCEMENT_BYTES,
};
use tokio::net::UdpSocket;

use crate::LanError;

/// Discovered LAN peer entry tracked by [`PeerRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub announcement: DeviceAnnouncement,
    pub source_addr: SocketAddr,
    pub last_seen: DateTime<Utc>,
}

/// Encodes and validates a [`DeviceAnnouncement`] for UDP multicast or unicast transmission.
pub fn encode_announcement_datagram(ann: &DeviceAnnouncement) -> Result<Vec<u8>, LanError> {
    ann.validate()?;
    let bytes = serde_json::to_vec(ann)?;
    if bytes.len() > MAX_ANNOUNCEMENT_BYTES {
        return Err(LanError::Protocol(FerryError::InvalidAnnouncement(
            "serialized announcement exceeds MAX_ANNOUNCEMENT_BYTES".into(),
        )));
    }
    Ok(bytes)
}

/// Decodes and validates a bounded LocalSend v2 UDP announcement datagram.
pub fn decode_announcement_datagram(bytes: &[u8]) -> Result<DeviceAnnouncement, LanError> {
    if bytes.is_empty() || bytes.len() > MAX_ANNOUNCEMENT_BYTES {
        return Err(LanError::Protocol(FerryError::InvalidAnnouncement(
            "datagram length out of bounds".into(),
        )));
    }
    let ann: DeviceAnnouncement = serde_json::from_slice(bytes)?;
    ann.validate()?;
    Ok(ann)
}

/// In-memory LAN peer directory with TTL pruning and TOFU fingerprint verification.
#[derive(Debug, Clone)]
pub struct PeerRegistry {
    local_fingerprint: String,
    peer_ttl_secs: i64,
    peers: BTreeMap<String, DiscoveredPeer>,
    trust_store: FingerprintTrustStore,
}

impl PeerRegistry {
    /// Creates a new peer registry ignoring announcements matching `local_fingerprint`.
    pub fn new(local_fingerprint: impl Into<String>, peer_ttl_secs: i64) -> Self {
        Self {
            local_fingerprint: local_fingerprint.into(),
            peer_ttl_secs: peer_ttl_secs.max(5),
            peers: BTreeMap::new(),
            trust_store: FingerprintTrustStore::new(),
        }
    }

    /// Records a peer announcement after validating fields and verifying TOFU fingerprint stability.
    ///
    /// Returns `Ok(true)` if the peer was recorded/updated, or `Ok(false)` if it was a self-echo.
    pub fn observe(
        &mut self,
        announcement: DeviceAnnouncement,
        source_addr: SocketAddr,
        now: DateTime<Utc>,
    ) -> Result<bool, LanError> {
        announcement.validate()?;
        if announcement.fingerprint == self.local_fingerprint {
            return Ok(false);
        }
        let peer_key = format!("{}:{}", source_addr.ip(), announcement.port);
        self.trust_store
            .observe_or_verify(&peer_key, &announcement.fingerprint)?;
        self.peers.insert(
            announcement.fingerprint.clone(),
            DiscoveredPeer {
                announcement,
                source_addr,
                last_seen: now,
            },
        );
        Ok(true)
    }

    /// Removes peers whose `last_seen` timestamp is older than `peer_ttl_secs`.
    pub fn prune_stale(&mut self, now: DateTime<Utc>) -> usize {
        let cutoff = now - Duration::seconds(self.peer_ttl_secs);
        let before = self.peers.len();
        self.peers.retain(|_, peer| peer.last_seen >= cutoff);
        before - self.peers.len()
    }

    /// Lists currently active peers ordered deterministically by alias then fingerprint.
    pub fn list_peers(&self) -> Vec<&DiscoveredPeer> {
        let mut out: Vec<&DiscoveredPeer> = self.peers.values().collect();
        out.sort_by(|a, b| {
            a.announcement
                .alias
                .cmp(&b.announcement.alias)
                .then_with(|| a.announcement.fingerprint.cmp(&b.announcement.fingerprint))
        });
        out
    }
}

/// Async UDP socket wrapper supporting LocalSend v2 multicast (`224.0.0.167:53317`)
/// as well as loopback discovery for deterministic headless testing.
#[derive(Debug)]
pub struct UdpDiscoverySocket {
    socket: UdpSocket,
}

impl UdpDiscoverySocket {
    /// Binds an ephemeral loopback UDP socket (`127.0.0.1:0`) for deterministic local tests.
    pub async fn bind_loopback() -> Result<Self, LanError> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Self { socket })
    }

    /// Binds and joins the LocalSend v2 IPv4 multicast group (`224.0.0.167:53317` by default).
    pub async fn bind_multicast(interface: Ipv4Addr, port: Option<u16>) -> Result<Self, LanError> {
        let listen_port = port.unwrap_or(DEFAULT_PORT);
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, listen_port)).await?;
        let group: Ipv4Addr = DEFAULT_MULTICAST_ADDR
            .parse()
            .map_err(|_| LanError::Http("invalid default multicast address".into()))?;
        socket.join_multicast_v4(group, interface)?;
        Ok(Self { socket })
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, LanError> {
        Ok(self.socket.local_addr()?)
    }

    /// Sends an encoded [`DeviceAnnouncement`] datagram to `target`.
    pub async fn announce_to(
        &self,
        ann: &DeviceAnnouncement,
        target: SocketAddr,
    ) -> Result<(), LanError> {
        let payload = encode_announcement_datagram(ann)?;
        self.socket.send_to(&payload, target).await?;
        Ok(())
    }

    /// Receives and validates the next [`DeviceAnnouncement`] datagram.
    pub async fn recv_announcement(&self) -> Result<(DeviceAnnouncement, SocketAddr), LanError> {
        let mut buf = vec![0_u8; MAX_ANNOUNCEMENT_BYTES + 1];
        let (len, addr) = self.socket.recv_from(&mut buf).await?;
        let ann = decode_announcement_datagram(&buf[..len])?;
        Ok((ann, addr))
    }
}
