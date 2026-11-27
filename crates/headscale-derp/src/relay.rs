//! In-memory DERP relay: client registry, packet forwarding, watchers.
//!
//! A `Relay` holds one outbound channel per connected client key. The
//! channel carries already-encoded frames, so the per-connection writer
//! task in `server` just writes whatever it receives. Forwarding a packet
//! is a channel send; no per-packet crypto happens here (DERP relays
//! packets opaquely — WireGuard payloads are already encrypted end to
//! end between peers).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tokio::sync::{mpsc, Mutex};

use crate::frame::Frame;

/// How many outbound frames may queue for one client before the relay
/// stops accepting more for it (senders use `try_send` for watcher
/// notifications and awaited `send` for packets; a slow client therefore
/// back-pressures its sender rather than growing memory unboundedly).
pub const CLIENT_CHANNEL_CAPACITY: usize = 256;

/// Public key of a DERP client (a Curve25519 / NodePublic, 32 bytes).
pub type ClientKey = [u8; 32];

/// Outcome of [`Relay::send_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayResult {
    /// The packet was enqueued for the destination.
    Delivered,
    /// The destination is not registered on this relay.
    PeerGone,
    /// The destination was registered but its channel is closed (stale).
    NoSender,
}

/// The in-memory relay: who is connected, and how to reach them.
pub struct Relay {
    clients: Mutex<HashMap<ClientKey, mpsc::Sender<Vec<u8>>>>,
    watchers: Mutex<HashSet<ClientKey>>,
}

impl Relay {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            watchers: Mutex::new(HashSet::new()),
        }
    }

    /// Register a client key, returning the receiver its writer task drains.
    ///
    /// Replaces any existing registration for the same key (the old
    /// receiver's channel is closed when its sender is dropped). Watchers
    /// are notified with a `PeerPresent` frame for the key.
    pub async fn register(&self, key: ClientKey) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(CLIENT_CHANNEL_CAPACITY);
        {
            let mut clients = self.clients.lock().await;
            clients.insert(key, tx);
        }
        self.notify_watchers(key, true).await;
        rx
    }

    /// Remove a client key (and its watcher status, if any). Watchers are
    /// notified with a `PeerGone` frame for the key.
    pub async fn unregister(&self, key: &ClientKey) {
        let removed = {
            let mut clients = self.clients.lock().await;
            clients.remove(key).is_some()
        };
        {
            let mut watchers = self.watchers.lock().await;
            watchers.remove(key);
        }
        if removed {
            self.notify_watchers(*key, false).await;
        }
    }

    /// Is `key` currently registered?
    pub async fn is_present(&self, key: &ClientKey) -> bool {
        self.clients.lock().await.contains_key(key)
    }

    /// Number of currently registered clients.
    pub async fn client_count(&self) -> usize {
        self.clients.lock().await.len()
    }

    /// Mark `key` as a watcher: it receives `PeerPresent` / `PeerGone`
    /// frames when other clients register / unregister.
    pub async fn add_watcher(&self, key: ClientKey) {
        self.watchers.lock().await.insert(key);
    }

    /// Remove `key` from the watcher set.
    pub async fn remove_watcher(&self, key: &ClientKey) {
        self.watchers.lock().await.remove(key);
    }

    /// Is `key` currently a watcher?
    pub async fn is_watcher(&self, key: &ClientKey) -> bool {
        self.watchers.lock().await.contains(key)
    }

    /// Look up the outbound sender for `key`, if still registered.
    /// (Used by the server to route its own replies through the same
    /// single-writer channel as relayed packets.)
    pub(crate) async fn sender_for(&self, key: &ClientKey) -> Option<mpsc::Sender<Vec<u8>>> {
        self.clients.lock().await.get(key).cloned()
    }

    /// Number of registered watchers.
    pub async fn watcher_count(&self) -> usize {
        self.watchers.lock().await.len()
    }

    /// Forward `packet` from `src_key` to `dst_key`.
    ///
    /// On success a `RecvPacket` frame (source key + packet) is enqueued
    /// for the destination and [`RelayResult::Delivered`] is returned.
    /// An unknown destination yields [`RelayResult::PeerGone`] — the
    /// caller sends a `PeerGone` frame back to the source. A destination
    /// whose channel has closed (stale registration) yields
    /// [`RelayResult::NoSender`] and the stale entry is removed.
    pub async fn send_to(
        &self,
        src_key: ClientKey,
        dst_key: ClientKey,
        packet: &[u8],
    ) -> RelayResult {
        let sender = {
            let clients = self.clients.lock().await;
            clients.get(&dst_key).cloned()
        };
        let Some(sender) = sender else {
            return RelayResult::PeerGone;
        };
        let frame = Frame::recv_packet(src_key, packet).encode();
        match sender.send(frame).await {
            Ok(()) => RelayResult::Delivered,
            Err(_) => {
                // Receiver dropped: drop the stale registration.
                let mut clients = self.clients.lock().await;
                clients.remove(&dst_key);
                RelayResult::NoSender
            }
        }
    }

    /// Notify all watchers that `key` appeared (`present == true`, a
    /// `PeerPresent` frame) or disappeared (`PeerGone` frame).
    ///
    /// Notifications are best-effort (`try_send`): a watcher whose queue
    /// is full or gone misses the notification rather than blocking the
    /// relay. The key itself is never notified about itself.
    pub async fn notify_watchers(&self, key: ClientKey, present: bool) {
        let frame = if present {
            Frame::peer_present(key).encode()
        } else {
            Frame::peer_gone(key).encode()
        };
        let watchers: Vec<ClientKey> = {
            let watchers = self.watchers.lock().await;
            watchers.iter().copied().collect()
        };
        if watchers.is_empty() {
            return;
        }
        let clients = self.clients.lock().await;
        for watcher in watchers {
            if watcher == key {
                continue;
            }
            if let Some(sender) = clients.get(&watcher) {
                let _ = sender.try_send(frame.clone());
            }
        }
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared ownership helper: most server code holds `Arc<Relay>`.
pub type SharedRelay = Arc<Relay>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{parse_peer_key, parse_recv_packet, FrameType};

    fn key(b: u8) -> ClientKey {
        [b; 32]
    }

    #[tokio::test]
    async fn relay_delivers_packet_to_registered_peer() {
        let relay = Relay::new();
        let src = key(1);
        let dst = key(2);
        let mut rx = relay.register(dst).await;
        assert!(relay.is_present(&dst).await);
        assert_eq!(relay.client_count().await, 1);

        let result = relay.send_to(src, dst, b"hello-derp").await;
        assert_eq!(result, RelayResult::Delivered);

        let encoded = rx.recv().await.expect("frame queued");
        let (frame, _) = Frame::decode(&encoded).unwrap();
        assert_eq!(frame.frame_type, FrameType::RecvPacket);
        let (src_key, payload) = parse_recv_packet(&frame).unwrap();
        assert_eq!(src_key, src);
        assert_eq!(payload, b"hello-derp");
    }

    #[tokio::test]
    async fn relay_unknown_peer_is_peer_gone() {
        let relay = Relay::new();
        let result = relay.send_to(key(1), key(2), b"ping").await;
        assert_eq!(result, RelayResult::PeerGone);
    }

    #[tokio::test]
    async fn relay_unregister_makes_peer_gone() {
        let relay = Relay::new();
        let dst = key(2);
        let _rx = relay.register(dst).await;
        assert!(relay.is_present(&dst).await);
        relay.unregister(&dst).await;
        assert!(!relay.is_present(&dst).await);
        assert_eq!(relay.client_count().await, 0);
        assert_eq!(
            relay.send_to(key(1), dst, b"x").await,
            RelayResult::PeerGone
        );
    }

    #[tokio::test]
    async fn relay_register_replaces_existing_registration() {
        let relay = Relay::new();
        let dst = key(2);
        let mut first = relay.register(dst).await;
        let mut second = relay.register(dst).await;
        assert_eq!(relay.client_count().await, 1);
        // The old receiver's channel closes when its sender is replaced.
        assert!(first.recv().await.is_none());
        assert_eq!(
            relay.send_to(key(1), dst, b"v2").await,
            RelayResult::Delivered
        );
        let encoded = second.recv().await.expect("new receiver gets it");
        let (frame, _) = Frame::decode(&encoded).unwrap();
        let (_, payload) = parse_recv_packet(&frame).unwrap();
        assert_eq!(payload, b"v2");
    }

    #[tokio::test]
    async fn relay_closed_receiver_reports_no_sender() {
        let relay = Relay::new();
        let dst = key(2);
        let rx = relay.register(dst).await;
        drop(rx);
        assert_eq!(
            relay.send_to(key(1), dst, b"x").await,
            RelayResult::NoSender
        );
        // Stale entry is cleaned up, so the next attempt is PeerGone.
        assert_eq!(
            relay.send_to(key(1), dst, b"x").await,
            RelayResult::PeerGone
        );
    }

    #[tokio::test]
    async fn watcher_gets_present_and_gone() {
        let relay = Relay::new();
        let watcher = key(9);
        let peer = key(5);
        let mut rx = relay.register(watcher).await;
        relay.add_watcher(watcher).await;
        assert!(relay.is_watcher(&watcher).await);
        assert_eq!(relay.watcher_count().await, 1);

        let _peer_rx = relay.register(peer).await;
        let encoded = rx.recv().await.expect("PeerPresent");
        let (frame, _) = Frame::decode(&encoded).unwrap();
        assert_eq!(frame.frame_type, FrameType::PeerPresent);
        assert_eq!(parse_peer_key(&frame), Some(peer));

        relay.unregister(&peer).await;
        let encoded = rx.recv().await.expect("PeerGone");
        let (frame, _) = Frame::decode(&encoded).unwrap();
        assert_eq!(frame.frame_type, FrameType::PeerGone);
        assert_eq!(parse_peer_key(&frame), Some(peer));
    }

    #[tokio::test]
    async fn watcher_does_not_notify_itself() {
        let relay = Relay::new();
        let watcher = key(9);
        let mut rx = relay.register(watcher).await;
        relay.add_watcher(watcher).await;
        // No other client registers, so nothing should arrive.
        let res = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
        assert!(res.is_err(), "self-registration must not notify");
    }
}
