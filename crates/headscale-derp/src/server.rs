//! DERP TCP server: HTTP upgrade, client handshake, frame pump.
//!
//! Connection flow (Tailscale `derp` package):
//!
//! 1. The client opens a TCP (in production, TLS) connection and issues
//!    `GET /derp` with `Upgrade: derp`. The server answers
//!    `101 Switching Protocols` with `Upgrade: derp`.
//! 2. The client then sends its 32-byte public key as raw, frame-less
//!    bytes. The server registers the key with the [`Relay`].
//! 3. The server replies with a `ServerInfo` frame. Its payload in this
//!    implementation is the server's 32-byte public key followed by one
//!    protocol-version byte (`2`).
//!
//!    **Deviation note:** real tailscale DERP servers send the
//!    `ServerInfo` payload as JSON, `{"version":2,"meshKey":"..."}`
//!    (see `derp/derp.go`, `serverInfo` struct). This crate uses the
//!    compact binary form above instead — it carries exactly the same
//!    information (server key + version) with no JSON parser on the
//!    hot path, and the choice is documented here so a future
//!    interop pass can switch the payload to JSON if full
//!    tailscale-client compatibility is ever required.
//! 4. Frames flow both ways until the client disconnects:
//!    `SendPacket` is relayed (or answered with `PeerGone`),
//!    `Ping` is answered with `Pong`, `KeepAlive` is echoed,
//!    `Watch` marks the client as a watcher, `ClosePeer` unregisters
//!    the named peer. On disconnect the client is unregistered and
//!    watchers are notified.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::error::DerpError;
use crate::frame::{parse_peer_key, parse_send_packet, Frame, FrameType};
use crate::relay::{ClientKey, Relay, RelayResult};

/// DERP protocol version advertised in the `ServerInfo` frame.
pub const DERP_PROTOCOL_VERSION: u8 = 2;

/// Maximum size of the HTTP request head accepted for an upgrade
/// (8 KiB is far more than any real `GET /derp` request).
pub const MAX_HTTP_HEAD_SIZE: usize = 8192;

/// A DERP server: a shared [`Relay`] plus this server's public key.
pub struct DerpServer {
    relay: Arc<Relay>,
    server_key: ClientKey,
}

impl DerpServer {
    /// Create a server with a fresh relay and the given server public key.
    pub fn new(server_key: ClientKey) -> Self {
        Self {
            relay: Arc::new(Relay::new()),
            server_key,
        }
    }

    /// The shared relay (for tests and for mounting alongside other code).
    pub fn relay(&self) -> Arc<Relay> {
        Arc::clone(&self.relay)
    }

    /// This server's public key, as advertised in `ServerInfo` frames.
    pub fn server_key(&self) -> ClientKey {
        self.server_key
    }

    /// Accept loop: serve DERP connections on `listener` forever (until
    /// the listener errors fatally). Each connection runs in its own task.
    pub async fn serve(&self, listener: TcpListener) -> Result<()> {
        info!("DERP listening on {}", listener.local_addr()?);
        loop {
            let (stream, peer) = listener.accept().await?;
            debug!("DERP connection from {peer}");
            let relay = Arc::clone(&self.relay);
            let server_key = self.server_key;
            tokio::spawn(async move {
                if let Err(e) = run_connection(relay, server_key, stream).await {
                    warn!("DERP connection from {peer} ended with error: {e:#}");
                }
            });
        }
    }

    /// Handle one already-upgraded DERP connection: read the client's
    /// 32-byte public key, register it, send `ServerInfo`, then pump
    /// frames until the client disconnects or errors.
    pub async fn handle_connection(&self, stream: TcpStream) -> Result<()> {
        run_connection(Arc::clone(&self.relay), self.server_key, stream).await
    }

    /// Handle one raw TCP connection that is expected to start with an
    /// HTTP DERP upgrade request.
    ///
    /// Reads the request head, requires `GET /derp` with an
    /// `Upgrade: derp` header, writes `101 Switching Protocols`, and
    /// then hands the stream to [`DerpServer::handle_connection`].
    /// A request that is not a DERP upgrade gets a `400 Bad Request`
    /// response and an [`DerpError::InvalidUpgrade`] error.
    pub async fn handle_http_upgrade(&self, mut stream: TcpStream) -> Result<()> {
        let head = read_http_head(&mut stream).await?;
        let valid = is_derp_upgrade_request(&head);
        if !valid {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(DerpError::InvalidUpgrade(
                "expected GET /derp with Upgrade: derp".to_string(),
            )
            .into());
        }
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n",
            )
            .await?;
        self.handle_connection(stream).await
    }
}

/// Build the `ServerInfo` frame payload: server public key + version byte.
pub fn server_info_frame(server_key: ClientKey) -> Frame {
    let mut data = Vec::with_capacity(33);
    data.extend_from_slice(&server_key);
    data.push(DERP_PROTOCOL_VERSION);
    Frame::new(FrameType::ServerInfo, data)
}

/// Parse a `ServerInfo` frame payload built by [`server_info_frame`].
pub fn parse_server_info(frame: &Frame) -> Option<(ClientKey, u8)> {
    if frame.frame_type != FrameType::ServerInfo || frame.data.len() != 33 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&frame.data[..32]);
    Some((key, frame.data[32]))
}

/// Read bytes until the end of an HTTP request head (`\r\n\r\n`).
///
/// Reads one byte at a time so no bytes past the head are consumed —
/// the DERP handshake that follows reads raw bytes from the same stream.
async fn read_http_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    loop {
        if head.len() >= MAX_HTTP_HEAD_SIZE {
            return Err(anyhow!(
                "HTTP request head exceeds {MAX_HTTP_HEAD_SIZE} bytes"
            ));
        }
        let n = stream.read(&mut one).await?;
        if n == 0 {
            return Err(anyhow!("connection closed while reading HTTP request head"));
        }
        head.push(one[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

/// Check a raw HTTP request head for `GET /derp` + `Upgrade: derp`.
///
/// Header names and values are compared case-insensitively; the request
/// target may carry a query string (`/derp?...`).
pub fn is_derp_upgrade_request(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut lines = text.lines();
    let Some(request_line) = lines.next() else {
        return false;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let path = target.split('?').next().unwrap_or("");
    if path != "/derp" {
        return false;
    }
    lines.any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("Upgrade") && value.trim().eq_ignore_ascii_case("derp")
    })
}

/// One DERP connection: handshake + frame pump.
///
/// All outbound frames — the initial `ServerInfo`, relay deliveries,
/// `Pong`/`KeepAlive` echoes and `PeerGone` replies — go through a
/// single channel drained by one writer task, so there is exactly one
/// writer on the socket.
async fn run_connection(relay: Arc<Relay>, server_key: ClientKey, stream: TcpStream) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    // Client key: 32 raw bytes, no frame header.
    let mut client_key = [0u8; 32];
    match reader.read_exact(&mut client_key).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }
    debug!("DERP client connected");

    let mut rx = relay.register(client_key).await;

    // Single-writer task: everything outbound goes through this channel.
    let writer_task = tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = writer.flush().await;
    });
    // The relay's sender for this client is the handle we write through.
    let tx = relay.sender_for(&client_key).await;

    // ServerInfo first.
    if let Some(tx) = &tx {
        let _ = tx.send(server_info_frame(server_key).encode()).await;
    }

    let result = pump_frames(&relay, client_key, &mut reader, tx.clone()).await;

    // Teardown: stop the writer, unregister, notify watchers.
    writer_task.abort();
    relay.unregister(&client_key).await;
    debug!("DERP client disconnected");
    result
}

/// Read frames from `reader` and act on them until EOF or error.
async fn pump_frames<R>(
    relay: &Relay,
    client_key: ClientKey,
    reader: &mut R,
    tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
) -> Result<()>
where
    R: AsyncReadExt + Unpin,
{
    loop {
        let Some(frame) = Frame::read_frame(reader).await? else {
            // Clean EOF.
            return Ok(());
        };
        match frame.frame_type {
            FrameType::SendPacket => {
                let Some((dst_key, packet)) = parse_send_packet(&frame) else {
                    warn!("DERP: malformed SendPacket from client, ignoring");
                    continue;
                };
                if relay.send_to(client_key, dst_key, packet).await == RelayResult::PeerGone {
                    if let Some(tx) = &tx {
                        let _ = tx.send(Frame::peer_gone(dst_key).encode()).await;
                    }
                }
            }
            FrameType::Ping => {
                if let Some(tx) = &tx {
                    let _ = tx.send(Frame::pong(&frame.data).encode()).await;
                }
            }
            FrameType::Pong => {
                // Unsolicited pong; ignore.
            }
            FrameType::KeepAlive => {
                if let Some(tx) = &tx {
                    let _ = tx.send(Frame::keep_alive().encode()).await;
                }
            }
            FrameType::ClosePeer => {
                if let Some(peer) = parse_peer_key(&frame) {
                    relay.unregister(&peer).await;
                }
            }
            FrameType::Watch => {
                relay.add_watcher(client_key).await;
            }
            FrameType::NotePreferred
            | FrameType::PeerGone
            | FrameType::PeerPresent
            | FrameType::RecvPacket
            | FrameType::Health
            | FrameType::Restarting
            | FrameType::ForwardPacket
            | FrameType::ServerInfo => {
                debug!("DERP: ignoring client-sent {} frame", frame.frame_type);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{parse_recv_packet, FrameType};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    fn key(b: u8) -> ClientKey {
        [b; 32]
    }

    async fn read_response_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut one).await.unwrap();
            assert_ne!(n, 0, "connection closed while reading response");
            head.push(one[0]);
        }
        head
    }

    #[test]
    fn upgrade_request_detection() {
        assert!(is_derp_upgrade_request(
            b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n"
        ));
        // Case-insensitive header/value, query string allowed.
        assert!(is_derp_upgrade_request(
            b"GET /derp?foo=bar HTTP/1.1\r\nupgrade: DERP\r\n\r\n"
        ));
        // Wrong path / method / missing header.
        assert!(!is_derp_upgrade_request(
            b"GET /foo HTTP/1.1\r\nUpgrade: derp\r\n\r\n"
        ));
        assert!(!is_derp_upgrade_request(
            b"POST /derp HTTP/1.1\r\nUpgrade: derp\r\n\r\n"
        ));
        assert!(!is_derp_upgrade_request(
            b"GET /derp HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(!is_derp_upgrade_request(b"not http at all"));
    }

    #[test]
    fn server_info_frame_round_trip() {
        let server_key = key(0xaa);
        let frame = server_info_frame(server_key);
        assert_eq!(frame.frame_type, FrameType::ServerInfo);
        let (parsed_key, version) = parse_server_info(&frame).unwrap();
        assert_eq!(parsed_key, server_key);
        assert_eq!(version, DERP_PROTOCOL_VERSION);
        assert_eq!(parse_server_info(&Frame::keep_alive()), None);
    }

    #[tokio::test]
    async fn ping_pong_keepalive_and_peer_gone_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = DerpServer::new(key(0xaa));
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server.handle_connection(stream).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // Handshake: raw 32-byte client key.
        client.write_all(&key(1)).await.unwrap();
        // ServerInfo frame.
        let info = Frame::read_frame(&mut client).await.unwrap().unwrap();
        let (server_key, version) = parse_server_info(&info).unwrap();
        assert_eq!(server_key, key(0xaa));
        assert_eq!(version, DERP_PROTOCOL_VERSION);

        // Ping -> Pong with the same payload.
        Frame::write_frame(&mut client, &Frame::ping(b"pingdata"))
            .await
            .unwrap();
        let pong = Frame::read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(pong.frame_type, FrameType::Pong);
        assert_eq!(pong.data, b"pingdata");

        // KeepAlive -> echoed KeepAlive.
        Frame::write_frame(&mut client, &Frame::keep_alive())
            .await
            .unwrap();
        let ka = Frame::read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(ka.frame_type, FrameType::KeepAlive);
        assert!(ka.data.is_empty());

        // SendPacket to an unknown peer -> PeerGone back.
        Frame::write_frame(&mut client, &Frame::send_packet(key(2), b"hi"))
            .await
            .unwrap();
        let gone = Frame::read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(gone.frame_type, FrameType::PeerGone);
        assert_eq!(parse_peer_key(&gone), Some(key(2)));

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server task finished after disconnect")
            .unwrap();
    }

    #[tokio::test]
    async fn two_clients_relay_through_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(DerpServer::new(key(0xbb)));
        let serve_task = tokio::spawn(async move {
            server.serve(listener).await.unwrap();
        });

        async fn connect(addr: std::net::SocketAddr, k: ClientKey) -> TcpStream {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&k).await.unwrap();
            let info = Frame::read_frame(&mut c).await.unwrap().unwrap();
            assert_eq!(info.frame_type, FrameType::ServerInfo);
            c
        }

        let mut alice = connect(addr, key(1)).await;
        let mut bob = connect(addr, key(2)).await;
        Frame::write_frame(&mut alice, &Frame::send_packet(key(2), b"for-bob"))
            .await
            .unwrap();
        let got = Frame::read_frame(&mut bob).await.unwrap().unwrap();
        assert_eq!(got.frame_type, FrameType::RecvPacket);
        let (src, payload) = parse_recv_packet(&got).unwrap();
        assert_eq!(src, key(1));
        assert_eq!(payload, b"for-bob");
        drop(alice);
        drop(bob);
        serve_task.abort();
    }

    #[tokio::test]
    async fn http_upgrade_success_then_derp_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = DerpServer::new(key(0xcc));
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server.handle_http_upgrade(stream).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        let head = read_response_head(&mut client).await;
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "expected 101, got {}",
            String::from_utf8_lossy(&head)
        );
        assert!(
            String::from_utf8_lossy(&head).contains("Upgrade: derp"),
            "101 response must carry Upgrade: derp, got {}",
            String::from_utf8_lossy(&head)
        );

        // DERP handshake now works on the upgraded stream.
        client.write_all(&key(7)).await.unwrap();
        let info = Frame::read_frame(&mut client).await.unwrap().unwrap();
        let (server_key, _) = parse_server_info(&info).unwrap();
        assert_eq!(server_key, key(0xcc));

        Frame::write_frame(&mut client, &Frame::ping(b"up"))
            .await
            .unwrap();
        let pong = Frame::read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(pong.frame_type, FrameType::Pong);
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server task finished")
            .unwrap();
    }

    #[tokio::test]
    async fn http_upgrade_rejects_non_derp_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = DerpServer::new(key(0xcc));
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let result = server.handle_http_upgrade(stream).await;
            assert!(result.is_err(), "non-DERP request must be rejected");
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let head = read_response_head(&mut client).await;
        assert!(
            head.starts_with(b"HTTP/1.1 400"),
            "expected 400, got {}",
            String::from_utf8_lossy(&head)
        );
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server task finished")
            .unwrap();
    }
}
