//! DERP client reusing the `headscale-derp` frame codec.
//!
//! Connection flow (matches `DerpServer` in `headscale-derp`):
//!
//! 1. Open a TCP connection. For a raw DERP listener, send the 32-byte
//!    client public key immediately. For the HTTP-upgrade path
//!    (`GET /derp` with `Upgrade: derp`, as served by the control
//!    plane's `/derp` route), send the upgrade request first and wait
//!    for `101 Switching Protocols`, then send the key.
//! 2. Read the `ServerInfo` frame (server public key + protocol
//!    version byte, via `headscale_derp::parse_server_info`).
//! 3. Frames flow both ways: `SendPacket` is relayed, `Ping` is
//!    answered with `Pong`, `KeepAlive` is echoed by the server.
//!
//! Note: real Tailscale DERP servers send `ServerInfo` as JSON
//! (`{"version":2,...}`); this implementation's server uses the compact
//! binary form (32-byte key + version byte). This client parses the
//! binary form and therefore talks to headscale-rs DERP servers, not
//! (yet) to upstream DERP servers — see the crate README.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use headscale_derp::server::parse_server_info;
use headscale_derp::{Frame, FrameType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A connected DERP client.
pub struct DerpClient {
    stream: TcpStream,
    client_key: [u8; 32],
    server_key: Option<[u8; 32]>,
    server_version: Option<u8>,
}

impl DerpClient {
    /// Connect to a raw DERP TCP listener (as served by
    /// `DerpServer::serve`): send the 32-byte client public key, then
    /// read the `ServerInfo` frame.
    pub async fn connect(addr: SocketAddr, client_key: [u8; 32]) -> Result<Self> {
        let stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to DERP server at {addr}"))?;
        Self::handshake(stream, client_key).await
    }

    /// Connect via the HTTP DERP upgrade (`GET /derp`, `Upgrade: derp`),
    /// as served by the control plane's `/derp` route: wait for
    /// `101 Switching Protocols`, then run the same key handshake.
    pub async fn connect_http_upgrade(addr: SocketAddr, client_key: [u8; 32]) -> Result<Self> {
        let mut stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to DERP server at {addr}"))?;
        let request = format!(
            "GET /derp HTTP/1.1\r\nHost: {addr}\r\nUpgrade: derp\r\nConnection: Upgrade\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        // Read the response head (the server replies before it expects
        // the client key, so no handshake bytes can be over-read here).
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        loop {
            if head.len() > 8192 {
                anyhow::bail!("DERP upgrade response head too large");
            }
            let n = stream.read(&mut one).await?;
            if n == 0 {
                anyhow::bail!("DERP connection closed during HTTP upgrade");
            }
            head.push(one[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head);
        if !text.contains("101") {
            anyhow::bail!(
                "DERP upgrade rejected: {}",
                text.lines().next().unwrap_or("")
            );
        }
        Self::handshake(stream, client_key).await
    }

    async fn handshake(mut stream: TcpStream, client_key: [u8; 32]) -> Result<Self> {
        stream.write_all(&client_key).await?;
        stream.flush().await?;
        let frame = Frame::read_frame(&mut stream)
            .await?
            .ok_or_else(|| anyhow!("DERP server closed the connection before ServerInfo"))?;
        let (server_key, version) = parse_server_info(&frame)
            .ok_or_else(|| anyhow!("first DERP frame was not a valid ServerInfo frame"))?;
        Ok(Self {
            stream,
            client_key,
            server_key: Some(server_key),
            server_version: Some(version),
        })
    }

    /// This client's public key (the key the server registered).
    pub fn client_key(&self) -> [u8; 32] {
        self.client_key
    }

    /// The server's public key from the `ServerInfo` frame.
    pub fn server_key(&self) -> Option<[u8; 32]> {
        self.server_key
    }

    /// The DERP protocol version from the `ServerInfo` frame.
    pub fn server_version(&self) -> Option<u8> {
        self.server_version
    }

    /// Send one packet to `dst_key` through the relay.
    pub async fn send_packet(&mut self, dst_key: [u8; 32], payload: &[u8]) -> Result<()> {
        let frame = Frame::send_packet(dst_key, payload);
        Frame::write_frame(&mut self.stream, &frame).await?;
        Ok(())
    }

    /// Send a `KeepAlive` frame.
    pub async fn keep_alive(&mut self) -> Result<()> {
        Frame::write_frame(&mut self.stream, &Frame::keep_alive()).await?;
        Ok(())
    }

    /// Read the next frame, or `Ok(None)` on a clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<Frame>> {
        Frame::read_frame(&mut self.stream).await
    }

    /// Send a `Ping` and wait for the matching `Pong` payload.
    ///
    /// Other frames received while waiting are handled: `Ping` frames
    /// from the server are answered with `Pong`; anything else is
    /// skipped. Times out after `timeout`.
    pub async fn ping(&mut self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        Frame::write_frame(&mut self.stream, &Frame::ping(payload)).await?;
        let wait = async {
            loop {
                let Some(frame) = self.recv_frame().await? else {
                    anyhow::bail!("DERP connection closed while waiting for Pong");
                };
                match frame.frame_type {
                    FrameType::Pong => return Ok(frame.data),
                    FrameType::Ping => {
                        Frame::write_frame(&mut self.stream, &Frame::pong(&frame.data)).await?;
                    }
                    _ => {}
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .context("timed out waiting for DERP Pong")?
    }

    /// Read frames until a `RecvPacket` arrives, or `Ok(None)` on EOF.
    ///
    /// `Ping` frames are answered with `Pong` automatically;
    /// `KeepAlive` / presence frames are skipped.
    pub async fn next_recv_packet(&mut self) -> Result<Option<([u8; 32], Vec<u8>)>> {
        loop {
            let Some(frame) = self.recv_frame().await? else {
                return Ok(None);
            };
            match frame.frame_type {
                FrameType::RecvPacket => {
                    let Some((src, payload)) = headscale_derp::parse_recv_packet(&frame) else {
                        anyhow::bail!("malformed RecvPacket frame");
                    };
                    return Ok(Some((src, payload.to_vec())));
                }
                FrameType::Ping => {
                    Frame::write_frame(&mut self.stream, &Frame::pong(&frame.data)).await?;
                }
                _ => {}
            }
        }
    }
}
