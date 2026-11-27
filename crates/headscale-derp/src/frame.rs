//! DERP relay protocol framing.
//!
//! Wire format (Tailscale `derp` package, `derp/derp.go`):
//! every frame is a 1-byte frame type, followed by a big-endian `u32`
//! payload length, followed by the payload bytes.
//!
//! Frame type values (verified against the tailscale derp package):
//!
//! | Value | Name            |
//! |-------|-----------------|
//! | 0x01  | SendPacket      |
//! | 0x02  | RecvPacket      |
//! | 0x03  | KeepAlive       |
//! | 0x04  | NotePreferred   |
//! | 0x05  | PeerGone        |
//! | 0x06  | PeerPresent     |
//! | 0x07  | Watch           |
//! | 0x08  | ClosePeer       |
//! | 0x09  | Ping            |
//! | 0x0a  | Pong            |
//! | 0x0b  | Health          |
//! | 0x0c  | Restarting      |
//! | 0x0d  | ForwardPacket   |
//! | 0x0e  | ServerInfo      |
//!
//! Payload conventions used here (matching the tailscale derp package):
//! * `SendPacket` / `RecvPacket`: 32-byte peer public key + packet bytes.
//! * `PeerGone` / `PeerPresent` / `ClosePeer`: 32-byte peer public key.
//! * `NotePreferred`: a single byte, `1` for preferred, `0` otherwise.
//! * `Ping` / `Pong`: opaque 8-byte payload, echoed verbatim.
//! * `KeepAlive`: empty payload.
//!
//! `Frame::decode` is a pure, allocation-light parser over a byte slice;
//! `read_frame` / `write_frame` are the async stream counterparts.

use std::fmt;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Maximum payload a single frame may carry.
///
/// Tailscale's derp package caps frames at 1 MiB (`maxFrameSize`); anything
/// larger is a protocol error and the connection is dropped.
pub const MAX_FRAME_SIZE: usize = 1 << 20;

/// A single DERP frame: a type tag plus an opaque payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub data: Vec<u8>,
}

/// DERP frame types. Values match the tailscale `derp` package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    SendPacket = 0x01,
    RecvPacket = 0x02,
    KeepAlive = 0x03,
    NotePreferred = 0x04,
    PeerGone = 0x05,
    PeerPresent = 0x06,
    Watch = 0x07,
    ClosePeer = 0x08,
    Ping = 0x09,
    Pong = 0x0a,
    Health = 0x0b,
    Restarting = 0x0c,
    ForwardPacket = 0x0d,
    ServerInfo = 0x0e,
}

impl FrameType {
    /// All frame types, in numeric order.
    pub const ALL: [FrameType; 14] = [
        FrameType::SendPacket,
        FrameType::RecvPacket,
        FrameType::KeepAlive,
        FrameType::NotePreferred,
        FrameType::PeerGone,
        FrameType::PeerPresent,
        FrameType::Watch,
        FrameType::ClosePeer,
        FrameType::Ping,
        FrameType::Pong,
        FrameType::Health,
        FrameType::Restarting,
        FrameType::ForwardPacket,
        FrameType::ServerInfo,
    ];

    /// Map a raw byte to a frame type; unknown values return `None`.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0x01 => FrameType::SendPacket,
            0x02 => FrameType::RecvPacket,
            0x03 => FrameType::KeepAlive,
            0x04 => FrameType::NotePreferred,
            0x05 => FrameType::PeerGone,
            0x06 => FrameType::PeerPresent,
            0x07 => FrameType::Watch,
            0x08 => FrameType::ClosePeer,
            0x09 => FrameType::Ping,
            0x0a => FrameType::Pong,
            0x0b => FrameType::Health,
            0x0c => FrameType::Restarting,
            0x0d => FrameType::ForwardPacket,
            0x0e => FrameType::ServerInfo,
            _ => return None,
        })
    }

    /// The raw byte value of this frame type.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            FrameType::SendPacket => "SendPacket",
            FrameType::RecvPacket => "RecvPacket",
            FrameType::KeepAlive => "KeepAlive",
            FrameType::NotePreferred => "NotePreferred",
            FrameType::PeerGone => "PeerGone",
            FrameType::PeerPresent => "PeerPresent",
            FrameType::Watch => "Watch",
            FrameType::ClosePeer => "ClosePeer",
            FrameType::Ping => "Ping",
            FrameType::Pong => "Pong",
            FrameType::Health => "Health",
            FrameType::Restarting => "Restarting",
            FrameType::ForwardPacket => "ForwardPacket",
            FrameType::ServerInfo => "ServerInfo",
        };
        f.write_str(name)
    }
}

impl Frame {
    /// Build a frame of the given type with the given payload.
    pub fn new(frame_type: FrameType, data: Vec<u8>) -> Self {
        Self { frame_type, data }
    }

    /// Encode the frame as `type | u32 BE length | payload`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.data.len());
        out.push(self.frame_type.as_u8());
        out.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode one frame from the front of `buf`.
    ///
    /// Returns `Some((frame, consumed_bytes))` when a complete frame is
    /// present, `None` when more bytes are needed (or the header is invalid).
    /// A declared length over [`MAX_FRAME_SIZE`] is invalid and also yields
    /// `None`.
    pub fn decode(buf: &[u8]) -> Option<(Frame, usize)> {
        if buf.len() < 5 {
            return None;
        }
        let frame_type = FrameType::from_u8(buf[0])?;
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if len > MAX_FRAME_SIZE {
            return None;
        }
        if buf.len() < 5 + len {
            return None;
        }
        Some((
            Frame {
                frame_type,
                data: buf[5..5 + len].to_vec(),
            },
            5 + len,
        ))
    }

    /// Read one frame from `reader`.
    ///
    /// Returns `Ok(None)` on a clean EOF before any byte of a frame header
    /// (the peer closed the connection). An EOF mid-frame, an unknown frame
    /// type, or an over-large length is an error.
    pub async fn read_frame<R>(reader: &mut R) -> Result<Option<Frame>>
    where
        R: AsyncReadExt + Unpin,
    {
        // Fill the 5-byte header manually so a clean EOF (0 bytes read)
        // is distinguishable from an EOF mid-header (an error).
        let mut header = [0u8; 5];
        let mut filled = 0;
        while filled < 5 {
            match reader.read(&mut header[filled..]).await {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(None);
                    }
                    return Err(anyhow!(
                        "DERP connection closed mid-frame header ({filled}/5 bytes)"
                    ));
                }
                Ok(n) => filled += n,
                Err(e) => return Err(e.into()),
            }
        }
        let frame_type = FrameType::from_u8(header[0])
            .ok_or_else(|| anyhow!("unknown DERP frame type 0x{:02x}", header[0]))?;
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > MAX_FRAME_SIZE {
            return Err(anyhow!(
                "DERP frame length {len} exceeds maximum {MAX_FRAME_SIZE}"
            ));
        }
        let mut data = vec![0u8; len];
        reader.read_exact(&mut data).await?;
        Ok(Some(Frame { frame_type, data }))
    }

    /// Write one frame to `writer`.
    pub async fn write_frame<W>(writer: &mut W, frame: &Frame) -> Result<()>
    where
        W: AsyncWriteExt + Unpin,
    {
        writer.write_all(&frame.encode()).await?;
        writer.flush().await?;
        Ok(())
    }

    /// A `SendPacket` frame: 32-byte destination key + packet bytes.
    pub fn send_packet(dst_key: [u8; 32], packet: &[u8]) -> Self {
        let mut data = Vec::with_capacity(32 + packet.len());
        data.extend_from_slice(&dst_key);
        data.extend_from_slice(packet);
        Self {
            frame_type: FrameType::SendPacket,
            data,
        }
    }

    /// A `RecvPacket` frame: 32-byte source key + packet bytes.
    pub fn recv_packet(src_key: [u8; 32], packet: &[u8]) -> Self {
        let mut data = Vec::with_capacity(32 + packet.len());
        data.extend_from_slice(&src_key);
        data.extend_from_slice(packet);
        Self {
            frame_type: FrameType::RecvPacket,
            data,
        }
    }

    /// A `PeerGone` frame carrying the departed peer's public key.
    pub fn peer_gone(key: [u8; 32]) -> Self {
        Self {
            frame_type: FrameType::PeerGone,
            data: key.to_vec(),
        }
    }

    /// A `PeerPresent` frame carrying the peer's public key.
    pub fn peer_present(key: [u8; 32]) -> Self {
        Self {
            frame_type: FrameType::PeerPresent,
            data: key.to_vec(),
        }
    }

    /// A `KeepAlive` frame (empty payload).
    pub fn keep_alive() -> Self {
        Self {
            frame_type: FrameType::KeepAlive,
            data: Vec::new(),
        }
    }

    /// A `Ping` frame with opaque payload (echoed back in the `Pong`).
    pub fn ping(data: &[u8]) -> Self {
        Self {
            frame_type: FrameType::Ping,
            data: data.to_vec(),
        }
    }

    /// A `Pong` frame with the payload copied from the `Ping`.
    pub fn pong(data: &[u8]) -> Self {
        Self {
            frame_type: FrameType::Pong,
            data: data.to_vec(),
        }
    }

    /// A `NotePreferred` frame: one byte, `1` if this server is the
    /// client's preferred DERP server, `0` otherwise.
    pub fn note_preferred(preferred: bool) -> Self {
        Self {
            frame_type: FrameType::NotePreferred,
            data: vec![u8::from(preferred)],
        }
    }

    /// A `ClosePeer` frame carrying the peer's public key.
    pub fn close_peer(key: [u8; 32]) -> Self {
        Self {
            frame_type: FrameType::ClosePeer,
            data: key.to_vec(),
        }
    }

    /// A `Watch` frame (empty payload) — marks the sender as a watcher.
    pub fn watch() -> Self {
        Self {
            frame_type: FrameType::Watch,
            data: Vec::new(),
        }
    }
}

/// Parse a `SendPacket` frame into `(destination key, packet bytes)`.
///
/// Returns `None` when the frame is not a `SendPacket` or its payload is
/// shorter than the 32-byte key.
pub fn parse_send_packet(frame: &Frame) -> Option<([u8; 32], &[u8])> {
    if frame.frame_type != FrameType::SendPacket || frame.data.len() < 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&frame.data[..32]);
    Some((key, &frame.data[32..]))
}

/// Parse a `RecvPacket` frame into `(source key, packet bytes)`.
///
/// Returns `None` when the frame is not a `RecvPacket` or its payload is
/// shorter than the 32-byte key.
pub fn parse_recv_packet(frame: &Frame) -> Option<([u8; 32], &[u8])> {
    if frame.frame_type != FrameType::RecvPacket || frame.data.len() < 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&frame.data[..32]);
    Some((key, &frame.data[32..]))
}

/// Parse a `PeerGone` / `PeerPresent` / `ClosePeer` frame into the peer key.
///
/// Returns `None` when the frame type is not one of those or the payload
/// is not exactly 32 bytes.
pub fn parse_peer_key(frame: &Frame) -> Option<[u8; 32]> {
    match frame.frame_type {
        FrameType::PeerGone | FrameType::PeerPresent | FrameType::ClosePeer
            if frame.data.len() == 32 =>
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&frame.data);
            Some(key)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_type_values_match_tailscale_derp() {
        assert_eq!(FrameType::SendPacket.as_u8(), 0x01);
        assert_eq!(FrameType::RecvPacket.as_u8(), 0x02);
        assert_eq!(FrameType::KeepAlive.as_u8(), 0x03);
        assert_eq!(FrameType::NotePreferred.as_u8(), 0x04);
        assert_eq!(FrameType::PeerGone.as_u8(), 0x05);
        assert_eq!(FrameType::PeerPresent.as_u8(), 0x06);
        assert_eq!(FrameType::Watch.as_u8(), 0x07);
        assert_eq!(FrameType::ClosePeer.as_u8(), 0x08);
        assert_eq!(FrameType::Ping.as_u8(), 0x09);
        assert_eq!(FrameType::Pong.as_u8(), 0x0a);
        assert_eq!(FrameType::Health.as_u8(), 0x0b);
        assert_eq!(FrameType::Restarting.as_u8(), 0x0c);
        assert_eq!(FrameType::ForwardPacket.as_u8(), 0x0d);
        assert_eq!(FrameType::ServerInfo.as_u8(), 0x0e);
        assert_eq!(FrameType::from_u8(0x00), None);
        assert_eq!(FrameType::from_u8(0x0f), None);
        assert_eq!(FrameType::from_u8(0xff), None);
        assert_eq!(format!("{}", FrameType::Ping), "Ping");
    }

    #[test]
    fn encode_decode_round_trip_every_frame_type() {
        for ty in FrameType::ALL {
            for payload in [&[][..], &b"hello"[..], &[0u8; 256][..]] {
                let frame = Frame::new(ty, payload.to_vec());
                let encoded = frame.encode();
                let (decoded, consumed) = Frame::decode(&encoded).expect("complete frame");
                assert_eq!(decoded, frame);
                assert_eq!(consumed, encoded.len());
            }
        }
    }

    #[test]
    fn encode_decode_empty_and_64k_payloads() {
        let empty = Frame::new(FrameType::Ping, Vec::new());
        let (decoded, consumed) = Frame::decode(&empty.encode()).unwrap();
        assert_eq!(decoded, empty);
        assert_eq!(consumed, 5);

        let big = Frame::new(FrameType::SendPacket, vec![0xab; 64 * 1024]);
        let encoded = big.encode();
        assert_eq!(encoded.len(), 5 + 64 * 1024);
        // Length prefix is big-endian u32.
        assert_eq!(&encoded[1..5], &(64 * 1024u32).to_be_bytes());
        let (decoded, consumed) = Frame::decode(&encoded).unwrap();
        assert_eq!(decoded, big);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn decode_returns_none_when_incomplete() {
        let frame = Frame::new(FrameType::Pong, b"abcdefgh".to_vec());
        let encoded = frame.encode();
        for cut in 0..encoded.len() {
            assert_eq!(Frame::decode(&encoded[..cut]), None, "cut at {cut}");
        }
        // Trailing bytes after a frame are left over, not consumed.
        let mut extra = encoded.clone();
        extra.extend_from_slice(b"trailing");
        let (decoded, consumed) = Frame::decode(&extra).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(consumed, encoded.len());
        // Unknown type / oversize length are not decodable.
        assert_eq!(Frame::decode(&[0x7f, 0, 0, 0, 0]), None);
        assert_eq!(
            Frame::decode(&[0x01, 0xff, 0xff, 0xff, 0xff]),
            None,
            "length over MAX_FRAME_SIZE"
        );
    }

    #[test]
    fn send_recv_packet_helpers_round_trip() {
        let dst = [7u8; 32];
        let packet = b"wireguard-packet-bytes";
        let frame = Frame::send_packet(dst, packet);
        assert_eq!(frame.frame_type, FrameType::SendPacket);
        let (key, payload) = parse_send_packet(&frame).unwrap();
        assert_eq!(key, dst);
        assert_eq!(payload, packet);

        let src = [9u8; 32];
        let frame = Frame::recv_packet(src, packet);
        let (key, payload) = parse_recv_packet(&frame).unwrap();
        assert_eq!(key, src);
        assert_eq!(payload, packet);

        // Wrong type / truncated payloads fail to parse.
        assert_eq!(parse_send_packet(&frame), None);
        assert_eq!(parse_recv_packet(&Frame::send_packet(dst, packet)), None);
        assert_eq!(
            parse_send_packet(&Frame::new(FrameType::SendPacket, vec![1; 31])),
            None
        );
        // Empty packet body is fine (key only).
        let empty_frame = Frame::send_packet(dst, b"");
        let (key, payload) = parse_send_packet(&empty_frame).unwrap();
        assert_eq!(key, dst);
        assert!(payload.is_empty());
    }

    #[test]
    fn peer_key_and_note_preferred_helpers() {
        let key = [3u8; 32];
        assert_eq!(parse_peer_key(&Frame::peer_gone(key)), Some(key));
        assert_eq!(parse_peer_key(&Frame::peer_present(key)), Some(key));
        assert_eq!(parse_peer_key(&Frame::close_peer(key)), Some(key));
        assert_eq!(parse_peer_key(&Frame::keep_alive()), None);
        assert_eq!(
            parse_peer_key(&Frame::new(FrameType::PeerGone, vec![1; 31])),
            None
        );

        assert_eq!(Frame::note_preferred(true).data, vec![1]);
        assert_eq!(Frame::note_preferred(false).data, vec![0]);
        assert_eq!(Frame::keep_alive().data.len(), 0);
        assert_eq!(Frame::ping(b"12345678").data, b"12345678");
    }

    #[tokio::test]
    async fn read_write_frame_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let frame = Frame::new(FrameType::Health, b"ok".to_vec());
        Frame::write_frame(&mut a, &frame).await.unwrap();
        let got = Frame::read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(got, frame);

        // Clean EOF after the peer drops: read_frame returns None.
        drop(a);
        assert_eq!(Frame::read_frame(&mut b).await.unwrap(), None);
    }

    #[tokio::test]
    async fn read_frame_rejects_unknown_type() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0x7f, 0, 0, 0, 0]).await.unwrap();
        drop(a);
        assert!(Frame::read_frame(&mut b).await.is_err());
    }
}
