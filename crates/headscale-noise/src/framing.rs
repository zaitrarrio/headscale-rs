//! controlbase framing: each message is a 4-byte big-endian length
//! followed by the payload. Used on the `/ts2021` Noise connection,
//! where one frame carries one Noise handshake or transport message.

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{NoiseError, Result};

/// Maximum controlbase frame payload (16 MiB).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Encode one frame: 4-byte big-endian length + payload.
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode one frame from the front of `buf`.
///
/// Returns `Some((payload, consumed_bytes))` when a complete frame is
/// present, `None` when more bytes are needed or the length is invalid
/// (over [`MAX_FRAME_SIZE`]).
pub fn decode_frame(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_SIZE {
        return None;
    }
    if buf.len() < 4 + len {
        return None;
    }
    Some((buf[4..4 + len].to_vec(), 4 + len))
}

/// Read exactly one frame from an async reader.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(NoiseError::FrameTooLarge(len));
    }
    let mut buf = BytesMut::with_capacity(len);
    buf.resize(len, 0);
    reader.read_exact(&mut buf).await?;
    Ok(buf.to_vec())
}

/// Write exactly one frame to an async writer.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_SIZE {
        return Err(NoiseError::FrameTooLarge(payload.len()));
    }
    writer.write_all(&encode_frame(payload)).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_codec_round_trip() {
        let payload = b"{\"nodeKey\":\"nodekey:abc\"}";
        let encoded = encode_frame(payload);
        assert_eq!(&encoded[..4], &(payload.len() as u32).to_be_bytes());
        let (decoded, consumed) = decode_frame(&encoded).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn frame_empty_and_large_payloads() {
        let (empty, n) = decode_frame(&encode_frame(b"")).unwrap();
        assert!(empty.is_empty());
        assert_eq!(n, 4);
        let big = vec![0xabu8; 64 * 1024];
        let (decoded, _) = decode_frame(&encode_frame(&big)).unwrap();
        assert_eq!(decoded, big);
    }

    #[test]
    fn frame_partial_and_back_to_back() {
        let encoded = encode_frame(b"hello");
        assert_eq!(decode_frame(&encoded[..3]), None);
        assert_eq!(decode_frame(&encoded[..encoded.len() - 1]), None);
        let mut two = encoded.clone();
        two.extend_from_slice(&encode_frame(b"second"));
        let (first, n) = decode_frame(&two).unwrap();
        assert_eq!(first, b"hello");
        let (second, m) = decode_frame(&two[n..]).unwrap();
        assert_eq!(second, b"second");
        assert_eq!(n + m, two.len());
    }

    #[test]
    fn frame_oversize_length_rejected() {
        assert_eq!(decode_frame(&[0xff, 0xff, 0xff, 0xff]), None);
        // Exactly MAX_FRAME_SIZE is accepted as a length (payload still
        // has to arrive); one byte over is not.
        let over = (MAX_FRAME_SIZE as u32 + 1).to_be_bytes();
        assert_eq!(decode_frame(&over), None);
    }

    #[tokio::test]
    async fn frame_async_read_write_round_trip() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_frame(&mut client, b"async-frame").await.unwrap();
        let got = read_frame(&mut server).await.unwrap();
        assert_eq!(got, b"async-frame");
        // Empty frame over the wire too.
        write_frame(&mut client, b"").await.unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap(), b"");
    }

    #[tokio::test]
    async fn frame_async_read_rejects_oversize() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let len = (MAX_FRAME_SIZE as u32 + 1).to_be_bytes();
        client.write_all(&len).await.unwrap();
        assert!(matches!(
            read_frame(&mut server).await,
            Err(NoiseError::FrameTooLarge(_))
        ));
    }
}
