//! Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) handshake and transport
//! for headscale-rs, implemented by hand from the Noise Protocol
//! Framework specification (rev 34) — no `snow` crate.
//!
//! This is the **wire-compatible Noise IK core** used by Tailscale's
//! TS2021 control protocol (`/ts2021`): the initiator knows the
//! responder's static public key in advance (the server Noise key from
//! `GET /key`), the two handshake messages are
//!
//! ```text
//! -> e, es, s, ss   (initiator: ephemeral, encrypted static, payload)
//! <- e, ee, se      (responder: ephemeral, payload)
//! ```
//!
//! and transport messages are ChaCha20-Poly1305 with an empty associated
//! data and a 96-bit nonce of four zero bytes followed by the 64-bit
//! little-endian message counter (Noise §12.3). The handshake hash /
//! chaining key start as `BLAKE2s-256(protocol_name)` (`h = ck`), the
//! (empty, by default) prologue is mixed in, and every `mix_hash` /
//! `mix_key` / `encrypt_and_hash` / `decrypt_and_hash` step follows the
//! spec exactly, including `Split()` deriving the two transport keys
//! with HKDF-BLAKE2s.
//!
//! What this crate does **not** do: the HTTP/2 layer on top of Noise
//! (the `h2` framing, `/machine/...` endpoints, and control-plane
//! message encoding) is layered in `headscale-control`; this crate is
//! only the Noise handshake, the transport AEAD, and the controlbase
//! length-prefixed framing (`u32` big-endian length + payload) that
//! carries Noise messages on the wire.
//!
//! # Example
//!
//! ```rust
//! use headscale_noise::handshake_pair;
//!
//! let (mut init, mut resp) = handshake_pair().unwrap();
//! let ct = init.encrypt(b"hello").unwrap();
//! assert_eq!(resp.decrypt(&ct).unwrap(), b"hello");
//! ```

pub mod framing;
pub mod handshake;
pub mod symmetric;
pub mod transport;

pub use framing::{decode_frame, encode_frame, read_frame, write_frame, MAX_FRAME_SIZE};
pub use handshake::{handshake_pair, Initiator, Responder};
pub use symmetric::PROTOCOL_NAME;
pub use transport::TransportState;

/// Errors from the Noise handshake, transport, or framing layers.
#[derive(Debug, thiserror::Error)]
pub enum NoiseError {
    #[error("handshake error: {0}")]
    Handshake(String),
    #[error(
        "decrypt failed: bad tag (wrong key, tampered bytes, replay, or out-of-order message)"
    )]
    Decrypt,
    #[error("encrypt failed: {0}")]
    Encrypt(String),
    #[error("nonce exhausted")]
    NonceExhausted,
    #[error("frame too large: {0} bytes (max {MAX_FRAME_SIZE})")]
    FrameTooLarge(usize),
    #[error("frame truncated / incomplete")]
    IncompleteFrame,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience alias for results in this crate.
pub type Result<T> = std::result::Result<T, NoiseError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_error_displays() {
        assert!(format!("{}", NoiseError::Decrypt).contains("decrypt failed"));
        assert!(format!("{}", NoiseError::NonceExhausted).contains("nonce exhausted"));
        assert!(format!("{}", NoiseError::FrameTooLarge(1)).contains("frame too large"));
        assert!(format!("{}", NoiseError::Handshake("x".into())).contains("handshake error"));
    }

    #[test]
    fn handshake_pair_round_trips() {
        let (mut init, mut resp) = handshake_pair().unwrap();
        let ct = resp.encrypt(b"server says hi").unwrap();
        assert_eq!(init.decrypt(&ct).unwrap(), b"server says hi");
    }
}
