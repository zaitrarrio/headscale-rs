//! Post-handshake transport: ChaCha20-Poly1305 with empty associated
//! data and a counter nonce. Each direction has its own key and counter,
//! so a ciphertext replayed (or delivered out of order) fails the AEAD
//! tag check instead of decrypting.

use crate::symmetric::{aead_decrypt, aead_encrypt};
use crate::{NoiseError, Result};

/// Post-handshake transport state for one Noise session.
pub struct TransportState {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_nonce: u64,
    recv_nonce: u64,
}

impl TransportState {
    /// Build directly from the two transport keys (e.g. for tests, or
    /// when keys were derived elsewhere). `send_key` encrypts, `recv_key`
    /// decrypts.
    pub fn from_keys(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            send_key,
            recv_key,
            send_nonce: 0,
            recv_nonce: 0,
        }
    }

    /// Number of messages encrypted so far (the next send nonce).
    pub fn send_nonce(&self) -> u64 {
        self.send_nonce
    }

    /// Number of messages decrypted so far (the next receive nonce).
    pub fn recv_nonce(&self) -> u64 {
        self.recv_nonce
    }

    /// Encrypt one transport message (16-byte Poly1305 tag appended).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.send_nonce == u64::MAX {
            return Err(NoiseError::NonceExhausted);
        }
        let ct = aead_encrypt(&self.send_key, self.send_nonce, &[], plaintext)?;
        self.send_nonce += 1;
        Ok(ct)
    }

    /// Decrypt one transport message. Fails with [`NoiseError::Decrypt`]
    /// on a bad tag (wrong key, tampered bytes, replay, or out-of-order
    /// delivery); the receive nonce only advances on success.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.recv_nonce == u64::MAX {
            return Err(NoiseError::NonceExhausted);
        }
        let pt = aead_decrypt(&self.recv_key, self.recv_nonce, &[], ciphertext)?;
        self.recv_nonce += 1;
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_from_keys_round_trips_and_counts_nonces() {
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let mut b = TransportState::from_keys([2u8; 32], [1u8; 32]);
        assert_eq!(a.send_nonce(), 0);
        let ct = a.encrypt(b"ping").unwrap();
        assert_eq!(a.send_nonce(), 1);
        assert_eq!(ct.len(), 4 + 16);
        assert_eq!(b.decrypt(&ct).unwrap(), b"ping");
        assert_eq!(b.recv_nonce(), 1);
        // Empty plaintext is a valid (tag-only) message.
        assert_eq!(b.decrypt(&a.encrypt(b"").unwrap()).unwrap(), b"");
    }

    #[test]
    fn transport_same_plaintext_gives_different_ciphertext() {
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let c1 = a.encrypt(b"same").unwrap();
        let c2 = a.encrypt(b"same").unwrap();
        assert_ne!(c1, c2);
    }

    #[test]
    fn transport_wrong_key_fails() {
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let mut b = TransportState::from_keys([2u8; 32], [9u8; 32]);
        let ct = a.encrypt(b"secret").unwrap();
        assert!(matches!(b.decrypt(&ct), Err(NoiseError::Decrypt)));
        // Failed decrypt does not advance the nonce: retrying with the
        // right peer still works.
        let mut c = TransportState::from_keys([2u8; 32], [1u8; 32]);
        assert_eq!(c.decrypt(&ct).unwrap(), b"secret");
    }

    #[test]
    fn transport_tamper_and_replay_fail() {
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let mut b = TransportState::from_keys([2u8; 32], [1u8; 32]);
        let mut ct = a.encrypt(b"secret").unwrap();
        ct[0] ^= 0xff;
        assert!(b.decrypt(&ct).is_err());
        // A tampered message desyncs the nonce stream by design (the
        // sender already spent that nonce), so replay is checked on a
        // fresh pair.
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let mut b = TransportState::from_keys([2u8; 32], [1u8; 32]);
        let ct = a.encrypt(b"once").unwrap();
        assert_eq!(b.decrypt(&ct).unwrap(), b"once");
        assert!(b.decrypt(&ct).is_err(), "replayed ciphertext must fail");
    }

    #[test]
    fn transport_out_of_order_fails() {
        let mut a = TransportState::from_keys([1u8; 32], [2u8; 32]);
        let mut b = TransportState::from_keys([2u8; 32], [1u8; 32]);
        let c1 = a.encrypt(b"first").unwrap();
        let c2 = a.encrypt(b"second").unwrap();
        assert!(b.decrypt(&c2).is_err(), "second message first must fail");
        assert_eq!(b.decrypt(&c1).unwrap(), b"first");
        assert_eq!(b.decrypt(&c2).unwrap(), b"second");
    }
}
