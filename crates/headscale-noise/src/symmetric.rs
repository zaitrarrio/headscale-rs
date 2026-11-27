//! Noise symmetric state: `SymmetricState` / `CipherState` primitives.
//!
//! Implements the Noise Protocol Framework (rev 34) primitives for the
//! `25519_ChaChaPoly_BLAKE2s` suite: `HASH` is BLAKE2s-256, `HKDF` is
//! RFC 5869 with HMAC-BLAKE2s, `ENCRYPT`/`DECRYPT` are ChaCha20-Poly1305
//! with a 96-bit nonce formed from a 64-bit little-endian counter
//! preceded by four zero bytes (Noise §12.3 — the standard ordering used
//! by every other Noise implementation, which is what makes this
//! wire-compatible).

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{NoiseError, Result};

/// HMAC-BLAKE2s, implemented directly on the `Blake2s256` digest
/// (BLAKE2s block size is 64 bytes). Hand-rolled because `Hmac<Blake2s256>`
/// from the `hmac` crate does not satisfy its trait bounds against the
/// `blake2` version in this tree.
fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Blake2s256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// The Noise protocol name. 33 bytes, longer than HASHLEN (32), so the
/// initial handshake hash is `BLAKE2s-256(name)`.
pub const PROTOCOL_NAME: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

pub fn hash(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

pub fn hash_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// HKDF with BLAKE2s as the hash (RFC 5869), returning `n` 32-byte outputs.
pub fn hkdf(salt: &[u8; 32], ikm: &[u8], n: usize) -> Vec<[u8; 32]> {
    let prk = hmac_blake2s(salt, ikm);
    let mut out = Vec::with_capacity(n);
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=n {
        let mut input = prev.clone();
        input.push(i as u8);
        prev = hmac_blake2s(&prk, &input).to_vec();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&prev);
        out.push(arr);
    }
    out
}

/// X25519 DH; an all-zero shared secret (low-order peer key) is rejected.
pub fn dh(private: &StaticSecret, public: &[u8; 32]) -> Result<[u8; 32]> {
    let pubkey = PublicKey::from(*public);
    let shared = private.diffie_hellman(&pubkey);
    let out = *shared.as_bytes();
    if out == [0u8; 32] {
        return Err(NoiseError::Handshake(
            "Noise DH output is all zeros (low-order peer key)".to_string(),
        ));
    }
    Ok(out)
}

/// 96-bit ChaCha20-Poly1305 nonce: four zero bytes, then the 64-bit
/// little-endian counter (Noise §12.3).
pub fn nonce_bytes(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&n.to_le_bytes());
    nonce
}

pub fn aead_encrypt(key: &[u8; 32], n: u64, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| NoiseError::Encrypt(format!("bad key: {e}")))?;
    cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes(n)),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|e| NoiseError::Encrypt(format!("Noise encrypt failed: {e}")))
}

pub fn aead_decrypt(key: &[u8; 32], n: u64, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| NoiseError::Encrypt(format!("bad key: {e}")))?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes(n)),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .map_err(|_| NoiseError::Decrypt)
}

/// Noise `SymmetricState` (handshake hash `h`, chaining key `ck`, and the
/// current cipher key / nonce).
pub struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl SymmetricState {
    pub fn new(prologue: &[u8]) -> Self {
        // Protocol name is longer than HASHLEN (32), so h = HASH(name).
        let h = hash(PROTOCOL_NAME.as_bytes());
        let mut st = Self {
            ck: h,
            h,
            k: None,
            n: 0,
        };
        st.mix_hash(prologue);
        st
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash_two(&self.h, data);
    }

    pub fn mix_key(&mut self, ikm: &[u8]) {
        let out = hkdf(&self.ck, ikm, 2);
        self.ck = out[0];
        // HASHLEN is 32, so temp_k needs no truncation.
        self.k = Some(out[1]);
        self.n = 0;
    }

    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let ct = match self.k {
            Some(k) => {
                let ct = aead_encrypt(&k, self.n, &self.h, plaintext)?;
                self.n += 1;
                ct
            }
            None => plaintext.to_vec(),
        };
        self.mix_hash(&ct);
        Ok(ct)
    }

    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let pt = match self.k {
            Some(k) => {
                let pt = aead_decrypt(&k, self.n, &self.h, ciphertext)?;
                self.n += 1;
                pt
            }
            None => ciphertext.to_vec(),
        };
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    /// `Split()`: derive the two transport keys from the final `ck`.
    pub fn split(&self) -> ([u8; 32], [u8; 32]) {
        let out = hkdf(&self.ck, &[], 2);
        (out[0], out[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_blake2s_is_deterministic_and_key_sensitive() {
        let a = hmac_blake2s(b"key", b"data");
        assert_eq!(a, hmac_blake2s(b"key", b"data"));
        assert_ne!(a, hmac_blake2s(b"other-key", b"data"));
        assert_ne!(a, hmac_blake2s(b"key", b"other-data"));
        // Keys longer than the 64-byte block are hashed first.
        assert_ne!(
            hmac_blake2s(&[9u8; 100], b"data"),
            hmac_blake2s(&[9u8; 32], b"data")
        );
    }

    #[test]
    fn hkdf_is_deterministic_and_distinct_per_output() {
        let salt = [7u8; 32];
        let a = hkdf(&salt, b"input key material", 2);
        let b = hkdf(&salt, b"input key material", 2);
        assert_eq!(a, b);
        assert_ne!(a[0], a[1]);
        assert_ne!(hkdf(&salt, b"other ikm", 1), vec![a[0]]);
    }

    #[test]
    fn nonce_bytes_are_zero_prefix_plus_le_counter() {
        assert_eq!(nonce_bytes(0), [0u8; 12]);
        let n = nonce_bytes(0x0102030405060708);
        assert_eq!(&n[..4], &[0, 0, 0, 0]);
        assert_eq!(&n[4..], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn protocol_name_hash_is_stable() {
        // h starts as BLAKE2s-256 of the 33-byte protocol name, then the
        // empty prologue is mixed in: h = HASH(h || "").
        let h0 = hash(PROTOCOL_NAME.as_bytes());
        let h1 = hash_two(&h0, &[]);
        assert_ne!(h0, h1);
        assert_eq!(h0, hash(PROTOCOL_NAME.as_bytes()));
        assert_eq!(PROTOCOL_NAME.len(), 33);
    }

    #[test]
    fn dh_rejects_all_zero_shared_secret() {
        // The all-zero public key is a low-order point: DH yields zeros.
        let secret = StaticSecret::from([1u8; 32]);
        assert!(dh(&secret, &[0u8; 32]).is_err());
    }
}
