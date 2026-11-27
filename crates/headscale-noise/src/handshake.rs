//! Noise IK handshake (`Noise_IK_25519_ChaChaPoly_BLAKE2s`).
//!
//! Token sequences (Noise rev 34):
//!
//! ```text
//! -> e, es, s, ss
//! <- e, ee, se
//! ```
//!
//! Message 1 (initiator → responder) is
//! `e_pub || encrypt(s_pub) || encrypt(payload)`; message 2
//! (responder → initiator) is `e_pub || encrypt(payload)`. The
//! responder's static key is never sent — the initiator must know it in
//! advance (for headscale, the server Noise public key from `GET /key`).

use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::symmetric::{dh, SymmetricState};
use crate::transport::TransportState;
use crate::{NoiseError, Result};

/// Shared handshake state machine for both sides of Noise IK.
struct HandshakeState {
    ss: SymmetricState,
    s: StaticSecret,
    e: Option<StaticSecret>,
    /// The peer's static public key: pre-shared for the initiator,
    /// learned from message 1 for the responder.
    rs: Option<[u8; 32]>,
    re: Option<[u8; 32]>,
    initiator: bool,
    msg1_done: bool,
    msg2_done: bool,
}

impl HandshakeState {
    fn new(
        initiator: bool,
        static_key: [u8; 32],
        remote_static: Option<[u8; 32]>,
        prologue: &[u8],
    ) -> Self {
        Self {
            ss: SymmetricState::new(prologue),
            s: StaticSecret::from(static_key),
            e: None,
            rs: remote_static,
            re: None,
            initiator,
            msg1_done: false,
            msg2_done: false,
        }
    }

    fn static_public(&self) -> [u8; 32] {
        *PublicKey::from(&self.s).as_bytes()
    }

    /// Generate an ephemeral keypair, mix its public key into `h`/`ck`,
    /// and append the public key to `buf`. Returns the ephemeral secret.
    fn write_e(&mut self, buf: &mut Vec<u8>) -> StaticSecret {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let e = StaticSecret::from(bytes);
        let e_pub = *PublicKey::from(&e).as_bytes();
        buf.extend_from_slice(&e_pub);
        self.ss.mix_hash(&e_pub);
        self.ss.mix_key(&e_pub);
        self.e = Some(StaticSecret::from(*e.as_bytes()));
        e
    }

    /// Initiator message 1: `e, es, s, ss` + encrypted payload.
    fn write_message_1(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if !self.initiator || self.msg1_done {
            return Err(NoiseError::Handshake(
                "write_handshake_message called in the wrong state".to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(80 + payload.len() + 16);
        let e = self.write_e(&mut buf);
        let rs = self.rs.ok_or_else(|| {
            NoiseError::Handshake("initiator needs the responder static key".to_string())
        })?;
        // es = DH(e, rs)
        let es = dh(&e, &rs)?;
        self.ss.mix_key(&es);
        // s (encrypted)
        let s_pub = self.static_public();
        let enc_s = self.ss.encrypt_and_hash(&s_pub)?;
        buf.extend_from_slice(&enc_s);
        // ss = DH(s, rs)
        let ss = dh(&self.s, &rs)?;
        self.ss.mix_key(&ss);
        // payload (encrypted)
        let enc_payload = self.ss.encrypt_and_hash(payload)?;
        buf.extend_from_slice(&enc_payload);
        self.msg1_done = true;
        Ok(buf)
    }

    /// Responder reads message 1, returning the initiator's payload.
    /// Message 2 is produced separately by [`HandshakeState::write_message_2`].
    fn read_message_1(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        if self.initiator || self.msg1_done {
            return Err(NoiseError::Handshake(
                "read_handshake_message called in the wrong state".to_string(),
            ));
        }
        if msg.len() < 80 {
            return Err(NoiseError::Handshake(format!(
                "Noise IK message 1 must be at least 80 bytes, got {}",
                msg.len()
            )));
        }
        let mut e_pub = [0u8; 32];
        e_pub.copy_from_slice(&msg[..32]);
        self.re = Some(e_pub);
        self.ss.mix_hash(&e_pub);
        self.ss.mix_key(&e_pub);
        // es = DH(s, e)
        let es = dh(&self.s, &e_pub)?;
        self.ss.mix_key(&es);
        // s (decrypted): the initiator's static public key.
        let rs = self.ss.decrypt_and_hash(&msg[32..80])?;
        let mut rs_arr = [0u8; 32];
        rs_arr.copy_from_slice(&rs);
        self.rs = Some(rs_arr);
        // ss = DH(s, rs)
        let ss = dh(&self.s, &rs_arr)?;
        self.ss.mix_key(&ss);
        // payload (decrypted)
        let payload = self.ss.decrypt_and_hash(&msg[80..])?;
        self.msg1_done = true;
        Ok(payload)
    }

    /// Responder message 2: `e, ee, se` + encrypted payload.
    fn write_message_2(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.initiator || !self.msg1_done || self.msg2_done {
            return Err(NoiseError::Handshake(
                "write_handshake_message called in the wrong state".to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(48 + payload.len() + 16);
        let e = self.write_e(&mut buf);
        let re = self.re.ok_or_else(|| {
            NoiseError::Handshake("message 1 must be read before message 2".to_string())
        })?;
        let rs = self
            .rs
            .ok_or_else(|| NoiseError::Handshake("initiator static key unknown".to_string()))?;
        // ee = DH(e, re)
        let ee = dh(&e, &re)?;
        self.ss.mix_key(&ee);
        // se = DH(e, rs): the responder's ephemeral with the initiator's
        // static. (NOT DH(responder static, initiator ephemeral) — that
        // is a different shared secret and the initiator could not
        // reproduce it.)
        let se = dh(&e, &rs)?;
        self.ss.mix_key(&se);
        // payload (encrypted)
        let enc_payload = self.ss.encrypt_and_hash(payload)?;
        buf.extend_from_slice(&enc_payload);
        self.msg2_done = true;
        Ok(buf)
    }

    /// Initiator reads message 2, returning the responder's payload.
    fn read_message_2(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        if !self.initiator || !self.msg1_done || self.msg2_done {
            return Err(NoiseError::Handshake(
                "read_handshake_message called in the wrong state".to_string(),
            ));
        }
        if msg.len() < 48 {
            return Err(NoiseError::Handshake(format!(
                "Noise IK message 2 must be at least 48 bytes, got {}",
                msg.len()
            )));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg[..32]);
        self.re = Some(re);
        self.ss.mix_hash(&re);
        self.ss.mix_key(&re);
        let e = self
            .e
            .as_ref()
            .ok_or_else(|| NoiseError::Handshake("ephemeral key missing".to_string()))?;
        // ee = DH(e, re)
        let ee = dh(e, &re)?;
        self.ss.mix_key(&ee);
        // se = DH(s, re)
        let se = dh(&self.s, &re)?;
        self.ss.mix_key(&se);
        // payload (decrypted)
        let payload = self.ss.decrypt_and_hash(&msg[32..])?;
        self.msg2_done = true;
        Ok(payload)
    }

    fn into_transport(self) -> Result<TransportState> {
        if !(self.msg1_done && self.msg2_done) {
            return Err(NoiseError::Handshake(
                "Noise handshake is not complete".to_string(),
            ));
        }
        let (k1, k2) = self.ss.split();
        if self.initiator {
            Ok(TransportState::from_keys(k1, k2))
        } else {
            Ok(TransportState::from_keys(k2, k1))
        }
    }
}

/// Generate a fresh static keypair; returns (secret, public).
pub fn random_keypair() -> ([u8; 32], [u8; 32]) {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    let secret = StaticSecret::from(b);
    (*secret.as_bytes(), *PublicKey::from(&secret).as_bytes())
}

/// Initiator side of a Noise IK handshake. The initiator must know the
/// responder's static public key (from `GET /key`) before starting.
pub struct Initiator {
    hs: HandshakeState,
}

impl Initiator {
    pub fn new(local_static: [u8; 32], remote_static: [u8; 32]) -> Self {
        Self {
            hs: HandshakeState::new(true, local_static, Some(remote_static), &[]),
        }
    }

    /// Same as [`Initiator::new`], with a non-empty prologue mixed into
    /// the handshake hash. Both sides must use the same prologue.
    pub fn new_with_prologue(
        local_static: [u8; 32],
        remote_static: [u8; 32],
        prologue: &[u8],
    ) -> Self {
        Self {
            hs: HandshakeState::new(true, local_static, Some(remote_static), prologue),
        }
    }

    /// Build handshake message 1 (`-> e, es, s, ss` + payload).
    pub fn write_handshake_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.hs.write_message_1(payload)
    }

    /// Process handshake message 2 (`<- e, ee, se` + payload) and return
    /// the responder's payload.
    pub fn read_handshake_message(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        self.hs.read_message_2(msg)
    }

    /// The responder's static public key this initiator was created with.
    pub fn remote_static_key(&self) -> [u8; 32] {
        self.hs
            .rs
            .expect("initiator always has a remote static key")
    }

    /// Finish the handshake and return the transport state.
    pub fn into_transport(self) -> Result<TransportState> {
        self.hs.into_transport()
    }
}

/// Responder side of a Noise IK handshake (the control server).
pub struct Responder {
    hs: HandshakeState,
}

impl Responder {
    pub fn new(local_static: [u8; 32]) -> Self {
        Self {
            hs: HandshakeState::new(false, local_static, None, &[]),
        }
    }

    /// Same as [`Responder::new`], with a non-empty prologue mixed into
    /// the handshake hash. Both sides must use the same prologue.
    pub fn new_with_prologue(local_static: [u8; 32], prologue: &[u8]) -> Self {
        Self {
            hs: HandshakeState::new(false, local_static, None, prologue),
        }
    }

    /// Process handshake message 1 and return the initiator's payload.
    pub fn read_handshake_message(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        self.hs.read_message_1(msg)
    }

    /// Build handshake message 2 (`<- e, ee, se` + payload). Must be
    /// called after [`Responder::read_handshake_message`].
    pub fn write_handshake_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.hs.write_message_2(payload)
    }

    /// The initiator's static public key, learned from message 1.
    /// `None` until `read_handshake_message` has succeeded.
    pub fn remote_static_key(&self) -> Option<[u8; 32]> {
        self.hs.rs
    }

    /// Finish the handshake and return the transport state.
    pub fn into_transport(self) -> Result<TransportState> {
        self.hs.into_transport()
    }
}

/// Run a full IK handshake between two fresh static keypairs and return
/// `(initiator_transport, responder_transport)`.
pub fn handshake_pair() -> Result<(TransportState, TransportState)> {
    let (server_priv, server_pub) = random_keypair();
    let (client_priv, _) = random_keypair();
    let mut init = Initiator::new(client_priv, server_pub);
    let mut resp = Responder::new(server_priv);
    let msg1 = init.write_handshake_message(&[])?;
    let _ = resp.read_handshake_message(&msg1)?;
    let msg2 = resp.write_handshake_message(&[])?;
    let _ = init.read_handshake_message(&msg2)?;
    Ok((init.into_transport()?, resp.into_transport()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake_with_payloads() -> (TransportState, TransportState, Vec<u8>, Vec<u8>) {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, client_pub) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(b"client-hello").unwrap();
        // 32 (e) + 48 (encrypted static) + 12 payload + 16 tag.
        assert_eq!(msg1.len(), 32 + 48 + 12 + 16);
        let payload1 = resp.read_handshake_message(&msg1).unwrap();
        assert_eq!(resp.remote_static_key(), Some(client_pub));
        let msg2 = resp.write_handshake_message(b"server-hello").unwrap();
        // 32 (e) + 12 payload + 16 tag.
        assert_eq!(msg2.len(), 32 + 12 + 16);
        let payload2 = init.read_handshake_message(&msg2).unwrap();
        (
            init.into_transport().unwrap(),
            resp.into_transport().unwrap(),
            payload1,
            payload2,
        )
    }

    #[test]
    fn handshake_round_trip_both_directions_with_payloads() {
        let (mut init, mut resp, p1, p2) = handshake_with_payloads();
        assert_eq!(p1, b"client-hello");
        assert_eq!(p2, b"server-hello");
        let ct = init.encrypt(b"hello from initiator").unwrap();
        assert_eq!(resp.decrypt(&ct).unwrap(), b"hello from initiator");
        let ct = resp.encrypt(b"hello from responder").unwrap();
        assert_eq!(init.decrypt(&ct).unwrap(), b"hello from responder");
        assert_eq!(resp.decrypt(&init.encrypt(b"").unwrap()).unwrap(), b"");
        let big = vec![0xabu8; 64 * 1024];
        assert_eq!(resp.decrypt(&init.encrypt(&big).unwrap()).unwrap(), big);
    }

    #[test]
    fn handshake_empty_payload_messages_have_spec_sizes() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(&[]).unwrap();
        // 32 (e) + 48 (encrypted static) + 0 payload + 16 tag.
        assert_eq!(msg1.len(), 96);
        assert_eq!(resp.read_handshake_message(&msg1).unwrap(), b"");
        let msg2 = resp.write_handshake_message(&[]).unwrap();
        // 32 (e) + 0 payload + 16 tag.
        assert_eq!(msg2.len(), 48);
        assert_eq!(init.read_handshake_message(&msg2).unwrap(), b"");
    }

    #[test]
    fn handshake_pair_helper_works() {
        let (mut init, mut resp) = handshake_pair().unwrap();
        let ct = init.encrypt(b"via pair").unwrap();
        assert_eq!(resp.decrypt(&ct).unwrap(), b"via pair");
        let ct = resp.encrypt(b"back").unwrap();
        assert_eq!(init.decrypt(&ct).unwrap(), b"back");
    }

    #[test]
    fn handshake_fails_with_wrong_remote_static() {
        let (server_priv, _server_pub) = random_keypair();
        let (client_priv, _client_pub) = random_keypair();
        let (_other_priv, other_pub) = random_keypair();
        let mut init = Initiator::new(client_priv, other_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        // Responder cannot decrypt the initiator's static key: the
        // initiator mixed DH(e, wrong-rs) / DH(s, wrong-rs) into its
        // chaining key, so the AEAD tag on `s` fails here.
        assert!(resp.read_handshake_message(&msg1).is_err());
    }

    #[test]
    fn handshake_fails_with_wrong_responder_static() {
        let (_server_priv, server_pub) = random_keypair();
        let (other_priv, _other_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(other_priv);
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        assert!(resp.read_handshake_message(&msg1).is_err());
    }

    #[test]
    fn handshake_tampered_message_fails() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let mut msg1 = init.write_handshake_message(b"hi").unwrap();
        msg1[40] ^= 0xff;
        assert!(resp.read_handshake_message(&msg1).is_err());
        // Tamper in message 2's payload.
        let msg1 = init.write_handshake_message(b"hi");
        assert!(msg1.is_err(), "initiator cannot write message 1 twice");
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        resp.read_handshake_message(&msg1).unwrap();
        let mut msg2 = resp.write_handshake_message(b"yo").unwrap();
        msg2[40] ^= 0xff;
        assert!(init.read_handshake_message(&msg2).is_err());
    }

    #[test]
    fn handshake_rejects_truncated_messages() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        assert!(resp.read_handshake_message(&msg1[..40]).is_err());
        assert!(resp.read_handshake_message(&msg1[..79]).is_err());
        let msg2 = resp.write_handshake_message(b"yo");
        assert!(msg2.is_err(), "message 2 before message 1 must fail");
        resp.read_handshake_message(&msg1).unwrap();
        let msg2 = resp.write_handshake_message(b"yo").unwrap();
        assert!(init.read_handshake_message(&msg2[..20]).is_err());
        assert!(init.read_handshake_message(&msg2[..47]).is_err());
    }

    #[test]
    fn handshake_state_machine_errors() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let init = Initiator::new(client_priv, server_pub);
        assert!(init.into_transport().is_err());
        let resp = Responder::new(server_priv);
        assert!(resp.into_transport().is_err());
        // Responder cannot finish after only reading message 1.
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = Responder::new(server_priv);
        let msg1 = init.write_handshake_message(&[]).unwrap();
        resp.read_handshake_message(&msg1).unwrap();
        assert!(resp.into_transport().is_err());
        assert!(init.into_transport().is_err());
    }

    #[test]
    fn handshake_prologue_mismatch_fails() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new_with_prologue(client_priv, server_pub, b"prologue-a");
        let mut resp = Responder::new_with_prologue(server_priv, b"prologue-b");
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        assert!(resp.read_handshake_message(&msg1).is_err());
    }

    #[test]
    fn handshake_prologue_match_succeeds() {
        let (server_priv, server_pub) = random_keypair();
        let (client_priv, _) = random_keypair();
        let mut init = Initiator::new_with_prologue(client_priv, server_pub, b"same");
        let mut resp = Responder::new_with_prologue(server_priv, b"same");
        let msg1 = init.write_handshake_message(b"hi").unwrap();
        assert_eq!(resp.read_handshake_message(&msg1).unwrap(), b"hi");
        let msg2 = resp.write_handshake_message(b"yo").unwrap();
        assert_eq!(init.read_handshake_message(&msg2).unwrap(), b"yo");
    }

    #[test]
    fn two_handshakes_produce_different_transport_keys() {
        let (mut i1, mut r1) = handshake_pair().unwrap();
        let (mut i2, mut r2) = handshake_pair().unwrap();
        let c1 = i1.encrypt(b"same plaintext").unwrap();
        let c2 = i2.encrypt(b"same plaintext").unwrap();
        assert_ne!(c1, c2);
        // And the peers from different sessions cannot read each other.
        assert!(r2.decrypt(&c1).is_err());
        assert_eq!(r1.decrypt(&c1).unwrap(), b"same plaintext");
    }

    #[test]
    fn transport_tamper_and_replay_fail_after_handshake() {
        let (mut init, mut resp) = handshake_pair().unwrap();
        let mut ct = init.encrypt(b"secret").unwrap();
        ct[0] ^= 0xff;
        assert!(resp.decrypt(&ct).is_err());
        // A tampered message desyncs the nonce stream by design (the
        // sender already spent that nonce), so replay is checked on a
        // fresh session.
        let (mut init, mut resp) = handshake_pair().unwrap();
        let ct = init.encrypt(b"once").unwrap();
        assert_eq!(resp.decrypt(&ct).unwrap(), b"once");
        assert!(resp.decrypt(&ct).is_err(), "replayed ciphertext must fail");
    }

    #[test]
    fn transport_nonce_increments_after_handshake() {
        let (mut init, mut resp) = handshake_pair().unwrap();
        assert_eq!(init.send_nonce(), 0);
        let c1 = init.encrypt(b"same").unwrap();
        let c2 = init.encrypt(b"same").unwrap();
        assert_ne!(c1, c2);
        assert_eq!(init.send_nonce(), 2);
        assert_eq!(resp.decrypt(&c1).unwrap(), b"same");
        assert_eq!(resp.decrypt(&c2).unwrap(), b"same");
        assert_eq!(resp.recv_nonce(), 2);
    }
}
