//! WireGuard / Noise key types: `key:base64` string forms.
//! Tailscale prefixes: node keys `nodekey:`, machine keys `mkey:`,
//! disco keys `discokey:`, challenge keys `chalkey:` (not used here).
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

fn b64e(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
fn b64d(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

macro_rules! key_type {
    ($name:ident, $prefix:literal) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub fn generate() -> Self {
                use rand::RngCore;
                let mut b = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut b);
                // Clamp like Curve25519.
                b[0] &= 248;
                b[31] &= 127;
                b[31] |= 64;
                Self(b)
            }
            pub fn from_bytes(b: [u8; 32]) -> Self {
                Self(b)
            }
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
            pub fn to_base64(&self) -> String {
                b64e(&self.0)
            }
            /// Public key derived via X25519 base point.
            pub fn public_key(&self) -> [u8; 32] {
                let secret = x25519_dalek::StaticSecret::from(self.0);
                *x25519_dalek::PublicKey::from(&secret).as_bytes()
            }
            pub fn public_key_typed(&self) -> $name {
                Self(self.public_key())
            }
            /// Zero the secret material in place.
            pub fn zeroize(&mut self) {
                self.0 = [0u8; 32];
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, self.to_base64())
            }
        }

        impl FromStr for $name {
            type Err = anyhow::Error;
            fn from_str(s: &str) -> anyhow::Result<Self> {
                let b64 = s.strip_prefix($prefix).unwrap_or(s);
                let bytes = b64d(b64)?;
                if bytes.len() != 32 {
                    anyhow::bail!("{} key must be 32 bytes, got {}", $prefix, bytes.len());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Ok(Self(arr))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_string())
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

key_type!(NodeKey, "nodekey:");
key_type!(MachineKey, "mkey:");
key_type!(DiscoKey, "discokey:");

/// A WireGuard private key stored on disk (upstream `private.key` format:
/// the raw key as `privkey:<base64>` or bare base64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKey(pub [u8; 32]);

impl PrivateKey {
    pub fn generate() -> Self {
        Self(MachineKey::generate().0)
    }
    pub fn public_key(&self) -> [u8; 32] {
        let secret = x25519_dalek::StaticSecret::from(self.0);
        *x25519_dalek::PublicKey::from(&secret).as_bytes()
    }
    pub fn to_base64(&self) -> String {
        b64e(&self.0)
    }
    /// Parse `privkey:<base64>` or bare base64.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let b64 = s.trim().strip_prefix("privkey:").unwrap_or(s.trim());
        let bytes = b64d(b64)?;
        if bytes.len() != 32 {
            anyhow::bail!("private key must be 32 bytes, got {}", bytes.len());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
    /// Serialise this key for storage (`privkey:<base64>`).
    /// The `path` argument is accepted for API compatibility and ignored.
    pub fn serialize_to_file(&self, _path: &str) -> String {
        self.to_string()
    }
}

impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "privkey:{}", self.to_base64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    /// RFC 7748 §5.2 X25519 test vector.
    const RFC7748_SCALAR: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    const RFC7748_PUBLIC: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];

    fn fixed_bytes() -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        b
    }

    #[test]
    fn node_key_parse_display_round_trip() {
        let k = NodeKey::from_bytes(fixed_bytes());
        let s = k.to_string();
        assert!(s.starts_with("nodekey:"));
        assert_eq!(NodeKey::from_str(&s).unwrap(), k);
        assert_eq!(NodeKey::from_str(&s).unwrap().to_base64(), k.to_base64());
    }

    #[test]
    fn machine_key_parse_display_round_trip() {
        let k = MachineKey::from_bytes(fixed_bytes());
        let s = k.to_string();
        assert!(s.starts_with("mkey:"));
        assert_eq!(MachineKey::from_str(&s).unwrap(), k);
    }

    #[test]
    fn disco_key_parse_display_round_trip() {
        let k = DiscoKey::from_bytes(fixed_bytes());
        let s = k.to_string();
        assert!(s.starts_with("discokey:"));
        assert_eq!(DiscoKey::from_str(&s).unwrap(), k);
    }

    #[test]
    fn key_parse_accepts_bare_base64() {
        let k = NodeKey::from_bytes(fixed_bytes());
        assert_eq!(NodeKey::from_str(&k.to_base64()).unwrap(), k);
        assert_eq!(
            MachineKey::from_str(&k.to_base64()).unwrap(),
            MachineKey(k.0)
        );
    }

    #[test]
    fn key_parse_rejects_wrong_length_and_bad_base64() {
        assert!(NodeKey::from_str("nodekey:AAAA").is_err());
        assert!(NodeKey::from_str("nodekey:!!!not-base64!!!").is_err());
        assert!(MachineKey::from_str("").is_err());
        // 31 bytes of base64 must fail.
        let short = b64e(&[0u8; 31]);
        assert!(DiscoKey::from_str(&short).is_err());
    }

    #[test]
    fn key_types_are_distinct_strings() {
        let b = fixed_bytes();
        assert_ne!(
            NodeKey::from_bytes(b).to_string(),
            MachineKey::from_bytes(b).to_string()
        );
        assert_ne!(
            NodeKey::from_bytes(b).to_string(),
            DiscoKey::from_bytes(b).to_string()
        );
    }

    #[test]
    fn public_key_matches_rfc7748_x25519_vector() {
        let k = NodeKey::from_bytes(RFC7748_SCALAR);
        assert_eq!(k.public_key(), RFC7748_PUBLIC);
        assert_eq!(
            MachineKey::from_bytes(RFC7748_SCALAR).public_key(),
            RFC7748_PUBLIC
        );
        assert_eq!(
            DiscoKey::from_bytes(RFC7748_SCALAR).public_key(),
            RFC7748_PUBLIC
        );
    }

    #[test]
    fn public_key_derivation_is_deterministic_and_typed() {
        let k = MachineKey::from_bytes(fixed_bytes());
        assert_eq!(k.public_key(), k.public_key());
        assert_eq!(k.public_key_typed().0, k.public_key());
        // Public key differs from the secret.
        assert_ne!(k.public_key(), k.0);
    }

    #[test]
    fn generate_produces_distinct_clamped_keys() {
        let a = NodeKey::generate();
        let b = NodeKey::generate();
        assert_ne!(a, b);
        // X25519 clamping bits.
        assert_eq!(a.0[0] & 7, 0);
        assert_eq!(a.0[31] & 0x80, 0);
        assert_eq!(a.0[31] & 0x40, 0x40);
    }

    #[test]
    fn key_serde_json_round_trip() {
        let k = NodeKey::from_bytes(fixed_bytes());
        let json = serde_json::to_string(&k).unwrap();
        assert!(json.contains("nodekey:"));
        let back: NodeKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back, k);
        let bad: Result<NodeKey, _> = serde_json::from_str("\"nodekey:AAAA\"");
        assert!(bad.is_err());
    }

    #[test]
    fn zeroize_clears_secret() {
        let mut k = MachineKey::from_bytes(fixed_bytes());
        k.zeroize();
        assert_eq!(k.0, [0u8; 32]);
    }

    #[test]
    fn private_key_parse_privkey_and_bare() {
        let k = PrivateKey(fixed_bytes());
        let s = k.to_string();
        assert!(s.starts_with("privkey:"));
        assert_eq!(PrivateKey::parse(&s).unwrap(), k);
        assert_eq!(PrivateKey::parse(&k.to_base64()).unwrap(), k);
        assert_eq!(PrivateKey::parse(&format!("  {s}  ")).unwrap(), k);
    }

    #[test]
    fn private_key_parse_rejects_bad_length() {
        assert!(PrivateKey::parse("privkey:AAAA").is_err());
        assert!(PrivateKey::parse("privkey:not base64!!").is_err());
    }

    #[test]
    fn private_key_public_key_matches_machine_key() {
        let b = fixed_bytes();
        assert_eq!(
            PrivateKey(b).public_key(),
            MachineKey::from_bytes(b).public_key()
        );
        assert_eq!(PrivateKey(RFC7748_SCALAR).public_key(), RFC7748_PUBLIC);
    }

    #[test]
    fn private_key_generate_and_display() {
        let k = PrivateKey::generate();
        assert_ne!(k.0, [0u8; 32]);
        assert!(k.to_string().starts_with("privkey:"));
        assert_eq!(PrivateKey::parse(&k.to_string()).unwrap(), k);
    }
}
