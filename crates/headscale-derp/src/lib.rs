//! DERP relay + STUN-lite for headscale-rs.
//!
//! Implements Tailscale's DERP relay protocol (frame = 1-byte type +
//! big-endian `u32` length + payload) and the RFC 5389 Binding subset of
//! STUN needed for NAT traversal (UDP 3478).
//!
//! The pieces:
//! * [`frame`] — frame types, encoding/decoding, packet helpers.
//! * [`relay`] — in-memory client registry, packet forwarding, watchers.
//! * [`server`] — TCP server: HTTP upgrade, client handshake, frame pump.
//! * [`stun`] — STUN Binding request parsing and response building.
//!
//! DERP map types (`DerpMap`, `DerpRegion`, `DerpNode`) live in
//! `headscale-core` and are re-exported here for convenience.

pub mod error;
pub mod frame;
pub mod relay;
pub mod server;
pub mod stun;

pub use error::DerpError;
pub use frame::{
    parse_peer_key, parse_recv_packet, parse_send_packet, Frame, FrameType, MAX_FRAME_SIZE,
};
pub use headscale_core::derp::{DerpMap, DerpNode, DerpRegion};
pub use relay::{ClientKey, Relay, RelayResult, SharedRelay, CLIENT_CHANNEL_CAPACITY};
pub use server::{DerpServer, DERP_PROTOCOL_VERSION};
pub use stun::{
    build_binding_response, parse_binding_request, parse_xor_mapped_address, serve_stun,
    StunRequest, ATTR_XOR_MAPPED_ADDRESS, BINDING_REQUEST, BINDING_SUCCESS_RESPONSE, MAGIC_COOKIE,
};
