//! Core types and pure logic for headscale-rs.
//! No axum / rusqlite here: config, keys, IP allocation, ACL policy,
//! DNS / MagicDNS, DERP map and tailcfg wire types.

pub mod config;
pub mod derp;
pub mod dns;
pub mod ip;
pub mod keys;
pub mod policy;
pub mod tailcfg;
