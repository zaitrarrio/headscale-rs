//! Error type for the DERP server.

use thiserror::Error;

/// Errors specific to the DERP protocol handling in this crate.
#[derive(Debug, Error)]
pub enum DerpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("not a DERP upgrade request: {0}")]
    InvalidUpgrade(String),

    #[error("unknown DERP frame type 0x{0:02x}")]
    UnknownFrameType(u8),

    #[error("DERP frame length {0} exceeds the maximum")]
    FrameTooLarge(usize),

    #[error("client key could not be read: connection closed early")]
    ShortClientKey,
}
