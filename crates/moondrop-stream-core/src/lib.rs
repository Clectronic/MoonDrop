//! Cross-platform streaming protocol, pairing delegation, input 5-state machine,
//! video/HDR capability negotiation, and audio clock/route policy for MoonDrop 3.0.

#![forbid(unsafe_code)]

pub mod audio;
pub mod input;
pub mod nvhttp;
pub mod pairing;
pub mod session;
pub mod video;
