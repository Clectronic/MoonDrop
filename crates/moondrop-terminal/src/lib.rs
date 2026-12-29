//! MoonDrop terminal. The caller owns pinned transport and interactive user policy.
pub mod auth;
#[cfg(windows)]
pub mod conpty;
#[cfg(windows)]
pub mod cred_store;
#[cfg(test)]
pub mod legacy_ticket;
pub mod protocol;
pub mod ssh;
pub mod ticket;
pub mod vt;

pub use protocol::{Frame as TerminalFrame, TERMINAL_ALPN};
