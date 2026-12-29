//! Shared protocol bridge, Columbina design system, artwork, native stream player, and desktop UI.
pub mod artwork;
pub mod icons;
pub mod ipc_client;
#[cfg(windows)]
pub mod native_stream;
pub mod pin;
pub mod ssh_local;
pub mod theme;
pub mod win32_overlay;

#[cfg(windows)]
pub mod app;
#[cfg(windows)]
pub mod preview;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod views;
