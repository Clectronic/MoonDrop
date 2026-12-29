//! Cross-platform MoonDrop 3.0 controller client core: VerifiedPeerEndpoint,
//! RouteSession, TransportProvider, SAF TransferSource, coordinator & peer clients.
#![forbid(unsafe_code)]

pub mod coord_client;
pub mod endpoint;
pub mod peer_client;
pub mod route_selector;
pub mod terminal_client;
#[cfg(test)]
mod tests;
pub mod transfer_client;
pub mod transfer_source;

pub use endpoint::{
    CapturePorts, DirectTransportProvider, MeshDataPlaneTransportProvider, NativeEndpointLease,
    RouteSession, TransportProvider, VerifiedPeerEndpoint,
};
pub use moondrop_mesh::TunnelObservation;
pub use moondrop_stream_core::{nvhttp, pairing, session::StreamRouteKind};
