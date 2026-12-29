//! Session identity and transport settings from the authorized plan.
use std::sync::atomic::{AtomicU64, Ordering};

pub const STREAM_CFG_LOCAL: u32 = 0;
pub const STREAM_CFG_REMOTE: u32 = 1;
pub const ENCFLG_ALL: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionGeneration(pub u64);

impl SessionGeneration {
    pub fn next() -> Self {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_GENERATION.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TripleGeneration {
    pub session_gen: SessionGeneration,
    pub codec_gen: u64,
    pub surface_gen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPolicy {
    pub remote: u32,
    pub packet_size: u32,
    pub encryption_flags: u32,
}

/// Authoritative route classification passed in from daemon `StreamPlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRouteKind {
    /// Verified same-L2 LAN link (may increase packet size per verified MTU).
    DirectLan,
    /// Direct IPv6 WAN link (`STREAM_CFG_REMOTE`, 1024 B initial packet size).
    DirectIpv6,
    /// Direct P2P overlay mesh (`STREAM_CFG_REMOTE`, 1024 B initial packet size).
    DirectP2p,
    /// Explicitly consented emergency cloud relay (capped at 60 fps / configured kbps).
    RelayedEmergency,
}

impl StreamRouteKind {
    /// Only explicitly verified LAN uses `STREAM_CFG_LOCAL`; tunnels/IPv6/mesh/relay ALWAYS use
    /// `STREAM_CFG_REMOTE` (never inferred from RFC 1918 private IPs).
    pub fn is_remote(self) -> bool {
        !matches!(self, Self::DirectLan)
    }

    pub fn policy(self) -> StreamPolicy {
        StreamPolicy {
            remote: if self.is_remote() {
                STREAM_CFG_REMOTE
            } else {
                STREAM_CFG_LOCAL
            },
            packet_size: self.initial_packet_size(),
            encryption_flags: ENCFLG_ALL,
        }
    }

    pub fn initial_packet_size(self) -> u32 {
        match self {
            Self::DirectLan => 1392,
            Self::DirectIpv6 | Self::DirectP2p | Self::RelayedEmergency => 1024,
        }
    }
}

/// One-time `StreamPlan` produced by `POST /v1/devices/{id}/connect` (Desktop mode).
#[derive(Debug, Clone)]
pub struct StreamPlan {
    pub session_id: String,
    pub device_id: String,
    pub device_alias: String,
    pub target_addr: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    pub expected_server_id: String,
    pub app_id: u32,
    pub route_kind: StreamRouteKind,
    pub max_bitrate_kbps: u32,
    pub max_fps: u32,
    pub expires_at_ms: u64,
    pub quit_after: bool,
    pub authorized_to_quit: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_routes_always_encrypt() {
        use StreamRouteKind::*;
        for route in [DirectLan, DirectIpv6, DirectP2p, RelayedEmergency] {
            let policy = route.policy();
            assert_eq!(policy.encryption_flags, 0xffff_ffff);
            assert_eq!(
                (policy.remote, policy.packet_size),
                if route == DirectLan {
                    (0, 1392)
                } else {
                    (1, 1024)
                }
            );
        }
        assert!(SessionGeneration::next() < SessionGeneration::next());
    }
}
