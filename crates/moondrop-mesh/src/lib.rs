#[cfg(windows)]
mod adapter;
mod config;
#[cfg(windows)]
mod engine;
#[cfg(windows)]
mod native;
mod telemetry;
pub mod userspace;

#[cfg(windows)]
pub use adapter::{normalize_physical_addr, physical_network_identity};
pub use config::{MeshDesiredConfig, MeshExecutionMode, MeshRelay, MeshTransportMode};
#[cfg(windows)]
pub use engine::MeshEngine;
pub use telemetry::{MeshPeerRoute, MeshRouteKind, MeshSnapshot, TunnelObservation};
pub use userspace::{
    BridgeEndpoint, SessionTcpBridge, SessionUdpBridge, UserspaceDataPlane, UserspaceMeshEngine,
    UserspaceTcpStream, UserspaceUdpSocket,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MeshState {
    #[default]
    Stopped,
    WaitingConfig,
    Starting,
    Ready,
    Unknown,
    Stopping,
    Faulted,
}

/// Stable errors deliberately never carry loader text, credentials or URLs.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum MeshError {
    #[error("网络配置无效")]
    InvalidConfig,
    #[error("尚未分配虚拟地址")]
    MissingAddress,
    #[error("当前网络传输类型不受支持")]
    UnsupportedTransport,
    #[error("虚拟网卡名称冲突")]
    AdapterConflict,
    #[error("组网实例启动失败")]
    StartFailed,
    #[error("组网资源未完全释放")]
    StopFailed,
    #[error("暂时无法获取有效的组网数据")]
    Unavailable,
    #[error("操作超时")]
    Timeout,
    #[error("组网授权已失效")]
    Revoked,
    #[error("组网引擎已关闭")]
    Closed,
}

fn instance_manager() -> easytier::instance::factory::NativeInstanceManager {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // Host compatibility with the existing ring-only TLS stack.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
    easytier::instance::factory::native_instance_manager_with_runtime(
        tokio::runtime::Handle::current(),
    )
}
