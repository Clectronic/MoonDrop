//! Local interface, console-session, driver readiness, and power state.
use anyhow::{ensure, Result};
use ipnet::Ipv4Net;
use moondrop_core::{
    config::DaemonConfig,
    protocol::{MeshConfig, RemotePowerAction, SessionState},
};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    path::{Path, PathBuf},
};

#[derive(Default)]
pub struct Interfaces {
    pub ipv6: Vec<String>,
    pub lan: Vec<String>,
    pub macs: Vec<String>,
    pub mesh: Option<String>,
}

pub(crate) fn physical_adapter(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !mesh_tun_adapter(&name)
        && ![
            "moondrop",
            "meta",
            "clash",
            "mihomo",
            "sing-box",
            "wsl",
            "hyper-v",
            "vethernet",
            "vmware",
            "virtual",
            "vpn",
            "tunnel",
            "tap-",
            "wintun",
        ]
        .iter()
        .any(|part| name.contains(part))
}

/// Overlay mesh TUN adapters use either `MoonDrop` or legacy `et_<digits>` names.
fn mesh_tun_adapter(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "moondrop"
        || lower
            .strip_prefix("et_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn mesh_adapter(name: &str) -> bool {
    name.to_ascii_lowercase().contains("moondrop") || mesh_tun_adapter(name)
}

#[derive(Clone, Copy, Debug)]
struct AdapterView<'a> {
    name: &'a str,
    internal: bool,
    mac: Option<&'a str>,
    ips: &'a [IpAddr],
}

/// Exact local overlay mesh IPv4 address (accepts `10.126.1.3/24` or bare `10.126.1.3`).
pub(crate) fn assigned_ipv4(mesh: Option<&MeshConfig>) -> Option<Ipv4Addr> {
    let value = mesh?.assigned_ipv4.as_deref()?.trim();
    if let Ok(net) = value.parse::<Ipv4Net>() {
        return Some(net.addr());
    }
    value.parse::<Ipv4Addr>().ok()
}

fn include_adapter(
    out: &mut Interfaces,
    adapter: AdapterView<'_>,
    bind: IpAddr,
    assigned: Option<Ipv4Addr>,
) {
    if adapter.internal {
        return;
    }
    let tunnel_name = mesh_adapter(adapter.name);
    let tunnel = match assigned {
        Some(assigned) => adapter.ips.contains(&IpAddr::V4(assigned)),
        None => tunnel_name,
    };
    let physical = !tunnel
        && !tunnel_name
        && physical_adapter(adapter.name)
        && !adapter.ips.iter().any(|ip| match ip {
            IpAddr::V4(v) => crate::proxy_bypass::proxy_ip(*v),
            IpAddr::V6(_) => false,
        });
    for &ip in adapter.ips {
        let visible = bind == ip || (bind.is_unspecified() && (bind.is_ipv6() || ip.is_ipv4()));
        match ip {
            IpAddr::V4(v) if tunnel => {
                if visible
                    && !v.is_link_local()
                    && !v.is_unspecified()
                    && assigned.is_none_or(|assigned| assigned == v)
                    && (out.mesh.is_none() || assigned == Some(v))
                {
                    out.mesh = Some(v.to_string())
                }
            }
            IpAddr::V4(v) if visible && physical && v.is_private() => out.lan.push(v.to_string()),
            IpAddr::V6(v) if visible && physical && v.segments()[0] & 0xe000 == 0x2000 => {
                out.ipv6.push(v.to_string())
            }
            _ => {}
        }
    }
    if !physical {
        return;
    }
    if let Some(mac) = adapter.mac {
        if mac_bytes(mac).is_ok_and(|b| b != [0; 6] && b[0] & 1 == 0) {
            out.macs.push(mac.to_string())
        }
    }
}

pub fn interfaces(mesh: Option<&MeshConfig>, bind: IpAddr) -> Interfaces {
    let assigned = assigned_ipv4(mesh);
    let mut out = Interfaces::default();
    if bind.is_loopback() {
        if bind.is_ipv4() {
            out.lan.push(bind.to_string())
        } else {
            out.ipv6.push(bind.to_string())
        }
        return out;
    }
    for adapter in NetworkInterface::show().unwrap_or_default() {
        let ips: Vec<IpAddr> = adapter.addr.iter().map(|addr| addr.ip()).collect();
        include_adapter(
            &mut out,
            AdapterView {
                name: &adapter.name,
                internal: adapter.internal,
                mac: adapter.mac_addr.as_deref(),
                ips: &ips,
            },
            bind,
            assigned,
        );
    }
    for list in [&mut out.lan, &mut out.ipv6, &mut out.macs] {
        list.sort();
        list.dedup();
    }
    out
}

#[cfg(windows)]
fn desktop_state(info: Option<(bool, bool, u32)>) -> SessionState {
    use windows::Win32::System::RemoteDesktop::WTS_SESSIONSTATE_UNLOCK;
    match info {
        Some((false, _, _)) => SessionState::PreLogin,
        Some((true, true, WTS_SESSIONSTATE_UNLOCK)) => SessionState::Active,
        _ => SessionState::Locked,
    }
}

#[cfg(windows)]
pub fn session_state() -> SessionState {
    use windows::{core::PWSTR, Win32::System::RemoteDesktop::*};
    unsafe {
        let id = WTSGetActiveConsoleSessionId();
        if id == u32::MAX {
            return SessionState::PreLogin;
        }
        let mut p = PWSTR::null();
        let mut len = 0;
        if WTSQuerySessionInformationW(None, id, WTSSessionInfoEx, &mut p, &mut len).is_err()
            || p.is_null()
        {
            return desktop_state(None);
        }
        let info = (len as usize >= std::mem::size_of::<WTSINFOEXW>())
            .then(|| p.0.cast::<WTSINFOEXW>().read_unaligned());
        WTSFreeMemory(p.0.cast());
        desktop_state(info.filter(|i| i.Level == 1).map(|info| {
            let data = info.Data.WTSInfoExLevel1;
            (
                data.UserName[0] != 0,
                data.SessionState == WTSActive,
                data.SessionFlags as u32,
            )
        }))
    }
}

#[cfg(not(windows))]
pub fn session_state() -> SessionState {
    SessionState::Active
}

pub fn terminal_ready(cfg: &DaemonConfig) -> bool {
    cfg.terminal.enabled && cfg.allow_control && session_state() == SessionState::Active
}

pub struct SleepManager(std::sync::mpsc::Sender<bool>);
impl SleepManager {
    pub fn new(enabled: bool) -> Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel();
        #[cfg(windows)]
        std::thread::Builder::new()
            .name("moondrop-power".into())
            .spawn(move || {
                use windows::Win32::System::Power::*;
                unsafe {
                    while let Ok(on) = rx.recv() {
                        let flags = if on {
                            ES_CONTINUOUS | ES_SYSTEM_REQUIRED
                        } else {
                            ES_CONTINUOUS
                        };
                        let _ = SetThreadExecutionState(flags);
                    }
                    let _ = SetThreadExecutionState(ES_CONTINUOUS);
                }
            })?;
        #[cfg(not(windows))]
        drop(rx);
        let mgr = Self(tx);
        mgr.set(enabled);
        Ok(mgr)
    }
    pub fn set(&self, enabled: bool) {
        let _ = self.0.send(enabled);
    }
}

fn mac_bytes(s: &str) -> Result<[u8; 6]> {
    let mut bytes = [0; 6];
    let sep = if s.contains('-') { '-' } else { ':' };
    let fields: Vec<_> = s.split(sep).collect();
    ensure!(fields.len() == 6, "invalid MAC");
    for (dst, part) in bytes.iter_mut().zip(fields) {
        ensure!(
            part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid MAC"
        );
        *dst = u8::from_str_radix(part, 16)?;
    }
    Ok(bytes)
}

fn magic_packet(mac: &str) -> Result<[u8; 102]> {
    let addr = mac_bytes(mac)?;
    let mut packet = [0xff; 102];
    for block in packet[6..].as_chunks_mut::<6>().0 {
        block.copy_from_slice(&addr)
    }
    Ok(packet)
}

pub fn send_wol_magic_packet(mac_str: &str) -> Result<()> {
    let packet = magic_packet(mac_str)?;
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    sock.set_broadcast(true)?;
    let mut targets = BTreeSet::from([Ipv4Addr::BROADCAST]);
    for interface in NetworkInterface::show()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.internal)
    {
        for addr in interface.addr {
            if let Addr::V4(v) = addr {
                if let Some(mask) = v.netmask.filter(|m| u32::from(*m).count_ones() < 31) {
                    targets.insert(v.ip | !mask);
                }
            }
        }
    }
    let mut sent = false;
    for address in targets {
        sent |= sock.send_to(&packet, (address, 9)).is_ok()
    }
    ensure!(sent, "no broadcast interface available");
    Ok(())
}

#[cfg(windows)]
fn hklm_service_exists(name: &str) -> bool {
    use windows::{
        core::HSTRING,
        Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
        },
    };
    let subkey = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
    let mut key = HKEY::default();
    unsafe {
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            Some(0),
            KEY_QUERY_VALUE,
            &mut key,
        )
        .is_ok()
        {
            let _ = RegCloseKey(key);
            true
        } else {
            false
        }
    }
}

pub fn gamepad_driver_ready() -> bool {
    #[cfg(windows)]
    {
        hklm_service_exists("ViGEmBus")
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn virtual_display_driver_ready() -> bool {
    #[cfg(windows)]
    {
        hklm_service_exists("SudoVDA")
            || crate::resolve_runtime_binary("capture", r"drivers\sudovda\SudoVDA.dll").is_some()
            || Path::new(r"C:\Program Files\MoonDrop\runtime\capture\drivers\sudovda\SudoVDA.dll")
                .is_file()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn shutdown_args(action: RemotePowerAction) -> Option<&'static [&'static str]> {
    match action {
        RemotePowerAction::LockScreen => None,
        RemotePowerAction::Restart => Some(&["/r", "/t", "3", "/c", "MoonDrop remote restart"]),
        RemotePowerAction::ForceRestart => Some(&[
            "/r",
            "/f",
            "/t",
            "0",
            "/c",
            "MoonDrop forced remote restart",
        ]),
        RemotePowerAction::Shutdown => Some(&["/s", "/t", "3", "/c", "MoonDrop remote shutdown"]),
        RemotePowerAction::ForceShutdown => Some(&[
            "/s",
            "/f",
            "/t",
            "0",
            "/c",
            "MoonDrop forced remote shutdown",
        ]),
    }
}

pub fn power_action(action: RemotePowerAction) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows::Win32::System::Threading::CREATE_NO_WINDOW;
        let system32 =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
                .join("System32");
        let Some(args) = shutdown_args(action) else {
            let rundll = system32.join("rundll32.exe");
            if crate::desktop_win::service_session()? {
                crate::desktop_win::launch(&rundll, &["user32.dll,LockWorkStation"])?;
            } else {
                Command::new(rundll)
                    .arg("user32.dll,LockWorkStation")
                    .creation_flags(CREATE_NO_WINDOW.0)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
            return Ok(());
        };
        let status = Command::new(system32.join("shutdown.exe"))
            .args(args)
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(status.success(), "shutdown command failed");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        let _ = shutdown_args(action);
        anyhow::bail!("remote power actions require Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_adapters_are_not_lan_or_wol_candidates() {
        for name in [
            "Meta",
            "Clash",
            "Mihomo",
            "sing-box",
            "WSL",
            "Hyper-V",
            "vEthernet (WSL)",
            "VMware Network Adapter VMnet8",
            "VirtualBox",
            "VPN",
            "Tunnel",
            "TAP-Windows",
            "Wintun",
            "MoonDrop",
            "et_0",
            "ET_12",
            "et_4294967295",
        ] {
            assert!(!physical_adapter(name), "{name}");
        }
        assert!(physical_adapter("以太网 2"));
        assert!(physical_adapter("Wi-Fi"));
        assert!(physical_adapter("ethernet"));
        assert!(physical_adapter("et_"));
        assert!(physical_adapter("et_x1"));
    }

    fn parse_ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn loopback_bind_advertises_only_the_loopback_address() {
        let v4 = interfaces(None, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(v4.lan, ["127.0.0.1"]);
        assert!(v4.ipv6.is_empty() && v4.macs.is_empty() && v4.mesh.is_none());

        let v6 = interfaces(None, "::1".parse().unwrap());
        assert_eq!(v6.ipv6, ["::1"]);
        assert!(v6.lan.is_empty() && v6.macs.is_empty() && v6.mesh.is_none());
    }

    #[test]
    fn lan_and_global_ipv6_share_one_adapter_filter() {
        let assigned: Ipv4Addr = "10.126.1.3".parse().unwrap();
        let bind: IpAddr = "::".parse().unwrap();
        let mut out = Interfaces::default();
        let add = |out: &mut Interfaces,
                   name: &str,
                   internal: bool,
                   mac: Option<&str>,
                   addrs: &[&str]| {
            let addrs = parse_ips(addrs);
            include_adapter(
                out,
                AdapterView {
                    name,
                    internal,
                    mac,
                    ips: &addrs,
                },
                bind,
                Some(assigned),
            );
        };
        add(
            &mut out,
            "Wi-Fi",
            false,
            Some("00:11:22:33:44:55"),
            &[
                "192.168.5.9",
                "203.0.113.7",
                "fe80::1",
                "2001:db8:5::9",
                "fd00::5",
            ],
        );
        add(
            &mut out,
            "MoonDrop",
            false,
            Some("00:11:22:33:44:55"),
            &["10.126.1.3", "10.126.1.4", "2001:db8:1::3"],
        );
        add(
            &mut out,
            "Clash",
            false,
            Some("00:11:22:33:44:55"),
            &["198.18.0.1", "192.168.3.7", "2001:db8:2::7"],
        );
        add(
            &mut out,
            "vEthernet (WSL)",
            false,
            Some("00:11:22:33:44:55"),
            &["192.168.56.1", "2001:db8:3::1"],
        );
        add(
            &mut out,
            "Wintun",
            false,
            Some("00:11:22:33:44:55"),
            &["192.168.57.1", "2001:db8:4::1"],
        );
        add(
            &mut out,
            "Loopback Pseudo-Interface 1",
            true,
            Some("00:11:22:33:44:55"),
            &["127.0.0.9"],
        );
        add(
            &mut out,
            "以太网 2",
            false,
            Some("00:11:22:33:44:66"),
            &["10.126.1.3", "192.168.9.9", "2001:db8:9::9"],
        );

        assert_eq!(out.lan, ["192.168.5.9"]);
        assert_eq!(out.ipv6, ["2001:db8:5::9"]);
        assert_eq!(out.macs, ["00:11:22:33:44:55"]);
        assert_eq!(out.mesh.as_deref(), Some("10.126.1.3"));
    }

    #[test]
    fn empty_physical_network_still_reports_a_named_tunnel_endpoint() {
        let mut out = Interfaces::default();
        let addrs = parse_ips(&["10.126.1.3", "2001:db8:1::3"]);
        include_adapter(
            &mut out,
            AdapterView {
                name: "MoonDrop",
                internal: false,
                mac: Some("00:11:22:33:44:55"),
                ips: &addrs,
            },
            "::".parse().unwrap(),
            None,
        );
        assert_eq!(out.mesh.as_deref(), Some("10.126.1.3"));
        assert!(out.lan.is_empty() && out.ipv6.is_empty() && out.macs.is_empty());
    }

    #[test]
    fn only_the_exact_assigned_address_is_the_tunnel() {
        let assigned: Ipv4Addr = "10.126.1.3".parse().unwrap();
        let bind: IpAddr = "::".parse().unwrap();
        let mut out = Interfaces::default();
        let addrs = parse_ips(&["10.126.1.4"]);
        include_adapter(
            &mut out,
            AdapterView {
                name: "以太网 3",
                internal: false,
                mac: Some("00:11:22:33:44:55"),
                ips: &addrs,
            },
            bind,
            Some(assigned),
        );
        assert_eq!(out.lan, ["10.126.1.4"]);
        assert!(out.mesh.is_none());
        let addrs = parse_ips(&["10.126.1.9", "2001:db8:1::9"]);
        include_adapter(
            &mut out,
            AdapterView {
                name: "et_7",
                internal: false,
                mac: Some("00:11:22:33:44:55"),
                ips: &addrs,
            },
            bind,
            Some(assigned),
        );
        assert!(out.mesh.is_none() && out.ipv6.is_empty());
        assert_eq!(out.lan, ["10.126.1.4"]);
        let mesh = |value: &str| MeshConfig {
            network_name: "n".into(),
            network_secret: "s".into(),
            assigned_ipv4: Some(value.into()),
            account_shared_secret: String::new(),
            relays: Vec::new(),
            stun_udp: Vec::new(),
            stun_tcp: Vec::new(),
            stun_ipv6: Vec::new(),
        };
        assert_eq!(assigned_ipv4(Some(&mesh("10.126.1.3/24"))), Some(assigned));
        assert_eq!(assigned_ipv4(Some(&mesh(" 10.126.1.3 "))), Some(assigned));
        assert_eq!(assigned_ipv4(Some(&mesh(""))), None);
        assert_eq!(assigned_ipv4(None), None);
    }

    #[cfg(windows)]
    #[test]
    fn only_confirmed_active_unlocked_desktop_allows_terminal() {
        use windows::Win32::System::RemoteDesktop::{
            WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
        };
        for status in [
            None,
            Some((true, false, WTS_SESSIONSTATE_UNLOCK)),
            Some((true, true, u32::MAX)),
            Some((true, true, WTS_SESSIONSTATE_LOCK)),
        ] {
            assert_eq!(desktop_state(status), SessionState::Locked);
        }
        assert_eq!(
            desktop_state(Some((true, true, WTS_SESSIONSTATE_UNLOCK))),
            SessionState::Active
        );
    }
}
