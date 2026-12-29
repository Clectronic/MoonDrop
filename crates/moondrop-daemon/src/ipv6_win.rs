//! Zero-WMI Windows `INetCfg` COM helper to ensure physical Ethernet/Wi-Fi adapters
//! keep `Internet Protocol Version 6 (TCP/IPv6)` (`ms_tcpip6`) bound and enabled.
//!
//! Uses Microsoft's documented `netcfgx.h` COM interfaces directly (the exact API
//! behind `ncpa.cpl`) so it never touches WMI/CIM (`Winmgmt`) and cannot hang on
//! hosts where WMI providers are wedged.

use anyhow::Result;
use moondrop_core::protocol::Ipv6RepairResponse;

/// Returns `true` only for real physical PCI/USB Ethernet or Wi-Fi adapters, never
/// virtual/VPN/tunnel/hypervisor/Bluetooth/Wi-Fi Direct adapters.
pub(crate) fn matches_physical_adapter(display_name: &str, component_id: &str) -> bool {
    let name = display_name.trim();
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    const DENY: &[&str] = &[
        "vmware",
        "virtual",
        "tap-",
        "tap adapter",
        "wintun",
        "openvpn",
        "surfshark",
        "meta",
        "clash",
        "mihomo",
        "sing-box",
        "moondrop",
        "hyper-v",
        "vethernet",
        "bluetooth",
        "wi-fi direct",
        "wan miniport",
        "kernel debug",
        "loopback",
        "verykuai",
        "teredo",
        "6to4",
        "ip-https",
        "ndis compatible",
    ];
    if DENY.iter().any(|token| lower.contains(token)) {
        return false;
    }
    let id_lower = component_id.trim().to_ascii_lowercase();
    if id_lower.starts_with("pci\\") {
        return true;
    }
    lower.contains("ethernet")
        || lower.contains("wi-fi")
        || lower.contains("wireless")
        || lower.contains("qualcomm fastconnect")
        || lower.contains("realtek pcie")
        || lower.contains("intel(r) i2")
}

#[cfg(windows)]
pub fn ensure_physical_adapters_ipv6_enabled() -> Result<Ipv6RepairResponse> {
    win_impl::ensure_ipv6()
}

#[cfg(not(windows))]
pub fn ensure_physical_adapters_ipv6_enabled() -> Result<Ipv6RepairResponse> {
    Ok(Ipv6RepairResponse::default())
}

#[cfg(windows)]
mod win_impl {
    use super::matches_physical_adapter;
    use anyhow::{bail, Result};
    use moondrop_core::protocol::Ipv6RepairResponse;
    use std::ffi::c_void;
    use windows::{
        core::{GUID, HRESULT, HSTRING, PCWSTR, PWSTR},
        Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_MULTITHREADED,
        },
    };

    // Exact GUIDs verified against Windows SDK `netcfgx.h` (10.0.26100.0).
    const CLSID_NET_CFG: GUID = GUID::from_u128(0x5b035261_40f9_11d1_aaec_00805fc1270e);
    const IID_INET_CFG: GUID = GUID::from_u128(0xc0e8ae93_306e_11d1_aacf_00805fc1270e);
    const IID_INET_CFG_LOCK: GUID = GUID::from_u128(0xc0e8ae9f_306e_11d1_aacf_00805fc1270e);
    const IID_INET_CFG_COMPONENT_BINDINGS: GUID =
        GUID::from_u128(0xc0e8ae9e_306e_11d1_aacf_00805fc1270e);

    const EBP_BELOW: u32 = 2;
    const S_OK_RAW: i32 = 0;

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct INetCfgVtbl {
        base: IUnknownVtbl,
        initialize: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        uninitialize: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        apply: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        cancel: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        enum_components:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        find_component: unsafe extern "system" fn(*mut c_void, PCWSTR, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct INetCfgLockVtbl {
        base: IUnknownVtbl,
        acquire_write_lock:
            unsafe extern "system" fn(*mut c_void, u32, PCWSTR, *mut PWSTR) -> HRESULT,
        release_write_lock: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct INetCfgComponentVtbl {
        base: IUnknownVtbl,
        get_display_name: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
        set_display_name: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
        get_help_text: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
        get_id: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
    }

    #[repr(C)]
    struct INetCfgComponentBindingsVtbl {
        base: IUnknownVtbl,
        bind_to: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        unbind_from: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        supports_binding_interface: unsafe extern "system" fn(*mut c_void, u32, PCWSTR) -> HRESULT,
        is_bound_to: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        is_bindable_to: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        enum_binding_paths:
            unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IEnumNetCfgBindingPathVtbl {
        base: IUnknownVtbl,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HRESULT,
    }

    #[repr(C)]
    struct INetCfgBindingPathVtbl {
        base: IUnknownVtbl,
        is_same_path_as: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        is_sub_path_of: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        is_enabled: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        enable: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
        get_path_token: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
        get_owner: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_depth: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        enum_binding_interfaces:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IEnumNetCfgBindingInterfaceVtbl {
        base: IUnknownVtbl,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HRESULT,
    }

    #[repr(C)]
    struct INetCfgBindingInterfaceVtbl {
        base: IUnknownVtbl,
        get_name: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
        get_upper_component: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_lower_component: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    struct ComPtr(*mut c_void);
    impl ComPtr {
        unsafe fn release_raw(ptr: *mut c_void) {
            if !ptr.is_null() {
                let vtbl = *(ptr as *const *const IUnknownVtbl);
                ((*vtbl).release)(ptr);
            }
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            unsafe { Self::release_raw(self.0) };
        }
    }

    struct ComScope(bool);
    impl Drop for ComScope {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    unsafe fn take_cotask_string(ptr: PWSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let s = ptr.to_string().unwrap_or_default();
        CoTaskMemFree(Some(ptr.0.cast()));
        s
    }

    pub(super) fn ensure_ipv6() -> Result<Ipv6RepairResponse> {
        // SAFETY: All vtable layouts and IIDs match Windows SDK `netcfgx.h` 10.0.26100.0;
        // every COM pointer is wrapped in `ComPtr` and write lock / Uninitialize are
        // unconditionally released before returning.
        unsafe {
            let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let com_owned = init_hr.is_ok();
            // RPC_E_CHANGED_MODE (0x80010106) means COM is already initialized on this thread.
            if init_hr.is_err() && init_hr.0 != 0x80010106_u32 as i32 {
                bail!("CoInitializeEx failed: {init_hr:?}");
            }
            let _com_scope = ComScope(com_owned);

            let net_cfg_unk: windows::core::IUnknown =
                CoCreateInstance(&CLSID_NET_CFG, None, CLSCTX_INPROC_SERVER)?;
            let net_cfg_raw: *mut c_void = windows::core::Interface::as_raw(&net_cfg_unk);

            let mut net_cfg_ptr: *mut c_void = std::ptr::null_mut();
            let vtbl_unk = *(net_cfg_raw as *const *const IUnknownVtbl);
            let hr = ((*vtbl_unk).query_interface)(net_cfg_raw, &IID_INET_CFG, &mut net_cfg_ptr);
            if hr.is_err() || net_cfg_ptr.is_null() {
                bail!("QueryInterface(INetCfg) failed: {hr:?}");
            }
            let net_cfg = ComPtr(net_cfg_ptr);
            let net_cfg_vtbl = *(net_cfg.as_ptr() as *const *const INetCfgVtbl);

            let mut lock_ptr: *mut c_void = std::ptr::null_mut();
            let hr = ((*net_cfg_vtbl).base.query_interface)(
                net_cfg.as_ptr(),
                &IID_INET_CFG_LOCK,
                &mut lock_ptr,
            );
            if hr.is_err() || lock_ptr.is_null() {
                bail!("QueryInterface(INetCfgLock) failed: {hr:?}");
            }
            let lock = ComPtr(lock_ptr);
            let lock_vtbl = *(lock.as_ptr() as *const *const INetCfgLockVtbl);

            let client_desc = HSTRING::from("MoonDrop");
            let mut locked_by = PWSTR::null();
            let hr = ((*lock_vtbl).acquire_write_lock)(
                lock.as_ptr(),
                10_000,
                PCWSTR(client_desc.as_ptr()),
                &mut locked_by,
            );
            let holder = take_cotask_string(locked_by);
            if hr.is_err() {
                bail!(
                    "无法获取网络配置写锁（需要管理员权限，当前占用者: {}）: {hr:?}",
                    if holder.is_empty() { "未知" } else { &holder }
                );
            }

            let outcome = (|| -> Result<Ipv6RepairResponse> {
                let hr = ((*net_cfg_vtbl).initialize)(net_cfg.as_ptr(), std::ptr::null_mut());
                if hr.is_err() {
                    bail!("INetCfg::Initialize failed: {hr:?}");
                }

                let inner = (|| -> Result<Ipv6RepairResponse> {
                    let tcpip6_id = HSTRING::from("ms_tcpip6");
                    let mut comp_ptr: *mut c_void = std::ptr::null_mut();
                    let hr = ((*net_cfg_vtbl).find_component)(
                        net_cfg.as_ptr(),
                        PCWSTR(tcpip6_id.as_ptr()),
                        &mut comp_ptr,
                    );
                    if hr.is_err() || comp_ptr.is_null() {
                        bail!("未找到 ms_tcpip6 网络协议组件: {hr:?}");
                    }
                    let comp = ComPtr(comp_ptr);
                    let comp_unk = *(comp.as_ptr() as *const *const IUnknownVtbl);

                    let mut bindings_ptr: *mut c_void = std::ptr::null_mut();
                    let hr = ((*comp_unk).query_interface)(
                        comp.as_ptr(),
                        &IID_INET_CFG_COMPONENT_BINDINGS,
                        &mut bindings_ptr,
                    );
                    if hr.is_err() || bindings_ptr.is_null() {
                        bail!("QueryInterface(INetCfgComponentBindings) failed: {hr:?}");
                    }
                    let bindings = ComPtr(bindings_ptr);
                    let bindings_vtbl =
                        *(bindings.as_ptr() as *const *const INetCfgComponentBindingsVtbl);

                    let mut enum_paths_ptr: *mut c_void = std::ptr::null_mut();
                    let hr = ((*bindings_vtbl).enum_binding_paths)(
                        bindings.as_ptr(),
                        EBP_BELOW,
                        &mut enum_paths_ptr,
                    );
                    if hr.is_err() || enum_paths_ptr.is_null() {
                        bail!("EnumBindingPaths(EBP_BELOW) failed: {hr:?}");
                    }
                    let enum_paths = ComPtr(enum_paths_ptr);
                    let enum_paths_vtbl =
                        *(enum_paths.as_ptr() as *const *const IEnumNetCfgBindingPathVtbl);

                    let mut report = Ipv6RepairResponse::default();
                    let mut changed = false;
                    loop {
                        let mut path_ptr: *mut c_void = std::ptr::null_mut();
                        let mut fetched = 0u32;
                        let hr = ((*enum_paths_vtbl).next)(
                            enum_paths.as_ptr(),
                            1,
                            &mut path_ptr,
                            &mut fetched,
                        );
                        if hr.0 != S_OK_RAW || fetched != 1 || path_ptr.is_null() {
                            break;
                        }
                        let path = ComPtr(path_ptr);
                        let path_vtbl = *(path.as_ptr() as *const *const INetCfgBindingPathVtbl);

                        let mut depth = 0u32;
                        let _ = ((*path_vtbl).get_depth)(path.as_ptr(), &mut depth);
                        if depth != 2 {
                            continue;
                        }

                        let enabled = ((*path_vtbl).is_enabled)(path.as_ptr()).0 == S_OK_RAW;

                        let mut enum_if_ptr: *mut c_void = std::ptr::null_mut();
                        let hr =
                            ((*path_vtbl).enum_binding_interfaces)(path.as_ptr(), &mut enum_if_ptr);
                        if hr.is_err() || enum_if_ptr.is_null() {
                            continue;
                        }
                        let enum_if = ComPtr(enum_if_ptr);
                        let enum_if_vtbl =
                            *(enum_if.as_ptr() as *const *const IEnumNetCfgBindingInterfaceVtbl);

                        let mut last_lower: Option<ComPtr> = None;
                        loop {
                            let mut iface_ptr: *mut c_void = std::ptr::null_mut();
                            let mut if_fetched = 0u32;
                            let hr = ((*enum_if_vtbl).next)(
                                enum_if.as_ptr(),
                                1,
                                &mut iface_ptr,
                                &mut if_fetched,
                            );
                            if hr.0 != S_OK_RAW || if_fetched != 1 || iface_ptr.is_null() {
                                break;
                            }
                            let iface = ComPtr(iface_ptr);
                            let iface_vtbl =
                                *(iface.as_ptr() as *const *const INetCfgBindingInterfaceVtbl);
                            let mut lower_ptr: *mut c_void = std::ptr::null_mut();
                            if ((*iface_vtbl).get_lower_component)(iface.as_ptr(), &mut lower_ptr)
                                .is_ok()
                                && !lower_ptr.is_null()
                            {
                                last_lower = Some(ComPtr(lower_ptr));
                            }
                        }

                        let Some(lower) = last_lower else {
                            continue;
                        };
                        let lower_vtbl = *(lower.as_ptr() as *const *const INetCfgComponentVtbl);
                        let mut disp_raw = PWSTR::null();
                        let mut id_raw = PWSTR::null();
                        let _ = ((*lower_vtbl).get_display_name)(lower.as_ptr(), &mut disp_raw);
                        let _ = ((*lower_vtbl).get_id)(lower.as_ptr(), &mut id_raw);
                        let disp = take_cotask_string(disp_raw);
                        let comp_id = take_cotask_string(id_raw);

                        if !matches_physical_adapter(&disp, &comp_id) {
                            continue;
                        }
                        report.checked_physical += 1;
                        if enabled {
                            report.already_enabled += 1;
                        } else if ((*path_vtbl).enable)(path.as_ptr(), 1).is_ok() {
                            changed = true;
                            report.enabled_adapters.push(disp);
                        }
                    }

                    if changed {
                        let hr = ((*net_cfg_vtbl).apply)(net_cfg.as_ptr());
                        if hr.is_err() {
                            bail!("INetCfg::Apply failed: {hr:?}");
                        }
                    }
                    Ok(report)
                })();

                let _ = ((*net_cfg_vtbl).uninitialize)(net_cfg.as_ptr());
                inner
            })();

            let _ = ((*lock_vtbl).release_write_lock)(lock.as_ptr());
            outcome
        }
    }
}

#[cfg(test)]
mod tests {
    use super::matches_physical_adapter;

    #[test]
    fn matches_only_physical_ethernet_and_wifi_adapters() {
        assert!(matches_physical_adapter(
            "Intel(R) Ethernet Controller (3) I225-V",
            r"pci\ven_8086&dev_15f3&rev_03"
        ));
        assert!(matches_physical_adapter(
            "Qualcomm FastConnect 7800 Wi-Fi 7 High Band Simultaneous (HBS) Network Adapter",
            r"pci\ven_17cb&dev_1107&subsys_e0f7105b"
        ));
        assert!(matches_physical_adapter(
            "Intel(R) Wi-Fi 6 AX101",
            r"PCI\VEN_8086&DEV_51F0"
        ));

        for (name, id) in [
            (
                "VMware Virtual Ethernet Adapter for VMnet1",
                "*vmnetadapter1",
            ),
            ("et_1 Tunnel", "wintun"),
            ("Meta Tunnel", "wintun"),
            (
                "Hyper-V Virtual Ethernet Adapter",
                "nonpnpnetworkinterface\\{1}",
            ),
            (
                "Bluetooth Device (Personal Area Network) #2",
                "bth\\ms_bthpan",
            ),
            ("VeryKuai TAP Adapter", "vktap"),
            ("OpenVPN Data Channel Offload", "ovpn-dco"),
            ("Microsoft Wi-Fi Direct Virtual Adapter", "ms_vwifi"),
            (
                "Microsoft Teredo Tunneling Adapter",
                "nonpnpnetworkinterface\\{2}",
            ),
        ] {
            assert!(
                !matches_physical_adapter(name, id),
                "virtual adapter should be skipped: {name}"
            );
        }
    }
}
