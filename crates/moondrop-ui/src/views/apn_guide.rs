use crate::{app::State, icons::*, ipc_client::Command, theme::*, win32_overlay as win};
use egui::*;
use moondrop_core::protocol::{DaemonStatusResponse, DeviceSummary};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApnHintSide {
    Local,
    Remote(String),
    Both(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileApnHint {
    pub side: ApnHintSide,
    pub reason: String,
}

pub fn is_hotspot_ipv4(ip: &str) -> bool {
    let ip = ip.trim();
    ip.starts_with("192.168.43.")
        || ip.starts_with("192.168.137.")
        || ip.starts_with("192.168.175.")
        || ip.starts_with("172.20.10.")
        || ip.starts_with("192.168.42.")
        || ip.starts_with("192.168.225.")
}

fn is_symmetric_nat(nat: Option<&str>) -> bool {
    matches!(
        nat,
        Some("Symmetric" | "SymmetricEasyInc" | "SymmetricEasyDec")
    ) || nat.is_some_and(|s| s.starts_with("Symmetric"))
}

pub fn detect_mobile_apn_hint(
    status: Option<&DaemonStatusResponse>,
    target: Option<&DeviceSummary>,
    route_label: Option<&str>,
) -> Option<MobileApnHint> {
    let local_triggered = status.is_some_and(|st| {
        st.local_ipv6_addrs.is_empty()
            && (st.local_lan_addrs.iter().any(|ip| is_hotspot_ipv4(ip))
                || is_symmetric_nat(st.mesh_nat_type.as_deref()))
    });

    let remote_dev = target.filter(|d| d.online && d.ipv6_addrs.is_empty());
    let remote_triggered = remote_dev.is_some_and(|d| {
        let hotspot = d.lan_addrs.iter().any(|ip| is_hotspot_ipv4(ip));
        let relay_route = route_label
            .is_some_and(|r| r.contains("云中转") || r.contains("中继") || r.contains("未成功"));
        let peer_sym_or_relay = status
            .and_then(|st| {
                d.mesh_ip
                    .as_deref()
                    .and_then(|ip| st.peer_telemetry.get(ip))
                    .or_else(|| st.peer_telemetry.get(&d.mesh_ipv4))
            })
            .is_some_and(|t| t.relayed || is_symmetric_nat(t.nat_type.as_deref()));
        hotspot || relay_route || peer_sym_or_relay
    });

    match (local_triggered, remote_triggered, remote_dev) {
        (true, true, Some(d)) => Some(MobileApnHint {
            side: ApnHintSide::Both(d.name.clone()),
            reason: format!(
                "本机与「{}」均未获取到公网 IPv6，且检测到移动热点或对称型 NAT；将手机 APN 协议改为 IPv4/IPv6 后可直接 IPv6 满速直连。",
                d.name
            ),
        }),
        (true, false, _) => Some(MobileApnHint {
            side: ApnHintSide::Local,
            reason: "检测到本机正在使用手机热点或处于对称型 NAT（无公网 IPv6）；在手机 APN 中启用 IPv4/IPv6 可避免 P2P 打洞降速。".into(),
        }),
        (false, true, Some(d)) => Some(MobileApnHint {
            side: ApnHintSide::Remote(d.name.clone()),
            reason: format!(
                "对端「{}」当前缺少公网 IPv6 且可能经热点/中继连接；建议在对方手机开启 IPv4/IPv6 APN 以解锁直连。",
                d.name
            ),
        }),
        _ => None,
    }
}

pub fn banner(ui: &mut Ui, s: &mut State) {
    if s.apn_hint_dismissed {
        return;
    }
    let route = s
        .target()
        .and_then(|d| s.route_label(&d.device_id))
        .map(str::to_owned);
    let Some(hint) = detect_mobile_apn_hint(s.status.as_deref(), s.target(), route.as_deref())
    else {
        return;
    };

    let show_local_repair = matches!(hint.side, ApnHintSide::Local | ApnHintSide::Both(_));
    let title = match &hint.side {
        ApnHintSide::Local => "检测到本机移动热点/对称 NAT 缺少公网 IPv6".to_owned(),
        ApnHintSide::Remote(name) => format!("检测到「{name}」所在网络缺少公网 IPv6"),
        ApnHintSide::Both(name) => format!("本机与「{name}」均缺少公网 IPv6"),
    };
    return_banner_card(ui, s, &title, &hint.reason, show_local_repair);
}

fn return_banner_card(
    ui: &mut Ui,
    s: &mut State,
    title: &str,
    reason: &str,
    show_local_repair: bool,
) {
    Frame::new()
        .fill(BG_AMBER_SOFT)
        .stroke(Stroke::new(1_f32, BORDER_AMBER))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                badge(
                    ui,
                    "热点 IPv6 加速",
                    Color32::from_rgb(0xFE, 0xEB, 0xC8),
                    TEXT_AMBER,
                );
                ui.label(RichText::new(title).font(bold(13.5)).color(TEXT_AMBER));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, draw_close_icon, "暂时忽略此提示").clicked() {
                        s.apn_hint_dismissed = true;
                    }
                    if ui
                        .add(
                            Button::new(
                                RichText::new("查看 APN 修改方案")
                                    .size(12.5)
                                    .color(BG_CANVAS),
                            )
                            .fill(ACCENT_BLUE)
                            .stroke(Stroke::NONE)
                            .corner_radius(8),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        s.open_apn_guide();
                    }
                    if show_local_repair
                        && ui
                            .button("一键修复本机 IPv6")
                            .on_hover_text("自动修复被 VPN/优化工具关闭的物理网卡 IPv6 绑定")
                            .clicked()
                    {
                        s.show_toast("正在检查并修复物理网卡 IPv6 绑定…");
                        s.send(Command::RepairIpv6);
                    }
                });
            });
            ui.add_space(2.);
            ui.label(RichText::new(reason).size(12.).color(TEXT_AMBER));
        });
    ui.add_space(6.);
}

pub fn modal(ui: &mut Ui, tab: &mut usize, s: &mut State) -> bool {
    let mut close = false;
    ui.set_width(586.);
    ui.horizontal(|ui| {
        badge(ui, "移动热点直连指南", BG_KEYCAP, ACCENT_BLUE);
        ui.label(heading("手机开启 IPv4/IPv6 APN 教程", 18.));
    });
    ui.colored_label(
        TEXT_SECONDARY,
        "部分手机热点默认仅分配 IPv4 造成对称 NAT（NAT4）；将 APN 协议改为 IPv4/IPv6 后，两端即可直接 IPv6 点对点满速传输。",
    );
    ui.add_space(6.);

    ui.horizontal(|ui| {
        for (i, label) in [
            "小米 / 澎湃 OS",
            "华为 / 荣耀",
            "OPPO / vivo / 三星",
            "iPhone (iOS)",
        ]
        .into_iter()
        .enumerate()
        {
            let active = *tab == i;
            let text =
                RichText::new(label)
                    .size(13.)
                    .color(if active { BG_CANVAS } else { TEXT_PRIMARY });
            let mut btn = Button::new(text).corner_radius(8);
            btn = if active {
                btn.fill(ACCENT_BLUE).stroke(Stroke::NONE)
            } else {
                btn.fill(BG_SIDEBAR)
            };
            if ui.add(btn).clicked() {
                *tab = i;
            }
        }
    });
    ui.add_space(6.);

    Frame::new()
        .fill(BG_SURFACE_SUBTLE)
        .stroke(Stroke::new(1_f32, BORDER_SUBTLE))
        .corner_radius(10)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.;
            let steps: &[&str] = match *tab {
                0 => &[
                    "1. 打开「设置」→「双卡与移动网络」→ 点击当前使用的 SIM 卡。",
                    "2. 进入「接入点名称 (APN)」，点击底部「新建 APN」（或在现有接入点点右箭头编辑）。",
                    "3. 名称可填 MoonDrop IPv6，APN 按下方运营商卡片填写（如 cmnet / 3gnet / ctnet）。",
                    "4. 向下滚动，将「APN 协议」与「APN 漫游协议」均修改为「IPv4/IPv6」。",
                    "5. 点击右上角或底部「保存」，返回列表选中刚刚新建/修改的 APN 生效。",
                ],
                1 => &[
                    "1. 打开「设置」→「移动网络」→「移动数据」→「接入点名称 (APN)」。",
                    "2. 点击右上角菜单「新建 APN」或修改当前正在使用的默认上网接入点。",
                    "3. 填入对应运营商 APN，将「APN 协议」与「APN 漫游协议」设为「IPv4/IPv6」。",
                    "4. 保存后在接入点列表中勾选该 APN，再重新打开个人热点。",
                ],
                2 => &[
                    "1. 打开「设置」→「移动网络 / 连接」→ 选择 SIM 卡 →「接入点名称 (APN)」。",
                    "2. 新建或编辑默认上网 APN（注意保留原本正常上网的接入点以便随时切换）。",
                    "3. 填好运营商 APN 名称后，把「APN 协议」和「APN 漫游协议」全部改成「IPv4/IPv6」。",
                    "4. 保存并选中生效，建议在移动热点设置中关闭「仅 2.4GHz」以开启 5GHz 高速 Wi-Fi。",
                ],
                _ => &[
                    "1. 国内三大运营商（移动/联通/电信）在最新 iOS 下通常已默认支持 IPv6 双栈。",
                    "2. 前往「设置」→「通用」→「关于本机」确认运营商配置为最新版本。",
                    "3. 打开「设置」→「个人热点」，若电脑只拿到 IPv4，优先使用 Lightning / USB-C 数据线连接电脑开启有线共享（或尝试重启蜂窝网络）。",
                    "4. 若使用携号转网或校园/物联网卡缺少 IPv6，可联系运营商客服免费开通「IPv6 公网功能」。",
                ],
            };
            for step in steps {
                ui.label(RichText::new(*step).size(13.).color(TEXT_PRIMARY));
            }
        });

    ui.add_space(6.);
    ui.label(heading("三大运营商常用 APN 参数（点击复制）", 13.5));
    ui.columns(4, |cols| {
        for (col, (carrier, value, hint)) in cols.iter_mut().zip([
            ("中国移动", "cmnet", "APN 填写 cmnet"),
            ("中国联通", "3gnet", "APN 填写 3gnet"),
            ("中国电信", "ctnet", "APN 填写 ctnet"),
            ("协议必填", "IPv4/IPv6", "协议与漫游协议"),
        ]) {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1_f32, BORDER_SUBTLE))
                .corner_radius(8)
                .inner_margin(8)
                .show(col, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(carrier).size(12.).color(TEXT_SECONDARY));
                    ui.label(heading(value, 14.));
                    ui.label(RichText::new(hint).size(11.).color(TEXT_MUTED));
                    if ui
                        .small_button(format!("复制 {value}"))
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        if win::set_clipboard_text(value).is_ok() {
                            s.show_toast(format!("已复制 {value} 到剪贴板"));
                        } else {
                            s.show_toast("剪贴板暂不可用");
                        }
                    }
                });
        }
    });

    ui.add_space(6.);
    Frame::new()
        .fill(BG_KEYCAP)
        .corner_radius(8)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(heading("生效自检清单", 12.5));
            for item in [
                "• 保存后开关手机「飞行模式」3 秒重新注网，再重连热点。",
                "• 电脑与手机之间若条件允许，优先尝试「USB 网络共享」，延迟更低且默认透传 IPv6。",
                "• 电脑命令行运行 ipconfig，看到 2409: / 2408: / 240e: 开头的公网 IPv6 地址即说明成功。",
            ] {
                ui.label(RichText::new(item).size(12.).color(TEXT_PRIMARY));
            }
        });

    ui.add_space(10.);
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if primary(ui, "关闭").clicked() {
            close = true;
        }
    });
    close
}

#[cfg(test)]
mod tests {
    use super::*;
    use moondrop_core::{
        config::DaemonConfig,
        protocol::{PeerLinkTelemetry, SessionState},
    };
    use std::collections::HashMap;

    fn base_status() -> DaemonStatusResponse {
        DaemonStatusResponse {
            logged_in: true,
            username: Some("u".into()),
            device_id: Some("local".into()),
            device_name: "本机".into(),
            coord_connected: true,
            active_coord_url: None,
            active_target_device_id: None,
            local_ipv6_addrs: vec![],
            local_lan_addrs: vec![],
            local_mesh_ip: None,
            proxy_tun_detected: None,
            mesh_nat_type: None,
            peer_telemetry: HashMap::new(),
            active_outbound_stream: None,
            capture_online: true,
            capture_busy: false,
            terminal_ready: true,
            native_stream_active: false,
            active_controller_name: None,
            active_stream_summary: None,
            active_route_summary: None,
            gamepad_driver_ready: true,
            virtual_display_ready: true,
            shared_drive_used_bytes: 0,
            shared_drive_quota_bytes: 1,
            quic_listening: true,
            session_state: SessionState::Active,
            settings: DaemonConfig::default(),
        }
    }

    fn base_device() -> DeviceSummary {
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: Some(moondrop_core::protocol::DeviceCapabilities::windows_full_v1()),
            device_id: "dev1".into(),
            name: "主机A".into(),
            os: "Windows".into(),
            cert_sha256: String::new(),
            mesh_ipv4: "10.126.0.2".into(),
            mesh_ip: Some("10.126.0.2".into()),
            public_ipv4: None,
            ipv6_addrs: vec![],
            lan_addrs: vec![],
            mac_addrs: vec![],
            transfer_port: 29876,
            session_state: SessionState::Active,
            capture_online: true,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: true,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: true,
            online: true,
            last_seen: 0,
        }
    }

    #[test]
    fn hotspot_ipv4_detection_matches_known_tethering_subnets() {
        for ip in [
            "192.168.43.10",
            "192.168.137.42",
            "192.168.175.8",
            "172.20.10.3",
            "192.168.42.129",
            "192.168.225.33",
        ] {
            assert!(is_hotspot_ipv4(ip), "{ip}");
        }
        for ip in ["192.168.1.10", "10.0.0.5", "172.16.0.2"] {
            assert!(!is_hotspot_ipv4(ip), "{ip}");
        }
    }

    #[test]
    fn detect_mobile_apn_hint_covers_local_remote_both_and_ipv6_ready() {
        let mut st = base_status();
        let mut dev = base_device();

        // Normal LAN without hotspot or symmetric NAT -> None.
        st.local_lan_addrs = vec!["192.168.1.5".into()];
        dev.lan_addrs = vec!["192.168.1.6".into()];
        assert_eq!(
            detect_mobile_apn_hint(Some(&st), Some(&dev), Some("局域网 · 2ms")),
            None
        );

        // Local hotspot without IPv6 -> Local.
        st.local_lan_addrs = vec!["172.20.10.2".into()];
        let local_hint =
            detect_mobile_apn_hint(Some(&st), Some(&dev), Some("P2P直连 · 20ms")).unwrap();
        assert_eq!(local_hint.side, ApnHintSide::Local);

        // Local gains public IPv6 -> cleared even if hotspot IPv4 remains.
        st.local_ipv6_addrs = vec!["2409:8a00::1".into()];
        assert_eq!(
            detect_mobile_apn_hint(Some(&st), Some(&dev), Some("IPv6直连 · 15ms")),
            None
        );

        // Remote uses symmetric NAT or relay route without IPv6 -> Remote.
        st.peer_telemetry.insert(
            "10.126.0.2".into(),
            PeerLinkTelemetry {
                nat_type: Some("SymmetricEasyInc".into()),
                relayed: true,
                ..Default::default()
            },
        );
        let remote_hint =
            detect_mobile_apn_hint(Some(&st), Some(&dev), Some("云中转应急 · 80ms")).unwrap();
        assert_eq!(remote_hint.side, ApnHintSide::Remote("主机A".into()));

        // Both missing IPv6 + local symmetric NAT + remote relay -> Both.
        st.local_ipv6_addrs.clear();
        st.local_lan_addrs = vec!["192.168.1.5".into()];
        st.mesh_nat_type = Some("Symmetric".into());
        let both_hint = detect_mobile_apn_hint(Some(&st), Some(&dev), None).unwrap();
        assert_eq!(both_hint.side, ApnHintSide::Both("主机A".into()));
    }
}
