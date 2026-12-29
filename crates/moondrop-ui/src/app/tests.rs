use super::*;
use moondrop_core::config::StreamPreset;

pub(crate) fn test_state() -> State {
    let cfg = DaemonConfig::default();
    let mut state = State {
        status: Some(Box::new(DaemonStatusResponse {
            logged_in: true,
            username: Some("测试用户".into()),
            device_id: Some("local".into()),
            device_name: "测试电脑".into(),
            coord_connected: true,
            active_coord_url: Some("https://example.test".into()),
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
            shared_drive_quota_bytes: 20 * 1024 * 1024 * 1024,
            quic_listening: true,
            session_state: SessionState::Active,
            settings: cfg.clone(),
        })),
        cfg,
        ..Default::default()
    };
    state.devices_updated(
        ["设计工作站", "客厅电脑", "我的笔记本"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| DeviceSummary {
                policy_gen: 0,
                proof_pubkey_b64: None,
                capabilities: Some(DeviceCapabilities::windows_full_v1()),
                device_id: i.to_string(),
                name: name.into(),
                os: "Windows".into(),
                cert_sha256: String::new(),
                mesh_ipv4: "10.0.0.2".into(),
                mesh_ip: None,
                public_ipv4: None,
                ipv6_addrs: vec!["::1".into()],
                lan_addrs: vec![],
                mac_addrs: vec![],
                transfer_port: 29876,
                session_state: if i == 1 {
                    SessionState::Locked
                } else {
                    SessionState::Active
                },
                capture_online: true,
                capture_port: 47989,
                capture_busy: i == 1,
                active_controller_device_id: None,
                active_controller_name: None,
                terminal_ready: true,
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: true,
                online: i != 2,
                last_seen: 0,
            })
            .collect(),
    );
    state.routes.insert("0".into(), "IPv6直连 · 3ms".into());
    state.settings.service = "Windows 服务正在运行";
    state
}

#[test]
fn lock_blocks_security_changes_and_revoke() {
    let mut s = test_state();
    s.cfg.client_lock_pin_hash = Some(crate::pin::hash_pin("9132"));
    for action in [
        Protected::Security,
        Protected::Control,
        Protected::Revoke("0".into()),
    ] {
        s.protected(action);
        assert!(matches!(s.dialog, Some(Dialog::Unlock(_))));
        assert!(s.commands.is_empty());
    }
    s.unlocked = true;
    s.protected(Protected::Revoke("0".into()));
    assert!(matches!(s.dialog, Some(Dialog::Revoke(_))));
}

fn click(pos: Pos2) -> Vec<Event> {
    let button = |pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    vec![Event::PointerMoved(pos), button(true), button(false)]
}

fn label_rect(output: &FullOutput, label: &str) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|shape| {
            if let Shape::Text(t) = &shape.shape {
                if t.galley.text() == label {
                    return Some(Rect::from_min_size(t.pos, t.galley.size()));
                }
            }
            None
        })
        .unwrap_or_else(|| panic!("missing label {label}"))
}

fn probed_route(label: &str, relayed: bool, ms: u64) -> RouteProbeResult {
    RouteProbeResult {
        endpoint: "https://10.126.1.2:29876".into(),
        route_type: label.into(),
        relayed,
        reachable: true,
        rtt_ms: Some(ms),
        capture_busy: false,
        active_controller_name: None,
    }
}

#[test]
fn probe_prefers_direct_and_distinguishes_blocked_from_emergency() {
    let mut s = test_state();
    s.cfg.allow_cloud_relay_emergency = false;
    let relay = probed_route("云中转应急", true, 1);
    s.response(Reply::Probed("0".into(), vec![relay.clone()]));
    assert_eq!(s.route_label("0"), Some("仅云中转（已拦截）"));
    let mut dropped_relay = relay.clone();
    dropped_relay.reachable = false;
    dropped_relay.rtt_ms = None;
    s.response(Reply::Probed("0".into(), vec![dropped_relay]));
    assert_eq!(s.route_label("0"), Some("仅云中转（已拦截）"));
    s.cfg.allow_cloud_relay_emergency = true;
    s.response(Reply::Probed("0".into(), vec![relay.clone()]));
    assert_eq!(s.route_label("0"), Some("云中转应急 · 1ms"));
    for (label, expected) in [
        ("LAN", "局域网"),
        ("IPv6", "IPv6直连"),
        ("P2P直连", "P2P直连"),
        ("Mesh", "内置组网"),
    ] {
        s.response(Reply::Probed(
            "0".into(),
            vec![relay.clone(), probed_route(label, false, 27)],
        ));
        assert_eq!(s.routes["0"], format!("{expected} · 27ms"));
    }
    s.commands.clear();
    s.response(Reply::Connected(
        s.generation(),
        "0".into(),
        ConnectMode::Stream,
        ConnectDeviceResponse {
            launched: true,
            route_used: Some("云中转应急 10.126.1.2:29876".into()),
            rtt_ms: Some(89),
            busy_controller_name: None,
            message: "stream:sess-001".into(),
        },
    ));
    assert_eq!(s.route_label("0"), Some("云中转应急 · 89ms"));
    // P-C01 / P-C02: ConnectMode::Stream launching immediately requests ClaimStreamPlan!
    assert!(matches!(&s.commands[..], [Command::ClaimStreamPlan(_, Some(id))] if id == "sess-001"));
}

#[test]
fn relay_badges_fit_the_home_view_and_floating_bar() {
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    s.bar.manual_visible = true;
    for (enabled, bar_badge) in [(false, "中转已拦截"), (true, "中转 · 89ms")] {
        s.cfg.allow_cloud_relay_emergency = enabled;
        s.response(Reply::Probed(
            "0".into(),
            vec![probed_route("云中转应急", true, 89)],
        ));
        let home_label = s.routes["0"].clone();
        assert_eq!(transfers::route_colors(&home_label).1, TEXT_AMBER);
        for (bar, size) in [(true, vec2(900., 44.)), (false, vec2(920., 620.))] {
            let screen = Rect::from_min_size(Pos2::ZERO, size);
            let output = ctx.run(
                RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| {
                    if bar {
                        dropzone::show(ctx, &mut s)
                    } else {
                        s.render(ctx)
                    }
                },
            );
            let expected = if bar {
                bar_badge.to_owned()
            } else {
                home_label.clone()
            };
            let label = label_rect(&output, &expected);
            assert!(screen.contains_rect(label));
            let video_lbl = if bar {
                "1080P · 60fps · 12M"
            } else {
                "1080P · 60帧"
            };
            assert!(
                !label.intersects(label_rect(&output, video_lbl)),
                "{label:?}"
            );
        }
    }
}

#[test]
fn stopped_service_shows_elevated_recovery_banner_on_login_screen() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = State::default();
    s.update(Update::Disconnected {
        reason: "本机 MoonDrop 系统服务已停止".into(),
        service_stopped: true,
    });
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(860., 680.));
    let output = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for label in ["本机 MoonDrop 系统服务已停止", "一键提权启动 MoonDrop 服务"] {
        assert!(screen.contains_rect(label_rect(&output, label)), "{label}");
    }
}

#[test]
fn network_card_shows_live_diagnostics_and_stun_override_controls() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    s.settings.tab = 3;
    s.settings.show_advanced_net = true;
    s.cfg.allow_cloud_relay_emergency = true;
    let status = s.status.as_mut().unwrap();
    status.mesh_nat_type = Some("PortRestricted".into());
    status.proxy_tun_detected = Some("Meta (198.18.0.1)".into());
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 1600.));
    let output = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for label in [
        "UDP 优先（默认）",
        "TCP/BGP 抗限速",
        "强制走 BGP 中继",
        "KCP 文件加速代理",
        "组网 UDP FEC（实验）",
        "双向 P2P 直连与云中继策略",
        "允许云中继应急",
        "应急中继视频码率上限",
        "应急中继文件限速上限",
        "自动绕过代理 TUN（Clash / Mihomo）",
        "本机 NAT 类型：PortRestricted（NAT3 端口受限锥 · 跨热点优先 IPv6 直连）",
        "检测到代理 TUN：Meta (198.18.0.1)，已自动维护 IPv4/IPv6 物理网关直连旁路。",
        "一键修复物理网卡 IPv6",
        "复制 Clash 直连规则",
        "内置组网 STUN 服务器覆盖（留空使用协调节点下发配置）",
        "STUN UDP 服务器列表",
        "STUN TCP 服务器列表",
        "STUN IPv6 服务器列表",
    ] {
        assert!(screen.contains_rect(label_rect(&output, label)), "{label}");
    }
}

#[test]
fn bar_switches_panels_and_saves_the_clicked_preset() {
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    let host_stream_open = win::stream_window_state(1.0) != win::StreamWindowState::Absent;
    let idle = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 44.))),
            ..Default::default()
        },
        |ctx| dropzone::show(ctx, &mut s),
    );
    if !host_stream_open {
        assert!(idle.shapes.is_empty(), "bar must auto-hide when idle");
    }

    s.status.as_mut().unwrap().active_outbound_stream = Some(ActiveStreamTelemetry {
        target_device_id: "0".into(),
        target_device_name: "设计工作站".into(),
        resolution: "1920x1080".into(),
        fps: 60,
        bitrate_kbps: 24_000,
        route_label: "IPv6直连".into(),
        rtt_ms: Some(3),
        loss_pct: Some(0.0),
        relayed: false,
        is_lan: false,
        encoder_profile: moondrop_core::config::EncoderProfile::UltraSharp,
    });
    let mut time = 0.;
    let mut frame = |s: &mut State, size: Vec2, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| dropzone::show(ctx, s),
        )
    };
    let normal = vec2(900., 44.);
    let expanded_menu = vec2(900., 268.);
    let expanded_quality = vec2(900., 284.);
    let stream_minimized = win::stream_window_state(1.0) == win::StreamWindowState::Minimized;
    let escape_label = if stream_minimized {
        "切回远程"
    } else {
        "切回本地"
    };
    let expected_action = if stream_minimized {
        StreamWindowAction::Restore
    } else {
        StreamWindowAction::Minimize
    };
    let bar = frame(&mut s, normal, vec![]);
    assert!(Rect::from_min_size(Pos2::ZERO, normal).contains_rect(label_rect(&bar, escape_label)));
    assert!(Rect::from_min_size(Pos2::ZERO, normal).contains_rect(label_rect(&bar, "丢包0%")));
    assert!(Rect::from_min_size(Pos2::ZERO, normal)
        .contains_rect(label_rect(&bar, "1080P · 60fps · 24M")));

    frame(
        &mut s,
        normal,
        click(label_rect(&bar, escape_label).center()),
    );
    assert!(matches!(
        &s.commands[..],
        [Command::StreamWindow(action)] if *action == expected_action
    ));
    s.commands.clear();

    s.bar.set_collapsed(true);
    let compact = frame(&mut s, vec2(330., 26.), vec![]);
    assert!(compact.shapes.iter().any(|shape| {
        matches!(&shape.shape, Shape::Text(t) if t.galley.text().contains("60fps") && t.galley.text().contains("丢包0%"))
    }));
    frame(&mut s, vec2(330., 26.), click(pos2(165., 13.)));
    assert!(!s.bar.is_collapsed());

    let bar = frame(&mut s, normal, vec![]);
    frame(&mut s, normal, click(label_rect(&bar, "控制中心").center()));
    frame(&mut s, expanded_menu, vec![]);
    let menu = frame(&mut s, expanded_menu, vec![]);
    for label in [
        "限速保护",
        "系统键转发",
        "性能浮层",
        "被控端发声",
        "失焦静音",
        "后台手柄",
        "发送剪贴板",
        "拉取剪贴板",
        "隐藏浮条",
        "远程锁屏",
        "普通重启",
        "强制重启",
        "普通关机",
        "强制关机",
        "共享空间",
        "应急终端",
        "打开主界面",
        "断开远程画面",
    ] {
        assert!(
            Rect::from_min_size(Pos2::ZERO, expanded_menu).contains_rect(label_rect(&menu, label)),
            "{label}"
        );
    }
    frame(
        &mut s,
        expanded_menu,
        click(label_rect(&menu, "1080P · 60fps · 24M").center()),
    );
    let quality = frame(&mut s, expanded_quality, vec![]);
    let quality_rect = Rect::from_min_size(Pos2::ZERO, expanded_quality);
    for label in [
        "1080P",
        "2K",
        "4K",
        "编码画质",
        "极致清晰",
        "均衡高清",
        "极速电竞",
        "跨网稳态",
        "自动 (30M/12M)",
        "极速低延迟",
        "文字锐利增强",
        "游戏相对鼠标",
    ] {
        let r = quality
            .shapes
            .iter()
            .filter_map(|shape| {
                if let Shape::Text(t) = &shape.shape {
                    if t.galley.text() == label && t.pos.y > 44. {
                        return Some(Rect::from_min_size(t.pos, t.galley.size()));
                    }
                }
                None
            })
            .next()
            .unwrap_or_else(|| panic!("missing panel label {label}"));
        assert!(
            r.top() > 44. && quality_rect.contains_rect(r),
            "{label} {r:?}"
        );
    }
    let fps_rects: Vec<_> = quality
        .shapes
        .iter()
        .filter_map(|shape| {
            if let Shape::Text(t) = &shape.shape {
                if t.pos.y > 44.
                    && ["30帧", "60帧", "90帧", "120帧", "144帧", "165帧"]
                        .contains(&t.galley.text())
                {
                    return Some((
                        t.galley.text().to_owned(),
                        Rect::from_min_size(t.pos, t.galley.size()),
                    ));
                }
            }
            None
        })
        .collect();
    assert_eq!(fps_rects.len(), StreamPreset::ALL.len());
    for (lbl, r) in &fps_rects {
        assert!(quality_rect.contains_rect(*r), "{lbl} clipped: {r:?}");
    }
    frame(
        &mut s,
        expanded_quality,
        click(label_rect(&quality, "165帧").center()),
    );
    assert!(
        matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.stream.preset == StreamPreset::Qhd165)
    );
    assert_eq!(s.cfg.stream.preset, StreamPreset::Fhd60);
}

#[test]
fn home_preset_menu_fits_the_small_window_and_saves_without_reconnecting() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 640.));
    let mut frame = |events| {
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    let home = frame(vec![]);
    let quality = label_rect(&home, "1080P · 60帧");
    assert!(screen.contains_rect(quality));
    assert!(!quality.intersects(label_rect(&home, "IPv6直连 · 3ms")));
    frame(click(quality.center()));
    let popup = frame(vec![]);
    for res_label in ["1080P", "2K", "4K"] {
        let r = label_rect(&popup, res_label);
        assert!(screen.contains_rect(r), "{res_label} {r:?}");
    }
    let popup_fps: Vec<_> = popup
        .shapes
        .iter()
        .filter_map(|shape| {
            if let Shape::Text(t) = &shape.shape {
                if ["30帧", "60帧", "90帧", "120帧", "144帧", "165帧"].contains(&t.galley.text())
                    && t.pos.y > quality.bottom()
                {
                    return Some((
                        t.galley.text().to_owned(),
                        Rect::from_min_size(t.pos, t.galley.size()),
                    ));
                }
            }
            None
        })
        .collect();
    assert_eq!(popup_fps.len(), StreamPreset::ALL.len());
    for (lbl, r) in &popup_fps {
        assert!(screen.contains_rect(*r), "{lbl} {r:?}");
    }
    let fps_90 = popup_fps
        .iter()
        .find(|(lbl, _)| lbl == "90帧")
        .expect("90帧 present")
        .1;
    assert!(screen.contains_rect(fps_90));
    frame(click(label_rect(&popup, "165帧").center()));
    assert!(
        matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.stream.preset == StreamPreset::Qhd165)
    );
    assert!(!s.reconnect_after_save);
}

#[test]
fn keyboard_settings_show_lunar_bar_hotkeys_and_change_system_keys() {
    use moondrop_core::config::CaptureSystemKeys;
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    s.settings.tab = 2;
    s.cfg.hotkeys.toggle_dropzone = Some("Ctrl+F11".into());
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 1600.));
    let mut frame = |events| {
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    let settings = frame(vec![]);
    for expected in [
        "顶部控制条长按热键",
        "LCtrl+LAlt",
        "双击释放控制热键",
        "DoubleLCtrl",
        "打开应急终端",
    ] {
        assert!(
            screen.contains_rect(label_rect(&settings, expected)),
            "missing settings 3.0 control: {expected}"
        );
    }
    let current = label_rect(&settings, "始终转发（推荐 · Win / Alt+Tab / Alt+F4 等）");
    assert!(screen.contains_rect(current));
    assert!(!current.intersects(label_rect(&settings, "系统组合键转发到远程主机")));
    frame(click(current.center()));
    let popup = frame(vec![]);
    frame(click(label_rect(&popup, "仅全屏时转发").center()));
    assert!(matches!(&s.commands[..], [Command::SaveSettings(cfg)]
        if cfg.stream.capture_system_keys == CaptureSystemKeys::Fullscreen
            && cfg.hotkeys == s.cfg.hotkeys));
}

#[test]
fn security_settings_renders_emergency_terminal_controls() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    s.settings.tab = 1;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 1850.));
    let out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for expected in [
        "应急终端设置",
        "允许同账号设备打开本机应急终端 (ConPTY)",
        "默认应急终端 Shell",
        "启用内置 SSH 客户端与 DPAPI 凭据库",
    ] {
        assert!(
            screen.contains_rect(label_rect(&out, expected)),
            "missing terminal settings label: {expected}"
        );
    }
}

#[test]
fn dual_mode_terminal_renders_conpty_vt_and_ssh_tofu_modal() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Terminal;
    terminal::populate_demo_conpty(&mut s.terminal);
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(1060., 700.));
    let out_a = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for expected in [
        "设备应急终端（内置 ConPTY）",
        "内置 SSH 客户端",
        "断开终端",
        "Ctrl+C",
        "同步尺寸",
    ] {
        assert!(
            screen.contains_rect(label_rect(&out_a, expected)),
            "missing ConPTY label {expected}"
        );
    }

    // Mode B SSH + DPAPI profiles + TOFU fingerprint modal (2 frames for Modal sizing)
    terminal::populate_demo_ssh(&mut s.terminal);
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let out_b = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for expected in [
        "DPAPI 凭据库",
        "工作站 OpenSSH",
        "TOFU 主机指纹确认",
        "首次连接 · 请核对主机指纹",
        "信任此指纹并继续连接",
    ] {
        assert!(
            screen.contains_rect(label_rect(&out_b, expected)),
            "missing SSH/TOFU label {expected}"
        );
    }

    // Confirming TOFU fingerprint sends SshConnect with trust_host_fingerprint populated!
    s.commands.clear();
    let confirm_btn = label_rect(&out_b, "信任此指纹并继续连接");
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(confirm_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(s.terminal.host_key_prompt.is_none());
    assert!(matches!(
        &s.commands[..],
        [Command::SshConnect(req)] if req.trust_host_fingerprint.as_deref() == Some("SHA256:9xK4mN2pQ7vR8wT1yZ3aB5cD6eF0gH2jL4mN6pQ8rS0")
    ));
}

#[test]
fn losing_the_device_during_save_cancels_the_reconnect() {
    let mut s = test_state();
    s.reconnect_after_save = true;
    let mut devices = s.devices.clone();
    devices.remove(0);
    s.devices_updated(devices);
    assert_eq!(s.selected.as_deref(), Some("1"));
    assert!(!s.reconnect_after_save);
}

#[test]
fn stream_save_errors_cancel_reconnect_and_home_selection_only_saves() {
    let mut s = test_state();
    let new = StreamConfig {
        preset: StreamPreset::Uhd60,
        ..s.cfg.stream.clone()
    };
    s.update_stream(new.clone(), false);
    assert!(!s.reconnect_after_save);
    s.response(Reply::Saved);
    assert_eq!(s.cfg.stream, new);
    assert!(s.reconnect_at.is_none());
    s.update_stream(StreamConfig::default(), false);
    s.reconnect_after_save = true;
    s.update(Update::Error {
        reason: "保存失败".into(),
        settings: true,
        auth: false,
        terminal_poll: None,
        terminal_open: None,
    });
    assert!(!s.reconnect_after_save && s.reconnect_at.is_none() && s.saving.is_none());
    assert_eq!(s.cfg.stream, new);
}

#[test]
fn delayed_reconnect_runs_once_for_the_original_device_only() {
    let mut s = test_state();
    let ctx = Context::default();
    let now = Instant::now();
    s.reconnect_at = Some(PendingReconnect {
        started_at: now,
        exited_at: Some(now + Duration::from_secs(20)),
        target_id: "0".into(),
    });
    s.process_reconnect(&ctx);
    assert!(s.commands.is_empty());
    s.reconnect_at = Some(PendingReconnect {
        started_at: now,
        exited_at: Some(now),
        target_id: "1".into(),
    });
    s.process_reconnect(&ctx);
    assert!(s.commands.is_empty() && s.reconnect_at.is_none());
    s.reconnect_at = Some(PendingReconnect {
        started_at: now,
        exited_at: Some(now - Duration::from_secs(1)),
        target_id: "0".into(),
    });
    s.process_reconnect(&ctx);
    s.process_reconnect(&ctx);
    assert!(matches!(&s.commands[..], [Command::ConnectDevice {
        device_id, mode: ConnectMode::Stream, force_takeover: false, app_name: None, app_id: None, ..
    }] if device_id == "0"));
}

#[test]
fn bar_route_and_window_panels_switch_modes_and_virtual_display() {
    use moondrop_core::config::{DesktopMode, RoutePolicy, StreamDisplayMode, WindowSizePreset};
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    s.bar.manual_visible = true;
    let mut time = 0.;
    let mut frame = |s: &mut State, size: Vec2, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| dropzone::show(ctx, s),
        )
    };
    let normal = vec2(900., 44.);
    let bar = frame(&mut s, normal, vec![]);
    frame(
        &mut s,
        normal,
        click(label_rect(&bar, "IPv6 · 3ms").center()),
    );
    let route_sz = vec2(900., 176.);
    frame(&mut s, route_sz, vec![]);
    let route_panel = frame(&mut s, route_sz, vec![]);
    frame(
        &mut s,
        route_sz,
        click(label_rect(&route_panel, "仅局域网").center()),
    );
    assert!(
        matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.route_policy == RoutePolicy::LanOnly)
    );
    s.commands.clear();
    s.saving = None;
    let bar2 = frame(&mut s, normal, vec![]);
    frame(&mut s, normal, click(label_rect(&bar2, "无边框").center()));
    let borderless_sz = vec2(900., 234.);
    frame(&mut s, borderless_sz, vec![]);
    let win_panel = frame(&mut s, borderless_sz, vec![]);
    for mode in DesktopMode::ALL {
        let r = label_rect(&win_panel, mode.label());
        assert!(
            Rect::from_min_size(Pos2::ZERO, borderless_sz).contains_rect(r),
            "{mode:?} clipped: {r:?}"
        );
    }
    let hint = label_rect(
        &win_panel,
        "无边框窗口走 DXGI 独立翻转，同享零延迟且避免 Win11/N 卡退出黑屏（推荐）",
    );
    assert!(Rect::from_min_size(Pos2::ZERO, borderless_sz).contains_rect(hint));
    for size_lbl in ["1280×720", "1600×900", "1920×1080", "铺满工作区"] {
        assert!(
            !win_panel.shapes.iter().any(|shape| {
                matches!(&shape.shape, Shape::Text(t) if t.galley.text() == size_lbl)
            }),
            "Borderless must hide window size preset {size_lbl}"
        );
    }
    frame(
        &mut s,
        borderless_sz,
        click(label_rect(&win_panel, DesktopMode::VirtualPrivacy.label()).center()),
    );
    assert!(matches!(&s.commands[..], [Command::SaveSettings(cfg)]
        if cfg.stream.desktop_mode == DesktopMode::VirtualPrivacy
            && cfg.stream.display_mode == StreamDisplayMode::Borderless));
    s.commands.clear();
    s.saving = None;
    s.cfg.stream.display_mode = StreamDisplayMode::Windowed;
    let windowed_sz = vec2(900., 300.);
    frame(&mut s, windowed_sz, vec![]);
    let windowed_panel = frame(&mut s, windowed_sz, vec![]);
    for preset in WindowSizePreset::ALL {
        let r = label_rect(&windowed_panel, preset.label());
        assert!(
            Rect::from_min_size(Pos2::ZERO, windowed_sz).contains_rect(r),
            "{preset:?} clipped: {r:?}"
        );
    }
}

#[test]
fn host_controlled_bar_is_read_only_and_blocks_outbound_control() {
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    {
        let st = s.status.as_mut().unwrap();
        st.capture_busy = true;
        st.active_controller_name = Some("主力台式机".into());
        st.active_route_summary = Some("P2P直连 · 11ms".into());
        st.active_stream_summary = Some("2K · 144帧 · 65M · 虚拟屏".into());
    }
    let sz = vec2(440., 34.);
    let hud_rect = Rect::from_min_size(Pos2::ZERO, sz);
    let hud = ctx.run(
        RawInput {
            screen_rect: Some(hud_rect),
            ..Default::default()
        },
        |ctx| dropzone::show(ctx, &mut s),
    );
    for expected in [
        "被控中",
        "主控：主力台式机",
        "P2P直连 · 11ms",
        "2K · 144帧 · 65M · 虚拟屏",
    ] {
        assert!(
            hud_rect.contains_rect(label_rect(&hud, expected)),
            "missing/clipped HUD label {expected}"
        );
    }
    assert!(!hud.shapes.iter().any(|shape| {
        matches!(&shape.shape, Shape::Text(t) if t.galley.text() == "控制中心")
    }));

    s.connect(ConnectMode::Stream);
    s.connect(ConnectMode::Terminal);
    s.connect(ConnectMode::Pair);
    assert!(
        s.commands.is_empty(),
        "controlled host must not launch outbound remote control"
    );

    let _ = ctx.run(
        RawInput {
            screen_rect: Some(hud_rect),
            events: click(pos2(419., 17.)),
            ..Default::default()
        },
        |ctx| dropzone::show(ctx, &mut s),
    );
    assert!(s.bar.host_hud_hidden);

    s.status.as_mut().unwrap().capture_busy = false;
    s.sync_controlled_state();
    s.status.as_mut().unwrap().capture_busy = true;
    s.sync_controlled_state();
    assert!(!s.bar.host_hud_hidden);
}

#[test]
fn host_controlled_main_view_and_local_isolation_render_and_disconnect() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    {
        let st = s.status.as_mut().unwrap();
        st.capture_busy = true;
        st.active_controller_name = Some("主力台式机".into());
        st.active_route_summary = Some("P2P直连 · 11ms".into());
        st.active_stream_summary = Some("2K · 144帧 · 65M · 虚拟屏".into());
        st.local_mesh_ip = Some("10.126.1.5".into());
    }
    s.selected = None;
    s.page = Page::Device;

    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 660.));
    let out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for expected in [
        "蚀月守护 · 正在受控",
        "本机当前正被远程控制",
        "本机正在受控中",
        "主力台式机",
        "P2P直连 · 11ms",
        "2K · 144帧 · 65M · 虚拟屏",
        "立即断开远程控制",
    ] {
        assert!(
            screen.contains_rect(label_rect(&out, expected)),
            "missing controlled view label {expected}"
        );
    }

    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(label_rect(&out, "立即断开远程控制").center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(matches!(&s.commands[..], [Command::DisconnectCapture]));

    s.commands.clear();
    s.response(Reply::LocalControlDisconnected);
    assert_eq!(
        s.notifications.front().map(String::as_str),
        Some("已断开当前远程控制连接")
    );
    assert!(matches!(
        &s.commands[..],
        [Command::FetchStatus, Command::FetchDevices]
    ));
}

#[test]
fn hero_remote_app_chip_launches_virtual_display_with_app_id() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.remote_apps.insert(
        "0".into(),
        RemoteAppsResponse {
            apps: vec!["Desktop".into(), "Virtual Display".into(), "Steam".into()],
            app_entries: vec![
                RemoteAppEntry {
                    id: 1001,
                    name: "Desktop".into(),
                    virtual_display: false,
                },
                RemoteAppEntry {
                    id: 2002,
                    name: "Virtual Display".into(),
                    virtual_display: true,
                },
            ],
            virtual_display_ready: true,
            gamepad_driver_ready: true,
        },
    );
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 660.));
    let output = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let vd = output
        .shapes
        .iter()
        .rev()
        .find_map(|shape| {
            if let Shape::Text(t) = &shape.shape {
                if t.galley.text() == "独立虚拟屏" && t.pos.y > 420. {
                    return Some(Rect::from_min_size(t.pos, t.galley.size()));
                }
            }
            None
        })
        .expect("missing remote app chip 独立虚拟屏");
    assert!(screen.contains_rect(vd));
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(vd.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(matches!(&s.commands[..], [Command::ConnectDevice {
        device_id,
        mode: ConnectMode::Stream,
        force_takeover: false,
        app_name: Some(app),
        app_id: Some(2002), ..
    }] if device_id == "0" && app == "Virtual Display"));
}

#[test]
fn render_pages_at_supported_sizes() {
    let ctx = Context::default();
    install(&ctx);
    let mut state = test_state();

    for (name, page, tab) in [
        ("hero", Page::Device, 0),
        ("general", Page::Settings, 0),
        ("keyboard", Page::Settings, 2),
        ("security", Page::Settings, 1),
        ("network", Page::Settings, 3),
        ("all", Page::All, 0),
        ("terminal", Page::Terminal, 0),
        ("shared", Page::SharedDrive, 0),
        ("files", Page::Transfers, 0),
        ("login", Page::Device, 0),
    ] {
        state.page = page;
        state.settings.reset();
        state.settings.tab = tab;
        state.login.switching = name == "login";
        state.terminal.ssh_profiles_loaded = true;
        for (w, h) in [(980, 680), (900, 600)] {
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w as f32, h as f32));
            let output = ctx.run(
                RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| state.render(ctx),
            );
            assert!(!output.shapes.is_empty());
            let shapes = ctx.tessellate(output.shapes, output.pixels_per_point);
            assert!(!shapes.is_empty(), "{name} at {w}x{h}");
            assert!(
                state.commands.is_empty(),
                "rendering {name} should not mutate daemon settings"
            );
        }
    }
}

#[test]
fn toast_renders_inside_main_and_expires_without_a_hud() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(900., 600.));
    let input = || RawInput {
        screen_rect: Some(screen),
        ..Default::default()
    };
    s.connect(ConnectMode::Pair);
    assert!(s.toast.is_some());
    s.notify("媒体解码运行库校验失败，请重新运行 MoonDrop 安装程序修复");
    assert!(s.toast.as_ref().unwrap().1 > Instant::now() + Duration::from_secs(4));
    for _ in 0..3 {
        let _ = ctx.run(input(), |ctx| s.render(ctx));
    }
    let area = ctx.memory(|m| m.area_rect(Id::new("main-toast"))).unwrap();
    assert!(screen.contains_rect(area), "{area:?}");
    assert!((area.center().x - screen.center().x).abs() < 2.);
    assert!(area.bottom() > 540.);
    s.toast.as_mut().unwrap().1 = Instant::now();
    let _ = ctx.run(input(), |ctx| s.render(ctx));
    assert!(s.toast.is_none());
    s.drop_files(vec!["test.txt".into()]);
    assert!(s.toast.is_some());
}

#[test]
fn overlays_are_opaque_and_never_request_activation() {
    for (title, size) in [
        ("MoonDrop · 投放条", vec2(560., 44.)),
        ("MoonDrop · 投放条", vec2(560., 180.)),
        ("MoonDrop · 投放条", vec2(156., 28.)),
        ("MoonDrop · 传输进度", vec2(372., 112.)),
    ] {
        let builder = dropzone::overlay(title, Pos2::ZERO, size);
        assert!(!builder.transparent.unwrap_or(false));
        assert_eq!(builder.active, Some(false));
        assert_eq!(builder.visible, Some(false));
        assert_eq!(builder.taskbar, Some(false));
        assert_eq!(builder.window_level, Some(WindowLevel::AlwaysOnTop));
    }
}

#[test]
fn both_overlay_frames_paint_opaque_backgrounds() {
    let mut state = test_state();
    state.bar.manual_visible = true;
    state.notify("文件已接收");
    for (size, color, render) in [
        (
            vec2(900., 44.),
            Color32::from_rgb(0x11, 0x10, 0x1E),
            dropzone::show as fn(&Context, &mut State),
        ),
        (vec2(372., 62.), Color32::WHITE, hud::show),
    ] {
        let ctx = Context::default();
        install(&ctx);
        ctx.set_embed_viewports(true);
        let rect = Rect::from_min_size(Pos2::ZERO, size);
        let frame = ctx.run(
            RawInput {
                screen_rect: Some(rect),
                ..Default::default()
            },
            |ctx| render(ctx, &mut state),
        );
        assert!(frame.shapes.iter().any(|s| matches!(&s.shape, Shape::Rect(r) if r.fill == color && r.rect.contains(rect.center()))));
        assert!(!ctx
            .tessellate(frame.shapes, frame.pixels_per_point)
            .is_empty());
    }
}

#[test]
fn hotkeys_panel_displays_ctrl_alt_del_and_dispatches_command() {
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    s.bar.manual_visible = true;
    let mut time = 0.;
    let mut frame = |s: &mut State, size: Vec2, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| dropzone::show(ctx, s),
        )
    };
    let normal = vec2(900., 44.);
    let expanded = vec2(900., 232.);
    let bar = frame(&mut s, normal, vec![]);
    frame(&mut s, normal, click(label_rect(&bar, "组合键").center()));
    frame(&mut s, expanded, vec![]);
    let panel = frame(&mut s, expanded, vec![]);
    for combo in RemoteHotkeyCombo::ALL {
        let r = label_rect(&panel, combo.label());
        assert!(
            Rect::from_min_size(Pos2::ZERO, expanded).contains_rect(r),
            "{combo:?} clipped: {r:?}"
        );
    }
    frame(
        &mut s,
        expanded,
        click(label_rect(&panel, RemoteHotkeyCombo::CtrlAltDel.label()).center()),
    );
    assert!(matches!(
        &s.commands[..],
        [Command::SendRemoteHotkey {
            device_id,
            combo: RemoteHotkeyCombo::CtrlAltDel,
        }] if device_id == "0"
    ));
}

#[test]
fn failed_stream_releases_session_before_refreshing_snapshots() {
    let mut s = test_state();
    s.stream_lease = Some(StreamLeaseTracker::new("failed".into()));
    s.on_stream_first_frame_presented("failed", Instant::now());
    s.finish_native_stream("failed".into());
    assert!(s.stream_lease.is_none());
    assert!(matches!(&s.commands[..], [Command::StopNativeStream(Some(id))] if id == "failed"));
    s.commands.clear();
    s.response(Reply::NativeStreamStopped);
    assert!(matches!(
        &s.commands[..],
        [Command::FetchStatus, Command::FetchDevices]
    ));
}

#[test]
fn inactive_self_lease_shows_connect_but_other_controllers_show_takeover() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.cfg.stream.desktop_mode = moondrop_core::config::DesktopMode::Physical;
    s.devices[0].capture_busy = true;
    s.devices[0].active_controller_name = Some("测试电脑".into());
    s.devices[1].capture_busy = false;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(1060., 700.));
    for controller in [Some("local"), Some("other"), None] {
        s.devices[0].active_controller_device_id = controller.map(str::to_owned);
        let busy = controller != Some("local") || s.is_native_stream_active();
        let out = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| s.render(ctx),
        );
        let shown = |label: &str| {
            out.shapes
                .iter()
                .any(|shape| matches!(&shape.shape, Shape::Text(t) if t.galley.text() == label))
        };
        assert_eq!(shown("受控"), busy);
        assert_eq!(shown("正由 测试电脑 控制"), busy);
        assert_eq!(shown("接管远程桌面  →"), busy);
        assert_eq!(shown("连接远程桌面  →"), !busy);
    }
}

#[test]
fn busy_reply_requests_foreground_focus_and_busy_badges_render() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.devices[0].capture_busy = true;
    s.devices[0].active_controller_name = Some("办公电脑".into());
    s.devices[1].capture_busy = true;
    s.devices[1].active_controller_name = None;

    s.response(Reply::Busy(
        s.generation(),
        "0".into(),
        ConnectMode::Stream,
        None,
        None,
        ConnectDeviceResponse {
            launched: false,
            route_used: None,
            rtt_ms: None,
            busy_controller_name: Some("办公电脑".into()),
            message: "busy".into(),
        },
    ));
    assert!(s.focus_main_requested);
    assert!(matches!(s.dialog, Some(Dialog::Takeover(..))));
    s.dialog = None;

    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 660.));
    let hero_out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(screen.contains_rect(label_rect(&hero_out, "正由 办公电脑 控制")));
    assert!(screen.contains_rect(label_rect(&hero_out, "正被其他设备控制")));
}

#[test]
fn confirm_power_force_actions_and_reboot_watch_notify_prelogin() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(900., 600.));
    let mut time = 0.;
    let mut run_frame = |s: &mut State, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };

    for (action, title, accept) in [
        (
            RemotePowerAction::ForceShutdown,
            "确认强制关机",
            "确认强制关机",
        ),
        (
            RemotePowerAction::ForceRestart,
            "确认强制重启",
            "确认强制重启",
        ),
    ] {
        s.trigger_power(&ctx, action);
        assert!(
            matches!(s.dialog, Some(Dialog::ConfirmPower(ref id, a)) if id == "0" && a == action)
        );
        let _ = run_frame(&mut s, vec![]);
        let dlg = run_frame(&mut s, vec![]);
        assert!(screen.contains_rect(label_rect(&dlg, title)));
        let btn = dlg
            .shapes
            .iter()
            .rev()
            .find_map(|shape| {
                if let Shape::Text(t) = &shape.shape {
                    if t.galley.text() == accept {
                        return Some(Rect::from_min_size(t.pos, t.galley.size()));
                    }
                }
                None
            })
            .unwrap_or_else(|| panic!("missing button {accept}"));
        assert!(screen.contains_rect(btn));
        let _ = run_frame(&mut s, click(btn.center()));
        assert!(s.dialog.is_none());
    }
    assert!(matches!(
        &s.commands[..],
        [
            Command::RemotePower {
                device_id: id1,
                action: RemotePowerAction::ForceShutdown
            },
            Command::RemotePower {
                device_id: id2,
                action: RemotePowerAction::ForceRestart
            }
        ] if id1 == "0" && id2 == "0"
    ));
    assert_eq!(
        s.reboot_watch
            .as_ref()
            .map(|w| (w.device_id.as_str(), w.saw_disconnect)),
        Some(("0", false))
    );

    let mut offline = s.devices.clone();
    offline[0].online = false;
    s.devices_updated(offline);
    assert_eq!(
        s.reboot_watch.as_ref().map(|w| w.saw_disconnect),
        Some(true)
    );

    let mut back_prelogin = s.devices.clone();
    back_prelogin[0].online = true;
    back_prelogin[0].session_state = SessionState::PreLogin;
    s.devices_updated(back_prelogin);
    assert!(s.reboot_watch.is_some());
    s.response(Reply::Probed(
        "0".into(),
        vec![RouteProbeResult {
            endpoint: "https://10.126.1.2:29876".into(),
            route_type: "Mesh".into(),
            relayed: false,
            reachable: false,
            rtt_ms: None,
            capture_busy: false,
            active_controller_name: None,
        }],
    ));
    assert!(s.reboot_watch.is_some());
    assert_eq!(s.route_label("0"), Some("重连探测中…"));

    s.response(Reply::Probed(
        "0".into(),
        vec![probed_route("P2P直连", false, 8)],
    ));
    assert!(s.reboot_watch.is_none());
    assert_eq!(s.route_label("0"), Some("P2P直连 · 8ms"));
    assert_eq!(
        s.notifications.front().map(String::as_str),
        Some("主机 设计工作站 已重启上线（未登录界面可直接连接输入开机密码）")
    );
    assert_eq!(status(true, SessionState::PreLogin).1, "未登录·可直连");
}

#[test]
fn unavailable_route_auto_retries_probe_until_reachable() {
    let ctx = Context::default();
    let mut s = test_state();
    s.routes.clear();
    s.commands.clear();
    s.probe_selection(&ctx);
    assert!(matches!(
        &s.commands[..],
        [Command::ProbeDevice(id), Command::FetchRemoteApps(id2)] if id == "0" && id2 == "0"
    ));
    s.commands.clear();
    s.response(Reply::Probed(
        "0".into(),
        vec![RouteProbeResult {
            endpoint: "https://10.126.1.2:29876".into(),
            route_type: "Mesh".into(),
            relayed: false,
            reachable: false,
            rtt_ms: None,
            capture_busy: false,
            active_controller_name: None,
        }],
    ));
    assert_eq!(s.route_label("0"), Some("暂无可用路由"));

    s.probe_selection(&ctx);
    assert!(s.commands.is_empty());

    s.last_probe_at = Some(Instant::now() - Duration::from_secs(5));
    s.probe_selection(&ctx);
    assert!(matches!(&s.commands[..], [Command::ProbeDevice(id)] if id == "0"));

    s.commands.clear();
    s.response(Reply::Probed(
        "0".into(),
        vec![probed_route("P2P直连", false, 6)],
    ));
    assert_eq!(s.route_label("0"), Some("P2P直连 · 6ms"));
    assert!(matches!(&s.commands[..], [Command::FetchRemoteApps(id)] if id == "0"));

    s.commands.clear();
    s.last_probe_at = Some(Instant::now() - Duration::from_secs(60));
    s.probe_selection(&ctx);
    assert!(s.commands.is_empty());
}

#[test]
fn hero_desktop_selector_saves_all_three_modes_and_hide_bar_shows_toast() {
    use moondrop_core::config::DesktopMode;
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 660.));
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    let home = frame(&mut s, vec![]);
    let pill = label_rect(&home, "物理桌面");
    frame(&mut s, click(pill.center()));
    let popup = frame(&mut s, vec![]);
    for expected in [
        "物理桌面 — 直接显示对方主显示器画面",
        "独立虚拟屏 — 创建独立副屏，不打乱原桌面布局",
        "防窥黑屏 — 熄灭对方物理显示器，防旁人窥屏",
    ] {
        assert!(
            screen.contains_rect(label_rect(&popup, expected)),
            "{expected}"
        );
    }
    frame(
        &mut s,
        click(label_rect(&popup, "独立虚拟屏 — 创建独立副屏，不打乱原桌面布局").center()),
    );
    assert!(matches!(
        &s.commands[..],
        [Command::SaveSettings(cfg)] if cfg.stream.desktop_mode == DesktopMode::VirtualIsolated
    ));

    s.commands.clear();
    s.saving = None;
    s.bar.manual_visible = false;
    if s.is_native_stream_active() {
        s.toggle_bar();
        assert!(!s.bar.manual_visible);
        assert!(matches!(
            &s.commands[..],
            [Command::SaveSettings(cfg)] if !cfg.show_dropzone
        ));
    } else {
        s.toggle_bar();
        assert!(s.bar.manual_visible);
        assert_eq!(
            s.toast.as_ref().map(|(msg, _)| msg.as_str()),
            Some("已显示顶部控制栏")
        );
        s.toggle_bar();
        assert!(!s.bar.manual_visible);
        assert_eq!(
            s.toast.as_ref().map(|(msg, _)| msg.as_str()),
            Some("顶部控制栏已隐藏，可随时从托盘或快捷键恢复")
        );
        s.cfg.show_dropzone = false;
        s.toggle_bar();
        assert!(matches!(
            &s.commands[..],
            [Command::SaveSettings(cfg)] if cfg.show_dropzone
        ));
    }
}

#[test]
fn settings_renders_encoder_profile_200m_bitrate_and_downscale_tip() {
    use moondrop_core::config::{EncoderProfile, StreamDisplayMode, WindowSizePreset};
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    assert_eq!(s.cfg.stream.encoder_profile, EncoderProfile::UltraSharp);
    assert!(s.cfg.stream.yuv444);

    s.page = Page::Settings;
    s.settings.tab = 0;
    s.cfg.stream.preset = StreamPreset::Qhd60;
    s.cfg.stream.display_mode = StreamDisplayMode::Windowed;
    s.cfg.stream.window_size = WindowSizePreset::Hd900;
    s.cfg.stream.bitrate_kbps = Some(200_000);

    let screen = Rect::from_min_size(Pos2::ZERO, vec2(980., 800.));
    let has_text = |out: &FullOutput, needle: &str| {
        out.shapes
            .iter()
            .any(|shape| matches!(&shape.shape, Shape::Text(t) if t.galley.text() == needle))
    };

    let out_tip = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let tip = "提示：在小窗口中缩放 2K/4K 画面会让文字略显发虚，建议优先使用「无边框全屏」。";
    assert!(screen.contains_rect(label_rect(&out_tip, "画面锐度策略")));
    assert!(screen.contains_rect(label_rect(&out_tip, "超清画质（推荐 · 细节与文字最锐利）")));
    assert!(screen.contains_rect(label_rect(&out_tip, "200 Mbps")));
    assert!(screen.contains_rect(label_rect(&out_tip, tip)));

    s.cfg.stream.display_mode = StreamDisplayMode::Borderless;
    let out_borderless = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(!has_text(&out_borderless, tip));

    s.cfg.stream.display_mode = StreamDisplayMode::Windowed;
    s.cfg.stream.preset = StreamPreset::Fhd60;
    let out_fhd = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(!has_text(&out_fhd, tip));
}

#[test]
fn dropzone_quality_and_window_panels_show_encoder_profile_and_sharpness_tip() {
    use moondrop_core::config::{EncoderProfile, StreamDisplayMode, WindowSizePreset};
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    s.bar.manual_visible = true;
    s.cfg.stream.preset = StreamPreset::Qhd60;
    s.cfg.stream.display_mode = StreamDisplayMode::Windowed;
    s.cfg.stream.window_size = WindowSizePreset::Hd900;
    let mut time = 0.;
    let mut frame = |s: &mut State, size: Vec2, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| dropzone::show(ctx, s),
        )
    };
    let normal = vec2(900., 44.);
    let bar = frame(&mut s, normal, vec![]);
    frame(
        &mut s,
        normal,
        click(label_rect(&bar, "2K · 60fps · 18M").center()),
    );
    let quality_sz = vec2(900., 284.);
    frame(&mut s, quality_sz, vec![]);
    let quality = frame(&mut s, quality_sz, vec![]);
    assert!(Rect::from_min_size(Pos2::ZERO, quality_sz)
        .contains_rect(label_rect(&quality, "自动 (60M/18M)")));
    frame(
        &mut s,
        quality_sz,
        click(label_rect(&quality, EncoderProfile::Balanced.short_label()).center()),
    );
    assert!(matches!(
        &s.commands[..],
        [Command::SaveSettings(cfg)] if cfg.stream.encoder_profile == EncoderProfile::Balanced
    ));

    s.commands.clear();
    s.saving = None;
    let bar2 = frame(&mut s, normal, vec![]);
    frame(&mut s, normal, click(label_rect(&bar2, "窗口化").center()));
    let win_sz = vec2(900., 324.);
    frame(&mut s, win_sz, vec![]);
    let win_panel = frame(&mut s, win_sz, vec![]);
    let tip = "2K/4K 在固定小窗口内会缩放采样影响文字锐度，建议切换「无边框窗口」或「自适应/铺满工作区」以保 1:1 清晰度";
    assert!(Rect::from_min_size(Pos2::ZERO, win_sz).contains_rect(label_rect(&win_panel, tip)));

    s.cfg.stream.preset = StreamPreset::Fhd60;
    let win_fhd = frame(&mut s, vec2(900., 300.), vec![]);
    assert!(!win_fhd
        .shapes
        .iter()
        .any(|shape| { matches!(&shape.shape, Shape::Text(t) if t.galley.text() == tip) }));

    s.cfg.stream.preset = StreamPreset::Qhd60;
    s.cfg.stream.display_mode = StreamDisplayMode::Borderless;
    let win_borderless = frame(&mut s, vec2(900., 234.), vec![]);
    assert!(!win_borderless
        .shapes
        .iter()
        .any(|shape| { matches!(&shape.shape, Shape::Text(t) if t.galley.text() == tip) }));
}

#[test]
fn confirm_exit_all_dispatches_shutdown_and_exits_on_reply() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(900., 600.));
    let mut time = 0.;
    let mut run_frame = |s: &mut State, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };

    s.dialog = Some(Dialog::ConfirmExitAll);
    let _ = run_frame(&mut s, vec![]);
    let dlg = run_frame(&mut s, vec![]);
    assert!(screen.contains_rect(label_rect(&dlg, "彻底退出 MoonDrop")));
    let accept_btn = label_rect(&dlg, "确认彻底退出");
    assert!(screen.contains_rect(accept_btn));
    let _ = run_frame(&mut s, click(accept_btn.center()));

    assert!(s.dialog.is_none());
    assert!(matches!(
        &s.commands[..],
        [Command::ShutdownAll { stop_capture: true }]
    ));
    assert!(!s.exiting);
    s.response(Reply::ShutdownComplete);
    assert!(s.exiting);
}

#[test]
fn apn_banner_and_guide_modal_render_and_escape_hotkey_renders_in_settings() {
    use moondrop_core::config::EscapeHotkeyMode;
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    {
        let st = s.status.as_mut().unwrap();
        st.local_lan_addrs = vec!["172.20.10.2".into()];
        st.active_outbound_stream = Some(ActiveStreamTelemetry {
            target_device_id: "0".into(),
            target_device_name: "设计工作站".into(),
            resolution: "2560x1440".into(),
            fps: 144,
            bitrate_kbps: 100_000,
            route_label: "局域网".into(),
            rtt_ms: Some(1),
            loss_pct: Some(0.0),
            relayed: false,
            is_lan: true,
            encoder_profile: moondrop_core::config::EncoderProfile::UltraSharp,
        });
    }
    assert!(s.active_stream_telemetry().is_some());

    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 700.));
    let mut time = 0.;
    let mut run_frame = |s: &mut State, events: Vec<Event>| {
        time += 0.2;
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                time: Some(time),
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };

    let home = run_frame(&mut s, vec![]);
    let apn_btn = label_rect(&home, "查看 APN 修改方案");
    assert!(screen.contains_rect(apn_btn));
    assert!(screen.contains_rect(label_rect(
        &home,
        "连接中 · 2560x1440 144FPS · 100.0M · 局域网"
    )));

    let _ = run_frame(&mut s, click(apn_btn.center()));
    assert!(matches!(s.dialog, Some(Dialog::ApnGuide { tab: 0 })));
    let _ = run_frame(&mut s, vec![]);
    let modal = run_frame(&mut s, vec![]);
    for expected in [
        "手机开启 IPv4/IPv6 APN 教程",
        "小米 / 澎湃 OS",
        "华为 / 荣耀",
        "OPPO / vivo / 三星",
        "iPhone (iOS)",
        "cmnet",
        "3gnet",
        "ctnet",
        "IPv4/IPv6",
    ] {
        assert!(
            screen.contains_rect(label_rect(&modal, expected)),
            "missing APN modal label {expected}"
        );
    }
    let _ = run_frame(&mut s, click(label_rect(&modal, "关闭").center()));
    assert!(s.dialog.is_none());

    // Keyboard settings defaults to DoubleLeftCtrl in MoonDrop 3.0.
    s.page = Page::Settings;
    s.settings.tab = 2;
    assert_eq!(s.cfg.stream.escape_hotkey, EscapeHotkeyMode::DoubleLeftCtrl);
    let tall = Rect::from_min_size(Pos2::ZERO, vec2(960., 1180.));
    let kb_out = ctx.run(
        RawInput {
            screen_rect: Some(tall),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(tall.contains_rect(label_rect(&kb_out, "脱离远程切回本机热键")));
    assert!(tall.contains_rect(label_rect(
        &kb_out,
        EscapeHotkeyMode::DoubleLeftCtrl.label()
    )));

    s.cfg.stream.escape_hotkey = EscapeHotkeyMode::AltGrave;
    s.settings.reset();
    s.settings.tab = 2;
    let kb_alt = ctx.run(
        RawInput {
            screen_rect: Some(tall),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(tall.contains_rect(label_rect(&kb_alt, EscapeHotkeyMode::AltGrave.label())));

    // Network settings also renders APN banner until dismissed.
    s.settings.tab = 3;
    let net_out = run_frame(&mut s, vec![]);
    assert!(screen.contains_rect(label_rect(&net_out, "查看 APN 修改方案")));

    // control_stream_window dispatches elevated StreamWindow command when daemon is connected.
    s.commands.clear();
    s.control_stream_window(StreamWindowAction::Minimize);
    assert!(matches!(
        &s.commands[..],
        [Command::StreamWindow(StreamWindowAction::Minimize)]
    ));
}

#[test]
fn update_error_clears_shared_loading_and_power_policy_loading() {
    let mut s = test_state();
    s.shared.loading = true;
    s.open_power_policy_dialog(Some("0".into()), "设计工作站".into());
    assert!(matches!(
        s.dialog,
        Some(Dialog::PowerPolicy { loading: true, .. })
    ));

    s.update(Update::Error {
        reason: "对端设备连接超时".into(),
        settings: false,
        auth: false,
        terminal_poll: None,
        terminal_open: None,
    });

    assert!(
        !s.shared.loading,
        "shared.loading must be cleared on Update::Error"
    );
    match &s.dialog {
        Some(Dialog::PowerPolicy { loading, error, .. }) => {
            assert!(!loading, "PowerPolicy loading must be cleared on error");
            assert_eq!(error.as_deref(), Some("对端设备连接超时"));
        }
        _ => panic!("PowerPolicy dialog should remain open with cleared loading"),
    }
}

#[test]
fn stun_and_coord_url_validation_and_comma_preserving_draft() {
    use crate::views::settings::{validate_coord_urls, validate_stun_list, StunFamily};

    // Valid STUN lists canonicalize & dedup.
    assert_eq!(
        validate_stun_list(
            "STUN1.Example.COM:3478, stun2.example.com:19302, stun1.example.com:3478",
            StunFamily::V4,
            "STUN UDP"
        )
        .unwrap(),
        vec!["stun1.example.com:3478", "stun2.example.com:19302"]
    );
    assert_eq!(
        validate_stun_list(
            "[240e:c2:1800:16:4000::13]:3478, stun.hitv.com:3478",
            StunFamily::V6,
            "STUN IPv6"
        )
        .unwrap(),
        vec!["[240e:c2:1800:16:4000::13]:3478", "stun.hitv.com:3478"]
    );
    assert!(validate_stun_list("", StunFamily::V4, "STUN UDP")
        .unwrap()
        .is_empty());

    // Invalid STUN entries must be rejected with clear Chinese messages.
    for bad in [
        "stun://stun.example.com:3478",
        "txt:stun.example.com:3478",
        "user:pass@stun.example.com:3478",
        "stun.example.com:3478/path",
        "stun.example.com",
        "stun.example.com:0",
        "stun.example.com:99999",
        "bad_host!.example.com:3478",
        "127.0.0.1:3478",
        "[240e:c2:1800::1]:3478",
    ] {
        assert!(
            validate_stun_list(bad, StunFamily::V4, "STUN UDP").is_err(),
            "expected V4 rejection for {bad}"
        );
    }
    for bad_v6 in [
        "[::1]:3478",
        "[::ffff:1.2.3.4]:3478",
        "8.8.8.8:3478",
        "bad_host:3478",
    ] {
        assert!(
            validate_stun_list(bad_v6, StunFamily::V6, "STUN IPv6").is_err(),
            "expected V6 rejection for {bad_v6}"
        );
    }

    // Coord URL validation.
    assert!(validate_coord_urls(&[]).is_err());
    assert!(validate_coord_urls(&["   ".into()]).is_err());
    assert!(validate_coord_urls(&["ftp://coord.test".into()]).is_err());
    assert!(validate_coord_urls(&["https://".into()]).is_err());
    assert_eq!(
        validate_coord_urls(&[
            " https://coord1.example.com ".into(),
            "".into(),
            "http://198.51.100.10:8080".into()
        ])
        .unwrap(),
        vec!["https://coord1.example.com", "http://198.51.100.10:8080"]
    );

    // Interactive frame test: trailing comma in STUN draft MUST NOT be eaten across frames,
    // and clicking "保存更改" with invalid STUN blocks saving and sets s.settings.error!
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.cfg.coord_urls = vec!["https://coord.example.com".into()];
    s.page = Page::Settings;
    s.settings.tab = 3;
    s.settings.show_advanced_net = true;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 1800.));

    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    s.settings.stun_udp_input = "stun1.example.com:3478, ".into();
    let out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert_eq!(
        s.settings.stun_udp_input, "stun1.example.com:3478, ",
        "typing a trailing comma must survive across egui frames"
    );

    // Invalid IPv6 STUN (IPv4-mapped) must block save with visible error.
    s.settings.stun_ipv6_input = "[::ffff:1.2.3.4]:3478".into();
    s.commands.clear();
    let save_btn = label_rect(&out, "保存更改");
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(save_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(
        s.commands.is_empty(),
        "invalid STUN must block Command::SaveSettings"
    );
    assert!(
        !s.settings.error.is_empty(),
        "invalid STUN must populate s.settings.error"
    );

    // Valid STUN saves cleanly and canonicalizes.
    s.settings.stun_udp_input = "stun1.example.com:3478, stun2.example.com:3478".into();
    s.settings.stun_ipv6_input = "[240e:c2:1800:16:4000::13]:3478".into();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(save_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(s.settings.error.is_empty());
    assert!(matches!(
        &s.commands[..],
        [Command::SaveSettings(cfg)]
            if cfg.mesh_stun_udp_override == vec!["stun1.example.com:3478", "stun2.example.com:3478"]
                && cfg.mesh_stun_ipv6_override == vec!["[240e:c2:1800:16:4000::13]:3478"]
    ));
}

#[test]
fn settings_wide_rows_have_zero_text_control_overlap_across_all_tabs() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    s.cfg.stream.bitrate_kbps = Some(80_000);
    s.settings.show_advanced_net = true;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(900., 1800.));

    // Tab 0: 自定义视频码率 (title vs "80 Mbps")
    s.settings.tab = 0;
    let out0 = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(
        !label_rect(&out0, "自定义视频码率").intersects(label_rect(&out0, "80 Mbps")),
        "Tab 0 bitrate control must not overlap title"
    );

    assert!(!label_rect(&out0, "串流抗丢包 FEC")
        .intersects(label_rect(&out0, "自动按路由 10/15/25/30%")));
    assert!(screen.contains_rect(label_rect(&out0, "跨网允许 YUV 4:4:4")));

    // Tab 1: 共享空间容量上限 (stacked presets below title)
    s.settings.reset();
    s.settings.tab = 1;
    let out1 = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let quota_title = label_rect(&out1, "共享空间容量上限");
    for preset in ["10G", "20G", "50G", "100G", "200G"] {
        let p = label_rect(&out1, preset);
        assert!(
            p.top() >= quota_title.bottom(),
            "Tab 1 preset {preset} ({p:?}) must sit cleanly below title ({quota_title:?})"
        );
    }

    // Tab 2: 顶部控制条长按热键 & 双击释放控制热键 (stacked presets below title)
    s.settings.reset();
    s.settings.tab = 2;
    let out2 = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let hold_title = label_rect(&out2, "顶部控制条长按热键");
    for preset in ["LCtrl+LAlt", "RCtrl+RAlt", "LCtrl+LShift", "LAlt+LShift"] {
        let p = label_rect(&out2, preset);
        assert!(
            p.top() >= hold_title.bottom(),
            "Tab 2 hold preset {preset} ({p:?}) overlaps title ({hold_title:?})"
        );
    }
    let rel_title = label_rect(&out2, "双击释放控制热键");
    for preset in ["DoubleLCtrl", "DoubleRCtrl", "DoubleLAlt", "DoubleRAlt"] {
        let p = label_rect(&out2, preset);
        assert!(
            p.top() >= rel_title.bottom(),
            "Tab 2 release preset {preset} ({p:?}) overlaps title ({rel_title:?})"
        );
    }
}

#[test]
fn devices_power_menu_hotkey_footer_and_hero_alt_mode_toast() {
    use moondrop_core::config::DesktopMode;
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.cfg.stream.desktop_mode = DesktopMode::Physical;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(1080., 700.));

    let out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );

    // N3-12: Hotkey badge sits cleanly BELOW the action buttons (zero overlap at 1080px).
    let power_btn = label_rect(&out, "远程锁屏 / 重启");
    let hotkey_badge = label_rect(&out, "浮栏：长按 LCtrl+LAlt · 释放：DoubleLCtrl");
    assert!(screen.contains_rect(power_btn));
    assert!(screen.contains_rect(hotkey_badge));
    assert!(
        hotkey_badge.top() >= power_btn.bottom(),
        "hotkey badge {hotkey_badge:?} must sit below action row {power_btn:?}"
    );

    // N3-12: Clicking "远程锁屏 / 重启" opens a Popup::menu (does NOT immediately lock!),
    // and clicking "普通重启" opens Dialog::ConfirmPower.
    s.commands.clear();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(power_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(
        s.commands.is_empty(),
        "clicking power dropdown must open menu instead of immediately locking"
    );
    let menu = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    for item in ["远程锁屏", "普通重启", "强制重启", "普通关机"] {
        assert!(
            screen.contains_rect(label_rect(&menu, item)),
            "missing power menu item {item}"
        );
    }
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(label_rect(&menu, "普通重启").center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(matches!(
        s.dialog,
        Some(Dialog::ConfirmPower(_, RemotePowerAction::Restart))
    ));
    s.dialog = None;

    // N3-14: Clicking hero alternate-mode button ("独立虚拟屏") shows immediate toast for
    // VirtualIsolated rather than stale pre-save Physical mode!
    let fresh = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let alt_btn = fresh
        .shapes
        .iter()
        .find_map(|shape| {
            if let Shape::Text(t) = &shape.shape {
                if t.galley.text() == "独立虚拟屏" && t.pos.y < 360. {
                    return Some(Rect::from_min_size(t.pos, t.galley.size()));
                }
            }
            None
        })
        .expect("hero 独立虚拟屏 button");
    s.commands.clear();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(alt_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(
        matches!(
            &s.commands[..],
            [
                Command::SaveSettings(cfg),
                Command::ConnectDevice {
                    mode: ConnectMode::Stream,
                    ..
                }
            ] if cfg.stream.desktop_mode == DesktopMode::VirtualIsolated
        ),
        "expected SaveSettings(VirtualIsolated) + ConnectDevice(Stream), got commands count={}",
        s.commands.len()
    );
    assert_eq!(
        s.toast.as_ref().map(|(m, _)| m.as_str()),
        Some("正在连接独立虚拟屏…")
    );
}

#[test]
fn terminal_sync_size_uses_full_panel_width_and_manual_disconnect_zeroizes() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Terminal;
    terminal::populate_demo_conpty(&mut s.terminal);
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(1060., 700.));

    let out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    s.commands.clear();
    let sync_btn = label_rect(&out, "同步尺寸");
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(sync_btn.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let resized_cols = s.commands.iter().find_map(|c| match c {
        Command::TerminalResize { cols, .. } => Some(*cols),
        _ => None,
    });
    assert!(
        resized_cols.is_some_and(|cols| cols >= 110),
        "sync-size should measure full terminal panel width (~120+ cols at 1060px), got {resized_cols:?}"
    );

    // Verify SSH form secrets wipe on submit and changed-host-key confirm uses SshConnectRetrust.
    s.terminal.ssh_form.host = "10.126.4.4".into();
    s.terminal.ssh_form.username = "ops".into();
    s.terminal.ssh_form.password = "plain-secret-pwd".into();
    s.terminal.ssh_form.passphrase = "plain-secret-passphrase".into();
    s.terminal.ssh_form.zeroize_secrets();
    assert!(s.terminal.ssh_form.password.is_empty());
    assert!(s.terminal.ssh_form.passphrase.is_empty());

    // Changed host key modal dispatches SshConnectRetrust (`N1-11`).
    terminal::populate_demo_ssh(&mut s.terminal);
    s.terminal.host_key_prompt.as_mut().unwrap().changed = true;
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    let modal = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    s.commands.clear();
    let confirm = label_rect(&modal, "我已核实变更，信任并连接");
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(confirm.center()),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(matches!(
        &s.commands[..],
        [Command::SshConnectRetrust(req)]
            if req.trust_host_fingerprint.as_deref()
                == Some("SHA256:9xK4mN2pQ7vR8wT1yZ3aB5cD6eF0gH2jL4mN6pQ8rS0")
    ));
}

#[test]
fn close_exit_policy_notifies_daemon_stream_stop_synchronously() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let n = sock.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        req
    });

    let ctx = Context::default();
    let mut s = test_state();
    s.ipc_addr = Some(addr);
    s.ipc_token = Some("exit-sync-token".into());
    s.status.as_mut().unwrap().native_stream_active = true;
    s.cfg.close_behavior = CloseBehavior::ExitUiKeepService;

    s.close(&ctx);
    assert!(s.exiting);
    assert!(!s.status.as_ref().unwrap().native_stream_active);
    let captured = srv.join().unwrap();
    assert!(captured.starts_with("POST /v1/stream/stop HTTP/1.1\r\n"));
    assert!(captured.contains("Authorization: Bearer exit-sync-token\r\n"));
}

fn pending_claim(s: &mut State) -> StreamGeneration {
    s.connect(ConnectMode::Stream);
    let Some(Command::ConnectDevice { generation, .. }) = s.commands.pop() else {
        panic!("missing connect request")
    };
    s.response(Reply::Connected(
        generation,
        "0".into(),
        ConnectMode::Stream,
        ConnectDeviceResponse {
            launched: true,
            route_used: None,
            rtt_ms: None,
            busy_controller_name: None,
            message: "stream:sess-001".into(),
        },
    ));
    assert!(s.toast.as_ref().unwrap().0.contains("等待首帧"));
    assert!(
        matches!(s.commands.pop(), Some(Command::ClaimStreamPlan(g, Some(id))) if g == generation && id == "sess-001")
    );
    generation
}

fn claimed(generation: StreamGeneration, expiry: u64) -> Reply {
    let mut dto = native_stream::tests::sample_dto();
    dto.device_id = "0".into();
    dto.expires_at_ms = expiry;
    Reply::StreamPlan(generation, Some(Box::new(dto)))
}

#[test]
fn same_tick_logout_discards_pending_and_late_stream_plans() {
    let mut s = test_state();
    let g = pending_claim(&mut s);
    s.response(claimed(g, u64::MAX));
    assert!(s.pending_stream_plan.is_some());
    s.response(Reply::LoggedOut);
    assert_ne!(g.login, s.login_generation);
    assert!(s.pending_stream_plan.is_none());
    s.response(claimed(g, u64::MAX));
    s.poll_native_stream(&Context::default());
    assert!(s.active_native_stream.is_none() && s.pending_stream_plan.is_none());
    assert!(!s.logged_in());
}

#[test]
fn same_tick_tray_exit_cancels_queued_plan_and_late_claim() {
    let mut s = test_state();
    let g = pending_claim(&mut s);
    s.response(claimed(g, u64::MAX));
    assert!(s.pending_stream_plan.is_some());
    s.exit_ui();
    assert!(s.exiting && s.pending_stream_plan.is_none());
    assert_ne!(g.claim, s.plan_claim_generation);
    s.response(claimed(g, u64::MAX));
    s.poll_native_stream(&Context::default());
    assert!(s.active_native_stream.is_none() && s.pending_stream_plan.is_none());
}

#[test]
fn stopped_claim_cannot_consume_replacement_even_for_same_device() {
    let mut s = test_state();
    let old = pending_claim(&mut s);
    s.stop_native_stream_sync(TerminationReason::UserDisconnect);
    let new = pending_claim(&mut s);
    s.response(claimed(old, u64::MAX));
    assert!(s.pending_stream_plan.is_none());
    s.response(claimed(new, u64::MAX));
    assert_eq!(s.pending_stream_plan.as_ref().unwrap().0, new);
}

#[test]
fn expired_plan_and_changed_target_are_rejected_before_spawn() {
    for expired in [true, false] {
        let mut s = test_state();
        let g = pending_claim(&mut s);
        s.response(claimed(g, if expired { 0 } else { u64::MAX }));
        if !expired {
            s.selected = Some("1".into());
        }
        s.poll_native_stream(&Context::default());
        assert!(s.active_native_stream.is_none() && s.pending_stream_plan.is_none());
        assert!(
            matches!(&s.commands[..], [Command::StopNativeStream(Some(id))] if id == "sess-001")
        );
        assert_eq!(
            s.notifications
                .front()
                .is_some_and(|msg| msg.contains("已过期")),
            expired
        );
    }
}

#[test]
fn terminal_allowlist_rejects_invalid_drafts_and_round_trips_on_save() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    assert!(!s.cfg.terminal.enabled);
    s.page = Page::Settings;
    s.settings.tab = 1;
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(960., 1900.))),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    let out = frame(&mut s, vec![]);
    let save = label_rect(&out, "保存更改").center();
    for invalid in ["device id", ",,", "*"] {
        s.settings.terminal_sources_input = invalid.into();
        frame(&mut s, click(save));
        assert!(!s.settings.error.is_empty() && s.commands.is_empty());
    }
    s.settings.terminal_sources_input = " one-1, Two_2\r\none-1,three ".into();
    frame(&mut s, click(save));
    assert!(
        matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.terminal.allowed_source_device_ids == ["one-1", "Two_2", "three"])
    );
    s.response(Reply::Saved);
    s.commands.clear();
    frame(&mut s, vec![]);
    assert_eq!(s.settings.terminal_sources_input, "one-1, Two_2, three");
    s.settings.terminal_sources_input.clear();
    frame(&mut s, click(save));
    assert!(
        matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.terminal.allowed_source_device_ids.is_empty())
    );
}

#[test]
fn outgoing_terminal_uses_peer_readiness_with_local_access_off() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.open_device_terminal(Some("0".into()));
    assert!(!s.cfg.terminal.enabled);
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1060., 700.))),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    s.devices[0].terminal_ready = false;
    let out = frame(&mut s, vec![]);
    let open = label_rect(&out, "连接应急终端").center();
    s.commands.clear();
    frame(&mut s, click(open));
    assert!(s.commands.is_empty());
    s.devices[0].terminal_ready = true;
    frame(&mut s, vec![]);
    frame(&mut s, click(open));
    assert!(
        matches!(&s.commands[..], [Command::OpenPeerTerminal {device_id,..}] if device_id == "0")
    );
}

#[test]
fn tcp_mode_preserves_but_disables_udp_options_and_saves_relay_limit() {
    use moondrop_core::config::MeshTransportMode;
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    s.settings.tab = 3;
    s.cfg.mesh_enable_kcp_proxy = true;
    s.cfg.mesh_enable_udp_fec = true;
    s.cfg.allow_cloud_relay_emergency = true;
    s.cfg.coord_urls = vec!["https://coord.example.com".into()];
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 1200.))),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    let out = frame(&mut s, vec![]);
    let tcp = label_rect(&out, "TCP/BGP 抗限速");
    assert!(!tcp.intersects(label_rect(&out, "UDP 优先（默认）")));
    let limit = out
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text().strip_suffix(" Mbps")?.parse::<f64>() == Ok(12.) => {
                Some(t.galley.text())
            }
            _ => None,
        })
        .expect("expected relay limit in Mbps");
    assert!(!label_rect(&out, "应急中继视频码率上限").intersects(label_rect(&out, limit)));
    frame(&mut s, click(tcp.center()));
    let out = frame(&mut s, vec![]);
    for title in [
        "强制走 BGP 中继",
        "KCP 文件加速代理",
        "组网 UDP FEC（实验）",
    ] {
        let label = label_rect(&out, title);
        let switch = out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t)
                    if matches!(t.galley.text(), "开" | "关")
                        && (t.pos.y - label.top()).abs() < 22. =>
                {
                    Some(t.pos + vec2(38., 8.))
                }
                _ => None,
            })
            .unwrap();
        frame(&mut s, click(switch));
    }
    frame(&mut s, click(label_rect(&out, "保存更改").center()));
    let [Command::SaveSettings(cfg)] = &s.commands[..] else {
        panic!("missing network settings")
    };
    assert_eq!(
        cfg.mesh_transport_mode,
        MeshTransportMode::TcpBgpAntiThrottle
    );
    assert!(cfg.mesh_force_bgp_relay);
    assert!(cfg.mesh_enable_kcp_proxy && cfg.mesh_enable_udp_fec);
    assert!(!cfg.effective_mesh_kcp_proxy() && !cfg.effective_mesh_udp_fec());
    assert_eq!(cfg.cloud_relay_max_bitrate_kbps, 12_000);
}

#[test]
fn manual_fec_and_auto_route_selection_save_distinct_values() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    s.page = Page::Settings;
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 1100.))),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };
    for (choice, expected) in [("手动", Some(10)), ("自动按路由 10/15/25/30%", None)] {
        let out = frame(&mut s, vec![]);
        frame(&mut s, click(label_rect(&out, choice).center()));
        assert!(
            matches!(&s.commands[..], [Command::SaveSettings(cfg)] if cfg.stream.fec_percentage == expected)
        );
        s.commands.clear();
        s.response(Reply::Saved);
    }
}

#[test]
fn late_connect_after_logout_does_not_request_a_new_plan() {
    let mut s = test_state();
    s.connect(ConnectMode::Stream);
    let Some(Command::ConnectDevice { generation, .. }) = s.commands.pop() else {
        panic!("missing connect")
    };
    s.send(Command::Logout);
    s.response(Reply::Connected(
        generation,
        "0".into(),
        ConnectMode::Stream,
        ConnectDeviceResponse {
            launched: true,
            route_used: None,
            rtt_ms: None,
            busy_controller_name: None,
            message: "stream:old".into(),
        },
    ));
    assert!(
        matches!(&s.commands[..], [Command::Logout, Command::StopNativeStream(Some(id))] if id == "old")
    );
}

#[test]
fn unverified_mesh_route_does_not_render_as_direct() {
    let ctx = Context::default();
    install(&ctx);
    ctx.set_embed_viewports(true);
    let mut s = test_state();
    s.bar.manual_visible = true;
    s.cfg.allow_cloud_relay_emergency = true;
    s.response(Reply::Probed(
        "0".into(),
        vec![probed_route("Mesh（未验证）", true, 28)],
    ));
    assert_eq!(s.route_label("0"), Some("路线未验证 · 28ms"));
    let out = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 44.))),
            ..Default::default()
        },
        |ctx| dropzone::show(ctx, &mut s),
    );
    assert!(!label_rect(&out, "路线未验证").intersects(label_rect(&out, "1080P · 60fps · 12M")));
}

#[test]
fn stream_lease_lifecycle_confirms_first_frame_renews_ignores_stale_and_stops_on_close_or_logout() {
    let mut s = test_state();
    let t0 = Instant::now();

    // Armed session tracker waits for real first_frame_presented; nothing sent prematurely.
    s.stream_lease = Some(native_stream::StreamLeaseTracker::new("sess-live".into()));
    s.tick_stream_lease(t0 + Duration::from_secs(10));
    assert!(
        s.commands.is_empty(),
        "must not renew lease before real first frame is presented"
    );

    // Real first_frame_presented dispatches first_frame_confirmed=true immediately.
    s.on_stream_first_frame_presented("sess-live", t0);
    assert!(matches!(
        &s.commands[..],
        [Command::RenewStreamLease {
            session_id,
            first_frame_confirmed: true,
        }] if session_id == "sess-live"
    ));
    s.commands.clear();

    // Duplicate first-frame callback is idempotent; no extra immediate request before 5s.
    s.on_stream_first_frame_presented("sess-live", t0 + Duration::from_secs(1));
    s.tick_stream_lease(t0 + Duration::from_secs(4));
    assert!(s.commands.is_empty());

    // Stale responses/errors for another session_id are completely ignored.
    s.response(Reply::StreamLeaseRenewed {
        session_id: "sess-stale".into(),
        first_frame_confirmed: true,
    });
    assert!(!s.stream_lease.as_ref().unwrap().first_frame_acked);
    let notif_before = s.notifications.len();
    s.update(Update::StreamLeaseError {
        session_id: "sess-stale".into(),
        reason: "串流会话已失效".into(),
    });
    assert_eq!(s.notifications.len(), notif_before);

    // Matching first-frame ack is accepted.
    s.response(Reply::StreamLeaseRenewed {
        session_id: "sess-live".into(),
        first_frame_confirmed: true,
    });
    assert!(s.stream_lease.as_ref().unwrap().first_frame_acked);

    // At +5s and +10s, periodic keepalive sends first_frame_confirmed=false.
    s.tick_stream_lease(t0 + Duration::from_secs(5));
    assert!(matches!(
        &s.commands[..],
        [Command::RenewStreamLease {
            session_id,
            first_frame_confirmed: false,
        }] if session_id == "sess-live"
    ));
    s.response(Reply::StreamLeaseRenewed {
        session_id: "sess-live".into(),
        first_frame_confirmed: false,
    });
    assert_eq!(s.stream_lease.as_ref().unwrap().renewals_acked, 1);
    s.commands.clear();

    s.tick_stream_lease(t0 + Duration::from_secs(10));
    assert!(matches!(
        &s.commands[..],
        [Command::RenewStreamLease {
            session_id,
            first_frame_confirmed: false,
        }] if session_id == "sess-live"
    ));

    // Closing the stream window clears lease & drops any queued RenewStreamLease immediately.
    s.control_stream_window(StreamWindowAction::Close);
    assert!(s.stream_lease.is_none());
    assert!(!s
        .commands
        .iter()
        .any(|c| matches!(c, Command::RenewStreamLease { .. })));
    s.commands.clear();
    s.tick_stream_lease(t0 + Duration::from_secs(20));
    assert!(s.commands.is_empty());

    // Logout also halts renewals immediately and discards queued renewals.
    s.stream_lease = Some(native_stream::StreamLeaseTracker::new("sess-2".into()));
    s.on_stream_first_frame_presented("sess-2", t0);
    assert_eq!(s.commands.len(), 1);
    s.send(Command::Logout);
    assert!(s.stream_lease.is_none());
    assert!(matches!(&s.commands[..], [Command::Logout]));
    s.commands.clear();
    s.tick_stream_lease(t0 + Duration::from_secs(10));
    assert!(s.commands.is_empty());
}

#[test]
fn clipboard_policy_settings_render_defaults_and_save_round_trip() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    assert_eq!(
        s.clipboard_policy,
        ClipboardPolicyDto {
            allow_clipboard_read: false,
            allow_clipboard_write: false,
        }
    );

    s.page = Page::Settings;
    s.settings.tab = 1;
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 2050.));
    let frame = |s: &mut State, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| s.render(ctx),
        )
    };

    let out = frame(&mut s, vec![]);
    let read_lbl = label_rect(&out, "允许远端读取本机剪贴板");
    let write_lbl = label_rect(&out, "允许远端写入本机剪贴板");
    assert!(screen.contains_rect(read_lbl));
    assert!(screen.contains_rect(write_lbl));

    let switch_for = |out: &FullOutput, lbl: Rect| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t)
                    if matches!(t.galley.text(), "开" | "关")
                        && (t.pos.y - lbl.top()).abs() < 26. =>
                {
                    Some(t.pos + vec2(38., 8.))
                }
                _ => None,
            })
            .expect("missing toggle switch for clipboard row")
    };

    // Toggle only allow_clipboard_read -> true, save emits SaveClipboardPolicy.
    let read_switch = switch_for(&out, read_lbl);
    let save_btn = label_rect(&out, "保存更改").center();
    frame(&mut s, click(read_switch));
    s.commands.clear();
    frame(&mut s, click(save_btn));
    assert!(matches!(
        &s.commands[..],
        [Command::SaveClipboardPolicy(policy)]
            if policy.allow_clipboard_read && !policy.allow_clipboard_write
    ));
    s.response(Reply::ClipboardPolicySaved(ClipboardPolicyDto {
        allow_clipboard_read: true,
        allow_clipboard_write: false,
    }));
    assert!(s.saving_clipboard.is_none());
    assert!(s.clipboard_policy.allow_clipboard_read);
    assert!(!s.clipboard_policy.allow_clipboard_write);

    // Sync from daemon GET /v1/settings/clipboard updates local state & toggles write.
    s.response(Reply::ClipboardPolicy(ClipboardPolicyDto {
        allow_clipboard_read: true,
        allow_clipboard_write: true,
    }));
    assert!(s.clipboard_policy.allow_clipboard_read && s.clipboard_policy.allow_clipboard_write);

    // Editing both DaemonConfig (terminal allowlist) and clipboard policy dispatches both saves.
    s.commands.clear();
    let out2 = frame(&mut s, vec![]);
    let write_switch = switch_for(&out2, label_rect(&out2, "允许远端写入本机剪贴板"));
    frame(&mut s, click(write_switch));
    s.settings.terminal_sources_input = "dev-a".into();
    frame(&mut s, click(save_btn));
    assert!(matches!(
        &s.commands[..],
        [
            Command::SaveSettings(cfg),
            Command::SaveClipboardPolicy(policy)
        ] if cfg.terminal.allowed_source_device_ids == ["dev-a"]
            && policy.allow_clipboard_read
            && !policy.allow_clipboard_write
    ));
}

#[test]
fn pure_controller_device_shows_badge_and_disables_all_host_actions() {
    let ctx = Context::default();
    install(&ctx);
    let mut s = test_state();
    let android = DeviceSummary {
        policy_gen: 2,
        proof_pubkey_b64: None,
        capabilities: Some(DeviceCapabilities::android_controller_v1()),
        device_id: "android-phone".into(),
        name: "Pixel 9 主控手机".into(),
        os: "Android".into(),
        cert_sha256: String::new(),
        mesh_ipv4: "10.126.0.9".into(),
        mesh_ip: Some("10.126.0.9".into()),
        public_ipv4: None,
        ipv6_addrs: vec![],
        lan_addrs: vec![],
        mac_addrs: vec![],
        transfer_port: 0,
        session_state: SessionState::Active,
        capture_online: false,
        capture_port: 0,
        capture_busy: false,
        active_controller_device_id: None,
        active_controller_name: None,
        terminal_ready: false,
        allow_control: false,
        allow_file_drop: false,
        wol_enabled: false,
        online: true,
        last_seen: 0,
    };

    // Auto-selection prefers a hostable device even when a pure controller comes first.
    let mut mixed = vec![android.clone()];
    mixed.extend(s.devices.clone());
    s.selected = None;
    s.devices_updated(mixed);
    assert_eq!(s.selected.as_deref(), Some("0"));

    // Select the pure-controller peer explicitly and verify ZERO host dials occur.
    s.selected = Some("android-phone".into());
    s.commands.clear();
    s.probe_selection(&ctx);
    s.connect(ConnectMode::Stream);
    s.connect(ConnectMode::Pair);
    s.connect(ConnectMode::Terminal);
    s.drop_files(vec!["sample.txt".into()]);
    s.sync_push_clipboard();
    s.sync_pull_clipboard();
    s.trigger_power(&ctx, RemotePowerAction::LockScreen);
    s.hotkey(&ctx, HotkeyAction::SendRemoteCtrlAltDel);
    shared_drive::refresh(&mut s);
    shared_drive::upload_paths(&mut s, vec!["sample.txt".into()]);
    assert!(
        s.commands.is_empty(),
        "pure-controller target must never emit host dial commands, got {} commands",
        s.commands.len()
    );

    // Devices page renders 纯主控端 badge and hides/disables host-only controls.
    let screen = Rect::from_min_size(Pos2::ZERO, vec2(1060., 700.));
    let dev_out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(screen.contains_rect(label_rect(&dev_out, "纯主控端")));
    assert!(screen.contains_rect(label_rect(&dev_out, "纯主控端 · 不可被控")));
    assert!(screen.contains_rect(label_rect(&dev_out, "纯主控端设备信息")));
    for forbidden in [
        "连接远程桌面  →",
        "独立虚拟屏",
        "打开共享文件空间",
        "远程锁屏 / 重启",
    ] {
        assert!(
            !dev_out.shapes.iter().any(|shape| {
                matches!(&shape.shape, Shape::Text(t) if t.galley.text() == forbidden)
            }),
            "host-only action {forbidden} must not appear for pure-controller peer"
        );
    }

    // Shared Drive & Transfers views show 纯主控端 notice and never emit upload/list commands.
    s.page = Page::SharedDrive;
    s.files_tab = 0;
    s.commands.clear();
    let sd_out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(screen.contains_rect(label_rect(&sd_out, "纯主控端")));
    assert!(s.commands.is_empty());

    s.files_tab = 1;
    let tx_out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(screen.contains_rect(label_rect(&tx_out, "纯主控端")));

    // Terminal view disables opening ConPTY on pure-controller peer.
    s.page = Page::Terminal;
    s.terminal.ssh_profiles_loaded = true;
    s.terminal.peer_device_id = Some("android-phone".into());
    let term_out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(screen.contains_rect(label_rect(&term_out, "纯主控端")));
    let open_btn = label_rect(&term_out, "连接应急终端").center();
    s.commands.clear();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: click(open_btn),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(s.commands.is_empty());

    // Settings Tab 1 (Sleep Management) displays 纯主控端 badge instead of remote power-policy dial.
    s.page = Page::Settings;
    s.settings.tab = 1;
    let set_screen = Rect::from_min_size(Pos2::ZERO, vec2(960., 2100.));
    let set_out = ctx.run(
        RawInput {
            screen_rect: Some(set_screen),
            ..Default::default()
        },
        |ctx| s.render(ctx),
    );
    assert!(set_screen.contains_rect(label_rect(
        &set_out,
        "纯主控端 · 仅发起控制，无需配置休眠策略"
    )));
}
