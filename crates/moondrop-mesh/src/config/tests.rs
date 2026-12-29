use super::*;
use crate::MeshRelay;

fn fixture() -> MeshDesiredConfig {
    MeshDesiredConfig::new("moondrop-qa", "test-secret-42", Some("10.77.0.2/24".into()))
}

#[test]
fn u_m01_order_identity_flags_and_redaction() {
    let mut cfg = fixture();
    cfg.relays = [
        (20, "tcp://[2001:db8::5]:11010"),
        (10, "udp://192.0.2.1:21010"),
        (20, "tcp://192.0.2.1:21010"),
    ]
    .into_iter()
    .map(|(priority, uri)| MeshRelay {
        priority,
        uri: uri.into(),
    })
    .collect();
    for allow in [false, true] {
        cfg.allow_cloud_relay_emergency = allow;
        let parsed = cfg.prepare().unwrap().loader;
        let identity = parsed.get_network_identity();
        assert_eq!(identity.network_name, cfg.network_name);
        assert_eq!(identity.network_secret.as_deref(), Some("test-secret-42"));
        assert_eq!(parsed.get_ipv4().unwrap().to_string(), "10.77.0.2/24");
        assert_eq!(parsed.get_inst_name(), NAME);
        assert!(!parsed.get_dhcp());
        let flags = parsed.get_flags();
        assert_eq!(flags.dev_name, NAME);
        assert_eq!(flags.p2p_only, !allow);
        assert_eq!(flags.data_compress_algo, CompressionAlgoPb::None as i32);
        assert_eq!(parsed.get_listeners().unwrap().len(), 4);
        assert_eq!(parsed.get_stun_servers().unwrap(), UDP);
        assert_eq!(parsed.get_tcp_stun_servers().unwrap(), TCP);
        assert_eq!(parsed.get_stun_servers_v6().unwrap(), V6);
        let peers: Vec<_> = parsed
            .get_peers()
            .into_iter()
            .map(|p| p.uri.to_string())
            .collect();
        assert_eq!(
            peers,
            [
                "udp://192.0.2.1:21010",
                "tcp://192.0.2.1:21010",
                "udp://[2001:db8::5]:11010",
                "tcp://[2001:db8::5]:11010"
            ]
        );
        let raw = toml::to_string(&cfg.document().unwrap()).unwrap();
        assert!(!raw.contains("rpc_portal") && !raw.contains("data_compress_algo"));
        assert!(!format!("{cfg:?} {identity:?}").contains("test-secret-42"));
    }
}

#[test]
fn u_m01_invalid_and_missing_input() {
    let mut cfg = fixture();
    cfg.assigned_ipv4 = None;
    assert!(matches!(cfg.prepare(), Err(MeshError::MissingAddress)));
    cfg.assigned_ipv4 = Some("not-an-address".into());
    assert!(cfg.prepare().is_err());
    for uri in [
        "",
        "tcp://",
        "udp://x:0",
        "udp://user:pass@host:42",
        "wg://host:42",
    ] {
        let mut cfg = fixture();
        cfg.relays.push(MeshRelay {
            priority: 10,
            uri: uri.into(),
        });
        assert!(cfg.prepare().is_err());
    }
    let cfg = fixture();
    let loader = cfg.prepare().unwrap().loader;
    let mut flags = loader.get_flags();
    flags.data_compress_algo = 0;
    loader.set_flags(flags);
    assert!(cfg.check(loader).is_err());
}

#[test]
fn u_m01_headless_is_local_only() {
    let mut cfg = fixture();
    cfg.no_tun = true;
    let parsed = cfg.prepare().unwrap().loader;
    assert!(parsed.get_flags().no_tun && parsed.get_flags().disable_upnp);
    assert_eq!(parsed.get_listeners().unwrap().len(), 1);
    assert!(parsed.get_stun_servers().unwrap().is_empty());
    assert!(parsed.get_tcp_stun_servers().unwrap().is_empty());
    assert!(parsed.get_stun_servers_v6().unwrap().is_empty());
    cfg.relays.push(MeshRelay {
        priority: 10,
        uri: "tcp://192.0.2.1:11010".into(),
    });
    assert!(cfg.prepare().is_err());
}

#[test]
fn u_m01_custom_and_fallback_stun_endpoints() {
    let mut cfg = fixture();
    cfg.stun_udp = vec![
        " stun-a.example.com:3478 ".into(),
        "198.51.100.10:3479".into(),
        "stun-a.example.com:3478".into(),
    ];
    cfg.stun_tcp = vec!["tcp-stun.example.com:3478".into()];
    cfg.stun_ipv6 = vec![
        "[2001:db8::99]:3478".into(),
        "v6-stun.example.com:19302".into(),
    ];
    let parsed = cfg.prepare().unwrap().loader;
    assert_eq!(
        parsed.get_stun_servers().unwrap(),
        ["stun-a.example.com:3478", "198.51.100.10:3479"]
    );
    assert_eq!(
        parsed.get_tcp_stun_servers().unwrap(),
        ["tcp-stun.example.com:3478"]
    );
    assert_eq!(
        parsed.get_stun_servers_v6().unwrap(),
        ["[2001:db8::99]:3478", "v6-stun.example.com:19302"]
    );

    // Clearing individual lists falls back safely to defaults for those lists only.
    cfg.stun_tcp.clear();
    let fallback = cfg.prepare().unwrap().loader;
    assert_eq!(
        fallback.get_stun_servers().unwrap(),
        ["stun-a.example.com:3478", "198.51.100.10:3479"]
    );
    assert_eq!(fallback.get_tcp_stun_servers().unwrap(), TCP);
    assert_eq!(
        fallback.get_stun_servers_v6().unwrap(),
        ["[2001:db8::99]:3478", "v6-stun.example.com:19302"]
    );

    // Invalid entries fail closed.
    for bad in [
        "",
        "   ",
        "stun.example.com",
        "stun.example.com:0",
        "udp://stun.example.com:3478",
        "txt:stun.example.com",
        "user:pass@stun.example.com:3478",
        "stun.example.com:3478/path",
        "127.0.0.1:3478",
        "[2001:db8::1]:3478",
    ] {
        let mut invalid = fixture();
        invalid.stun_udp = vec![bad.into()];
        assert_eq!(
            invalid.prepare().err(),
            Some(MeshError::InvalidConfig),
            "{bad}"
        );
    }
    let mut bad_v6 = fixture();
    bad_v6.stun_ipv6 = vec!["198.51.100.10:3478".into()];
    assert_eq!(bad_v6.prepare().err(), Some(MeshError::InvalidConfig));
}

#[test]
fn u_m01_stun_domain_normalization_and_ipv4_mapped_v6_rejection() {
    let mut cfg = fixture();
    cfg.stun_udp = vec![
        "STUN.Example.COM:3478".into(),
        "stun.example.com:3478".into(),
        "Stun-2.Example.Net:19302".into(),
    ];
    cfg.stun_tcp = vec!["TCP.Example.ORG:3478".into(), "tcp.example.org:3478".into()];
    cfg.stun_ipv6 = vec![
        "V6.Example.COM:3478".into(),
        "v6.example.com:3478".into(),
        "[2001:DB8::99]:3478".into(),
    ];
    let parsed = cfg.prepare().unwrap().loader;
    assert_eq!(
        parsed.get_stun_servers().unwrap(),
        ["stun.example.com:3478", "stun-2.example.net:19302"]
    );
    assert_eq!(
        parsed.get_tcp_stun_servers().unwrap(),
        ["tcp.example.org:3478"]
    );
    assert_eq!(
        parsed.get_stun_servers_v6().unwrap(),
        ["v6.example.com:3478", "[2001:db8::99]:3478"]
    );

    // Reject IPv4-mapped IPv6 addresses in IPv6 STUN list (loopback and public).
    for mapped in ["[::ffff:127.0.0.1]:3478", "[::ffff:8.8.8.8]:3478"] {
        let mut invalid = fixture();
        invalid.stun_ipv6 = vec![mapped.into()];
        assert_eq!(
            invalid.prepare().err(),
            Some(MeshError::InvalidConfig),
            "{mapped}"
        );
    }

    // Reject opaque host punctuation and malformed DNS labels.
    for bad in [
        "bad,host:3478",
        "bad$host:3478",
        "bad_host.example.com:3478",
        ".stun.example.com:3478",
        "stun.example.com.:3478",
        "-stun.example.com:3478",
        "stun-.example.com:3478",
        "stun.-bad.example.com:3478",
        "stun..example.com:3478",
    ] {
        let mut invalid = fixture();
        invalid.stun_udp = vec![bad.into()];
        assert_eq!(
            invalid.prepare().err(),
            Some(MeshError::InvalidConfig),
            "{bad}"
        );
    }
}

#[test]
fn udp_defaults_allow_peer_kcp_input_only() {
    let cfg = fixture();
    assert_eq!(cfg.transport_mode, MeshTransportMode::UdpPreferred);
    assert!(!cfg.force_bgp_relay && !cfg.enable_kcp_proxy && !cfg.enable_udp_fec);
    let flags = cfg.prepare().unwrap().loader.get_flags();
    assert_eq!(flags.default_protocol, "udp");
    assert!(flags.latency_first && flags.need_p2p && flags.p2p_only);
    assert!(!flags.disable_p2p && !flags.enable_udp_fec);
    assert!(!flags.enable_kcp_proxy && !flags.disable_kcp_input && flags.disable_relay_kcp);
}

#[test]
fn udp_proxy_and_fec_are_independent() {
    for kcp in [false, true] {
        for fec in [false, true] {
            let mut cfg = fixture();
            cfg.enable_kcp_proxy = kcp;
            cfg.enable_udp_fec = fec;
            let flags = cfg.prepare().unwrap().loader.get_flags();
            assert_eq!(flags.enable_kcp_proxy, kcp);
            assert_eq!(flags.disable_relay_kcp, !kcp);
            assert!(!flags.disable_kcp_input);
            assert_eq!(flags.enable_udp_fec, fec);
            assert!(!flags.enable_udp_fec_kcp && !flags.enable_udp_fec_quic);
        }
    }
}

#[test]
fn tcp_suppresses_udp_options_without_forcing_relay() {
    let mut cfg = fixture();
    cfg.transport_mode = MeshTransportMode::TcpBgpAntiThrottle;
    cfg.enable_kcp_proxy = true;
    cfg.enable_udp_fec = true;
    cfg.allow_cloud_relay_emergency = true;
    cfg.relays.push(MeshRelay {
        priority: 1,
        uri: "udp://192.0.2.1:11010".into(),
    });
    let loader = cfg.prepare().unwrap().loader;
    let flags = loader.get_flags();
    assert_eq!(flags.default_protocol, "tcp");
    assert!(flags.latency_first && flags.need_p2p && !flags.disable_p2p);
    assert!(!flags.enable_kcp_proxy && flags.disable_kcp_input && flags.disable_relay_kcp);
    assert!(!flags.enable_udp_fec);
    let peers = loader.get_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].uri.as_str(), "tcp://192.0.2.1:11010");
}

#[test]
fn forced_relay_requires_permission_and_configured_relay_in_both_modes() {
    for mode in [
        MeshTransportMode::UdpPreferred,
        MeshTransportMode::TcpBgpAntiThrottle,
    ] {
        let mut cfg = fixture();
        cfg.transport_mode = mode;
        cfg.force_bgp_relay = true;
        cfg.allow_cloud_relay_emergency = true;
        assert_eq!(cfg.prepare().err(), Some(MeshError::InvalidConfig));
        cfg.relays.push(MeshRelay {
            priority: 1,
            uri: "tcp://192.0.2.1:11010".into(),
        });
        cfg.allow_cloud_relay_emergency = false;
        assert_eq!(cfg.prepare().err(), Some(MeshError::InvalidConfig));
        cfg.allow_cloud_relay_emergency = true;
        let flags = cfg.prepare().unwrap().loader.get_flags();
        assert!(flags.disable_p2p && !flags.need_p2p && !flags.p2p_only);
    }
}

#[test]
fn headless_isolation_overrides_all_transport_preferences() {
    for mode in [
        MeshTransportMode::UdpPreferred,
        MeshTransportMode::TcpBgpAntiThrottle,
    ] {
        let mut cfg = fixture();
        cfg.no_tun = true;
        cfg.transport_mode = mode;
        cfg.force_bgp_relay = true;
        cfg.enable_kcp_proxy = true;
        cfg.enable_udp_fec = true;
        cfg.allow_cloud_relay_emergency = true;
        let loader = cfg.prepare().unwrap().loader;
        let flags = loader.get_flags();
        assert_eq!(flags.default_protocol, "udp");
        assert!(flags.need_p2p && !flags.disable_p2p && flags.p2p_only);
        assert!(!flags.enable_kcp_proxy && flags.disable_kcp_input && flags.disable_relay_kcp);
        assert!(!flags.enable_udp_fec && !flags.enable_ipv6);
        assert!(flags.disable_udp_hole_punching && flags.disable_sym_hole_punching);
        assert!(flags.disable_tcp_hole_punching && flags.disable_upnp);
        assert_eq!(
            loader.get_listeners().unwrap()[0].as_str(),
            "tcp://127.0.0.1:11010"
        );
    }
}

#[test]
fn check_rejects_individual_flag_changes() {
    let cfg = fixture();
    let loader = cfg.prepare().unwrap().loader;
    let original = loader.get_flags();
    macro_rules! reject {
        ($($field:ident = $value:expr),+ $(,)?) => {
            $(
                let mut flags = original.clone();
                flags.$field = $value;
                loader.set_flags(flags);
                assert_eq!(cfg.check(loader.clone()).err(), Some(MeshError::InvalidConfig), stringify!($field));
            )+
        };
    }
    reject!(
        dev_name = "other".into(),
        no_tun = !original.no_tun,
        use_smoltcp = !original.use_smoltcp,
        enable_encryption = false,
        encryption_algorithm = "other".into(),
        default_protocol = "tcp".into(),
        enable_ipv6 = false,
        latency_first = false,
        need_p2p = false,
        disable_p2p = true,
        p2p_only = false,
        bind_device = true,
        multi_thread = false,
        disable_udp_hole_punching = true,
        disable_sym_hole_punching = true,
        disable_tcp_hole_punching = true,
        disable_upnp = !original.disable_upnp,
        enable_kcp_proxy = true,
        enable_udp_fec = true,
        enable_udp_fec_kcp = true,
        enable_udp_fec_quic = true,
        enable_quic_proxy = true,
        disable_kcp_input = true,
        disable_quic_input = false,
        disable_relay_kcp = false,
        disable_relay_quic = false,
        enable_udp_broadcast_relay = true,
    );
}

#[test]
fn legacy_mode_only_yields_to_explicit_userspace() {
    let mut cfg = fixture();
    let platform = if cfg!(windows) {
        MeshExecutionMode::WindowsTun
    } else {
        MeshExecutionMode::AndroidUserspace
    };
    assert_eq!(cfg.effective_execution_mode(), platform);
    cfg.no_tun = true;
    assert_eq!(
        cfg.effective_execution_mode(),
        MeshExecutionMode::IsolatedLoopbackTest
    );
    cfg.execution_mode = Some(MeshExecutionMode::WindowsTun);
    assert_eq!(
        cfg.effective_execution_mode(),
        MeshExecutionMode::IsolatedLoopbackTest
    );
    cfg.execution_mode = Some(MeshExecutionMode::AndroidUserspace);
    assert_eq!(
        cfg.effective_execution_mode(),
        MeshExecutionMode::AndroidUserspace
    );
    cfg.no_tun = false;
    cfg.execution_mode = Some(MeshExecutionMode::IsolatedLoopbackTest);
    assert!(cfg.prepare().unwrap().loader.get_flags().no_tun);
    for host in [
        "localhost",
        "127.0.0.2",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "192.0.2.1",
    ] {
        cfg.relays = vec![MeshRelay {
            priority: 1,
            uri: format!("tcp://{host}:1234"),
        }];
        assert_eq!(cfg.prepare().err(), Some(MeshError::InvalidConfig));
    }
}

#[test]
fn userspace_preserves_outer_network_without_system_routes() {
    let mut cfg = fixture();
    cfg.execution_mode = Some(MeshExecutionMode::AndroidUserspace);
    cfg.relays.push(MeshRelay {
        priority: 1,
        uri: "tcp://[2001:db8::4]:11010".into(),
    });
    cfg.stun_udp.push("stun.example.net:1234".into());
    for legacy in [false, true] {
        cfg.no_tun = legacy;
        let loader = cfg.prepare().unwrap().loader;
        let flags = loader.get_flags();
        assert!(flags.no_tun && flags.use_smoltcp && flags.disable_upnp);
        assert!(
            flags.enable_ipv6
                && !flags.disable_udp_hole_punching
                && !flags.disable_sym_hole_punching
        );
        assert!(
            !flags.disable_tcp_hole_punching
                && !flags.enable_exit_node
                && !flags.proxy_forward_by_system
        );
        assert!(loader.get_routes().unwrap_or_default().is_empty());
        assert!(loader.get_proxy_cidrs().is_empty() && loader.get_exit_nodes().is_empty());
        assert_eq!(loader.get_peers().len(), 2);
        assert_eq!(loader.get_listeners().unwrap().len(), 4);
        assert_eq!(
            loader.get_stun_servers().unwrap(),
            ["stun.example.net:1234"]
        );
        assert_eq!(loader.get_tcp_stun_servers().unwrap(), TCP);
        assert_eq!(loader.get_stun_servers_v6().unwrap(), V6);
        let mut bad = flags;
        bad.no_tun = false;
        loader.set_flags(bad);
        assert_eq!(cfg.check(loader).err(), Some(MeshError::InvalidConfig));
    }
    cfg.transport_mode = MeshTransportMode::TcpBgpAntiThrottle;
    cfg.force_bgp_relay = true;
    assert_eq!(cfg.prepare().err(), Some(MeshError::InvalidConfig));
    cfg.allow_cloud_relay_emergency = true;
    let loader = cfg.prepare().unwrap().loader;
    assert_eq!(loader.get_peers().len(), 1);
    let flags = loader.get_flags();
    assert!(flags.disable_p2p && !flags.need_p2p && !flags.p2p_only);
    assert_eq!(flags.default_protocol, "tcp");
}
