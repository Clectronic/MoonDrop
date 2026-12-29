use sha2::{Digest, Sha256};
use std::{
    env,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn find_fxc() -> PathBuf {
    if let Ok(path) = env::var("FXC_EXE") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return p;
        }
    }
    let preferred =
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\fxc.exe");
    if preferred.is_file() {
        return preferred;
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("fxc.exe"))
            .filter(|p| p.is_file())
            .collect();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return latest;
        }
    }
    PathBuf::from("fxc.exe")
}

fn shader(fxc: &Path, out: &Path, kind: &str, variant: u8, header: &mut String) {
    let name = format!("{kind}{variant}");
    let path = out.join(format!("{name}.cso"));
    let result = Command::new(fxc)
        .args([
            "/nologo",
            "/WX",
            "/O3",
            "/T",
            &format!("{kind}_5_0"),
            "/E",
            "main",
            "/D",
            &format!("LAYOUT={variant}"),
            "/Fo",
        ])
        .arg(&path)
        .arg(format!("shaders/{kind}.hlsl"))
        .status()
        .expect("Windows SDK fxc.exe");
    assert!(result.success(), "shader {name} failed to compile");
    writeln!(header, "static const unsigned char {name}[]={{").unwrap();
    for row in fs::read(&path).unwrap().chunks(32) {
        for byte in row {
            write!(header, "{byte},").unwrap();
        }
        header.push('\n');
    }
    header.push_str("};\n");
}

fn patch(source: &mut String, before: &str, after: &str) {
    assert_eq!(
        source.matches(before).count(),
        1,
        "protocol anchor drift: {before}"
    );
    *source = source.replacen(before, after, 1);
}

fn ordered(source: &str, anchors: &[&str]) {
    let mut rest = source;
    for anchor in anchors {
        rest = rest
            .split_once(anchor)
            .unwrap_or_else(|| panic!("missing or misplaced: {anchor}"))
            .1;
    }
}

fn patch_pairing(mut src: String) -> String {
    patch(
        &mut src,
        "#include <ctype.h>",
        "#include \"md_protocol.h\"\n#include <ctype.h>",
    );
    patch(
        &mut src,
        "    PPLT_PRIVATE_KEY clientKey;",
        "    PPLT_PRIVATE_KEY clientKey;\n    MdPairSignFn sign;\n    MdPairActiveFn active;\n    void *sign_ctx;",
    );
    // Retain the upstream entry point for binary compatibility. The player always
    // passes a callback (including PEM), and leaves clientKeyPem NULL.
    patch(
        &mut src,
        "PPAIRING_CONTEXT LiAllocatePairingContext(const PAIRING_CONFIG* config) {",
        r#"PPAIRING_CONTEXT LiAllocatePairingContext(const PAIRING_CONFIG* config) {
    return md_allocate_pairing(config, NULL, NULL, NULL);
}

PPAIRING_CONTEXT md_allocate_pairing(const PAIRING_CONFIG* config, MdPairSignFn sign, MdPairActiveFn active, void *sign_ctx) {"#,
    );
    patch(
        &mut src,
        r#"        config->clientKeyPem == NULL || config->clientKeyPem[0] == '\0') {
        return NULL;
    }

    if (strlen(config->clientCertPem) > (size_t)INT_MAX ||
        strlen(config->clientKeyPem) > (size_t)INT_MAX) {"#,
        r#"        (!sign && (config->clientKeyPem == NULL || config->clientKeyPem[0] == '\0'))) {
        return NULL;
    }

    if (strlen(config->clientCertPem) > (size_t)INT_MAX ||
        (!sign && strlen(config->clientKeyPem) > (size_t)INT_MAX)) {"#,
    );
    patch(
        &mut src,
        r#"    ctx->clientKey = PltParsePemPrivateKey(config->clientKeyPem, strlen(config->clientKeyPem));
    if (ctx->clientKey == NULL) {
        LiFreePairingContext(ctx);
        return NULL;
    }"#,
        r#"    ctx->active = active;
    ctx->sign = sign;
    ctx->sign_ctx = sign_ctx;
    if (!sign) {
        ctx->clientKey = PltParsePemPrivateKey(config->clientKeyPem, strlen(config->clientKeyPem));
        if (ctx->clientKey == NULL) {
            LiFreePairingContext(ctx);
            return NULL;
        }
    }"#,
    );
    patch(
        &mut src,
        "    if (!PltSignData(ctx->clientKey, ctx->clientSecret, PAIRING_SECRET_LEN, &clientSignature, &clientSignatureLen)) {",
        r#"    if (ctx->sign) {
        clientSignatureLen = 256;
        clientSignature = calloc(1, clientSignatureLen);
        if (!clientSignature || (ctx->active && !ctx->active(ctx->sign_ctx)) ||
            ctx->sign(ctx->sign_ctx, ctx->clientSecret, PAIRING_SECRET_LEN, clientSignature, clientSignatureLen) != 0 ||
            (ctx->active && !ctx->active(ctx->sign_ctx)) ||
            !PltVerifySignature(ctx->clientCert, ctx->clientSecret, PAIRING_SECRET_LEN, clientSignature, clientSignatureLen)) {
            ret = LI_PS_CRYPTO_ERROR;
            goto cleanup;
        }
    }
    else if (!PltSignData(ctx->clientKey, ctx->clientSecret, PAIRING_SECRET_LEN, &clientSignature, &clientSignatureLen)) {"#,
    );
    patch(
        &mut src,
        "    free(clientSignature);\n    free(clientPairingSecret);\n    free(secretHex);",
        r#"    if (clientSignature) PltSecureZero(clientSignature, clientSignatureLen);
    free(clientSignature);
    if (clientPairingSecret) PltSecureZero(clientPairingSecret, PAIRING_SECRET_LEN + clientSignatureLen);
    free(clientPairingSecret);
    freeZeroString(secretHex);"#,
    );
    patch(
        &mut src,
        "    free((void*)data->query);",
        "    freeZeroString((char*)data->query);",
    );
    patch(
        &mut src,
        "    ctx->clientCert = PltParsePemCertificate(",
        "    if (active && !active(sign_ctx)) { LiFreePairingContext(ctx); return NULL; }\n    ctx->clientCert = PltParsePemCertificate(",
    );
    for anchor in [
        "    ctx->serverCert = PltParsePemCertificate(",
        "        int idStatus = LiComputeServerIdentityFromCert(ctx->serverCertPem,",
        "    if (!PltVerifySignature(ctx->serverCert,",
    ] {
        patch(
            &mut src,
            anchor,
            &format!(
                "    if (ctx->active && !ctx->active(ctx->sign_ctx)) {{ ret = LI_PS_FAILED; goto cleanup; }}\n{anchor}"
            ),
        );
    }
    for name in ["extraArgs", "fullArgs", "query"] {
        patch(
            &mut src,
            &format!("    free({name});"),
            &format!("    freeZeroString({name});"),
        );
    }
    patch(
        &mut src,
        "    free(pairingSecret);",
        "    if (pairingSecret) PltSecureZero(pairingSecret, pairingSecretLen);\n    free(pairingSecret);",
    );
    src
}

fn patch_routes(connection: &mut String, rtsp: &mut String) {
    for src in [&mut *connection, &mut *rtsp] {
        src.insert_str(0, "#include \"md_routes.h\"\n");
    }
    patch(
        connection,
        "    if (RtspPortNumber != 48010) {",
        r#"    err = md_prepare_rtsp(serverInfo->address);
    if (err != 0 || md_routes[MD_CHANNEL_RTSP].mapped) {
        // Error goes to the original cleanup path. A mapped RTSP socket needs no probes.
    }
    else if (RtspPortNumber != 48010) {"#,
    );
    patch(
        connection,
        "        SOCKADDR_LEN localAddrLen;\n        err = getLocalAddressByUdpConnect(&RemoteAddr, AddrLen, RtspPortNumber, &LocalAddr, &localAddrLen);",
        "        err = md_finish_rtsp_route();",
    );
    patch(
        connection,
        "        LC_ASSERT(localAddrLen == AddrLen);\n",
        "",
    );
    patch(
        rtsp,
        "connectTcpSocket(&RemoteAddr, AddrLen, RtspPortNumber, RTSP_CONNECT_TIMEOUT_SEC)",
        "connectTcpSocket(&md_routes[MD_CHANNEL_RTSP].remote, md_routes[MD_CHANNEL_RTSP].len, md_routes[MD_CHANNEL_RTSP].port, RTSP_CONNECT_TIMEOUT_SEC)",
    );
    patch(
        rtsp,
        "    long int rawPort = strtol(portStart, NULL, 10);",
        r#"    char *end = NULL;
    long int rawPort = strtol(portStart, &end, 10);
    if (md_has_endpoint_hook()) {
        const char *field = portStart - strlen("server_port=");
        if ((field != transport && field[-1] != ';') || strstr(portStart, "server_port=") ||
            *portStart < '0' || *portStart > '9') return false;
        if (*end == '-') {
            char *last = end + 1;
            long high = strtol(last, &end, 10);
            if (*last < '0' || *last > '9' || high < rawPort || high > 65535) return false;
        }
        if (*end && *end != ';') return false;
    }"#,
    );
    for (stream, channel) in [
        ("Audio", "AUDIO"),
        ("Video", "VIDEO"),
        ("Control", "CONTROL_ENET"),
    ] {
        let parse = format!(
            "        if (!parseServerPortFromTransport(&response, &{stream}PortNumber)) {{"
        );
        patch(
            rtsp,
            &parse,
            &format!(
                "{parse}\n            if (md_has_endpoint_hook()) {{ ret = -704; freeMessage(&response); goto Exit; }}"
            ),
        );
        let ready = format!(
            "        ret = md_prepare_media(MD_CHANNEL_{channel}, {stream}PortNumber);\n        if (ret != 0) {{ freeMessage(&response); goto Exit; }}"
        );
        if stream == "Audio" {
            patch(
                rtsp,
                "        notifyAudioPortNegotiationComplete();",
                &format!(
                    "{ready}\n        ret = notifyAudioPortNegotiationComplete();\n        if (ret != 0) {{ freeMessage(&response); goto Exit; }}"
                ),
            );
        } else {
            let end = format!(
                "            Limelog(\"{stream} port: %u\\n\", {stream}PortNumber);\n        }}"
            );
            patch(rtsp, &end, &format!("{end}\n{ready}"));
        }
    }
    ordered(
        connection,
        &[
            "md_prepare_rtsp(",
            "resolveHostName(",
            "performRtspHandshake(",
            "startControlStream();",
            "startVideoStream(",
        ],
    );
    ordered(
        rtsp,
        &[
            "ret = -701;",
            "setupStream(&response",
            "memcpy(AudioPingPayload",
            "md_prepare_media(MD_CHANNEL_AUDIO",
            "notifyAudioPortNegotiationComplete();",
            "memcpy(VideoPingPayload",
            "md_prepare_media(MD_CHANNEL_VIDEO",
            "ControlConnectData = (uint32_t)strtoul",
            "md_prepare_media(MD_CHANNEL_CONTROL_ENET",
            "sendVideoAnnounce(&response",
        ],
    );
}

fn route_stream(mut src: String, channel: &str) -> String {
    let route = format!("md_routes[MD_CHANNEL_{channel}]");
    src.insert_str(0, "#include \"md_routes.h\"\n");
    for (name, field) in [
        ("RemoteAddr", "remote"),
        ("LocalAddr", "local"),
        ("AddrLen", "len"),
    ] {
        assert!(src.contains(name));
        src = src.replace(name, &format!("{route}.{field}"));
    }
    let port = match channel {
        "AUDIO" => "SET_PORT(&saddr, AudioPortNumber);",
        "VIDEO" => "SET_PORT(&saddr, VideoPortNumber);",
        _ => "enet_address_set_port(&remoteAddress, ControlPortNumber);",
    };
    let mapped = format!("{}, {route}.port);", port.split_once(',').unwrap().0);
    patch(&mut src, port, &mapped);
    if channel == "CONTROL_ENET" {
        // The small packet path has already checked the complete size <= 0xffff.
        patch(
            &mut src,
            "packet->payloadLength = paylen;",
            "packet->payloadLength = (uint16_t)paylen;",
        );
        // Preserve the signed error bit patterns in the wire-format HRESULT.
        assert_eq!(src.matches("terminationErrorCode = ML_ERROR_").count(), 6);
        src = src.replace(
            "terminationErrorCode = ML_ERROR_",
            "terminationErrorCode = (uint32_t)ML_ERROR_",
        );
        patch(
            &mut src,
            "uint32_t terminationErrorCode;",
            "uint32_t terminationErrorCode = 0;",
        );
        patch(
            &mut src,
            "uint16_t terminationReason;",
            "uint16_t terminationReason = 0;",
        );
        ordered(
            &src,
            &[
                &mapped,
                "enet_host_connect(client, &remoteAddress, CTRL_CHANNEL_COUNT, ControlConnectData)",
            ],
        );
    }
    src
}

fn compile_c(build: &mut cc::Build, name: &str) {
    if env::var("PROFILE").as_deref() == Ok("release") {
        let tool = build.get_compiler();
        for flag in ["O2", "W4", "WX", "std:c11"] {
            assert!(
                tool.args()
                    .iter()
                    .any(|arg| arg.to_string_lossy().trim_start_matches(['-', '/']) == flag),
                "{name} missing MSVC {flag}"
            );
        }
    }
    build.compile(name);
}

fn main() {
    assert_eq!(env::var("TARGET").unwrap(), "x86_64-pc-windows-msvc");
    let base = Path::new(r"F:\moondrop-build-cache");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    assert!(
        out.starts_with(base),
        "isolated build target under F:\\moondrop-build-cache required, got {}",
        out.display()
    );
    let src = base.join("protocol-src");
    let sdk = base.join("deps/ffmpeg");
    let native = base.join("vcpkg/installed/x64-windows-static-md");
    let protocol = base.join("build/protocol/x64-Release");

    for path in [
        "csrc",
        "csrc/bridge.c",
        "csrc/video.inl",
        "shaders",
        "shaders/vs.hlsl",
        "shaders/ps.hlsl",
        "build.rs",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }

    let fxc = find_fxc();
    let mut header = String::new();
    shader(&fxc, &out, "vs", 0, &mut header);
    for i in 0..8 {
        shader(&fxc, &out, "ps", i, &mut header);
    }
    fs::write(out.join("shaders.h"), header).unwrap();

    // Normalized source digests identify the exact upstream revision even in a
    // vendored checkout without Git metadata. Never patch the source tree in place.
    let pinned = [
        (
            "Connection.c",
            "8d8643a40f5656ba215ca73866679c423cde38ea5c404c732ed17d789716342f",
        ),
        (
            "RtspConnection.c",
            "9d3000aca4e3e18a2d9b8085879371182f38bde57cf13ad6a0116523e3435c90",
        ),
        (
            "SdpGenerator.c",
            "16639946f0230d73dfcfacaa85f0331804a827eb02cc755e5e44b69ef04e1b64",
        ),
        (
            "Pairing.c",
            "17786436204cbbce5ea21b6a5bac6d5de1ed6af46d0aae3f784eb46fa4fa7656",
        ),
        (
            "AudioStream.c",
            "b58e9ca2af23766dbcdb97ad9165f7a7ab6d01b42826cc0e8fd22597859b6ec5",
        ),
        (
            "VideoStream.c",
            "16383d94ca8b42ffd2bf3c41b73ce03126a886091f2d300d961e5dfe4aa98617",
        ),
        (
            "ControlStream.c",
            "8a27202a5e56aa33eb84fb45445e5e0f256b57e2cf61dfa6063eccd3e851a8dc",
        ),
        (
            "PlatformCrypto.c",
            "0ae133c99e4336dacfdd9ad21ca560d3824fe8f61cd9f59dcb600f24d9a1a93d",
        ),
    ];
    let mut manifest = String::new();
    let mut read = |name: &str| {
        let path = src.join("src").join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let source = fs::read_to_string(path).unwrap().replace("\r\n", "\n");
        let digest = format!("{:x}", Sha256::digest(source.as_bytes()));
        assert_eq!(
            digest,
            pinned.iter().find(|(file, _)| *file == name).unwrap().1,
            "protocol drift in {name}"
        );
        writeln!(manifest, "input {name} {digest}").unwrap();
        source
    };
    let mut connection = read("Connection.c");
    patch(
        &mut connection,
        r#"    // Wiggle the mouse a bit to wake the display up
    LiSendMouseMoveEvent(1, 1);
    PltSleepMs(10);
    LiSendMouseMoveEvent(-1, -1);
    PltSleepMs(10);

"#,
        "",
    );

    // P-H05: Freeze session generation inside TERMINATION_CALLBACK_CONTEXT and track pending
    // detached termination threads so md_stop/md_start can never deliver stale disconnects.
    let old_term_block = r#"typedef struct _TERMINATION_CALLBACK_CONTEXT {
    ConnListenerConnectionTerminated callback;
    int errorCode;
} TERMINATION_CALLBACK_CONTEXT, *PTERMINATION_CALLBACK_CONTEXT;

static void terminationCallbackThreadFunc(void* context)
{
    PTERMINATION_CALLBACK_CONTEXT ctx = (PTERMINATION_CALLBACK_CONTEXT)context;

    // Invoke the client's termination callback
    ctx->callback(ctx->errorCode);

    free(ctx);
}

// This shim callback runs the client's connectionTerminated() callback on a
// separate thread. This is neccessary because other internal threads directly
// invoke this callback. That can result in a deadlock if the client
// calls LiStopConnection() in the callback when the cleanup code
// attempts to join the thread that the termination callback (and LiStopConnection)
// is running on.
static void ClInternalConnectionTerminated(int errorCode)
{
    int err;
    PTERMINATION_CALLBACK_CONTEXT ctx;
    PLT_THREAD terminationCallbackThread;

    // Ensure only one thread triggers connection termination
    if (atomic_exchange_explicit(&alreadyTerminated, true, memory_order_acq_rel)) {
        return;
    }

    // If the connection is being stopped, no callback is needed
    if (ConnectionInterrupted) {
        return;
    }

    ctx = (PTERMINATION_CALLBACK_CONTEXT)malloc(sizeof(*ctx));
    if (ctx == NULL) {
        Limelog("Failed to allocate termination callback context\n");
        LC_ASSERT(ctx != NULL);
        return;
    }

    ctx->callback = originalTerminationCallback;
    ctx->errorCode = errorCode;

    // Invoke the termination callback on a separate thread
    err = PltCreateThread("AsyncTerm", terminationCallbackThreadFunc, ctx, &terminationCallbackThread);
    if (err != 0) {
        // Nothing we can safely do here, so we'll just assert on debug builds
        Limelog("Failed to create termination thread: %d\n", err);
        LC_ASSERT(err == 0);
        free(ctx);
        return;
    }

    // Detach the thread since we never wait on it
    PltDetachThread(&terminationCallbackThread);
}"#;
    let new_term_block = r#"extern uint64_t md_current_generation(void);
extern void md_term_thread_enter(void);
extern void md_term_thread_leave(void);
extern void md_on_terminated_with_gen(uint64_t generation, int errorCode);

typedef struct _TERMINATION_CALLBACK_CONTEXT {
    ConnListenerConnectionTerminated callback;
    uint64_t generation;
    int errorCode;
} TERMINATION_CALLBACK_CONTEXT, *PTERMINATION_CALLBACK_CONTEXT;

static void terminationCallbackThreadFunc(void* context)
{
    PTERMINATION_CALLBACK_CONTEXT ctx = (PTERMINATION_CALLBACK_CONTEXT)context;

    // Deliver with the generation frozen when termination occurred (never reading a new session's generation).
    md_on_terminated_with_gen(ctx->generation, ctx->errorCode);

    free(ctx);
    md_term_thread_leave();
}

static void ClInternalConnectionTerminated(int errorCode)
{
    int err;
    PTERMINATION_CALLBACK_CONTEXT ctx;
    PLT_THREAD terminationCallbackThread;

    if (atomic_exchange_explicit(&alreadyTerminated, true, memory_order_acq_rel)) {
        return;
    }

    if (ConnectionInterrupted) {
        return;
    }

    ctx = (PTERMINATION_CALLBACK_CONTEXT)malloc(sizeof(*ctx));
    if (ctx == NULL) {
        Limelog("Failed to allocate termination callback context\n");
        LC_ASSERT(ctx != NULL);
        return;
    }

    ctx->callback = originalTerminationCallback;
    ctx->generation = md_current_generation();
    ctx->errorCode = errorCode;

    md_term_thread_enter();
    err = PltCreateThread("AsyncTerm", terminationCallbackThreadFunc, ctx, &terminationCallbackThread);
    if (err != 0) {
        md_term_thread_leave();
        Limelog("Failed to create termination thread: %d\n", err);
        LC_ASSERT(err == 0);
        free(ctx);
        return;
    }

    PltDetachThread(&terminationCallbackThread);
}"#;
    patch(&mut connection, old_term_block, new_term_block);
    let mut rtsp = read("RtspConnection.c");
    patch(
        &mut rtsp,
        "        EncryptionFeaturesEnabled = 0;",
        r#"
        const uint32_t mandatory = SS_ENC_AUDIO | SS_ENC_VIDEO | SS_ENC_CONTROL_V2;
        if (!IS_SUNSHINE() || !encryptedRtspEnabled ||
            (EncryptionFeaturesSupported & mandatory) != mandatory ||
            (uint32_t)StreamConfig.encryptionFlags != ENCFLG_ALL) {
            freeMessage(&response);
            ret = -701;
            goto Exit;
        }
        EncryptionFeaturesEnabled = 0;"#,
    );

    // P-H13: Drive x-nv-video[0].dynamicRangeMode from explicit md_sdp_dynamic_range_mode()
    // rather than blindly conflating VIDEO_FORMAT_MASK_10BIT with HDR10.
    let mut sdp = read("SdpGenerator.c");
    sdp.insert_str(0, "extern int md_sdp_dynamic_range_mode(void);\n");
    let old_sdp_dr = r#"    // Enable HDR if requested
    if (NegotiatedVideoFormat & VIDEO_FORMAT_MASK_10BIT) {
        err |= addAttributeString(&optionHead, "x-nv-video[0].dynamicRangeMode", "1");
    }
    else {
        err |= addAttributeString(&optionHead, "x-nv-video[0].dynamicRangeMode", "0");
    }"#;
    let new_sdp_dr = r#"    // P-H13: Explicit dynamicRangeMode decoupled from raw 10-bit mask.
    if (md_sdp_dynamic_range_mode() != 0) {
        err |= addAttributeString(&optionHead, "x-nv-video[0].dynamicRangeMode", "1");
    }
    else {
        err |= addAttributeString(&optionHead, "x-nv-video[0].dynamicRangeMode", "0");
    }"#;
    patch(&mut sdp, old_sdp_dr, new_sdp_dr);
    patch_routes(&mut connection, &mut rtsp);
    let pairing = patch_pairing(read("Pairing.c"));
    let audio = route_stream(read("AudioStream.c"), "AUDIO");
    let video = route_stream(read("VideoStream.c"), "VIDEO");
    let control = route_stream(read("ControlStream.c"), "CONTROL_ENET");
    let _ = read("PlatformCrypto.c");

    let bridge = fs::read_to_string("csrc/bridge.c").unwrap();
    ordered(
        &bridge,
        &[
            "int md_stop(",
            "LiStopConnection();",
            "md_wait_pending_term_threads();",
            "g_notify = NULL;",
            "g_generation = 0;",
        ],
    );
    ordered(
        &bridge,
        &[
            "info.address = s->address;",
            "STREAM_CFG_REMOTE",
            "cfg.packetSize =",
            "cfg.encryptionFlags = (int)ENCFLG_ALL;",
            "LiStartConnection(",
        ],
    );
    assert!(connection.contains("return \"&corever=1\";"));
    let checks = [
        (
            "no-preframe-mouse",
            !connection.contains("LiSendMouseMoveEvent("),
        ),
        (
            "frozen-generation",
            connection.contains("ctx->generation = md_current_generation();")
                && connection.contains("md_on_terminated_with_gen(ctx->generation,"),
        ),
        (
            "termination-drain",
            connection.matches("md_term_thread_enter();").count() == 1
                && connection.matches("md_term_thread_leave();").count() == 2,
        ),
        (
            "encrypted-rtsp",
            rtsp.contains("|| !encryptedRtspEnabled") && rtsp.contains("ret = -701;"),
        ),
        (
            "all-encryption",
            rtsp.contains("SS_ENC_AUDIO | SS_ENC_VIDEO | SS_ENC_CONTROL_V2")
                && rtsp.contains("(EncryptionFeaturesSupported & mandatory) != mandatory")
                && rtsp.contains("StreamConfig.encryptionFlags != ENCFLG_ALL"),
        ),
        (
            "explicit-hdr",
            sdp.contains(new_sdp_dr) && !sdp.contains(old_sdp_dr),
        ),
    ];
    for (name, ok) in checks {
        assert!(ok, "protocol invariant failed: {name}");
        writeln!(manifest, "verified {name}").unwrap();
    }
    let mut generated = Vec::new();
    for (name, source) in [
        ("md_connection", connection),
        ("md_rtsp", rtsp),
        ("md_sdp", sdp),
        ("md_pairing", pairing),
        ("md_audio", audio),
        ("md_video", video),
        ("md_control", control),
    ] {
        let path = out.join(format!("{name}.c"));
        writeln!(
            manifest,
            "output {name}.c {:x}",
            Sha256::digest(source.as_bytes())
        )
        .unwrap();
        fs::write(&path, source).unwrap();
        generated.push(path);
    }
    fs::write(out.join("protocol-manifest.txt"), manifest).unwrap();

    let mut bridge_build = cc::Build::new();
    bridge_build
        .file("csrc/bridge.c")
        .file("csrc/pair_connect.c")
        .include(&out)
        .include("csrc")
        .include(src.join("src"))
        .include(sdk.join("include"))
        .std("c11")
        .static_crt(false)
        .warnings(true)
        .flag("/W4")
        .flag("/WX")
        .flag("/MD")
        .flag("/utf-8");
    compile_c(&mut bridge_build, "mdbridge");

    let mut policy = cc::Build::new();
    policy
        .files(generated)
        .file("csrc/md_routes.c")
        .include("csrc")
        .flag("/W4")
        .include(src.join("src"))
        .include(src.join("enet/include"))
        .include(src.join("nanors"))
        .include(src.join("nanors/deps"))
        .include(native.join("include"))
        .define("HAS_SOCKLEN_T", None)
        .define("NDEBUG", None)
        .define("XML_STATIC", None)
        .std("c11")
        .static_crt(false)
        .flag("/MD")
        .flag("/experimental:c11atomics")
        .flag("/wd4100")
        .flag("/wd4232")
        .flag("/wd5105")
        .flag("/wd4200")
        .flag("/wd4459")
        .warnings_into_errors(true);
    compile_c(&mut policy, "mdpolicy");

    for path in [
        &protocol,
        &protocol.join("enet"),
        &native.join("lib"),
        &sdk.join("msvc"),
    ] {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for lib in [
        "moonlight-common-c",
        "enet",
        "libexpatMD",
        "libssl",
        "libcrypto",
        "avcodec",
        "avutil",
        "delayimp",
        "ws2_32",
        "winmm",
        "crypt32",
        "advapi32",
        "user32",
        "bcrypt",
        "d3d11",
        "dxgi",
        "dxguid",
        "ole32",
        "avrt",
        "xinput",
        "shell32",
        "gdi32",
        "uuid",
    ] {
        println!("cargo:rustc-link-lib={lib}");
    }
    for dll in ["avcodec-63.dll", "avutil-61.dll"] {
        println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
    }

    // Stage runtime FFmpeg DLLs into OUT_DIR and Cargo's deps/ dir so tests can validate hashes & load them.
    let deps = out
        .ancestors()
        .find(|p| p.ends_with("build"))
        .unwrap()
        .parent()
        .unwrap()
        .join("deps");
    fs::create_dir_all(&deps).unwrap();
    for dll in ["avcodec-63.dll", "avutil-61.dll", "swresample-7.dll"] {
        let from = sdk.join("bin").join(dll);
        println!("cargo:rerun-if-changed={}", from.display());
        for dir in [&out, &deps] {
            let to = dir.join(dll);
            if fs::read(&to).ok() != fs::read(&from).ok() {
                fs::copy(&from, to).unwrap();
            }
        }
    }
}
