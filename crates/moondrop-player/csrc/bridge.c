#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#pragma warning(push, 0)
#include <windows.h>
#include <d3d11_4.h>
#include <dxgi1_6.h>
#include <libavcodec/avcodec.h>
#include <libavutil/hwcontext.h>
#include <libavutil/hwcontext_d3d11va.h>
#include <libavutil/mastering_display_metadata.h>
#include <libavutil/pixdesc.h>
#pragma warning(pop)
#include <Limelight.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shaders.h"
#include "md_protocol.h"

#define MD_STATE_IDLE     0
#define MD_STATE_STARTING 1
#define MD_STATE_RUNNING  2
#define MD_STATE_STOPPING 3

#define MD_ERR_ALREADY_ACTIVE    (-702)
#define MD_ERR_MEDIA_UNVERIFIED  (-900)
#define MD_ERR_STRICT_ZERO_COPY  ((HRESULT)0x80040720u)

#define MD_PRESENT_NO_FRAME  0
#define MD_PRESENT_PRESENTED 1
#define MD_PRESENT_HEADLESS  2
#define MD_PRESENT_OCCLUDED  3

#define MD_RESIZE_OK                  0
#define MD_RESIZE_BORDERLESS_FALLBACK 2

typedef struct {
    const char *address, *version, *gfe, *url;
    uint32_t scm, format, width, height, fps, kbps, hz100, space, range, remote;
    uint32_t hdr10, dynamic_range_mode, packet_size;
    uint8_t key[16], iv[16];
    uint64_t generation;
} MdStart;

typedef struct {
    const char *path, *query, *pin, *type;
    const uint8_t *body;
    size_t length;
    uint32_t timeout, https;
} MdRequest;

typedef struct {
    void *handle;
    uint8_t *bytes;
    int length, number;
    uint64_t pts, receive, queued;
    uint32_t rtp, hdr, space, frame_type;
} MdUnit;

typedef struct {
    uint32_t width, height, format, hardware, strict, strict_zero_copy, hdr, space, full;
} MdVideo;

typedef struct {
    uint64_t direct, copies, uploads, presents, skipped;
    int64_t pts;
    uint32_t lastSlice, lastPath;
    int32_t removed;
    int32_t vpX, vpY, vpW, vpH;
    uint32_t clientW, clientH;
    uint32_t unexpectedPq;
} MdStats;

typedef struct {
    uint16_t primary_x[3];
    uint16_t primary_y[3];
    uint16_t white_x;
    uint16_t white_y;
    uint16_t max_display_nits;
    uint16_t min_display_0001_nits;
    uint16_t max_cll;
    uint16_t max_fall;
    uint16_t max_full_frame_nits;
    uint16_t hdr_active;
} MdHdrMeta;

typedef struct {
    uint32_t h264_hw;
    uint32_t hevc_hw;
    uint32_t hevc_main10_hw;
    uint32_t av1_hw;
    uint32_t libdav1d;
    uint32_t h264_sw;
    uint32_t hevc_sw;
    uint32_t av1_sw;
} MdCodecCaps;

typedef void (*Notify)(uint64_t, int, int, int, int, const uint8_t *, size_t);
static SRWLOCK g_cb_lock = SRWLOCK_INIT;
static int g_state = MD_STATE_IDLE;
static uint64_t g_generation = 0;
static Notify g_notify = NULL;

// Registration and all four negotiations are synchronous on the LiStartConnection
// caller thread. A competing/failed start cannot overwrite another caller's context.
static _Thread_local MdEndpointNegotiatedFn endpoint_hook;
static _Thread_local void *endpoint_context;

void md_set_endpoint_negotiated_hook(MdEndpointNegotiatedFn cb, void *ctx) {
    endpoint_hook = cb;
    endpoint_context = cb ? ctx : NULL;
}

int md_has_endpoint_hook(void) { return endpoint_hook != NULL; }

int md_negotiate_endpoint(MdChannel channel, const char *host, uint16_t port, MdLocalEndpoint *out) {
    if (!endpoint_hook) return 0;
    AcquireSRWLockShared(&g_cb_lock);
    uint64_t generation = g_state == MD_STATE_STARTING ? g_generation : 0;
    ReleaseSRWLockShared(&g_cb_lock);
    if (!generation) return -704;
    return endpoint_hook(endpoint_context, generation, channel, host, port, out);
}

static volatile LONG g_dynamic_range_mode = 0;
static volatile LONG g_pull_stopping = 0;
static volatile LONG g_inflight_pulls = 0;
static volatile LONG g_pending_term_threads = 0;
static volatile LONG g_media_verified = 0;

void md_mark_media_verified(void) {
    InterlockedExchange(&g_media_verified, 1);
}

int md_is_media_verified(void) {
    return InterlockedCompareExchange(&g_media_verified, 0, 0) != 0 ? 1 : 0;
}

uint64_t md_current_generation(void) {
    AcquireSRWLockShared(&g_cb_lock);
    uint64_t gen = g_generation;
    ReleaseSRWLockShared(&g_cb_lock);
    return gen;
}

int md_sdp_dynamic_range_mode(void) {
    return InterlockedCompareExchange(&g_dynamic_range_mode, 0, 0) != 0 ? 1 : 0;
}

void md_term_thread_enter(void) {
    InterlockedIncrement(&g_pending_term_threads);
}

void md_term_thread_leave(void) {
    InterlockedDecrement(&g_pending_term_threads);
}

static void emit(int kind, int a, int b, int c, const uint8_t *data, size_t n) {
    AcquireSRWLockShared(&g_cb_lock);
    Notify cb = g_notify;
    uint64_t gen = g_generation;
    ReleaseSRWLockShared(&g_cb_lock);
    if (cb && gen != 0) {
        cb(gen, kind, a, b, c, data, n);
    }
}

static void emit_for_gen(uint64_t frozen_gen, int kind, int a, int b, int c, const uint8_t *data, size_t n) {
    AcquireSRWLockShared(&g_cb_lock);
    Notify cb = g_notify;
    uint64_t active_gen = g_generation;
    ReleaseSRWLockShared(&g_cb_lock);
    if (cb && frozen_gen != 0 && active_gen == frozen_gen) {
        cb(frozen_gen, kind, a, b, c, data, n);
    }
}

// P-H05: Invoked by patched md_connection.c AsyncTerm thread carrying frozen session generation.
void md_on_terminated_with_gen(uint64_t generation, int errorCode) {
    emit_for_gen(generation, 4, errorCode, 0, 0, NULL, 0);
}

static void logger(const char *format, ...) {
    // Never forward pair URLs, PINs, input keys or arbitrary server strings.
    char tmp[256];
    va_list args;
    va_start(args, format);
    (void)vsnprintf(tmp, sizeof(tmp), format, args);
    va_end(args);
    SecureZeroMemory(tmp, sizeof(tmp));
}

void md_init(void) {
    LiSetLoggingCallback(logger);
}

static void on_starting(int s) { emit(1, s, 0, 0, NULL, 0); }
static void on_complete(int s) { emit(2, s, 0, 0, NULL, 0); }
static void on_failed(int s, int e) { emit(3, s, e, 0, NULL, 0); }
static void on_terminated(int e) { emit(4, e, 0, 0, NULL, 0); }
static void on_rumble(uint16_t n, uint16_t lo, uint16_t hi) { emit(5, (int)n, (int)lo, (int)hi, NULL, 0); }
static void on_triggers(uint16_t n, uint16_t lo, uint16_t hi) { emit(6, (int)n, (int)lo, (int)hi, NULL, 0); }
static void on_hdr_mode(bool enabled) { emit(7, enabled ? 1 : 0, 0, 0, NULL, 0); }
static void on_started(void) { emit(13, 0, 0, 0, NULL, 0); }
static void on_status_update(int status) { emit(14, status, 0, 0, NULL, 0); }

static int on_video_setup(int format, int w, int h, int fps, void *ctx, int flags) {
    (void)ctx;
    (void)flags;
    emit(8, format, w, (h << 16) | (fps & 0xFFFF), NULL, 0);
    return 0;
}

static void on_video_start(void) { emit(9, 0, 0, 0, NULL, 0); }
static void on_video_stop(void) { emit(10, 0, 0, 0, NULL, 0); }

static int on_audio_setup(int config, const POPUS_MULTISTREAM_CONFIGURATION op, void *ctx, int flags) {
    (void)ctx;
    (void)flags;
    if (!op || config != AUDIO_CONFIGURATION_STEREO || op->sampleRate != 48000 || op->channelCount != 2 ||
        op->streams != 1 || op->coupledStreams != 1 || op->mapping[0] != 0 || op->mapping[1] != 1 ||
        (op->samplesPerFrame != 240 && op->samplesPerFrame != 480 && op->samplesPerFrame != 960)) {
        return -1;
    }
    emit(11, op->samplesPerFrame, op->sampleRate, op->channelCount, NULL, 0);
    return 0;
}

// P-H17: Propagate decodeAndPlaySample(NULL, 0) as explicit AudioPacketLost (kind=15)
// preserving exact stream order with normal Opus packets (kind=12).
static void on_audio_packet(char *p, int n) {
    if (!p && n == 0) {
        emit(15, 0, 0, 0, NULL, 0);
        return;
    }
    if (p && n > 0 && n <= 8192) {
        emit(12, 0, 0, 0, (const uint8_t *)p, (size_t)n);
    }
}

// Defense-in-depth C validation matching Rust canonical rtspenc:// IP+port (P-H02).
static int md_validate_canonical_rtspenc_url(const char *url) {
    if (!url || strncmp(url, "rtspenc://", 10) != 0) {
        return 0;
    }
    const char *rest = url + 10;
    if (*rest == '\0') {
        return 0;
    }
    for (const char *q = rest; *q; ++q) {
        unsigned char ch = (unsigned char)*q;
        if (ch <= 0x20 || ch == '@' || ch == '?' || ch == '#' || ch == '/' || ch == '\\') {
            return 0;
        }
    }
    const char *colon = strrchr(rest, ':');
    if (!colon || colon == rest) {
        return 0;
    }
    const char *port_p = colon + 1;
    if (*port_p == '\0') {
        return 0;
    }
    unsigned long port = 0;
    for (const char *q = port_p; *q; ++q) {
        if (*q < '0' || *q > '9') {
            return 0;
        }
        port = port * 10ul + (unsigned long)(*q - '0');
        if (port > 65535ul) {
            return 0;
        }
    }
    return (port >= 1ul && port <= 65535ul) ? 1 : 0;
}

static void md_wait_pending_term_threads(void) {
    while (InterlockedCompareExchange(&g_pending_term_threads, 0, 0) > 0) {
        Sleep(1);
    }
}

int md_begin_pull_stop(uint64_t generation) {
    AcquireSRWLockExclusive(&g_cb_lock);
    int accepted = generation && g_generation == generation && g_state == MD_STATE_RUNNING;
    if (accepted) {
        InterlockedExchange(&g_pull_stopping, 1);
        LiWakeWaitForVideoFrame();
    }
    ReleaseSRWLockExclusive(&g_cb_lock);
    return accepted;
}

int md_interrupt(uint64_t generation) {
    AcquireSRWLockExclusive(&g_cb_lock);
    int accepted = generation && g_generation == generation && g_state == MD_STATE_STARTING;
    if (accepted) {
        LiInterruptConnection();
    }
    ReleaseSRWLockExclusive(&g_cb_lock);
    return accepted;
}

int md_start(const MdStart *s, Notify cb) {
    SERVER_INFORMATION info;
    STREAM_CONFIGURATION cfg;
    CONNECTION_LISTENER_CALLBACKS cl;
    DECODER_RENDERER_CALLBACKS dr;
    AUDIO_RENDERER_CALLBACKS ar;
    if (!s || s->generation == 0 || !md_validate_canonical_rtspenc_url(s->url) || !s->format ||
        (s->format & (s->format - 1)) != 0) {
        return -701;
    }

    // Drain any residual detached termination thread from a prior session before binding new generation.
    md_wait_pending_term_threads();

    // P-H03: Atomically check IDLE state; NEVER overwrite an active sink or generation!
    AcquireSRWLockExclusive(&g_cb_lock);
    if (g_state != MD_STATE_IDLE) {
        ReleaseSRWLockExclusive(&g_cb_lock);
        return MD_ERR_ALREADY_ACTIVE;
    }
    g_state = MD_STATE_STARTING;
    g_generation = s->generation;
    g_notify = cb;
    ReleaseSRWLockExclusive(&g_cb_lock);

    InterlockedExchange(&g_pull_stopping, 0);
    InterlockedExchange(&g_dynamic_range_mode, s->dynamic_range_mode ? 1 : 0);

    LiInitializeServerInformation(&info);
    LiInitializeStreamConfiguration(&cfg);
    LiInitializeConnectionCallbacks(&cl);
    LiInitializeVideoCallbacks(&dr);
    LiInitializeAudioCallbacks(&ar);
    info.address = s->address;
    info.serverInfoAppVersion = s->version;
    info.serverInfoGfeVersion = s->gfe;
    info.rtspSessionUrl = s->url;
    info.serverCodecModeSupport = (int)s->scm;

    cfg.width = (int)s->width;
    cfg.height = (int)s->height;
    cfg.fps = (int)s->fps;
    cfg.bitrate = (int)s->kbps;
    cfg.clientRefreshRateX100 = (int)s->hz100;
    cfg.streamingRemotely = s->remote ? STREAM_CFG_REMOTE : STREAM_CFG_LOCAL;
    cfg.colorSpace = (int)s->space;
    cfg.colorRange = (int)s->range;
    cfg.packetSize = (s->packet_size >= 512u && s->packet_size <= 1500u) ? (int)s->packet_size : 1024;
    cfg.supportedVideoFormats = (int)s->format;
    cfg.encryptionFlags = (int)ENCFLG_ALL;
    cfg.audioConfiguration = AUDIO_CONFIGURATION_STEREO;
    memcpy(cfg.remoteInputAesKey, s->key, 16);
    memcpy(cfg.remoteInputAesIv, s->iv, 16);

    cl.stageStarting = on_starting;
    cl.stageComplete = on_complete;
    cl.stageFailed = on_failed;
    cl.connectionStarted = on_started;
    cl.connectionTerminated = on_terminated;
    cl.connectionStatusUpdate = on_status_update;
    cl.rumble = on_rumble;
    cl.rumbleTriggers = on_triggers;
    cl.setHdrMode = on_hdr_mode;

    dr.capabilities = CAPABILITY_PULL_RENDERER;
    dr.submitDecodeUnit = NULL;
    dr.setup = on_video_setup;
    dr.start = on_video_start;
    dr.stop = on_video_stop;

    ar.init = on_audio_setup;
    ar.decodeAndPlaySample = on_audio_packet;
    ar.capabilities = CAPABILITY_SUPPORTS_ARBITRARY_AUDIO_DURATION;

    int result = LiStartConnection(&info, &cfg, &cl, &dr, &ar, NULL, 0, NULL, 0);
    SecureZeroMemory(&cfg, sizeof(cfg));
    if (result != 0) md_wait_pending_term_threads();

    AcquireSRWLockExclusive(&g_cb_lock);
    if (result == 0) {
        if (g_generation == s->generation && g_state == MD_STATE_STARTING) {
            g_state = MD_STATE_RUNNING;
        }
    } else if (g_generation == s->generation) {
        g_notify = NULL;
        md_reset_routes();
        g_generation = 0;
        g_state = MD_STATE_IDLE;
    }
    ReleaseSRWLockExclusive(&g_cb_lock);
    return result;
}

// A pull reserves a reference before accessing the queue. Never allow a
// deadline to invalidate a handle whose owner has not yet called md_finish.
void md_drain_pulls(volatile LONG *count, void (*wake)(void)) {
    while (InterlockedCompareExchange(count, 0, 0) != 0) {
        wake();
        Sleep(1);
    }
}

// P-H03 / P-H05 / P-H06:
// 1. Validate generation before touching global state.
// 2. Disallow new pulls, wake pullers, wait for in-flight handles to return.
// 3. Keep lifecycle callbacks ACTIVE across LiStopConnection so VideoStop is delivered.
// 4. Drain pending async termination threads, THEN clear g_notify and reset IDLE.
int md_stop(uint64_t expected_generation) {
    AcquireSRWLockExclusive(&g_cb_lock);
    if (g_state != MD_STATE_RUNNING || !expected_generation || g_generation != expected_generation) {
        ReleaseSRWLockExclusive(&g_cb_lock);
        return 0;
    }
    g_state = MD_STATE_STOPPING;
    InterlockedExchange(&g_pull_stopping, 1);
    ReleaseSRWLockExclusive(&g_cb_lock);

    // 1. Disallow new pulls and wake blocked pullers.
    LiWakeWaitForVideoFrame();
    md_drain_pulls(&g_inflight_pulls, LiWakeWaitForVideoFrame);

    LiStopConnection();

    // 4. Drain any detached AsyncTerm thread before clearing callback context.
    md_wait_pending_term_threads();

    AcquireSRWLockExclusive(&g_cb_lock);
    if (g_generation == expected_generation) {
        g_notify = NULL;
        md_reset_routes();
        g_generation = 0;
        g_state = MD_STATE_IDLE;
    }
    ReleaseSRWLockExclusive(&g_cb_lock);
    return 1;
}

const char *md_query(void) { return LiGetLaunchUrlQueryParameters(); }
const char *md_stage_name(int stage) { return LiGetStageName(stage); }
uint32_t md_host_feature_flags(void) { return LiGetHostFeatureFlags(); }

// Test-only bridge hooks exercising the REAL C audio callback & frozen-generation termination paths.
void md_test_install_sink(uint64_t generation, Notify cb) {
    AcquireSRWLockExclusive(&g_cb_lock);
    g_generation = generation;
    g_notify = cb;
    g_state = cb ? MD_STATE_RUNNING : MD_STATE_IDLE;
    ReleaseSRWLockExclusive(&g_cb_lock);
}

void md_test_inject_audio_callback(const char *p, int n) {
    on_audio_packet((char *)p, n);
}

void md_test_inject_terminated_with_gen(uint64_t frozen_gen, int err) {
    md_on_terminated_with_gen(frozen_gen, err);
}

int md_hdr_metadata(MdHdrMeta *out) {
    if (!out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (!LiGetCurrentHostDisplayHdrMode()) {
        return 0;
    }
    out->hdr_active = 1;
    SS_HDR_METADATA raw;
    memset(&raw, 0, sizeof(raw));
    if (!LiGetHdrMetadata(&raw)) {
        return 1;
    }
    for (int i = 0; i < 3; ++i) {
        out->primary_x[i] = raw.displayPrimaries[i].x;
        out->primary_y[i] = raw.displayPrimaries[i].y;
    }
    out->white_x = raw.whitePoint.x;
    out->white_y = raw.whitePoint.y;
    out->max_display_nits = raw.maxDisplayLuminance;
    out->min_display_0001_nits = raw.minDisplayLuminance;
    out->max_cll = raw.maxContentLightLevel;
    out->max_fall = raw.maxFrameAverageLightLevel;
    out->max_full_frame_nits = raw.maxFullFrameLuminance;
    return 2;
}

void *md_key(void) {
    CLIENT_KEYPAIR_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.algorithm = "RSA";
    cfg.parameter = "2048";
    cfg.commonName = "MoonDrop";
    cfg.validityDays = 3650;
    return LiGenerateClientKeyPair(&cfg);
}

const char *md_pem(PCLIENT_KEYPAIR p, int key) {
    if (!p) {
        return NULL;
    }
    return key ? p->clientKeyPem : p->clientCertPem;
}

void md_free_key(PCLIENT_KEYPAIR k) { LiFreeClientKeyPair(k); }
char *md_pin(void) { return LiGeneratePairingPin(); }
void md_free_pin(char *p) { LiFreePairingPin(p); }

void *md_pair(const char *pin, const char *cert, MdPairSignFn sign, MdPairActiveFn active, void *sign_ctx, const char *uid,
              const char *version, const char *id, const char *host, uint16_t port) {
    PAIRING_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pin = pin;
    cfg.clientCertPem = cert;
    if (!sign) return NULL;
    cfg.uniqueId = uid;
    cfg.clientDeviceName = "MoonDrop";
    cfg.appVersion = version;
    cfg.expectedServerId = id;
    cfg.serverAddress = host;
    cfg.httpsPort = port;
    void *ctx = md_allocate_pairing(&cfg, sign, active, sign_ctx);
    SecureZeroMemory(&cfg, sizeof(cfg));
    return ctx;
}

void md_pair_free(PPAIRING_CONTEXT p) { LiFreePairingContext(p); }

int md_next(PPAIRING_CONTEXT p, MdRequest *view, void **owner, const uint8_t *response, size_t len) {
    PHTTP_REQUEST_DATA req = NULL;
    int status = LiNextPairingStep(p, &req, response, len);
    *owner = req;
    if (req && view) {
        view->path = req->path;
        view->query = req->query;
        view->pin = req->unverifiedCertPem;
        view->https = req->useHttps ? 1u : 0u;
        view->type = req->contentType;
        view->timeout = req->timeoutMs;
        view->body = req->postBody;
        view->length = req->postBodyLength;
    }
    return status;
}

void md_request_free(PHTTP_REQUEST_DATA r) { LiFreeHttpRequestData(r); }

int md_server_id_from_cert(const char *cert_pem, const char *address, uint16_t https_port,
                           char *out_buf, size_t out_cap) {
    if (!cert_pem || !out_buf || out_cap == 0) {
        return LI_SID_FAILED;
    }
    PSERVER_IDENTITY sid = NULL;
    int rc = LiComputeServerIdentityFromCert(cert_pem, address, https_port, &sid);
    if (rc >= 0 && sid && sid->serverId) {
        size_t n = strlen(sid->serverId);
        if (n + 1 <= out_cap) {
            memcpy(out_buf, sid->serverId, n + 1);
        } else {
            rc = LI_SID_FAILED;
        }
    }
    if (sid) {
        LiFreeServerIdentity(sid);
    }
    return rc;
}

int md_input(int kind, int a, int b, int c, int d) {
    switch (kind) {
    case 0:
        return LiSendKeyboardEvent2((short)a, (char)(b ? KEY_ACTION_DOWN : KEY_ACTION_UP), (char)c, (char)d);
    case 1:
        return LiSendMouseButtonEvent((char)(b ? BUTTON_ACTION_PRESS : BUTTON_ACTION_RELEASE), a);
    case 2:
        return LiSendMouseMoveEvent((short)a, (short)b);
    case 3:
        return LiSendMousePositionEvent((short)a, (short)b, (short)c, (short)d);
    case 4:
        return b ? LiSendHighResHScrollEvent((short)a) : LiSendHighResScrollEvent((short)a);
    case 5:
        return LiSendControllerArrivalEvent((uint8_t)a, (uint16_t)b, LI_CTYPE_XBOX, 0xFFFFu,
                                            (uint16_t)(LI_CCAP_ANALOG_TRIGGERS | LI_CCAP_RUMBLE | LI_CCAP_TRIGGER_RUMBLE));
    default:
        return -1;
    }
}

int md_pad(uint8_t slot, uint16_t mask, uint16_t buttons, uint8_t lt, uint8_t rt, const int16_t *axis) {
    if (!axis) {
        return -1;
    }
    return LiSendMultiControllerEvent(slot, mask, buttons, lt, rt, axis[0], axis[1], axis[2], axis[3]);
}

// P-H06 & P-H08: Refuse pulls before verified media runtime OR during stop; track in-flight handles.
int md_take(MdUnit *out, int wait) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!md_is_media_verified()) {
        return MD_ERR_MEDIA_UNVERIFIED;
    }
    AcquireSRWLockShared(&g_cb_lock);
    if (g_state != MD_STATE_RUNNING || InterlockedCompareExchange(&g_pull_stopping, 0, 0)) {
        ReleaseSRWLockShared(&g_cb_lock);
        return 0;
    }
    InterlockedIncrement(&g_inflight_pulls);
    ReleaseSRWLockShared(&g_cb_lock);

    PDECODE_UNIT u = NULL;
    if (!(wait ? LiWaitForNextVideoFrame(&out->handle, &u) : LiPollNextVideoFrame(&out->handle, &u))) {
        InterlockedDecrement(&g_inflight_pulls);
        return 0;
    }
    int offset = 0;
    int count = 0;
    if (!u || u->fullLength <= 0 || u->fullLength > 32 * 1024 * 1024) {
        goto fail;
    }
    out->bytes = (uint8_t *)av_mallocz((size_t)u->fullLength + AV_INPUT_BUFFER_PADDING_SIZE);
    if (!out->bytes) {
        goto fail;
    }
    for (PLENTRY e = u->bufferList; e; e = e->next) {
        if (++count > 65536 || !e->data || e->length <= 0 || e->length > u->fullLength - offset) {
            goto fail;
        }
        memcpy(out->bytes + offset, e->data, (size_t)e->length);
        offset += e->length;
    }
    if (offset != u->fullLength) {
        goto fail;
    }
    out->length = offset;
    out->number = u->frameNumber;
    out->pts = u->presentationTimeUs;
    out->receive = u->receiveTimeUs;
    out->queued = u->enqueueTimeUs;
    out->rtp = u->rtpTimestamp;
    out->hdr = u->hdrActive ? 1u : 0u;
    out->space = u->colorspace;
    out->frame_type = (uint32_t)u->frameType;
    // g_inflight_pulls remains held until md_finish() returns handle to LiCompleteVideoFrame!
    return 1;
fail:
    av_freep(&out->bytes);
    if (out->handle) {
        LiCompleteVideoFrame(out->handle, DR_NEED_IDR);
        out->handle = NULL;
    }
    InterlockedDecrement(&g_inflight_pulls);
    return -1;
}

void md_finish(MdUnit *u, int result) {
    if (!u) {
        return;
    }
    int had_handle = (u->handle != NULL);
    if (u->handle) {
        LiCompleteVideoFrame(u->handle, result);
        u->handle = NULL;
    }
    if (u->bytes) {
        av_freep(&u->bytes);
    }
    if (had_handle) {
        InterlockedDecrement(&g_inflight_pulls);
    }
}

int md_versions(void) {
    return (avcodec_version() == LIBAVCODEC_VERSION_INT && avutil_version() == LIBAVUTIL_VERSION_INT) ? 1 : 0;
}

static uint32_t codec_supports_d3d11va(const AVCodec *codec) {
    if (!codec) {
        return 0;
    }
    for (int i = 0; i < 64; ++i) {
        const AVCodecHWConfig *cfg = avcodec_get_hw_config(codec, i);
        if (!cfg) {
            break;
        }
        if (cfg->device_type == AV_HWDEVICE_TYPE_D3D11VA && cfg->pix_fmt == AV_PIX_FMT_D3D11 &&
            (cfg->methods & AV_CODEC_HW_CONFIG_METHOD_HW_DEVICE_CTX) != 0) {
            return 1;
        }
    }
    return 0;
}

#define FIELD(T, F) sizeof(T), offsetof(T, F)
const size_t *md_abi(size_t *n) {
    static const size_t data[] = {
        FIELD(MdStart, packet_size),
        FIELD(MdStart, key),
        FIELD(MdStart, generation),
        FIELD(MdLocalEndpoint, port),
        FIELD(MdLocalEndpoint, use_override),
        FIELD(MdRequest, body),
        FIELD(MdRequest, https),
        FIELD(MdUnit, pts),
        FIELD(MdUnit, space),
        FIELD(MdUnit, frame_type),
        FIELD(MdVideo, full),
        FIELD(MdStats, unexpectedPq),
        FIELD(MdHdrMeta, hdr_active),
        FIELD(MdCodecCaps, hevc_main10_hw),
        FIELD(MdCodecCaps, av1_sw),
        FIELD(STREAM_CONFIGURATION, encryptionFlags),
        FIELD(DECODE_UNIT, bufferList),
        FIELD(HTTP_REQUEST_DATA, postBodyLength),
        FIELD(AVFrame, crop_left),
        FIELD(AVD3D11VADeviceContext, device),
        FIELD(AVD3D11VAFramesContext, BindFlags),
    };
    *n = sizeof(data) / sizeof(data[0]);
    return data;
}

#include "video.inl"

// N2-06: Combine FFmpeg D3D11VA decoder support with real local GPU ID3D11VideoDevice profiles
// so non-AV1-HW GPUs never falsely advertise av1_hw=1.
void md_codec_probe_for_luid(uint64_t luid, MdCodecCaps *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!md_is_media_verified()) {
        return;
    }
    const AVCodec *h264 = avcodec_find_decoder(AV_CODEC_ID_H264);
    const AVCodec *hevc = avcodec_find_decoder(AV_CODEC_ID_HEVC);
    const AVCodec *av1 = avcodec_find_decoder(AV_CODEC_ID_AV1);
    const AVCodec *dav1d = avcodec_find_decoder_by_name("libdav1d");
    out->h264_sw = h264 ? 1u : 0u;
    out->hevc_sw = hevc ? 1u : 0u;
    out->av1_sw = (dav1d || av1) ? 1u : 0u;
    out->libdav1d = dav1d ? 1u : 0u;

    uint32_t gpu_h264 = 0, gpu_hevc_main = 0, gpu_hevc_main10 = 0, gpu_av1 = 0;
    md_probe_local_gpu_profiles(luid, &gpu_h264, &gpu_hevc_main, &gpu_hevc_main10, &gpu_av1);

    uint32_t ff_h264_hw = codec_supports_d3d11va(h264);
    uint32_t ff_hevc_hw = codec_supports_d3d11va(hevc);
    uint32_t ff_av1_hw = codec_supports_d3d11va(av1);

    out->h264_hw = (ff_h264_hw && gpu_h264) ? 1u : 0u;
    out->hevc_hw = (ff_hevc_hw && gpu_hevc_main) ? 1u : 0u;
    out->hevc_main10_hw = (ff_hevc_hw && gpu_hevc_main10) ? 1u : 0u;
    out->av1_hw = (ff_av1_hw && gpu_av1) ? 1u : 0u;
}
