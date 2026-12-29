// D3D11 + D3D11VA shared-device zero-copy / GPU-copy / software-upload video pipeline.
// Included into bridge.c translation unit; compiled with MSVC /W4 /WX -std:c11.

typedef struct {
    float rect[4];
    float coeff[4];
    int32_t extra[4];
} MdShaderMatrix;

typedef struct MdPlayer {
    CRITICAL_SECTION lock;
    CONDITION_VARIABLE waiters_cv;
    int lock_ready;
    int destroying;
    int active_waiters;
    int closing_waitable;
    uint64_t resource_gen;
    HANDLE stop_event;
    HWND hwnd;
    MdVideo cfg;
    MdStats stats;

    IDXGIFactory5 *factory;
    IDXGIAdapter1 *adapter;
    ID3D11Device *device;
    ID3D11DeviceContext *ctx;
    IDXGISwapChain1 *swapchain;
    ID3D11RenderTargetView *rtv;
    ID3D11VertexShader *vs;
    ID3D11PixelShader *ps[8];
    ID3D11Buffer *cbuffer;
    ID3D11Query *fence;
    HANDLE frame_latency_waitable;

    int allow_tearing;
    int exclusive;
    // P-H14 / N2-09: Separate HDR capability, runtime requested state, applied state, and cached metadata.
    int hdr_capable;
    int hdr_requested;
    int hdr_applied;
    HRESULT hdr_error;
    int has_hdr_meta;
    MdHdrMeta last_hdr_meta;
    // N2-04: Track waitable semaphore acquisition and occlusion state to prevent permanent freeze.
    int waitable_swapchain;
    int waitable_acquired;
    int occluded;
    int fence_pending;

    AVBufferRef *hw_device_ctx;
    AVCodecContext *codec_ctx;
    AVPacket *pkt;
    AVFrame *recv_frame;
    AVFrame *slot_frame;
    AVFrame *inflight_frame;

    // Z1 single-slice copy texture (reused on matching format/size)
    ID3D11Texture2D *copy_tex;
    DXGI_FORMAT copy_fmt;
    UINT copy_w;
    UINT copy_h;

    // Software upload textures (up to 3 planes) and bottom-up flip staging buffer (P-M10)
    ID3D11Texture2D *sw_tex[3];
    DXGI_FORMAT sw_fmt[3];
    UINT sw_w[3];
    UINT sw_h[3];
    uint8_t *sw_flip_buf;
    size_t sw_flip_cap;
} MdPlayer;

// P-M08: Type-preserving SAFE_RELEASE macro (zero void** strict-aliasing UB per ISO C11 §6.5p7).
#define SAFE_RELEASE(p)                        \
    do {                                       \
        if ((p) != NULL) {                     \
            IUnknown_Release((IUnknown *)(p)); \
            (p) = NULL;                        \
        }                                      \
    } while (0)

static void md_lock_cb(void *ctx) {
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)ctx;
    if (cs) {
        EnterCriticalSection(cs);
    }
}

static void md_unlock_cb(void *ctx) {
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)ctx;
    if (cs) {
        LeaveCriticalSection(cs);
    }
}

static void md_coeffs(uint32_t space, float *kr, float *kb) {
    if (space == COLORSPACE_REC_601) {
        *kr = 0.299f;
        *kb = 0.114f;
    } else if (space == COLORSPACE_REC_2020) {
        *kr = 0.2627f;
        *kb = 0.0593f;
    } else {
        *kr = 0.2126f;
        *kb = 0.0722f;
    }
}

static uint32_t md_space_from_frame(const AVFrame *f, uint32_t fallback) {
    if (!f) {
        return fallback;
    }
    switch (f->colorspace) {
    case AVCOL_SPC_BT470BG:
    case AVCOL_SPC_SMPTE170M:
        return COLORSPACE_REC_601;
    case AVCOL_SPC_BT709:
        return COLORSPACE_REC_709;
    case AVCOL_SPC_BT2020_NCL:
    case AVCOL_SPC_BT2020_CL:
        return COLORSPACE_REC_2020;
    default:
        return fallback;
    }
}

static uint32_t md_full_from_frame(const AVFrame *f, uint32_t fallback) {
    if (!f) {
        return fallback;
    }
    if (f->color_range == AVCOL_RANGE_JPEG) {
        return 1u;
    }
    if (f->color_range == AVCOL_RANGE_MPEG) {
        return 0u;
    }
    return fallback;
}

static enum AVCodecID md_codec_id_for_format(uint32_t vf) {
    if ((vf & VIDEO_FORMAT_MASK_H264) != 0) {
        return AV_CODEC_ID_H264;
    }
    if ((vf & VIDEO_FORMAT_MASK_H265) != 0) {
        return AV_CODEC_ID_HEVC;
    }
    if ((vf & VIDEO_FORMAT_MASK_AV1) != 0) {
        return AV_CODEC_ID_AV1;
    }
    return AV_CODEC_ID_NONE;
}

// P-H12: Try per-frames-pool DECODER|SRV first; only fall back to DECODER-only when
// strict_zero_copy == 0 (never polluting device-level BindFlags!).
static enum AVPixelFormat md_get_hw_format(AVCodecContext *avctx, const enum AVPixelFormat *pix_fmts) {
    MdPlayer *p = (MdPlayer *)avctx->opaque;
    if (p && p->cfg.hardware && p->hw_device_ctx) {
        for (const enum AVPixelFormat *cur = pix_fmts; *cur != AV_PIX_FMT_NONE; ++cur) {
            if (*cur == AV_PIX_FMT_D3D11) {
                AVBufferRef *frames_ref = NULL;
                int rc = avcodec_get_hw_frames_parameters(avctx, p->hw_device_ctx, AV_PIX_FMT_D3D11, &frames_ref);
                if (rc >= 0 && frames_ref) {
                    AVHWFramesContext *fc = (AVHWFramesContext *)frames_ref->data;
                    AVD3D11VAFramesContext *d3d_fc = (AVD3D11VAFramesContext *)fc->hwctx;
                    fc->initial_pool_size += 3;
                    if (fc->initial_pool_size > 64) {
                        fc->initial_pool_size = 64;
                    }
                    d3d_fc->BindFlags = D3D11_BIND_DECODER | D3D11_BIND_SHADER_RESOURCE;
                    int init_rc = av_hwframe_ctx_init(frames_ref);
                    if (init_rc < 0 && !p->cfg.strict_zero_copy) {
                        // Driver rejected combined DECODER|SRV bind flags; retry DECODER-only for Z1 GpuCopy.
                        av_buffer_unref(&frames_ref);
                        rc = avcodec_get_hw_frames_parameters(avctx, p->hw_device_ctx, AV_PIX_FMT_D3D11, &frames_ref);
                        if (rc >= 0 && frames_ref) {
                            fc = (AVHWFramesContext *)frames_ref->data;
                            d3d_fc = (AVD3D11VAFramesContext *)fc->hwctx;
                            fc->initial_pool_size += 3;
                            if (fc->initial_pool_size > 64) {
                                fc->initial_pool_size = 64;
                            }
                            d3d_fc->BindFlags = D3D11_BIND_DECODER;
                            init_rc = av_hwframe_ctx_init(frames_ref);
                        }
                    }
                    if (init_rc >= 0 && frames_ref) {
                        av_buffer_unref(&avctx->hw_frames_ctx);
                        avctx->hw_frames_ctx = frames_ref;
                        return AV_PIX_FMT_D3D11;
                    }
                    av_buffer_unref(&frames_ref);
                }
                if (p->cfg.strict || p->cfg.strict_zero_copy) {
                    return AV_PIX_FMT_NONE;
                }
            }
        }
        if (p->cfg.strict || p->cfg.strict_zero_copy) {
            return AV_PIX_FMT_NONE;
        }
    }
    for (const enum AVPixelFormat *cur = pix_fmts; *cur != AV_PIX_FMT_NONE; ++cur) {
        if (*cur != AV_PIX_FMT_D3D11 && *cur != AV_PIX_FMT_D3D11VA_VLD && *cur != AV_PIX_FMT_DXVA2_VLD) {
            return *cur;
        }
    }
    return pix_fmts[0];
}

// N2-06: Explicit D3D11 video decoder profile GUIDs for real GPU hardware capability probing.
static const GUID MD_PROFILE_H264_VLD_NOFGT = {
    0x1b81be68u, 0xa0c7u, 0x11d3u, { 0xb9, 0x84, 0x00, 0xc0, 0x4f, 0x2e, 0x73, 0xc5 }
};
static const GUID MD_PROFILE_HEVC_VLD_MAIN = {
    0x5b11d51bu, 0x2f4cu, 0x4452u, { 0xbc, 0xc3, 0x09, 0xf2, 0xa1, 0x16, 0x0c, 0xc0 }
};
static const GUID MD_PROFILE_HEVC_VLD_MAIN10 = {
    0x107af0e0u, 0xef1au, 0x4d19u, { 0xab, 0xa8, 0x67, 0xa1, 0x63, 0x07, 0x3d, 0x13 }
};
static const GUID MD_PROFILE_AV1_VLD_PROFILE0 = {
    0xb8be4ccbu, 0xcf53u, 0x46bau, { 0x8d, 0x59, 0xd6, 0xb8, 0xa6, 0xda, 0x5d, 0x2a }
};

static int md_guid_eq(const GUID *a, const GUID *b) {
    return (a && b && memcmp(a, b, sizeof(GUID)) == 0) ? 1 : 0;
}

static void md_probe_device_decoder_profiles(
    ID3D11Device *dev,
    uint32_t *h264_hw,
    uint32_t *hevc_main_hw,
    uint32_t *hevc_main10_hw,
    uint32_t *av1_hw
) {
    *h264_hw = 0;
    *hevc_main_hw = 0;
    *hevc_main10_hw = 0;
    *av1_hw = 0;
    if (!dev) {
        return;
    }
    ID3D11VideoDevice *vdev = NULL;
    if (FAILED(ID3D11Device_QueryInterface(dev, &IID_ID3D11VideoDevice, (void **)&vdev)) || !vdev) {
        return;
    }
    UINT count = ID3D11VideoDevice_GetVideoDecoderProfileCount(vdev);
    for (UINT i = 0; i < count; ++i) {
        GUID g;
        memset(&g, 0, sizeof(g));
        if (SUCCEEDED(ID3D11VideoDevice_GetVideoDecoderProfile(vdev, i, &g))) {
            if (md_guid_eq(&g, &MD_PROFILE_H264_VLD_NOFGT)) {
                *h264_hw = 1u;
            } else if (md_guid_eq(&g, &MD_PROFILE_HEVC_VLD_MAIN)) {
                *hevc_main_hw = 1u;
            } else if (md_guid_eq(&g, &MD_PROFILE_HEVC_VLD_MAIN10)) {
                *hevc_main10_hw = 1u;
            } else if (md_guid_eq(&g, &MD_PROFILE_AV1_VLD_PROFILE0)) {
                *av1_hw = 1u;
            }
        }
    }
    ID3D11VideoDevice_Release(vdev);
}

static HRESULT md_pick_adapter(HMONITOR target_mon, IDXGIFactory5 *factory, IDXGIAdapter1 **out_adapter) {
    *out_adapter = NULL;

    IDXGIAdapter1 *fallback = NULL;

    for (UINT i = 0; i < 16; ++i) {
        IDXGIAdapter1 *cand = NULL;
        HRESULT hr = IDXGIFactory5_EnumAdapters1(factory, i, &cand);
        if (FAILED(hr)) {
            break;
        }
        DXGI_ADAPTER_DESC1 desc;
        memset(&desc, 0, sizeof(desc));
        if (SUCCEEDED(IDXGIAdapter1_GetDesc1(cand, &desc)) && (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0) {
            if (!fallback) {
                fallback = cand;
                IDXGIAdapter1_AddRef(fallback);
            }
            if (target_mon) {
                for (UINT o = 0; o < 16; ++o) {
                    IDXGIOutput *output = NULL;
                    if (FAILED(IDXGIAdapter1_EnumOutputs(cand, o, &output))) {
                        break;
                    }
                    DXGI_OUTPUT_DESC od;
                    memset(&od, 0, sizeof(od));
                    int matched = (SUCCEEDED(IDXGIOutput_GetDesc(output, &od)) && od.Monitor == target_mon);
                    IDXGIOutput_Release(output);
                    if (matched) {
                        SAFE_RELEASE(fallback);
                        *out_adapter = cand;
                        return S_OK;
                    }
                }
            }
        }
        IDXGIAdapter1_Release(cand);
    }
    if (target_mon) { SAFE_RELEASE(fallback); return DXGI_ERROR_NOT_FOUND; }
    if (fallback) {
        *out_adapter = fallback;
        return S_OK;
    }
    return IDXGIFactory5_EnumAdapters1(factory, 0, out_adapter);
}

static HRESULT md_adapter_for_luid(IDXGIFactory5 *factory, uint64_t luid, IDXGIAdapter1 **adapter) {
    if (!luid) return md_pick_adapter(NULL, factory, adapter);
    LUID id;
    memcpy(&id, &luid, sizeof(id));
    return IDXGIFactory5_EnumAdapterByLuid(factory, id, &IID_IDXGIAdapter1, (void **)adapter);
}

static void md_probe_local_gpu_profiles(uint64_t luid,
    uint32_t *h264_hw,
    uint32_t *hevc_main_hw,
    uint32_t *hevc_main10_hw,
    uint32_t *av1_hw
) {
    *h264_hw = 0;
    *hevc_main_hw = 0;
    *hevc_main10_hw = 0;
    *av1_hw = 0;
    IDXGIFactory5 *factory = NULL;
    IDXGIAdapter1 *adapter = NULL;
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    if (FAILED(CreateDXGIFactory1(&IID_IDXGIFactory5, (void **)&factory)) || !factory) {
        return;
    }
    if (SUCCEEDED(md_adapter_for_luid(factory, luid, &adapter)) && adapter) {
        D3D_FEATURE_LEVEL levels[2] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
        HRESULT hr = D3D11CreateDevice(
            (IDXGIAdapter *)adapter,
            D3D_DRIVER_TYPE_UNKNOWN,
            NULL,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            levels,
            2,
            D3D11_SDK_VERSION,
            &dev,
            NULL,
            &ctx
        );
        if (SUCCEEDED(hr) && dev) {
            md_probe_device_decoder_profiles(dev, h264_hw, hevc_main_hw, hevc_main10_hw, av1_hw);
        }
    }
    SAFE_RELEASE(ctx);
    SAFE_RELEASE(dev);
    SAFE_RELEASE(adapter);
    SAFE_RELEASE(factory);
}

static HRESULT md_find_output(IDXGIAdapter1 *adapter, HMONITOR mon, IDXGIOutput **out_output) {
    *out_output = NULL;
    if (!adapter) {
        return E_INVALIDARG;
    }

    IDXGIOutput *first = NULL;
    for (UINT i = 0; i < 16; ++i) {
        IDXGIOutput *cand = NULL;
        if (FAILED(IDXGIAdapter1_EnumOutputs(adapter, i, &cand))) {
            break;
        }
        if (!first) {
            first = cand;
            IDXGIOutput_AddRef(first);
        }
        if (mon) {
            DXGI_OUTPUT_DESC od;
            memset(&od, 0, sizeof(od));
            if (SUCCEEDED(IDXGIOutput_GetDesc(cand, &od)) && od.Monitor == mon) {
                SAFE_RELEASE(first);
                *out_output = cand;
                return S_OK;
            }
        }
        IDXGIOutput_Release(cand);
    }
    if (mon) { SAFE_RELEASE(first); return DXGI_ERROR_NOT_FOUND; }
    if (first) {
        *out_output = first;
        return S_OK;
    }
    return DXGI_ERROR_NOT_FOUND;
}

static HRESULT md_create_shaders(ID3D11Device *dev, ID3D11VertexShader **out_vs, ID3D11PixelShader *out_ps[8],
                                 ID3D11Buffer **out_cb) {
    static const unsigned char *const kPsBytes[8] = { ps0, ps1, ps2, ps3, ps4, ps5, ps6, ps7 };
    static const size_t kPsSizes[8] = {
        sizeof(ps0), sizeof(ps1), sizeof(ps2), sizeof(ps3),
        sizeof(ps4), sizeof(ps5), sizeof(ps6), sizeof(ps7),
    };
    HRESULT hr = ID3D11Device_CreateVertexShader(dev, vs0, sizeof(vs0), NULL, out_vs);
    if (FAILED(hr)) {
        return hr;
    }
    for (int i = 0; i < 8; ++i) {
        hr = ID3D11Device_CreatePixelShader(dev, kPsBytes[i], kPsSizes[i], NULL, &out_ps[i]);
        if (FAILED(hr)) {
            return hr;
        }
    }
    D3D11_BUFFER_DESC bd;
    memset(&bd, 0, sizeof(bd));
    bd.ByteWidth = sizeof(MdShaderMatrix);
    bd.Usage = D3D11_USAGE_DYNAMIC;
    bd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
    bd.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    return ID3D11Device_CreateBuffer(dev, &bd, NULL, out_cb);
}

static HRESULT md_create_rtv(MdPlayer *p) {
    SAFE_RELEASE(p->rtv);
    if (!p->swapchain) {
        return S_OK;
    }
    ID3D11Texture2D *bb = NULL;
    HRESULT hr = IDXGISwapChain1_GetBuffer(p->swapchain, 0, &IID_ID3D11Texture2D, (void **)&bb);
    if (FAILED(hr)) {
        return hr;
    }
    hr = ID3D11Device_CreateRenderTargetView(p->device, (ID3D11Resource *)bb, NULL, &p->rtv);
    ID3D11Texture2D_Release(bb);
    return hr;
}

static int md_check_output_hdr(IDXGIAdapter1 *adapter, HMONITOR mon) {
    IDXGIOutput *out = NULL;
    if (FAILED(md_find_output(adapter, mon, &out)) || !out) {
        return 0;
    }
    int is_hdr = 0;
    IDXGIOutput6 *out6 = NULL;
    if (SUCCEEDED(IDXGIOutput_QueryInterface(out, &IID_IDXGIOutput6, (void **)&out6))) {
        DXGI_OUTPUT_DESC1 d1;
        memset(&d1, 0, sizeof(d1));
        if (SUCCEEDED(IDXGIOutput6_GetDesc1(out6, &d1)) &&
            d1.ColorSpace == DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020) {
            is_hdr = 1;
        }
        IDXGIOutput6_Release(out6);
    }
    IDXGIOutput_Release(out);
    return is_hdr;
}

int md_query_output_hdr(void *monitor, uint64_t *luid) {
    IDXGIFactory5 *factory = NULL;
    IDXGIAdapter1 *adapter = NULL;
    DXGI_ADAPTER_DESC1 desc = {0};
    if (!monitor || !luid) return (int)E_INVALIDARG;
    *luid = 0;
    HRESULT hr = CreateDXGIFactory1(&IID_IDXGIFactory5, (void **)&factory);
    if (SUCCEEDED(hr)) hr = md_pick_adapter((HMONITOR)monitor, factory, &adapter);
    if (SUCCEEDED(hr)) hr = IDXGIAdapter1_GetDesc1(adapter, &desc);
    if (SUCCEEDED(hr)) memcpy(luid, &desc.AdapterLuid, sizeof(*luid));
    int result = FAILED(hr) ? (int)hr : md_check_output_hdr(adapter, (HMONITOR)monitor);
    SAFE_RELEASE(adapter);
    SAFE_RELEASE(factory);
    return result;
}

// N2-12: Caller holds p->lock; waits until all threads in unlocked OS handle waits have exited.
static void md_wait_active_waiters_locked(MdPlayer *p) {
    if (!p) {
        return;
    }
    while (p->active_waiters > 0) {
        SleepConditionVariableCS(&p->waiters_cv, &p->lock, INFINITE);
    }
}

static void md_close_waitable(MdPlayer *p) {
    if (!p) {
        return;
    }
    p->closing_waitable = 1;
    md_wait_active_waiters_locked(p);
    if (p->frame_latency_waitable) {
        CloseHandle(p->frame_latency_waitable);
        p->frame_latency_waitable = NULL;
    }
    p->waitable_swapchain = 0;
    p->waitable_acquired = 0;
    p->closing_waitable = 0;
}

// P-M12 / N2-12: Wait on GPU fence releasing p->lock between polls while holding active_waiters
// so md_destroy never closes stop_event or frees p while this thread is waiting.
// Caller holds p->lock on entry and p->lock is held on return.
static HRESULT md_wait_fence_releasing_lock(MdPlayer *p, DWORD timeout_ms, uint64_t expected_gen) {
    if (!p || !p->ctx || !p->fence || !p->fence_pending) {
        return S_OK;
    }
    ID3D11DeviceContext_Flush(p->ctx);
    ULONGLONG start = GetTickCount64();
    BOOL done = FALSE;
    for (;;) {
        if (p->destroying || p->resource_gen != expected_gen || !p->ctx || !p->fence) {
            return S_FALSE;
        }
        HRESULT qhr = ID3D11DeviceContext_GetData(
            p->ctx, (ID3D11Asynchronous *)p->fence, &done, sizeof(done), 0);
        if (qhr == S_OK && done) {
            p->fence_pending = 0;
            return S_OK;
        }
        if (FAILED(qhr)) {
            HRESULT rem = p->device ? ID3D11Device_GetDeviceRemovedReason(p->device) : qhr;
            p->stats.removed = (int32_t)(FAILED(rem) ? rem : qhr);
            p->fence_pending = 0;
            return FAILED(rem) ? rem : qhr;
        }
        if ((GetTickCount64() - start) >= (ULONGLONG)timeout_ms) {
            HRESULT rem = p->device ? ID3D11Device_GetDeviceRemovedReason(p->device) : S_OK;
            HRESULT err = FAILED(rem) ? rem : DXGI_ERROR_DEVICE_HUNG;
            p->stats.removed = (int32_t)err;
            return err;
        }
        HANDLE stop_ev = p->stop_event;
        p->active_waiters++;
        LeaveCriticalSection(&p->lock);
        DWORD wr = WAIT_TIMEOUT;
        if (stop_ev) {
            wr = WaitForSingleObject(stop_ev, 1);
        } else {
            Sleep(1);
        }
        EnterCriticalSection(&p->lock);
        p->active_waiters--;
        if (p->active_waiters == 0) {
            WakeAllConditionVariable(&p->waiters_cv);
        }
        if (stop_ev && wr == WAIT_OBJECT_0) {
            return S_FALSE;
        }
    }
}

static HRESULT md_wait_fence_locked(MdPlayer *p, DWORD timeout_ms) {
    if (!p || !p->ctx || !p->fence || !p->fence_pending) {
        return S_OK;
    }
    ID3D11DeviceContext_Flush(p->ctx);
    ULONGLONG start = GetTickCount64();
    BOOL done = FALSE;
    for (;;) {
        HRESULT qhr = ID3D11DeviceContext_GetData(
            p->ctx, (ID3D11Asynchronous *)p->fence, &done, sizeof(done), 0);
        if (qhr == S_OK && done) {
            p->fence_pending = 0;
            return S_OK;
        }
        if (FAILED(qhr)) {
            HRESULT rem = p->device ? ID3D11Device_GetDeviceRemovedReason(p->device) : qhr;
            p->stats.removed = (int32_t)(FAILED(rem) ? rem : qhr);
            p->fence_pending = 0;
            return FAILED(rem) ? rem : qhr;
        }
        if ((GetTickCount64() - start) >= (ULONGLONG)timeout_ms) {
            HRESULT rem = p->device ? ID3D11Device_GetDeviceRemovedReason(p->device) : S_OK;
            HRESULT err = FAILED(rem) ? rem : DXGI_ERROR_DEVICE_HUNG;
            p->stats.removed = (int32_t)err;
            return err;
        }
        Sleep(1);
    }
}

// P-H15: Always exit DXGI exclusive fullscreen state before releasing or recreating swapchain.
static void md_exit_exclusive_if_needed(MdPlayer *p) {
    if (!p || !p->swapchain) {
        return;
    }
    BOOL is_fs = FALSE;
    IDXGIOutput *fs_out = NULL;
    if (SUCCEEDED(IDXGISwapChain1_GetFullscreenState(p->swapchain, &is_fs, &fs_out))) {
        SAFE_RELEASE(fs_out);
        if (is_fs) {
            (void)IDXGISwapChain1_SetFullscreenState(p->swapchain, FALSE, NULL);
        }
    } else if (p->exclusive) {
        (void)IDXGISwapChain1_SetFullscreenState(p->swapchain, FALSE, NULL);
    }
}

static HRESULT md_apply_colorspace(MdPlayer *p, int want_hdr) {
    if (!p->swapchain) {
        return DXGI_ERROR_UNSUPPORTED;
    }
    IDXGISwapChain3 *sc3 = NULL;
    HRESULT hr = IDXGISwapChain1_QueryInterface(p->swapchain, &IID_IDXGISwapChain3, (void **)&sc3);
    if (FAILED(hr)) {
        return hr;
    }
    DXGI_COLOR_SPACE_TYPE cs = want_hdr ? DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020
                                        : DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709;
    UINT support = 0;
    hr = IDXGISwapChain3_CheckColorSpaceSupport(sc3, cs, &support);
    if (SUCCEEDED(hr)) {
        if ((support & DXGI_SWAP_CHAIN_COLOR_SPACE_SUPPORT_FLAG_PRESENT) != 0) {
            hr = IDXGISwapChain3_SetColorSpace1(sc3, cs);
        } else {
            hr = DXGI_ERROR_UNSUPPORTED;
        }
    }
    IDXGISwapChain3_Release(sc3);
    if (SUCCEEDED(hr)) {
        p->hdr_applied = want_hdr ? 1 : 0;
    }
    return hr;
}

static HRESULT md_apply_hdr_meta_to_swapchain(MdPlayer *p, const MdHdrMeta *meta) {
    if (!p || !p->swapchain || !meta) {
        return DXGI_ERROR_UNSUPPORTED;
    }
    IDXGISwapChain4 *sc4 = NULL;
    HRESULT hr = IDXGISwapChain1_QueryInterface(p->swapchain, &IID_IDXGISwapChain4, (void **)&sc4);
    if (FAILED(hr)) {
        return hr;
    }
    DXGI_HDR_METADATA_HDR10 hdr10;
    memset(&hdr10, 0, sizeof(hdr10));
    hdr10.RedPrimary[0] = meta->primary_x[0];
    hdr10.RedPrimary[1] = meta->primary_y[0];
    hdr10.GreenPrimary[0] = meta->primary_x[1];
    hdr10.GreenPrimary[1] = meta->primary_y[1];
    hdr10.BluePrimary[0] = meta->primary_x[2];
    hdr10.BluePrimary[1] = meta->primary_y[2];
    hdr10.WhitePoint[0] = meta->white_x;
    hdr10.WhitePoint[1] = meta->white_y;
    hdr10.MaxMasteringLuminance = (UINT)meta->max_display_nits;
    hdr10.MinMasteringLuminance = (UINT)meta->min_display_0001_nits;
    hdr10.MaxContentLightLevel = meta->max_cll;
    hdr10.MaxFrameAverageLightLevel = meta->max_fall;
    hr = IDXGISwapChain4_SetHDRMetaData(
        sc4, DXGI_HDR_METADATA_TYPE_HDR10, (UINT)sizeof(hdr10), &hdr10);
    IDXGISwapChain4_Release(sc4);
    return hr;
}

static int md_device_lost(HRESULT hr) {
    return hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET ||
           hr == DXGI_ERROR_DEVICE_HUNG || hr == DXGI_ERROR_DRIVER_INTERNAL_ERROR;
}

static HRESULT md_create_swapchain_once(MdPlayer *p) {
    if (!p->hwnd) {
        p->hdr_capable = 0;
        p->hdr_applied = 0;
        p->waitable_acquired = 0;
        p->occluded = 0;
        return S_OK;
    }
    md_exit_exclusive_if_needed(p);
    md_close_waitable(p);
    SAFE_RELEASE(p->rtv);
    SAFE_RELEASE(p->swapchain);
    p->hdr_applied = 0;
    p->waitable_acquired = 0;
    p->occluded = 0;

    BOOL tearing = FALSE;
    if (SUCCEEDED(IDXGIFactory5_CheckFeatureSupport(p->factory, DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                                                    &tearing, sizeof(tearing)))) {
        p->allow_tearing = tearing ? 1 : 0;
    }
    p->hdr_capable = md_check_output_hdr(p->adapter, MonitorFromWindow(p->hwnd, MONITOR_DEFAULTTONEAREST));
    // N2-09: Preserve runtime p->hdr_requested initialized in md_create and updated via md_set_hdr_metadata!
    int want_hdr = p->hdr_requested && p->hdr_capable;

    RECT rc;
    UINT sc_w = p->cfg.width ? p->cfg.width : 1280u;
    UINT sc_h = p->cfg.height ? p->cfg.height : 720u;
    if (GetClientRect(p->hwnd, &rc) && (rc.right - rc.left) > 0 && (rc.bottom - rc.top) > 0) {
        sc_w = (UINT)(rc.right - rc.left);
        sc_h = (UINT)(rc.bottom - rc.top);
    }

    DXGI_SWAP_CHAIN_DESC1 scd;
    memset(&scd, 0, sizeof(scd));
    scd.Width = sc_w;
    scd.Height = sc_h;
    scd.Format = want_hdr ? DXGI_FORMAT_R10G10B10A2_UNORM : DXGI_FORMAT_B8G8R8A8_UNORM;
    scd.SampleDesc.Count = 1;
    scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.BufferCount = 2;
    scd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    scd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    if (!p->exclusive) {
        scd.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
        if (p->allow_tearing) {
            scd.Flags |= DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING;
        }
    } else {
        // Exclusive fullscreen MUST NOT enable ALLOW_TEARING or FRAME_LATENCY_WAITABLE_OBJECT.
        scd.Flags = 0u;
    }

    HRESULT hr = IDXGIFactory5_CreateSwapChainForHwnd(
        p->factory, (IUnknown *)p->device, p->hwnd, &scd, NULL, NULL, &p->swapchain);
    if (FAILED(hr)) {
        return hr;
    }
    (void)IDXGIFactory5_MakeWindowAssociation(p->factory, p->hwnd, DXGI_MWA_NO_ALT_ENTER);

    if (!p->exclusive) {
        IDXGISwapChain2 *sc2 = NULL;
        if (SUCCEEDED(IDXGISwapChain1_QueryInterface(p->swapchain, &IID_IDXGISwapChain2, (void **)&sc2))) {
            (void)IDXGISwapChain2_SetMaximumFrameLatency(sc2, 1);
            p->frame_latency_waitable = IDXGISwapChain2_GetFrameLatencyWaitableObject(sc2);
            p->waitable_swapchain = p->frame_latency_waitable ? 1 : 0;
            p->waitable_acquired = 0;
            IDXGISwapChain2_Release(sc2);
        }
    }

    hr = md_apply_colorspace(p, want_hdr);
    if (SUCCEEDED(hr) && want_hdr && p->has_hdr_meta) {
        hr = md_apply_hdr_meta_to_swapchain(p, &p->last_hdr_meta);
    }
    if (FAILED(hr)) {
        p->hdr_applied = 0;
        p->hdr_error = hr;
        return hr;
    }
    return md_create_rtv(p);
}

// Only a color configuration failure may fall back. Recreate the complete
// BGRA8 chain to discard PQ state and metadata, preserving the original HR.
static HRESULT md_create_swapchain(MdPlayer *p) {
    p->hdr_error = S_OK;
    HRESULT hr = md_create_swapchain_once(p);
    if (p->hdr_requested && !p->hdr_capable && SUCCEEDED(hr)) {
        p->hdr_error = DXGI_ERROR_UNSUPPORTED;
    }
    if (FAILED(hr) && p->hdr_requested && p->hdr_capable && FAILED(p->hdr_error)
        && !md_device_lost(hr) && hr != E_OUTOFMEMORY) {
        p->hdr_requested = 0;
        p->has_hdr_meta = 0;
        hr = md_create_swapchain_once(p);
    }
    return hr;
}

int md_hdr_status(void *raw) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p) return (int)E_INVALIDARG;
    EnterCriticalSection(&p->lock);
    int result = FAILED(p->hdr_error) ? (int)p->hdr_error : p->hdr_applied;
    LeaveCriticalSection(&p->lock);
    return result;
}

int md_set_hdr_metadata(void *raw, const MdHdrMeta *meta) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p) {
        return -1;
    }
    EnterCriticalSection(&p->lock);
    HRESULT hr = S_OK;
    int enable = (meta && meta->hdr_active) ? 1 : 0;
    p->hdr_error = S_OK;
    p->hdr_requested = enable;
    if (enable) {
        p->last_hdr_meta = *meta;
        p->has_hdr_meta = 1;
    } else {
        p->has_hdr_meta = 0;
        memset(&p->last_hdr_meta, 0, sizeof(p->last_hdr_meta));
    }

    if (!p->swapchain) {
        p->hdr_applied = 0;
        LeaveCriticalSection(&p->lock);
        return enable ? (int)DXGI_ERROR_UNSUPPORTED : 0;
    }

    IDXGISwapChain4 *sc4 = NULL;
    hr = IDXGISwapChain1_QueryInterface(p->swapchain, &IID_IDXGISwapChain4, (void **)&sc4);
    if (FAILED(hr)) {
        LeaveCriticalSection(&p->lock);
        return (int)hr;
    }

    if (enable) {
        p->hdr_capable = md_check_output_hdr(p->adapter, MonitorFromWindow(p->hwnd, MONITOR_DEFAULTTONEAREST));
        if (!p->hdr_capable) {
            p->hdr_error = DXGI_ERROR_UNSUPPORTED;
            IDXGISwapChain4_Release(sc4);
            LeaveCriticalSection(&p->lock);
            return (int)DXGI_ERROR_UNSUPPORTED;
        }
        DXGI_SWAP_CHAIN_DESC1 scd;
        memset(&scd, 0, sizeof(scd));
        hr = IDXGISwapChain1_GetDesc1(p->swapchain, &scd);
        if (SUCCEEDED(hr) && scd.Format != DXGI_FORMAT_R10G10B10A2_UNORM) {
            hr = md_wait_fence_locked(p, 2000);
            if (SUCCEEDED(hr)) {
                av_frame_free(&p->inflight_frame);
                ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 0, NULL, NULL);
                SAFE_RELEASE(p->rtv);
                hr = IDXGISwapChain1_ResizeBuffers(
                    p->swapchain, 0, 0, 0, DXGI_FORMAT_R10G10B10A2_UNORM, scd.Flags);
                if (SUCCEEDED(hr)) {
                    p->resource_gen++;
                    p->waitable_acquired = 0;
                    p->occluded = 0;
                    hr = md_create_rtv(p);
                }
            }
        }
        if (SUCCEEDED(hr)) {
            hr = md_apply_colorspace(p, 1);
        }
        if (SUCCEEDED(hr)) {
            hr = md_apply_hdr_meta_to_swapchain(p, meta);
        }
    } else {
        // N2-09: Always run md_apply_colorspace(p, 0) and BGRA8 ResizeBuffers even when
        // SetHDRMetaData(NONE) returns DXGI_ERROR_UNSUPPORTED!
        HRESULT meta_hr = IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_NONE, 0, NULL);
        hr = (meta_hr == DXGI_ERROR_UNSUPPORTED) ? S_OK : meta_hr;
        HRESULT cs_hr = md_apply_colorspace(p, 0);
        if (SUCCEEDED(hr) && FAILED(cs_hr)) {
            hr = cs_hr;
        }
        DXGI_SWAP_CHAIN_DESC1 scd;
        memset(&scd, 0, sizeof(scd));
        HRESULT desc_hr = IDXGISwapChain1_GetDesc1(p->swapchain, &scd);
        if (FAILED(desc_hr)) hr = desc_hr;
        if (SUCCEEDED(desc_hr) &&
            scd.Format != DXGI_FORMAT_B8G8R8A8_UNORM) {
            HRESULT fhr = md_wait_fence_locked(p, 2000);
            if (SUCCEEDED(fhr)) {
                av_frame_free(&p->inflight_frame);
                ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 0, NULL, NULL);
                SAFE_RELEASE(p->rtv);
                HRESULT rhr = IDXGISwapChain1_ResizeBuffers(
                    p->swapchain, 0, 0, 0, DXGI_FORMAT_B8G8R8A8_UNORM, scd.Flags);
                if (SUCCEEDED(rhr)) {
                    p->resource_gen++;
                    p->waitable_acquired = 0;
                    p->occluded = 0;
                    rhr = md_create_rtv(p);
                }
                if (FAILED(rhr)) {
                    hr = rhr;
                }
            } else {
                hr = fhr;
            }
        }
        p->hdr_applied = 0;
    }

    if (SUCCEEDED(hr) && !p->rtv) hr = md_create_rtv(p);
    if (FAILED(hr)) p->hdr_error = hr;
    IDXGISwapChain4_Release(sc4);
    LeaveCriticalSection(&p->lock);
    return SUCCEEDED(hr) ? 0 : (int)hr;
}

static int md_device_supports_format_hw(ID3D11Device *dev, uint32_t vf) {
    uint32_t h264 = 0, hevc_main = 0, hevc_main10 = 0, av1 = 0;
    md_probe_device_decoder_profiles(dev, &h264, &hevc_main, &hevc_main10, &av1);
    if ((vf & VIDEO_FORMAT_MASK_YUV444) != 0) {
        return 0;
    }
    if ((vf & VIDEO_FORMAT_MASK_H264) != 0) {
        return h264 ? 1 : 0;
    }
    if ((vf & VIDEO_FORMAT_MASK_H265) != 0) {
        return ((vf & VIDEO_FORMAT_MASK_10BIT) != 0) ? (hevc_main10 ? 1 : 0) : (hevc_main ? 1 : 0);
    }
    if ((vf & VIDEO_FORMAT_MASK_AV1) != 0) {
        return av1 ? 1 : 0;
    }
    return 0;
}

static const AVCodec *md_select_codec_for_mode(enum AVCodecID cid, int hardware) {
    const AVCodec *codec = NULL;
    if (cid == AV_CODEC_ID_AV1 && !hardware) {
        codec = avcodec_find_decoder_by_name("libdav1d");
    }
    if (!codec) {
        codec = avcodec_find_decoder(cid);
    }
    return codec;
}

static int md_alloc_codec_ctx(MdPlayer *p, const AVCodec *codec, int hardware) {
    avcodec_free_context(&p->codec_ctx);
    p->codec_ctx = avcodec_alloc_context3(codec);
    if (!p->codec_ctx) {
        return -203;
    }
    p->codec_ctx->opaque = p;
    p->codec_ctx->flags |= AV_CODEC_FLAG_LOW_DELAY;
    p->codec_ctx->flags2 |= AV_CODEC_FLAG2_FAST;
    p->codec_ctx->thread_count = hardware ? 1 : 4;
    p->codec_ctx->get_format = md_get_hw_format;
    return 0;
}

static int md_init_decoder(MdPlayer *p) {
    enum AVCodecID cid = md_codec_id_for_format(p->cfg.format);
    if (cid == AV_CODEC_ID_NONE) {
        return -201;
    }

    // N2-06: Verify local ID3D11VideoDevice actually supports this codec profile before HW setup!
    if (p->cfg.hardware && !md_device_supports_format_hw(p->device, p->cfg.format)) {
        if (p->cfg.strict || p->cfg.strict_zero_copy) {
            return -205;
        }
        p->cfg.hardware = 0;
    }

    const AVCodec *codec = md_select_codec_for_mode(cid, (int)p->cfg.hardware);
    if (!codec) {
        return -202;
    }

    int alloc_rc = md_alloc_codec_ctx(p, codec, (int)p->cfg.hardware);
    if (alloc_rc != 0) {
        return alloc_rc;
    }

    if (p->cfg.hardware) {
        p->hw_device_ctx = av_hwdevice_ctx_alloc(AV_HWDEVICE_TYPE_D3D11VA);
        if (!p->hw_device_ctx) {
            return -204;
        }
        AVHWDeviceContext *hwdev = (AVHWDeviceContext *)p->hw_device_ctx->data;
        AVD3D11VADeviceContext *d3d_dev = (AVD3D11VADeviceContext *)hwdev->hwctx;
        d3d_dev->device = p->device;
        ID3D11Device_AddRef(p->device);
        d3d_dev->device_context = p->ctx;
        ID3D11DeviceContext_AddRef(p->ctx);
        d3d_dev->lock = md_lock_cb;
        d3d_dev->unlock = md_unlock_cb;
        d3d_dev->lock_ctx = &p->lock;
        // P-H12: Device-level BindFlags carries ONLY D3D11_BIND_DECODER; SRV is attempted per frames pool!
        d3d_dev->BindFlags = D3D11_BIND_DECODER;

        if (av_hwdevice_ctx_init(p->hw_device_ctx) < 0) {
            av_buffer_unref(&p->hw_device_ctx);
            if (p->cfg.strict || p->cfg.strict_zero_copy) {
                return -205;
            }
            // N2-06: Cleanly switch to software codec (libdav1d for AV1) when HW init fails!
            p->cfg.hardware = 0;
            codec = md_select_codec_for_mode(cid, 0);
            if (!codec) {
                return -202;
            }
            alloc_rc = md_alloc_codec_ctx(p, codec, 0);
            if (alloc_rc != 0) {
                return alloc_rc;
            }
        } else {
            p->codec_ctx->hw_device_ctx = av_buffer_ref(p->hw_device_ctx);
        }
    }

    if (avcodec_open2(p->codec_ctx, codec, NULL) < 0) {
        if (p->cfg.hardware && !p->cfg.strict && !p->cfg.strict_zero_copy) {
            // N2-06: HW open failed on non-strict request -> clean SW fallback (libdav1d for AV1)!
            av_buffer_unref(&p->hw_device_ctx);
            p->cfg.hardware = 0;
            codec = md_select_codec_for_mode(cid, 0);
            if (!codec) {
                return -202;
            }
            alloc_rc = md_alloc_codec_ctx(p, codec, 0);
            if (alloc_rc != 0) {
                return alloc_rc;
            }
            if (avcodec_open2(p->codec_ctx, codec, NULL) < 0) {
                return -206;
            }
        } else {
            return -206;
        }
    }
    p->pkt = av_packet_alloc();
    p->recv_frame = av_frame_alloc();
    if (!p->pkt || !p->recv_frame) {
        return -207;
    }
    return 0;
}

void md_destroy(void *raw) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p) {
        return;
    }
    if (p->stop_event) {
        SetEvent(p->stop_event);
    }
    if (p->lock_ready) {
        EnterCriticalSection(&p->lock);
    }
    p->destroying = 1;
    p->closing_waitable = 1;
    p->resource_gen++;
    // N2-12: Wait until every thread blocked in unlocked waitable/stop_event wait has exited!
    if (p->lock_ready) {
        md_wait_active_waiters_locked(p);
    }
    (void)md_wait_fence_locked(p, 2000);
    if (p->ctx) {
        ID3D11ShaderResourceView *null_srvs[3] = { NULL, NULL, NULL };
        ID3D11DeviceContext_PSSetShaderResources(p->ctx, 0, 3, null_srvs);
        ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 0, NULL, NULL);
        ID3D11DeviceContext_ClearState(p->ctx);
        ID3D11DeviceContext_Flush(p->ctx);
    }
    // P-H15: Must leave exclusive fullscreen BEFORE releasing swapchain/device!
    md_exit_exclusive_if_needed(p);

    av_frame_free(&p->inflight_frame);
    av_frame_free(&p->slot_frame);
    av_frame_free(&p->recv_frame);
    av_packet_free(&p->pkt);
    avcodec_free_context(&p->codec_ctx);
    av_buffer_unref(&p->hw_device_ctx);

    md_close_waitable(p);
    SAFE_RELEASE(p->copy_tex);
    for (int i = 0; i < 3; ++i) {
        SAFE_RELEASE(p->sw_tex[i]);
    }
    free(p->sw_flip_buf);
    p->sw_flip_buf = NULL;
    p->sw_flip_cap = 0;

    SAFE_RELEASE(p->fence);
    SAFE_RELEASE(p->cbuffer);
    SAFE_RELEASE(p->vs);
    for (int i = 0; i < 8; ++i) {
        SAFE_RELEASE(p->ps[i]);
    }
    SAFE_RELEASE(p->rtv);
    SAFE_RELEASE(p->swapchain);
    SAFE_RELEASE(p->ctx);
    SAFE_RELEASE(p->device);
    SAFE_RELEASE(p->adapter);
    SAFE_RELEASE(p->factory);

    if (p->stop_event) {
        CloseHandle(p->stop_event);
        p->stop_event = NULL;
    }

    if (p->lock_ready) {
        LeaveCriticalSection(&p->lock);
        DeleteCriticalSection(&p->lock);
        p->lock_ready = 0;
    }
    free(p);
}

void *md_create(void *hwnd_raw, uint64_t luid, const MdVideo *cfg, int *status) {
    if (status) {
        *status = -1;
    }
    if (!md_is_media_verified()) {
        if (status) {
            *status = MD_ERR_MEDIA_UNVERIFIED;
        }
        return NULL;
    }
    if (!cfg) {
        return NULL;
    }
    MdPlayer *p = (MdPlayer *)calloc(1, sizeof(MdPlayer));
    if (!p) {
        return NULL;
    }
    InitializeCriticalSection(&p->lock);
    InitializeConditionVariable(&p->waiters_cv);
    p->lock_ready = 1;
    p->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    p->resource_gen = 1;
    p->hwnd = (HWND)hwnd_raw;
    p->cfg = *cfg;
    // N2-09: Initialize runtime hdr_requested once in md_create (not clobbered in md_create_swapchain).
    p->hdr_requested = (p->cfg.hdr != 0) ? 1 : 0;

    HRESULT hr = CreateDXGIFactory1(&IID_IDXGIFactory5, (void **)&p->factory);
    if (FAILED(hr)) {
        if (status) {
            *status = (int)hr;
        }
        md_destroy(p);
        return NULL;
    }
    HMONITOR mon = p->hwnd ? MonitorFromWindow(p->hwnd, MONITOR_DEFAULTTONEAREST) : NULL;
    hr = luid ? md_adapter_for_luid(p->factory, luid, &p->adapter)
              : md_pick_adapter(mon, p->factory, &p->adapter);
    if (SUCCEEDED(hr) && luid && mon) {
        IDXGIOutput *target = NULL;
        hr = md_find_output(p->adapter, mon, &target);
        SAFE_RELEASE(target);
    }
    if (FAILED(hr) || !p->adapter) {
        if (status) {
            *status = (int)hr;
        }
        md_destroy(p);
        return NULL;
    }

    D3D_FEATURE_LEVEL levels[2] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    hr = D3D11CreateDevice(
        (IDXGIAdapter *)p->adapter, D3D_DRIVER_TYPE_UNKNOWN, NULL, flags, levels, 2,
        D3D11_SDK_VERSION, &p->device, NULL, &p->ctx);
    if (FAILED(hr)) {
        if (p->cfg.hardware) {
            if (status) {
                *status = (int)hr;
            }
            md_destroy(p);
            return NULL;
        }
        hr = D3D11CreateDevice(
            (IDXGIAdapter *)p->adapter, D3D_DRIVER_TYPE_UNKNOWN, NULL,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT, levels, 2, D3D11_SDK_VERSION,
            &p->device, NULL, &p->ctx);
        if (FAILED(hr)) {
            if (status) {
                *status = (int)hr;
            }
            md_destroy(p);
            return NULL;
        }
    }

    ID3D11Multithread *mt = NULL;
    if (SUCCEEDED(ID3D11DeviceContext_QueryInterface(p->ctx, &IID_ID3D11Multithread, (void **)&mt))) {
        (void)ID3D11Multithread_SetMultithreadProtected(mt, TRUE);
        ID3D11Multithread_Release(mt);
    }

    hr = md_create_shaders(p->device, &p->vs, p->ps, &p->cbuffer);
    if (FAILED(hr)) {
        if (status) {
            *status = (int)hr;
        }
        md_destroy(p);
        return NULL;
    }

    D3D11_QUERY_DESC qd;
    memset(&qd, 0, sizeof(qd));
    qd.Query = D3D11_QUERY_EVENT;
    hr = ID3D11Device_CreateQuery(p->device, &qd, &p->fence);
    if (FAILED(hr)) {
        if (status) {
            *status = (int)hr;
        }
        md_destroy(p);
        return NULL;
    }

    hr = md_create_swapchain(p);
    if (FAILED(hr)) {
        if (status) {
            *status = (int)hr;
        }
        md_destroy(p);
        return NULL;
    }

    int dec_rc = md_init_decoder(p);
    if (dec_rc != 0) {
        if (status) {
            *status = dec_rc;
        }
        md_destroy(p);
        return NULL;
    }

    if (status) {
        *status = 0;
    }
    return p;
}

static int md_drain_frames(MdPlayer *p) {
    int received = 0;
    for (;;) {
        int rc = avcodec_receive_frame(p->codec_ctx, p->recv_frame);
        if (rc == AVERROR(EAGAIN) || rc == AVERROR_EOF) {
            break;
        }
        if (rc < 0) {
            return rc;
        }
        AVFrame *cloned = av_frame_clone(p->recv_frame);
        av_frame_unref(p->recv_frame);
        if (!cloned) {
            return AVERROR(ENOMEM);
        }
        if (p->slot_frame) {
            p->stats.skipped++;
            av_frame_free(&p->slot_frame);
        }
        p->slot_frame = cloned;
        p->stats.pts = cloned->pts;
        received++;
    }
    return received;
}

int md_decode(void *raw, const uint8_t *data, int size, int64_t pts, MdStats *stats) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p || !p->codec_ctx || !data || size <= 0 || size > 32 * 1024 * 1024) {
        return -1;
    }
    EnterCriticalSection(&p->lock);
    if (p->destroying) {
        LeaveCriticalSection(&p->lock);
        return -1;
    }
    av_packet_unref(p->pkt);
    if (av_new_packet(p->pkt, size) < 0) {
        LeaveCriticalSection(&p->lock);
        return -2;
    }
    memcpy(p->pkt->data, data, (size_t)size);
    p->pkt->pts = pts;
    p->pkt->dts = pts;

    int got = 0;
    int rc = avcodec_send_packet(p->codec_ctx, p->pkt);
    if (rc == AVERROR(EAGAIN)) {
        int drc = md_drain_frames(p);
        if (drc < 0) rc = drc;
        else {
            got += drc;
            rc = avcodec_send_packet(p->codec_ctx, p->pkt);
        }
    }
    av_packet_unref(p->pkt);
    int drained = rc < 0 ? rc : md_drain_frames(p);
    got = drained < 0 ? drained : got + drained;
    if (got < 0) {
        HRESULT reason = ID3D11Device_GetDeviceRemovedReason(p->device);
        if (FAILED(reason)) {
            p->stats.removed = (int32_t)reason;
            got = (int)DXGI_ERROR_DEVICE_REMOVED;
        }
    }
    if (stats) {
        *stats = p->stats;
    }
    LeaveCriticalSection(&p->lock);
    return got;
}

// P-H15: Real DXGI exclusive fullscreen transition with FindClosestMatchingMode1 ->
// ResizeTarget -> SetFullscreenState(TRUE) -> ResizeBuffers -> GetFullscreenState verification,
// plus explicit borderless fallback on failure and SetFullscreenState(FALSE) on exit.
int md_resize(void *raw, int mode) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p || !p->swapchain) {
        return (int)E_INVALIDARG;
    }
    EnterCriticalSection(&p->lock);
    HRESULT fhr = md_wait_fence_locked(p, 2000);
    if (FAILED(fhr)) {
        LeaveCriticalSection(&p->lock);
        return (int)fhr;
    }
    av_frame_free(&p->inflight_frame);
    if (p->ctx) {
        ID3D11ShaderResourceView *null_srvs[3] = { NULL, NULL, NULL };
        ID3D11DeviceContext_PSSetShaderResources(p->ctx, 0, 3, null_srvs);
        ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 0, NULL, NULL);
        ID3D11DeviceContext_ClearState(p->ctx);
        ID3D11DeviceContext_Flush(p->ctx);
    }
    SAFE_RELEASE(p->rtv);
    p->resource_gen++;

    int next_exclusive = (mode == 2) ? 1 : 0;
    int was_exclusive = p->exclusive;
    HRESULT hr = S_OK;
    int result_code = MD_RESIZE_OK;

    if (was_exclusive && !next_exclusive) {
        // Exit exclusive fullscreen cleanly BEFORE recreating windowed swapchain.
        md_exit_exclusive_if_needed(p);
        p->exclusive = 0;
        hr = md_create_swapchain(p);
        result_code = SUCCEEDED(hr) ? MD_RESIZE_OK : (int)hr;
    } else if (was_exclusive && next_exclusive) {
        // N2-03: Already exclusive fullscreen -> ONLY call ResizeBuffers without destroying
        // or re-entering exclusive fullscreen (prevents infinite WM_SIZE transition loop!).
        BOOL actual_fs = FALSE;
        IDXGIOutput *actual_out = NULL;
        HRESULT fs_hr = IDXGISwapChain1_GetFullscreenState(p->swapchain, &actual_fs, &actual_out);
        SAFE_RELEASE(actual_out);
        if (FAILED(fs_hr)) {
            result_code = (int)fs_hr;
        } else if (actual_fs) {
            DXGI_SWAP_CHAIN_DESC1 scd;
            memset(&scd, 0, sizeof(scd));
            hr = IDXGISwapChain1_GetDesc1(p->swapchain, &scd);
            if (SUCCEEDED(hr)) {
                DXGI_FORMAT fmt = p->hdr_applied ? DXGI_FORMAT_R10G10B10A2_UNORM : DXGI_FORMAT_B8G8R8A8_UNORM;
                hr = IDXGISwapChain1_ResizeBuffers(p->swapchain, 0, 0, 0, fmt, scd.Flags);
                if (SUCCEEDED(hr)) {
                    p->waitable_acquired = 0;
                    p->occluded = 0;
                    hr = md_create_rtv(p);
                }
            }
            result_code = SUCCEEDED(hr) ? MD_RESIZE_OK : (int)hr;
        } else {
            // OS kicked us out of exclusive fullscreen (e.g. Alt-Tab); fall back cleanly to borderless.
            p->exclusive = 0;
            HRESULT fb_hr = md_create_swapchain(p);
            result_code = SUCCEEDED(fb_hr) ? MD_RESIZE_BORDERLESS_FALLBACK : (int)fb_hr;
        }
    } else if (next_exclusive) {
        p->exclusive = 1;
        hr = md_create_swapchain(p);
        if (FAILED(hr)) {
            LeaveCriticalSection(&p->lock);
            return (int)hr;
        }
        IDXGIOutput *out = NULL;
        if (SUCCEEDED(hr)) {
            hr = md_find_output(p->adapter, MonitorFromWindow(p->hwnd, MONITOR_DEFAULTTONEAREST), &out);
        }
        if (SUCCEEDED(hr) && out) {
            DXGI_FORMAT fmt = p->hdr_applied ? DXGI_FORMAT_R10G10B10A2_UNORM : DXGI_FORMAT_B8G8R8A8_UNORM;
            DXGI_MODE_DESC1 desired;
            DXGI_MODE_DESC1 matched;
            memset(&desired, 0, sizeof(desired));
            memset(&matched, 0, sizeof(matched));
            desired.Width = p->cfg.width ? p->cfg.width : 1920u;
            desired.Height = p->cfg.height ? p->cfg.height : 1080u;
            desired.Format = fmt;
            desired.Scaling = DXGI_MODE_SCALING_UNSPECIFIED;
            desired.ScanlineOrdering = DXGI_MODE_SCANLINE_ORDER_UNSPECIFIED;

            IDXGIOutput1 *out1 = NULL;
            if (SUCCEEDED(IDXGIOutput_QueryInterface(out, &IID_IDXGIOutput1, (void **)&out1))) {
                hr = IDXGIOutput1_FindClosestMatchingMode1(out1, &desired, &matched, (IUnknown *)p->device);
                IDXGIOutput1_Release(out1);
            } else {
                DXGI_MODE_DESC legacy_req;
                DXGI_MODE_DESC legacy_got;
                memset(&legacy_req, 0, sizeof(legacy_req));
                memset(&legacy_got, 0, sizeof(legacy_got));
                legacy_req.Width = desired.Width;
                legacy_req.Height = desired.Height;
                legacy_req.Format = desired.Format;
                hr = IDXGIOutput_FindClosestMatchingMode(out, &legacy_req, &legacy_got, (IUnknown *)p->device);
                if (SUCCEEDED(hr)) {
                    matched.Width = legacy_got.Width;
                    matched.Height = legacy_got.Height;
                    matched.RefreshRate = legacy_got.RefreshRate;
                    matched.Format = legacy_got.Format;
                    matched.ScanlineOrdering = legacy_got.ScanlineOrdering;
                    matched.Scaling = legacy_got.Scaling;
                }
            }

            if (SUCCEEDED(hr)) {
                DXGI_MODE_DESC target_mode;
                memset(&target_mode, 0, sizeof(target_mode));
                target_mode.Width = matched.Width;
                target_mode.Height = matched.Height;
                target_mode.RefreshRate = matched.RefreshRate;
                target_mode.Format = matched.Format;
                target_mode.ScanlineOrdering = matched.ScanlineOrdering;
                target_mode.Scaling = matched.Scaling;
                hr = IDXGISwapChain1_ResizeTarget(p->swapchain, &target_mode);
            }
            if (SUCCEEDED(hr)) {
                hr = IDXGISwapChain1_SetFullscreenState(p->swapchain, TRUE, out);
            }
            if (SUCCEEDED(hr)) {
                SAFE_RELEASE(p->rtv);
                hr = IDXGISwapChain1_ResizeBuffers(
                    p->swapchain, 0, matched.Width, matched.Height, matched.Format, 0u);
                if (SUCCEEDED(hr)) {
                    p->waitable_acquired = 0;
                    p->occluded = 0;
                }
            }
            if (SUCCEEDED(hr)) {
                BOOL actual_fs = FALSE;
                IDXGIOutput *actual_out = NULL;
                hr = IDXGISwapChain1_GetFullscreenState(p->swapchain, &actual_fs, &actual_out);
                SAFE_RELEASE(actual_out);
                if (SUCCEEDED(hr) && !actual_fs) {
                    hr = DXGI_ERROR_NOT_CURRENTLY_AVAILABLE;
                }
            }
            if (SUCCEEDED(hr)) {
                hr = md_create_rtv(p);
            }
        }
        SAFE_RELEASE(out);

        if (FAILED(hr) && hr != DXGI_ERROR_NOT_CURRENTLY_AVAILABLE &&
            hr != DXGI_ERROR_UNSUPPORTED && hr != DXGI_ERROR_NOT_FOUND) {
            result_code = (int)hr;
        } else if (FAILED(hr)) {
            // Explicit borderless fallback on exclusive failure!
            md_exit_exclusive_if_needed(p);
            p->exclusive = 0;
            HRESULT fb_hr = md_create_swapchain(p);
            result_code = SUCCEEDED(fb_hr) ? MD_RESIZE_BORDERLESS_FALLBACK : (int)fb_hr;
        }
    } else {
        // N2-18: Derive ResizeBuffers flags directly from IDXGISwapChain1_GetDesc1(scd.Flags).
        DXGI_SWAP_CHAIN_DESC1 scd;
        memset(&scd, 0, sizeof(scd));
        hr = IDXGISwapChain1_GetDesc1(p->swapchain, &scd);
        if (SUCCEEDED(hr)) {
            DXGI_FORMAT fmt = p->hdr_applied ? DXGI_FORMAT_R10G10B10A2_UNORM : DXGI_FORMAT_B8G8R8A8_UNORM;
            hr = IDXGISwapChain1_ResizeBuffers(p->swapchain, 0, 0, 0, fmt, scd.Flags);
            if (SUCCEEDED(hr)) {
                p->waitable_acquired = 0;
                p->occluded = 0;
                hr = md_create_rtv(p);
            }
        }
        result_code = SUCCEEDED(hr) ? MD_RESIZE_OK : (int)hr;
    }

    LeaveCriticalSection(&p->lock);
    return result_code;
}

static HRESULT md_ensure_sw_plane(MdPlayer *p, int idx, UINT w, UINT h, DXGI_FORMAT fmt) {
    if (p->sw_tex[idx] && p->sw_w[idx] == w && p->sw_h[idx] == h && p->sw_fmt[idx] == fmt) {
        return S_OK;
    }
    SAFE_RELEASE(p->sw_tex[idx]);
    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = w;
    td.Height = h;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = fmt;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    HRESULT hr = ID3D11Device_CreateTexture2D(p->device, &td, NULL, &p->sw_tex[idx]);
    if (SUCCEEDED(hr)) {
        p->sw_w[idx] = w;
        p->sw_h[idx] = h;
        p->sw_fmt[idx] = fmt;
    }
    return hr;
}

static HRESULT md_create_array_srv(ID3D11Device *dev, ID3D11Texture2D *tex, DXGI_FORMAT fmt,
                                   UINT first_slice, ID3D11ShaderResourceView **out_srv) {
    D3D11_SHADER_RESOURCE_VIEW_DESC d;
    memset(&d, 0, sizeof(d));
    d.Format = fmt;
    d.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2DARRAY;
    d.Texture2DArray.MostDetailedMip = 0;
    d.Texture2DArray.MipLevels = 1;
    d.Texture2DArray.FirstArraySlice = first_slice;
    d.Texture2DArray.ArraySize = 1;
    return ID3D11Device_CreateShaderResourceView(dev, (ID3D11Resource *)tex, &d, out_srv);
}

static UINT md_dxgi_bpp(DXGI_FORMAT fmt) {
    switch (fmt) {
    case DXGI_FORMAT_R8_UNORM:
        return 1u;
    case DXGI_FORMAT_R8G8_UNORM:
    case DXGI_FORMAT_R16_UNORM:
        return 2u;
    case DXGI_FORMAT_R16G16_UNORM:
    case DXGI_FORMAT_R8G8B8A8_UNORM:
    case DXGI_FORMAT_R10G10B10A2_UNORM:
        return 4u;
    default:
        return 0u;
    }
}

static HRESULT md_bind_frame_srvs(MdPlayer *p, AVFrame *f, int *out_layout, ID3D11ShaderResourceView *srvs[3]) {
    srvs[0] = srvs[1] = srvs[2] = NULL;
    if (f->format == AV_PIX_FMT_D3D11) {
        ID3D11Texture2D *src = (ID3D11Texture2D *)f->data[0];
        UINT slice = (UINT)(intptr_t)f->data[1];
        if (!src) {
            return E_INVALIDARG;
        }
        D3D11_TEXTURE2D_DESC td;
        memset(&td, 0, sizeof(td));
        ID3D11Texture2D_GetDesc(src, &td);

        DXGI_FORMAT y_fmt = DXGI_FORMAT_R8_UNORM;
        DXGI_FORMAT uv_fmt = DXGI_FORMAT_R8G8_UNORM;
        int planes = 2;
        int layout = 0;
        if (td.Format == DXGI_FORMAT_P010) {
            y_fmt = DXGI_FORMAT_R16_UNORM;
            uv_fmt = DXGI_FORMAT_R16G16_UNORM;
            layout = 1;
        } else if (td.Format == DXGI_FORMAT_AYUV) {
            y_fmt = DXGI_FORMAT_R8G8B8A8_UNORM;
            planes = 1;
            layout = 2;
        } else if (td.Format == DXGI_FORMAT_Y410) {
            y_fmt = DXGI_FORMAT_R10G10B10A2_UNORM;
            planes = 1;
            layout = 3;
        }

        // Z0: try DirectSample directly from decoder array slice first.
        HRESULT hr = E_FAIL;
        if ((td.BindFlags & D3D11_BIND_SHADER_RESOURCE) != 0) {
            hr = md_create_array_srv(p->device, src, y_fmt, slice, &srvs[0]);
            if (SUCCEEDED(hr) && planes == 2) {
                hr = md_create_array_srv(p->device, src, uv_fmt, slice, &srvs[1]);
            }
            if (SUCCEEDED(hr)) {
                p->stats.direct++;
                p->stats.lastSlice = slice;
                p->stats.lastPath = 1u; // DirectSample (Z0)
                *out_layout = layout;
                return S_OK;
            }
            SAFE_RELEASE(srvs[0]);
            SAFE_RELEASE(srvs[1]);
        }

        // P-H12: Enforce strict_zero_copy BEFORE entering Z1 GPU copy!
        if (p->cfg.strict_zero_copy) {
            return MD_ERR_STRICT_ZERO_COPY;
        }

        // Z1: single-slice GPU copy (zero CPU readback).
        if (!p->copy_tex || p->copy_fmt != td.Format || p->copy_w != td.Width || p->copy_h != td.Height) {
            SAFE_RELEASE(p->copy_tex);
            D3D11_TEXTURE2D_DESC cd;
            memset(&cd, 0, sizeof(cd));
            cd.Width = td.Width;
            cd.Height = td.Height;
            cd.MipLevels = 1;
            cd.ArraySize = 1;
            cd.Format = td.Format;
            cd.SampleDesc.Count = 1;
            cd.Usage = D3D11_USAGE_DEFAULT;
            cd.BindFlags = D3D11_BIND_SHADER_RESOURCE;
            hr = ID3D11Device_CreateTexture2D(p->device, &cd, NULL, &p->copy_tex);
            if (FAILED(hr)) {
                return hr;
            }
            p->copy_fmt = td.Format;
            p->copy_w = td.Width;
            p->copy_h = td.Height;
        }
        ID3D11DeviceContext_CopySubresourceRegion(
            p->ctx, (ID3D11Resource *)p->copy_tex, 0, 0, 0, 0, (ID3D11Resource *)src, slice, NULL);
        hr = md_create_array_srv(p->device, p->copy_tex, y_fmt, 0, &srvs[0]);
        if (SUCCEEDED(hr) && planes == 2) {
            hr = md_create_array_srv(p->device, p->copy_tex, uv_fmt, 0, &srvs[1]);
        }
        if (FAILED(hr)) {
            SAFE_RELEASE(srvs[0]);
            SAFE_RELEASE(srvs[1]);
            return hr;
        }
        p->stats.copies++;
        p->stats.lastSlice = slice;
        p->stats.lastPath = 2u; // GpuCopy (Z1)
        *out_layout = layout;
        return S_OK;
    }

    if (p->cfg.strict_zero_copy) {
        return MD_ERR_STRICT_ZERO_COPY;
    }

    // S: software planes upload respecting linesize[] (including negative bottom-up linesize, P-M10)
    // and releasing all prior SRVs on partial failure (P-M09).
    if (f->width <= 0 || f->height <= 0) {
        return E_INVALIDARG;
    }
    UINT w = (UINT)f->width;
    UINT h = (UINT)f->height;
    int layout = 6;
    int planes = 3;
    UINT cw = (w + 1u) >> 1;
    UINT ch = (h + 1u) >> 1;
    DXGI_FORMAT fmt0 = DXGI_FORMAT_R8_UNORM;
    DXGI_FORMAT fmt1 = DXGI_FORMAT_R8_UNORM;

    if (f->format == AV_PIX_FMT_NV12) {
        layout = 0;
        planes = 2;
        fmt1 = DXGI_FORMAT_R8G8_UNORM;
    } else if (f->format == AV_PIX_FMT_P010LE) {
        layout = 1;
        planes = 2;
        fmt0 = DXGI_FORMAT_R16_UNORM;
        fmt1 = DXGI_FORMAT_R16G16_UNORM;
    } else if (f->format == AV_PIX_FMT_P010BE) {
        // N2-14: Never upload unswapped big-endian P010 into little-endian DXGI R16 textures.
        return E_NOTIMPL;
    } else if (f->format == AV_PIX_FMT_YUV444P) {
        layout = 4;
        cw = w;
        ch = h;
    } else if (f->format == AV_PIX_FMT_YUV444P10LE) {
        layout = 5;
        cw = w;
        ch = h;
        fmt0 = DXGI_FORMAT_R16_UNORM;
        fmt1 = DXGI_FORMAT_R16_UNORM;
    } else if (f->format == AV_PIX_FMT_YUV420P10LE) {
        layout = 7;
        fmt0 = DXGI_FORMAT_R16_UNORM;
        fmt1 = DXGI_FORMAT_R16_UNORM;
    } else if (f->format != AV_PIX_FMT_YUV420P) {
        return E_NOTIMPL;
    }

    HRESULT hr = S_OK;
    for (int i = 0; i < planes; ++i) {
        UINT pw = (i == 0) ? w : cw;
        UINT ph = (i == 0) ? h : ch;
        DXGI_FORMAT pf = (i == 0) ? fmt0 : fmt1;
        UINT bpp = md_dxgi_bpp(pf);
        if (bpp == 0 || !f->data[i] || f->linesize[i] == 0) {
            hr = E_INVALIDARG;
            goto sw_fail;
        }
        size_t min_row = (size_t)pw * (size_t)bpp;
        hr = md_ensure_sw_plane(p, i, pw, ph, pf);
        if (FAILED(hr)) {
            goto sw_fail;
        }

        if (f->linesize[i] > 0) {
            size_t pitch = (size_t)f->linesize[i];
            if (pitch < min_row || pitch > (size_t)UINT_MAX) {
                hr = E_INVALIDARG;
                goto sw_fail;
            }
            ID3D11DeviceContext_UpdateSubresource(
                p->ctx, (ID3D11Resource *)p->sw_tex[i], 0, NULL, f->data[i], (UINT)pitch, 0);
        } else {
            // P-M10: Negative FFmpeg linesize (bottom-up rows): reorder top-down cleanly.
            int64_t neg = -(int64_t)f->linesize[i];
            if (neg < (int64_t)min_row || (uint64_t)neg > (uint64_t)UINT_MAX) {
                hr = E_INVALIDARG;
                goto sw_fail;
            }
            if ((size_t)ph > (SIZE_MAX / min_row)) {
                hr = E_OUTOFMEMORY;
                goto sw_fail;
            }
            size_t need = min_row * (size_t)ph;
            if (need > p->sw_flip_cap) {
                uint8_t *nbuf = (uint8_t *)realloc(p->sw_flip_buf, need);
                if (!nbuf) {
                    hr = E_OUTOFMEMORY;
                    goto sw_fail;
                }
                p->sw_flip_buf = nbuf;
                p->sw_flip_cap = need;
            }
            for (UINT row = 0; row < ph; ++row) {
                const uint8_t *src_row = f->data[i] + ((ptrdiff_t)row * (ptrdiff_t)f->linesize[i]);
                memcpy(p->sw_flip_buf + (size_t)row * min_row, src_row, min_row);
            }
            ID3D11DeviceContext_UpdateSubresource(
                p->ctx, (ID3D11Resource *)p->sw_tex[i], 0, NULL, p->sw_flip_buf, (UINT)min_row, 0);
        }

        hr = md_create_array_srv(p->device, p->sw_tex[i], pf, 0, &srvs[i]);
        if (FAILED(hr)) {
            goto sw_fail;
        }
    }
    p->stats.uploads++;
    p->stats.lastSlice = 0;
    p->stats.lastPath = 3u; // SoftwareUpload (S)
    *out_layout = layout;
    return S_OK;

sw_fail:
    for (int k = 0; k < 3; ++k) {
        SAFE_RELEASE(srvs[k]);
    }
    return hr;
}

// P-H10 / P-H16 / P-M11 / P-M12 / P-M14:
// Returns:
//   0 (MD_PRESENT_NO_FRAME)  - no frame ready (or cancelled/wait timeout)
//   1 (MD_PRESENT_PRESENTED) - REAL non-occluded HWND SwapChain Present succeeded
//   2 (MD_PRESENT_HEADLESS)  - decoded/bound/fenced with HWND=0 (presents NOT incremented!)
//   3 (MD_PRESENT_OCCLUDED)  - DXGI_STATUS_OCCLUDED (presents NOT incremented!)
//   < 0                      - negative HRESULT (DeviceRemoved/Map failure/etc.)
// Exercise the post-ResizeBuffers failure state with an actual swapchain.
void md_test_drop_rtv(void *raw) {
    MdPlayer *p = (MdPlayer *)raw;
    EnterCriticalSection(&p->lock);
    SAFE_RELEASE(p->rtv);
    LeaveCriticalSection(&p->lock);
}

int md_present(void *raw, MdStats *stats, void (*overlay)(void *, void *, void *), void *user) {
    MdPlayer *p = (MdPlayer *)raw;
    if (!p || !p->device || !p->ctx) {
        return -1;
    }

    EnterCriticalSection(&p->lock);
    if (p->destroying) {
        if (stats) {
            *stats = p->stats;
        }
        LeaveCriticalSection(&p->lock);
        return MD_PRESENT_NO_FRAME;
    }

    // N2-04: When occluded, probe Present(0, DXGI_PRESENT_TEST) BEFORE rendering or acquiring waitable!
    if (p->swapchain && !p->rtv) {
        LeaveCriticalSection(&p->lock);
        return (int)E_UNEXPECTED;
    }
    if (p->swapchain && p->occluded) {
        HRESULT thr = IDXGISwapChain1_Present(p->swapchain, 0u, DXGI_PRESENT_TEST);
        if (thr == DXGI_STATUS_OCCLUDED) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return MD_PRESENT_OCCLUDED;
        }
        if (thr == DXGI_ERROR_DEVICE_REMOVED || thr == DXGI_ERROR_DEVICE_RESET) {
            p->stats.removed = (int32_t)ID3D11Device_GetDeviceRemovedReason(p->device);
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return (int)thr;
        }
        if (FAILED(thr)) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return (int)thr;
        }
        p->occluded = 0;
    }

    if (!p->slot_frame) {
        if (stats) {
            *stats = p->stats;
        }
        LeaveCriticalSection(&p->lock);
        return MD_PRESENT_NO_FRAME;
    }

    uint64_t gen0 = p->resource_gen;

    // P-M12: Wait for previous frame's GPU fence releasing p->lock between polls.
    if (p->inflight_frame) {
        HRESULT fhr = md_wait_fence_releasing_lock(p, 2000, gen0);
        if (fhr == S_FALSE) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return MD_PRESENT_NO_FRAME;
        }
        if (FAILED(fhr)) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return (int)fhr;
        }
        av_frame_free(&p->inflight_frame);
    }

    // P-M12 / N2-04 / N2-12: Wait on DXGI frame-latency waitable ONLY when !p->waitable_acquired,
    // protected by active_waiters so md_close_waitable/md_destroy never close handles underneath us!
    HANDLE waitable = (!p->exclusive && !p->waitable_acquired && !p->closing_waitable)
        ? p->frame_latency_waitable
        : NULL;
    HANDLE stop_ev = p->stop_event;
    if (waitable) {
        p->active_waiters++;
        LeaveCriticalSection(&p->lock);
        DWORD wr;
        if (stop_ev) {
            HANDLE handles[2] = { stop_ev, waitable };
            wr = WaitForMultipleObjects(2, handles, FALSE, 100);
        } else {
            wr = WaitForSingleObject(waitable, 100);
        }
        EnterCriticalSection(&p->lock);
        p->active_waiters--;
        if (p->active_waiters == 0) {
            WakeAllConditionVariable(&p->waiters_cv);
        }
        if (p->destroying || p->resource_gen != gen0) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return MD_PRESENT_NO_FRAME;
        }
        if (stop_ev && wr == WAIT_OBJECT_0) {
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return MD_PRESENT_NO_FRAME;
        }
        if (wr == WAIT_TIMEOUT) {
            // Preserve slot_frame for next present cycle instead of dropping or blocking forever.
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return MD_PRESENT_NO_FRAME;
        }
        if (wr == WAIT_FAILED) {
            HRESULT whr = HRESULT_FROM_WIN32(GetLastError());
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return (int)whr;
        }
        if ((stop_ev && wr == WAIT_OBJECT_0 + 1) || (!stop_ev && wr == WAIT_OBJECT_0)) {
            p->waitable_acquired = 1;
        }
    }

    if (p->destroying || p->resource_gen != gen0 || !p->slot_frame) {
        if (stats) {
            *stats = p->stats;
        }
        LeaveCriticalSection(&p->lock);
        return MD_PRESENT_NO_FRAME;
    }

    if (p->swapchain && !p->rtv) {
        LeaveCriticalSection(&p->lock);
        return (int)E_UNEXPECTED;
    }
    AVFrame *frame = p->slot_frame;
    p->slot_frame = NULL;

    int layout = 0;
    ID3D11ShaderResourceView *srvs[3] = { NULL, NULL, NULL };
    HRESULT hr = md_bind_frame_srvs(p, frame, &layout, srvs);
    if (FAILED(hr)) {
        av_frame_free(&frame);
        if (stats) {
            *stats = p->stats;
        }
        LeaveCriticalSection(&p->lock);
        return (int)hr;
    }

    if (p->rtv) {
        D3D11_MAPPED_SUBRESOURCE mapped;
        memset(&mapped, 0, sizeof(mapped));
        hr = ID3D11DeviceContext_Map(p->ctx, (ID3D11Resource *)p->cbuffer, 0, D3D11_MAP_WRITE_DISCARD, 0, &mapped);
        if (FAILED(hr)) {
            // P-M11: Abort draw immediately and preserve original Map HRESULT!
            for (int i = 0; i < 3; ++i) {
                SAFE_RELEASE(srvs[i]);
            }
            av_frame_free(&frame);
            if (stats) {
                *stats = p->stats;
            }
            LeaveCriticalSection(&p->lock);
            return (int)hr;
        }

        float cx = (float)frame->crop_left;
        float cy = (float)frame->crop_top;
        float vw = (float)(frame->width - (int)frame->crop_left - (int)frame->crop_right);
        float vh = (float)(frame->height - (int)frame->crop_top - (int)frame->crop_bottom);
        if (vw < 1.0f) vw = (float)frame->width;
        if (vh < 1.0f) vh = (float)frame->height;

        MdShaderMatrix *m = (MdShaderMatrix *)mapped.pData;
        m->rect[0] = cx;
        m->rect[1] = cy;
        m->rect[2] = vw;
        m->rect[3] = vh;

        uint32_t spc = md_space_from_frame(frame, p->cfg.space);
        uint32_t full = md_full_from_frame(frame, p->cfg.full);
        float kr = 0.2126f;
        float kb = 0.0722f;
        md_coeffs(spc, &kr, &kb);
        m->coeff[0] = kr;
        m->coeff[1] = kb;
        m->coeff[2] = full ? 1.0f : 0.0f;

        // P-H13 & P-M14: Independent primaries + transfer check!
        int is_pq = (frame->color_trc == AVCOL_TRC_SMPTE2084) ? 1 : 0;
        if (is_pq && !p->hdr_requested) {
            p->stats.unexpectedPq++;
        }
        int color_mode = 0;
        if (is_pq && !p->hdr_applied) {
            color_mode = 1; // PQ BT.2020 -> SDR BT.709 tone map
        } else if (!p->hdr_applied &&
                   (frame->color_primaries == AVCOL_PRI_BT2020 ||
                    (frame->color_primaries == AVCOL_PRI_UNSPECIFIED && spc == COLORSPACE_REC_2020))) {
            color_mode = 2; // SDR BT.2020 -> SDR BT.709 gamut conversion
        }
        m->coeff[3] = (float)color_mode;
        m->extra[0] = 0;
        m->extra[1] = 0;
        m->extra[2] = 0;
        m->extra[3] = 0;
        ID3D11DeviceContext_Unmap(p->ctx, (ID3D11Resource *)p->cbuffer, 0);

        DXGI_SWAP_CHAIN_DESC1 scd;
        memset(&scd, 0, sizeof(scd));
        if (p->swapchain) {
            (void)IDXGISwapChain1_GetDesc1(p->swapchain, &scd);
        }
        UINT cw = scd.Width ? scd.Width : (UINT)frame->width;
        UINT ch = scd.Height ? scd.Height : (UINT)frame->height;
        double d_cw = (double)(cw ? cw : 1u);
        double d_ch = (double)(ch ? ch : 1u);
        double d_sw = (double)(vw >= 1.0f ? vw : 1.0f);
        double d_sh = (double)(vh >= 1.0f ? vh : 1.0f);
        double scale = (d_cw / d_sw < d_ch / d_sh) ? (d_cw / d_sw) : (d_ch / d_sh);
        int out_w = (int)(d_sw * scale + 0.5);
        int out_h = (int)(d_sh * scale + 0.5);
        if (out_w < 1) out_w = 1;
        if (out_h < 1) out_h = 1;
        if (out_w > (int)cw) out_w = (int)cw;
        if (out_h > (int)ch) out_h = (int)ch;
        int out_x = ((int)cw - out_w) / 2;
        int out_y = ((int)ch - out_h) / 2;

        // P-H16: Share exact physical-pixel letterbox viewport with input hit-testing & mouse mapping!
        p->stats.vpX = out_x;
        p->stats.vpY = out_y;
        p->stats.vpW = out_w;
        p->stats.vpH = out_h;
        p->stats.clientW = cw;
        p->stats.clientH = ch;

        static const float kBlack[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
        ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 1, &p->rtv, NULL);
        ID3D11DeviceContext_ClearRenderTargetView(p->ctx, p->rtv, kBlack);

        D3D11_VIEWPORT vp;
        memset(&vp, 0, sizeof(vp));
        vp.TopLeftX = (float)out_x;
        vp.TopLeftY = (float)out_y;
        vp.Width = (float)out_w;
        vp.Height = (float)out_h;
        vp.MaxDepth = 1.0f;

        ID3D11DeviceContext_RSSetViewports(p->ctx, 1, &vp);
        ID3D11DeviceContext_IASetInputLayout(p->ctx, NULL);
        ID3D11DeviceContext_IASetPrimitiveTopology(p->ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D11DeviceContext_VSSetShader(p->ctx, p->vs, NULL, 0);
        ID3D11DeviceContext_PSSetShader(p->ctx, p->ps[layout & 7], NULL, 0);
        ID3D11DeviceContext_PSSetConstantBuffers(p->ctx, 0, 1, &p->cbuffer);
        ID3D11DeviceContext_PSSetShaderResources(p->ctx, 0, 3, srvs);
        ID3D11DeviceContext_Draw(p->ctx, 3, 0);

        ID3D11ShaderResourceView *null_srvs[3] = { NULL, NULL, NULL };
        ID3D11DeviceContext_PSSetShaderResources(p->ctx, 0, 3, null_srvs);

        if (overlay) {
            D3D11_VIEWPORT full_vp;
            memset(&full_vp, 0, sizeof(full_vp));
            full_vp.TopLeftX = 0.0f;
            full_vp.TopLeftY = 0.0f;
            full_vp.Width = (float)cw;
            full_vp.Height = (float)ch;
            full_vp.MaxDepth = 1.0f;
            ID3D11DeviceContext_RSSetViewports(p->ctx, 1, &full_vp);
            overlay(p->device, p->ctx, user);
        }
        ID3D11DeviceContext_OMSetRenderTargets(p->ctx, 0, NULL, NULL);
    }

    for (int i = 0; i < 3; ++i) {
        SAFE_RELEASE(srvs[i]);
    }
    if (p->fence) {
        ID3D11DeviceContext_End(p->ctx, (ID3D11Asynchronous *)p->fence);
        p->fence_pending = 1;
    }
    p->inflight_frame = frame;

    int outcome = MD_PRESENT_HEADLESS;
    if (p->swapchain && p->rtv) {
        UINT sync = (!p->exclusive && !p->allow_tearing) ? 1u : 0u;
        UINT flags = (!p->exclusive && p->allow_tearing) ? DXGI_PRESENT_ALLOW_TEARING : 0u;
        HRESULT phr = IDXGISwapChain1_Present(p->swapchain, sync, flags);
        if (phr == DXGI_STATUS_OCCLUDED) {
            // N2-04: Keep waitable_acquired=1 (DXGI did not release semaphore), mark occluded,
            // and retain a frame clone in slot_frame so recovery immediately presents!
            p->occluded = 1;
            if (!p->slot_frame && p->inflight_frame) {
                p->slot_frame = av_frame_clone(p->inflight_frame);
            }
            outcome = p->slot_frame ? MD_PRESENT_OCCLUDED : (int)E_OUTOFMEMORY;
        } else if (phr == DXGI_ERROR_DEVICE_REMOVED || phr == DXGI_ERROR_DEVICE_RESET) {
            p->stats.removed = (int32_t)ID3D11Device_GetDeviceRemovedReason(p->device);
            outcome = (int)phr;
        } else if (SUCCEEDED(phr)) {
            p->waitable_acquired = 0;
            p->occluded = 0;
            p->stats.presents++;
            outcome = MD_PRESENT_PRESENTED;
        } else {
            outcome = (int)phr;
        }
    }

    if (stats) {
        *stats = p->stats;
    }
    LeaveCriticalSection(&p->lock);
    return outcome;
}

// Test-only GPU shader evaluator for U-P02: executes the actual compiled HLSL .cso
// shaders on real D3D11 textures (with odd crop, 4:4:4 stripe, PQ->SDR, and SDR BT.2020->BT.709)
// and reads back the rendered float4 pixels via an isolated staging texture.
int md_render_pattern(uint32_t layout, uint32_t space, uint32_t full, uint32_t color_mode,
                      uint32_t tex_w, uint32_t tex_h, uint32_t crop_x, uint32_t crop_y,
                      uint32_t vis_w, uint32_t vis_h, const uint8_t *p0, uint32_t s0,
                      const uint8_t *p1, uint32_t s1, const uint8_t *p2, uint32_t s2,
                      float *out_rgba) {
    if (layout >= 8 || !p0 || !out_rgba || vis_w == 0 || vis_h == 0 || tex_w == 0 || tex_h == 0) {
        return -1;
    }
    if ((uint64_t)crop_x + (uint64_t)vis_w > (uint64_t)tex_w ||
        (uint64_t)crop_y + (uint64_t)vis_h > (uint64_t)tex_h) {
        return -1;
    }
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    D3D_FEATURE_LEVEL levels[2] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, levels, 2,
                                   D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (FAILED(hr)) {
        hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, 0, levels, 2,
                               D3D11_SDK_VERSION, &dev, NULL, &ctx);
    }
    if (FAILED(hr)) {
        return (int)hr;
    }

    ID3D11VertexShader *vs = NULL;
    ID3D11PixelShader *ps[8] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    ID3D11Buffer *cb = NULL;
    ID3D11Texture2D *t[3] = { NULL, NULL, NULL };
    ID3D11ShaderResourceView *srv[3] = { NULL, NULL, NULL };
    ID3D11Texture2D *rt = NULL;
    ID3D11RenderTargetView *rtv = NULL;
    ID3D11Texture2D *stg = NULL;

    hr = md_create_shaders(dev, &vs, ps, &cb);
    if (FAILED(hr)) {
        goto done;
    }

    int planes = 1;
    DXGI_FORMAT pf[3] = { DXGI_FORMAT_R8_UNORM, DXGI_FORMAT_R8_UNORM, DXGI_FORMAT_R8_UNORM };
    UINT pw[3] = { tex_w, tex_w, tex_w };
    UINT ph[3] = { tex_h, tex_h, tex_h };
    const uint8_t *pdata[3] = { p0, p1, p2 };
    UINT pstride[3] = { s0, s1, s2 };

    switch (layout) {
    case 0: // NV12
        planes = 2;
        pf[0] = DXGI_FORMAT_R8_UNORM;
        pf[1] = DXGI_FORMAT_R8G8_UNORM;
        pw[1] = (tex_w + 1u) >> 1;
        ph[1] = (tex_h + 1u) >> 1;
        break;
    case 1: // P010
        planes = 2;
        pf[0] = DXGI_FORMAT_R16_UNORM;
        pf[1] = DXGI_FORMAT_R16G16_UNORM;
        pw[1] = (tex_w + 1u) >> 1;
        ph[1] = (tex_h + 1u) >> 1;
        break;
    case 2: // AYUV
        planes = 1;
        pf[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
        break;
    case 3: // Y410
        planes = 1;
        pf[0] = DXGI_FORMAT_R10G10B10A2_UNORM;
        break;
    case 4: // yuv444p
        planes = 3;
        break;
    case 5: // yuv444p10le
        planes = 3;
        pf[0] = pf[1] = pf[2] = DXGI_FORMAT_R16_UNORM;
        break;
    case 6: // yuv420p
        planes = 3;
        pw[1] = pw[2] = (tex_w + 1u) >> 1;
        ph[1] = ph[2] = (tex_h + 1u) >> 1;
        break;
    case 7: // yuv420p10le
        planes = 3;
        pf[0] = pf[1] = pf[2] = DXGI_FORMAT_R16_UNORM;
        pw[1] = pw[2] = (tex_w + 1u) >> 1;
        ph[1] = ph[2] = (tex_h + 1u) >> 1;
        break;
    default:
        hr = E_INVALIDARG;
        goto done;
    }

    for (int i = 0; i < planes; ++i) {
        UINT bpp = md_dxgi_bpp(pf[i]);
        if (!pdata[i] || bpp == 0 || (uint64_t)pstride[i] < (uint64_t)pw[i] * (uint64_t)bpp) {
            hr = E_INVALIDARG;
            goto done;
        }
        D3D11_TEXTURE2D_DESC td;
        memset(&td, 0, sizeof(td));
        td.Width = pw[i];
        td.Height = ph[i];
        td.MipLevels = 1;
        td.ArraySize = 1;
        td.Format = pf[i];
        td.SampleDesc.Count = 1;
        td.Usage = D3D11_USAGE_IMMUTABLE;
        td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        D3D11_SUBRESOURCE_DATA init;
        memset(&init, 0, sizeof(init));
        init.pSysMem = pdata[i];
        init.SysMemPitch = pstride[i];
        hr = ID3D11Device_CreateTexture2D(dev, &td, &init, &t[i]);
        if (FAILED(hr)) {
            goto done;
        }
        hr = md_create_array_srv(dev, t[i], pf[i], 0, &srv[i]);
        if (FAILED(hr)) {
            goto done;
        }
    }

    D3D11_TEXTURE2D_DESC rtd;
    memset(&rtd, 0, sizeof(rtd));
    rtd.Width = vis_w;
    rtd.Height = vis_h;
    rtd.MipLevels = 1;
    rtd.ArraySize = 1;
    rtd.Format = DXGI_FORMAT_R32G32B32A32_FLOAT;
    rtd.SampleDesc.Count = 1;
    rtd.Usage = D3D11_USAGE_DEFAULT;
    rtd.BindFlags = D3D11_BIND_RENDER_TARGET;
    hr = ID3D11Device_CreateTexture2D(dev, &rtd, NULL, &rt);
    if (FAILED(hr)) {
        goto done;
    }
    hr = ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)rt, NULL, &rtv);
    if (FAILED(hr)) {
        goto done;
    }

    D3D11_TEXTURE2D_DESC stgd = rtd;
    stgd.Usage = D3D11_USAGE_STAGING;
    stgd.BindFlags = 0;
    stgd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    hr = ID3D11Device_CreateTexture2D(dev, &stgd, NULL, &stg);
    if (FAILED(hr)) {
        goto done;
    }

    D3D11_MAPPED_SUBRESOURCE mapped;
    memset(&mapped, 0, sizeof(mapped));
    hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)cb, 0, D3D11_MAP_WRITE_DISCARD, 0, &mapped);
    if (FAILED(hr)) {
        goto done;
    }
    {
        MdShaderMatrix *m = (MdShaderMatrix *)mapped.pData;
        float kr = 0.2126f;
        float kb = 0.0722f;
        md_coeffs(space, &kr, &kb);
        m->rect[0] = (float)crop_x;
        m->rect[1] = (float)crop_y;
        m->rect[2] = (float)vis_w;
        m->rect[3] = (float)vis_h;
        m->coeff[0] = kr;
        m->coeff[1] = kb;
        m->coeff[2] = full ? 1.0f : 0.0f;
        m->coeff[3] = (float)color_mode;
        m->extra[0] = 0;
        m->extra[1] = 0;
        m->extra[2] = 0;
        m->extra[3] = 0;
    }
    ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)cb, 0);

    D3D11_VIEWPORT vp;
    memset(&vp, 0, sizeof(vp));
    vp.Width = (float)vis_w;
    vp.Height = (float)vis_h;
    vp.MaxDepth = 1.0f;

    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
    ID3D11DeviceContext_IASetInputLayout(ctx, NULL);
    ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(ctx, ps[layout], NULL, 0);
    ID3D11DeviceContext_PSSetConstantBuffers(ctx, 0, 1, &cb);
    ID3D11DeviceContext_PSSetShaderResources(ctx, 0, 3, srv);
    ID3D11DeviceContext_Draw(ctx, 3, 0);

    ID3D11ShaderResourceView *null_srvs[3] = { NULL, NULL, NULL };
    ID3D11DeviceContext_PSSetShaderResources(ctx, 0, 3, null_srvs);
    ID3D11DeviceContext_OMSetRenderTargets(ctx, 0, NULL, NULL);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)stg, (ID3D11Resource *)rt);

    memset(&mapped, 0, sizeof(mapped));
    hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &mapped);
    if (SUCCEEDED(hr)) {
        for (UINT row = 0; row < vis_h; ++row) {
            const uint8_t *src_row = ((const uint8_t *)mapped.pData) + (size_t)row * mapped.RowPitch;
            memcpy(out_rgba + (size_t)row * vis_w * 4u, src_row, (size_t)vis_w * 4u * sizeof(float));
        }
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)stg, 0);
    }

done:
    SAFE_RELEASE(stg);
    SAFE_RELEASE(rtv);
    SAFE_RELEASE(rt);
    for (int i = 0; i < 3; ++i) {
        SAFE_RELEASE(srv[i]);
        SAFE_RELEASE(t[i]);
    }
    SAFE_RELEASE(cb);
    SAFE_RELEASE(vs);
    for (int i = 0; i < 8; ++i) {
        SAFE_RELEASE(ps[i]);
    }
    SAFE_RELEASE(ctx);
    SAFE_RELEASE(dev);
    return SUCCEEDED(hr) ? 0 : (int)hr;
}

int md_pixel(uint32_t layout, uint32_t space, uint32_t full, uint32_t y, uint32_t u, uint32_t v, float *out) {
    if (!out || layout >= 8) {
        return -1;
    }
    uint8_t b0[16];
    uint8_t b1[16];
    uint8_t b2[16];
    memset(b0, 0, sizeof(b0));
    memset(b1, 0, sizeof(b1));
    memset(b2, 0, sizeof(b2));

    switch (layout) {
    case 0: // NV12 2x2
        memset(b0, (int)(y & 0xFFu), 4);
        b1[0] = (uint8_t)(u & 0xFFu);
        b1[1] = (uint8_t)(v & 0xFFu);
        return md_render_pattern(0, space, full, 0, 2, 2, 0, 0, 1, 1, b0, 2, b1, 2, NULL, 0, out);
    case 1: { // P010 2x2 (10-bit MSB-aligned in u16)
        uint16_t y16 = (uint16_t)((y & 0x3FFu) << 6);
        uint16_t uv16[2] = { (uint16_t)((u & 0x3FFu) << 6), (uint16_t)((v & 0x3FFu) << 6) };
        uint16_t yplane[4] = { y16, y16, y16, y16 };
        memcpy(b0, yplane, sizeof(yplane));
        memcpy(b1, uv16, sizeof(uv16));
        return md_render_pattern(1, space, full, 0, 2, 2, 0, 0, 1, 1, b0, 4, b1, 4, NULL, 0, out);
    }
    case 2: // AYUV 1x1: V, U, Y, A
        b0[0] = (uint8_t)(v & 0xFFu);
        b0[1] = (uint8_t)(u & 0xFFu);
        b0[2] = (uint8_t)(y & 0xFFu);
        b0[3] = 255u;
        return md_render_pattern(2, space, full, 0, 1, 1, 0, 0, 1, 1, b0, 4, NULL, 0, NULL, 0, out);
    case 3: { // Y410 1x1: U[0..9], Y[10..19], V[20..29], A[30..31]
        uint32_t packed = (u & 0x3FFu) | ((y & 0x3FFu) << 10) | ((v & 0x3FFu) << 20) | (3u << 30);
        memcpy(b0, &packed, sizeof(packed));
        return md_render_pattern(3, space, full, 0, 1, 1, 0, 0, 1, 1, b0, 4, NULL, 0, NULL, 0, out);
    }
    case 4: // yuv444p 1x1
        b0[0] = (uint8_t)(y & 0xFFu);
        b1[0] = (uint8_t)(u & 0xFFu);
        b2[0] = (uint8_t)(v & 0xFFu);
        return md_render_pattern(4, space, full, 0, 1, 1, 0, 0, 1, 1, b0, 1, b1, 1, b2, 1, out);
    case 5: { // yuv444p10le 1x1 (LSB-aligned u16)
        uint16_t y16 = (uint16_t)(y & 0x3FFu);
        uint16_t u16 = (uint16_t)(u & 0x3FFu);
        uint16_t v16 = (uint16_t)(v & 0x3FFu);
        memcpy(b0, &y16, 2);
        memcpy(b1, &u16, 2);
        memcpy(b2, &v16, 2);
        return md_render_pattern(5, space, full, 0, 1, 1, 0, 0, 1, 1, b0, 2, b1, 2, b2, 2, out);
    }
    case 6: // yuv420p 2x2
        memset(b0, (int)(y & 0xFFu), 4);
        b1[0] = (uint8_t)(u & 0xFFu);
        b2[0] = (uint8_t)(v & 0xFFu);
        return md_render_pattern(6, space, full, 0, 2, 2, 0, 0, 1, 1, b0, 2, b1, 1, b2, 1, out);
    case 7: { // yuv420p10le 2x2 (LSB-aligned u16)
        uint16_t y16 = (uint16_t)(y & 0x3FFu);
        uint16_t u16 = (uint16_t)(u & 0x3FFu);
        uint16_t v16 = (uint16_t)(v & 0x3FFu);
        uint16_t yplane[4] = { y16, y16, y16, y16 };
        memcpy(b0, yplane, sizeof(yplane));
        memcpy(b1, &u16, 2);
        memcpy(b2, &v16, 2);
        return md_render_pattern(7, space, full, 0, 2, 2, 0, 0, 1, 1, b0, 4, b1, 2, b2, 2, out);
    }
    default:
        return -1;
    }
}
