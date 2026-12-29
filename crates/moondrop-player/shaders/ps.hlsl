Texture2DArray<float4> plane0 : register(t0);
Texture2DArray<float4> plane1 : register(t1);
Texture2DArray<float4> plane2 : register(t2);

cbuffer Matrix : register(b0) {
    float4 rect;   // crop x, y, visible w, h
    float4 coeff;  // Kr, Kb, full (1=full, 0=limited), colorMode (0=pass-through, 1=PQ2020->SDR709, 2=SDR2020->SDR709)
    int4   extra;  // x = array slice index
};

float3 pq_to_linear(float3 v) {
    const float m1 = 2610.0 / 16384.0;
    const float m2 = (2523.0 / 4096.0) * 128.0;
    const float c1 = 3424.0 / 4096.0;
    const float c2 = (2413.0 / 4096.0) * 32.0;
    const float c3 = (2392.0 / 4096.0) * 32.0;
    float3 p = pow(saturate(v), 1.0 / m2);
    float3 num = max(p - c1, 0.0);
    float3 den = max(c2 - c3 * p, 1e-6);
    return pow(num / den, 1.0 / m1) * 10000.0;
}

float3 bt2020_sdr_to_linear(float3 v) {
    // ITU-R BT.2020 10-bit inverse OETF (alpha=1.09929682680944, beta=0.018053968510807)
    float3 s = saturate(v);
    float3 lo = s / 4.5;
    float3 hi = pow(max((s + 0.0992968268) / 1.0992968268, 1e-6), 1.0 / 0.45);
    return lerp(lo, hi, step(0.0812428583, s));
}

float3 linear_to_srgb(float3 c) {
    float3 s = saturate(c);
    float3 lo = s * 12.92;
    float3 hi = 1.055 * pow(max(s, 1e-6), 1.0 / 2.4) - 0.055;
    return lerp(lo, hi, step(0.0031308, s));
}

float3 bt2020_to_bt709(float3 rgb) {
    float r =  1.6604910 * rgb.r - 0.5876411 * rgb.g - 0.0728499 * rgb.b;
    float g = -0.1245505 * rgb.r + 1.1328999 * rgb.g - 0.0083494 * rgb.b;
    float b = -0.0181508 * rgb.r - 0.1005789 * rgb.g + 1.1187297 * rgb.b;
    return max(float3(r, g, b), 0.0);
}

float4 main(float4 pos : SV_Position, float2 uv : TEXCOORD0) : SV_Target {
    int2 xy = int2(rect.xy + clamp(floor(uv * rect.zw), 0.0, rect.zw - 1.0));
    int slice = extra.x;
    int4 q = int4(xy, slice, 0);
    float4 a = plane0.Load(q);
#if LAYOUT == 0 || LAYOUT == 1
    float3 v = float3(a.x, plane1.Load(int4(xy >> 1, slice, 0)).xy);
#elif LAYOUT == 2
    float3 v = a.zyx; // AYUV byte order V, U, Y, A -> (Y, U, V)
#elif LAYOUT == 3
    float3 v = a.yxz; // Y410 R10G10B10A2 U, Y, V, A -> (Y, U, V)
#else
    #if LAYOUT >= 6
        q.xy = xy >> 1;
    #endif
    float3 v = float3(a.x, plane1.Load(q).x, plane2.Load(q).x);
#endif

#if LAYOUT == 1 || LAYOUT == 3 || LAYOUT == 5 || LAYOUT == 7
    const float scale = 4.0;
    const float peak = 1023.0;
    #if LAYOUT == 1
        v *= (65535.0 / 64.0);
    #elif LAYOUT == 3
        v *= 1023.0;
    #else
        v *= 65535.0;
    #endif
#else
    const float scale = 1.0;
    const float peak = 255.0;
    v *= 255.0;
#endif

    float y = coeff.z > 0.5 ? (v.x / peak) : ((v.x - 16.0 * scale) / (219.0 * scale));
    float2 c = (v.yz - 128.0 * scale) / (coeff.z > 0.5 ? peak : (224.0 * scale));
    float r = y + 2.0 * (1.0 - coeff.x) * c.y;
    float b = y + 2.0 * (1.0 - coeff.y) * c.x;
    float g = (y - coeff.x * r - coeff.y * b) / (1.0 - coeff.x - coeff.y);
    float3 rgb = saturate(float3(r, g, b));

    // P-M14: Explicit primaries + transfer conversion modes:
    //   mode 1 (0.5..1.5): HDR10 PQ/BT.2020 -> SDR BT.709 tone map
    //   mode 2 (>1.5):     SDR BT.2020 -> SDR BT.709 linear gamut conversion
    //   mode 0 (<0.5):     pass-through (BT.601/BT.709 SDR or HDR10 PQ on HDR10 swapchain)
    if (coeff.w > 1.5) {
        float3 lin2020 = bt2020_sdr_to_linear(rgb);
        float3 lin709 = bt2020_to_bt709(lin2020);
        rgb = linear_to_srgb(lin709);
    } else if (coeff.w > 0.5) {
        float3 nits = pq_to_linear(rgb);
        float3 lin709 = bt2020_to_bt709(nits / 203.0);
        float3 mapped = lin709 / (1.0 + lin709);
        rgb = linear_to_srgb(mapped);
    }
    return float4(rgb, 1.0);
}
