#pragma once
#include <Limelight.h>
#include <stdint.h>
#include <stddef.h>

typedef enum {
    MD_CHANNEL_RTSP = 1,
    MD_CHANNEL_AUDIO = 2,
    MD_CHANNEL_VIDEO = 3,
    MD_CHANNEL_CONTROL_ENET = 4
} MdChannel;

typedef struct {
    char host[64];
    uint16_t port;
    int use_override;
} MdLocalEndpoint;

// Both callbacks return zero on success. Endpoint success means the bridge is Ready.
// The context is borrowed for synchronous use only, never called on a packet thread.
typedef int (*MdEndpointNegotiatedFn)(void *, uint64_t, MdChannel, const char *, uint16_t, MdLocalEndpoint *);
void md_set_endpoint_negotiated_hook(MdEndpointNegotiatedFn cb, void *ctx);
void md_reset_routes(void);
int md_has_endpoint_hook(void);
int md_negotiate_endpoint(MdChannel channel, const char *host, uint16_t port, MdLocalEndpoint *out);

// Raw 16-byte pairing secret in, caller-owned 256-byte RSA-2048 signature out.
typedef int (*MdPairSignFn)(void *, const uint8_t *, size_t, uint8_t *, size_t);
typedef int (*MdPairActiveFn)(void *);
PPAIRING_CONTEXT md_allocate_pairing(const PAIRING_CONFIG *config, MdPairSignFn sign, MdPairActiveFn active, void *ctx);
void *md_pair(const char *pin, const char *cert, MdPairSignFn sign, MdPairActiveFn active, void *sign_ctx,
              const char *uid, const char *version, const char *id, const char *host, uint16_t port);
