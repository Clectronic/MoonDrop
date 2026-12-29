#pragma once
#include "Limelight-internal.h"
#include "md_protocol.h"

// One writer during startup, immutable from Ready until LiStopConnection joins the streams.
// Keep RemoteAddr and the SETUP ports untouched for SDP and host identity.
typedef struct {
    struct sockaddr_storage remote;
    struct sockaddr_storage local;
    SOCKADDR_LEN len;
    uint16_t port;
    uint16_t logical_port;
    int mapped;
} MdRoute;

extern MdRoute md_routes[MD_CHANNEL_CONTROL_ENET + 1];
int md_prepare_rtsp(const char *host);
int md_prepare_media(MdChannel channel, uint16_t port);
int md_finish_rtsp_route(void);
