#include "md_routes.h"

MdRoute md_routes[MD_CHANNEL_CONTROL_ENET + 1];

static int parse_numeric(const char *host, struct sockaddr_storage *dst, SOCKADDR_LEN *len) {
    struct sockaddr_in *v4 = (struct sockaddr_in *)dst;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)dst;
    memset(dst, 0, sizeof(*dst));
    if (inet_pton(AF_INET, host, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        *len = sizeof(*v4);
        return 0;
    }
    if (inet_pton(AF_INET6, host, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        *len = sizeof(*v6);
        return 0;
    }
    return -704;
}

static int negotiate(MdChannel channel, uint16_t port) {
    MdLocalEndpoint out = {0};
    MdRoute *route = &md_routes[channel];
    if (port == 0 || port == 47990 || ConnectionInterrupted) return -704;
    for (int i = MD_CHANNEL_RTSP; i < (int)channel; ++i) {
        if (md_routes[i].logical_port == port) return -704;
    }
    route->logical_port = port;
    if (md_negotiate_endpoint(channel, RemoteAddrString, port, &out) != 0 || ConnectionInterrupted)
        return -704;
    if (!out.use_override) return 0;
    if (out.use_override != 1 || !out.port || out.port == 47990 ||
        !memchr(out.host, 0, sizeof(out.host)) ||
        parse_numeric(out.host, &route->remote, &route->len) != 0) return -704;
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)&route->remote;
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)&route->remote;
    if (route->remote.ss_family == AF_INET ?
        (ntohl(v4->sin_addr.s_addr) >> 24) != 127 : !IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr)) return -704;
    for (int i = MD_CHANNEL_AUDIO; i < (int)channel; ++i) {
        if (md_routes[i].port == out.port &&
            !memcmp(&md_routes[i].remote, &route->remote, sizeof(route->remote))) return -704;
    }
    route->mapped = 1;
    route->port = out.port;
    return 0;
}

void md_reset_routes(void) {
    memset(md_routes, 0, sizeof(md_routes));
}

int md_prepare_rtsp(const char *host) {
    md_reset_routes();
    if (!md_has_endpoint_hook()) return 0;
    // Mesh addresses are numeric. Never probe a logical address to resolve a bridge.
    if (!RemoteAddrString || parse_numeric(host, &RemoteAddr, &AddrLen) != 0) return -704;
    return negotiate(MD_CHANNEL_RTSP, RtspPortNumber);
}

static int finish_route(MdChannel channel, uint16_t port) {
    MdRoute *route = &md_routes[channel];
    SOCKADDR_LEN local_len = 0;
    if (!route->mapped) {
        route->remote = RemoteAddr;
        route->len = AddrLen;
        route->port = port;
        if (channel != MD_CHANNEL_RTSP && !md_routes[MD_CHANNEL_RTSP].mapped) {
            route->local = LocalAddr;
            return 0;
        }
    }
    return getLocalAddressByUdpConnect(&route->remote, route->len, route->port,
                                       &route->local, &local_len);
}

int md_finish_rtsp_route(void) {
    int err = finish_route(MD_CHANNEL_RTSP, RtspPortNumber);
    if (!err) LocalAddr = md_routes[MD_CHANNEL_RTSP].local;
    return err;
}

int md_prepare_media(MdChannel channel, uint16_t port) {
    if (md_has_endpoint_hook() && negotiate(channel, port) != 0) return -704;
    return finish_route(channel, port);
}
