// Cancellable DNS and TCP connect. The attempt owns one manual-reset event.
// Once connected, Rust keeps a duplicate handle for shutdown during TLS and HTTP.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>

HANDLE md_pair_io_begin(void) {
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return NULL;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!event) WSACleanup();
    return event;
}

void md_pair_io_end(HANDLE event) {
    CloseHandle(event);
    WSACleanup();
}

uintptr_t md_pair_connect(const wchar_t *host, uint16_t port, HANDLE cancel) {
    HANDLE events[2] = {cancel, WSACreateEvent()};
    HANDLE query = NULL;
    OVERLAPPED op = {0};
    ADDRINFOEXW hints = {0};
    PADDRINFOEXW addr = NULL;
    WSANETWORKEVENTS network = {0};
    SOCKET sock = INVALID_SOCKET;
    u_long blocking = 0;
    if (events[1] == WSA_INVALID_EVENT) return INVALID_SOCKET;
    op.hEvent = events[1];
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    int err = GetAddrInfoExW(host, NULL, NS_DNS, NULL, &hints, &addr, NULL, &op, NULL, &query);
    if (err == WSA_IO_PENDING) {
        if (WaitForMultipleObjects(2, events, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) {
            GetAddrInfoExCancel(&query);
            // OVERLAPPED and output pointers stay live until completion, including cancellation.
            WaitForSingleObject(op.hEvent, INFINITE);
            goto done;
        }
        err = GetAddrInfoExOverlappedResult(&op);
    }
    if (err || !addr || !addr->ai_addr || WaitForSingleObject(cancel, 0) != WAIT_TIMEOUT) goto done;
    if (addr->ai_family == AF_INET) ((struct sockaddr_in *)addr->ai_addr)->sin_port = htons(port);
    else if (addr->ai_family == AF_INET6) ((struct sockaddr_in6 *)addr->ai_addr)->sin6_port = htons(port);
    else goto done;
    WSAResetEvent(events[1]);
    sock = WSASocketW(addr->ai_family, SOCK_STREAM, IPPROTO_TCP, NULL, 0,
                      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (sock == INVALID_SOCKET) goto done;
    if (WSAEventSelect(sock, events[1], FD_CONNECT)) goto fail;
    if (connect(sock, addr->ai_addr, (int)addr->ai_addrlen)) {
        if (WSAGetLastError() != WSAEWOULDBLOCK ||
            WaitForMultipleObjects(2, events, FALSE, INFINITE) != WAIT_OBJECT_0 + 1 ||
            WSAEnumNetworkEvents(sock, events[1], &network) ||
            !(network.lNetworkEvents & FD_CONNECT) || network.iErrorCode[FD_CONNECT_BIT]) goto fail;
    }
    if (WSAEventSelect(sock, NULL, 0) || ioctlsocket(sock, FIONBIO, &blocking)) goto fail;
    goto done;
fail:
    closesocket(sock);
    sock = INVALID_SOCKET;
done:
    if (addr) FreeAddrInfoExW(addr);
    WSACloseEvent(events[1]);
    return sock;
}

// shutdown alone does not reliably wake an already pending Winsock recv.
// Wait for completion OR the attempt event, then drain the exact operation
// before returning the caller's borrowed buffer and stack OVERLAPPED.
int md_pair_transfer(SOCKET sock, HANDLE cancel, char *bytes, int len, int writing) {
    HANDLE events[2] = {cancel, WSACreateEvent()};
    OVERLAPPED op = {0};
    WSABUF buffer = {(ULONG)len, bytes};
    DWORD flags = 0, count = 0;
    int result = -1;
    if (events[1] == WSA_INVALID_EVENT) return -1;
    op.hEvent = events[1];
    if (WaitForSingleObject(cancel, 0) == WAIT_TIMEOUT) {
        int rc = writing ? WSASend(sock, &buffer, 1, &count, 0, &op, NULL)
                         : WSARecv(sock, &buffer, 1, &count, &flags, &op, NULL);
        if (rc == 0) result = (int)count;
        else if (WSAGetLastError() == WSA_IO_PENDING) {
            DWORD ready = WaitForMultipleObjects(2, events, FALSE, INFINITE);
            if (ready != WAIT_OBJECT_0 + 1) CancelIoEx((HANDLE)sock, &op);
            if (WSAGetOverlappedResult(sock, &op, &count, TRUE, &flags) &&
                ready == WAIT_OBJECT_0 + 1) result = (int)count;
        }
    }
    WSACloseEvent(events[1]);
    return result;
}
