/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Host demonstration of the same callback boundary used by RTOS/network ports.
 * Bootstrap connects to numeric loopback only; production connection policy is
 * application-owned. The driver's polling operations never wait for readiness. */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET DeviceSocket;
#define INVALID_DEVICE_SOCKET INVALID_SOCKET
#define device_close closesocket
#else
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int DeviceSocket;
#define INVALID_DEVICE_SOCKET (-1)
#define device_close close
#endif
#include "common.h"
#include "openiec61850_driver.h"
#include <limits.h>

static ptrdiff_t device_read(void *context, uint8_t *out, size_t length)
{
    DeviceSocket socket_fd = *(DeviceSocket *)context;
    int count;
    if (length > (size_t)INT_MAX) length = (size_t)INT_MAX;
#ifdef _WIN32
    count = recv(socket_fd, (char *)out, (int)length, 0);
    if (count < 0) return WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
#else
    {
        ssize_t n = recv(socket_fd, out, length, 0);
        if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -1 : -2;
        count = (int)n;
    }
#endif
    return (ptrdiff_t)count;
}
static ptrdiff_t device_write(void *context, const uint8_t *data, size_t length)
{
    DeviceSocket socket_fd = *(DeviceSocket *)context;
    int count;
    if (length > (size_t)INT_MAX) length = (size_t)INT_MAX;
#ifdef _WIN32
    count = send(socket_fd, (const char *)data, (int)length, 0);
    if (count < 0) return WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
#else
    {
        ssize_t n;
#ifdef MSG_NOSIGNAL
        n = send(socket_fd, data, length, MSG_NOSIGNAL);
#else
        n = send(socket_fd, data, length, 0);
#endif
        if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -1 : -2;
        count = (int)n;
    }
#endif
    return (ptrdiff_t)count;
}
static int32_t device_shutdown(void *context)
{
    DeviceSocket socket_fd = *(DeviceSocket *)context;
#ifdef _WIN32
    return shutdown(socket_fd, SD_SEND) == 0 ? 0 : -1;
#else
    return shutdown(socket_fd, SHUT_WR) == 0 ? 0 : -1;
#endif
}
static uint64_t device_now(void *context) { (void)context; return monotonic_ms(); }

/* Application scheduling policy, outside the library; replace with an event loop. */
static int32_t await_operation(OpenIec61850IedClient *client, uint32_t operation)
{
    for (;;) {
        OpenIec61850ClientEvent event = {0};
        int32_t status = openiec61850_ied_client_poll_event(client, &event);
        if (status != 0) return status;
        if (event.kind == 2)
            return event.operation == operation ? event.status : OPENIEC61850_STATUS_INVALID_STATE;
        if (event.kind == 0) idle();
    }
}

int main(int argc, char **argv)
{
    DeviceSocket socket_fd = INVALID_DEVICE_SOCKET;
    struct sockaddr_in address = {0};
    OpenIec61850Driver driver;
    uint8_t rx[256], tx[256], result[256];
    size_t required = 0;
    OpenIec61850IedClient *client = NULL;
    int32_t status = -1;
    char *end = NULL;
    unsigned long port;
#ifdef _WIN32
    WSADATA winsock;
    u_long nonblocking = 1;
#endif
    if (argc != 4) {
        fprintf(stderr, "usage: driver_client loopback-port IEC-reference FC\n");
        return 2;
    }
    port = strtoul(argv[1], &end, 10);
    if (end == argv[1] || *end != '\0' || port == 0 || port > 65535) return 2;
#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 1;
#endif
    socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket_fd == INVALID_DEVICE_SOCKET) goto cleanup;
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(0x7f000001u) /* IPv4 loopback */;
    if (connect(socket_fd, (const struct sockaddr *)&address, sizeof(address)) != 0) goto cleanup;
#ifdef _WIN32
    if (ioctlsocket(socket_fd, (long)FIONBIO, &nonblocking) != 0) goto cleanup;
#else
    {
        int flags = fcntl(socket_fd, F_GETFL, 0);
        if (flags == -1 || fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK) != 0) goto cleanup;
#ifdef SO_NOSIGPIPE
        int enabled = 1;
        if (setsockopt(socket_fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) goto cleanup;
#endif
    }
#endif
    {
        OpenIec61850DriverIo io = {
            &socket_fd, device_read, device_write, device_shutdown, device_now, NULL
        };
        OpenIec61850Transport transport = {
            &driver, openiec61850_driver_transport_read, openiec61850_driver_transport_write,
            openiec61850_driver_transport_shutdown, openiec61850_driver_transport_destroy
        };
        uint64_t now = monotonic_ms();
        if (now > UINT64_MAX - 15000) goto cleanup;
        if (openiec61850_driver_init(&driver, &io, rx, sizeof(rx), tx, sizeof(tx), now + 15000) < 0)
            goto cleanup;
        OpenIec61850Clock clock = {NULL, device_now};
        status = openiec61850_ied_client_start_transport(transport, clock, 5000, NULL, &client);
    }
    if (status == 0) status = await_operation(client, 1);
    if (status == 0) status = openiec61850_ied_client_begin_read(client, span(argv[2]), span(argv[3]), 5000);
    if (status == 0) status = await_operation(client, 2);
    if (status == 0) status = openiec61850_ied_client_result(client, result, sizeof(result), &required);
    if (status == 0) {
        size_t i;
        for (i = 0; i < required; ++i) printf("%02x", (unsigned)result[i]);
        puts("");
        status = openiec61850_ied_client_begin_close(client, 5000);
        if (status == 0) status = await_operation(client, 4);
    }
cleanup:
    openiec61850_ied_client_destroy(client);
    if (socket_fd != INVALID_DEVICE_SOCKET) (void)device_close(socket_fd);
#ifdef _WIN32
    (void)WSACleanup();
#endif
    if (status != 0) fprintf(stderr, "driver client failed: %ld\n", (long)status);
    return status == 0 ? 0 : 1;
}
