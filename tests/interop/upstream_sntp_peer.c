/* Project-authored public-API fixture. Only public headers, no peer implementation reuse.
 * All HAL clock symbols are provided here: system clock setters are never linked/called. */
#include "sntp_client.h"
#include "hal_time.h"
#include "hal_thread.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

static uint64_t start_ms, base_ns;
static atomic_uint sets, synced, unsynced, received;
static atomic_uint_fast64_t requested_ns;
static UdpSocket local_socket;
static char source_text[96];
static bool ip_only;
extern UdpSocket __real_UdpSocket_create(void);
extern bool __real_UdpSocket_bind(UdpSocket, const char*, int);
extern int __real_UdpSocket_receiveFrom(UdpSocket, char*, int, uint8_t*, int);
int __wrap_UdpSocket_receiveFrom(UdpSocket socket, char* address, int size, uint8_t* data, int capacity) {
    int count = __real_UdpSocket_receiveFrom(socket, address, size, data, capacity);
    if (count > 0) atomic_fetch_add(&received, 1);
    if (count > 0 && address && size > 0) snprintf(source_text, sizeof(source_text), "%.*s", size, address);
    /* Explicit test profile for the documented IP-only HAL address field. Raw mode is also tested. */
    if (ip_only && count > 0 && address && size >= 10 && strncmp(address, "127.0.0.1:", 10) == 0)
        snprintf(address, (size_t)size, "%s", "127.0.0.1");
    return count;
}
UdpSocket __wrap_UdpSocket_create(void) {
    UdpSocket socket = __real_UdpSocket_create();
    if (socket && !__real_UdpSocket_bind(socket, "127.0.0.1", 0)) abort();
    local_socket = socket;
    return socket;
}
bool __wrap_UdpSocket_bind(UdpSocket socket, const char* address, int port) {
    (void)address; (void)port;
    return socket == local_socket || __real_UdpSocket_bind(socket, "127.0.0.1", 0);
}

static uint64_t ticks(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) abort();
    return (uint64_t)value.tv_sec * 1000 + (uint64_t)value.tv_nsec / 1000000;
#endif
}
msSinceEpoch Hal_getTimeInMs(void) { return Hal_getTimeInNs() / 1000000; }
nsSinceEpoch Hal_getTimeInNs(void) { return base_ns + (ticks() - start_ms) * 1000000; }
msSinceEpoch Hal_getMonotonicTimeInMs(void) { return ticks(); }
nsSinceEpoch Hal_getMonotonicTimeInNs(void) { return ticks() * 1000000; }
bool Hal_setTimeInNs(nsSinceEpoch value) {
    atomic_store(&requested_ns, value);
    atomic_fetch_add(&sets, 1);
    return true;
}
static void callback(void* parameter, bool value) {
    (void)parameter;
    atomic_fetch_add(value ? &synced : &unsynced, 1);
}
int main(int argc, char** argv) {
    bool multiple = argc == 7;
    if ((!multiple && argc != 5) || (strcmp(argv[4], "raw") && strcmp(argv[4], "ip-only"))) return 2;
    ip_only = strcmp(argv[4], "ip-only") == 0;
    unsigned long port = strtoul(argv[1], NULL, 10);
    uint64_t seconds = strtoull(argv[2], NULL, 10);
    uint64_t nanos = strtoull(argv[3], NULL, 10);
    if (port == 0 || port > 65535 || seconds >= UINT64_MAX / 1000000000 - 2 || nanos >= 1000000000) return 2;
    base_ns = seconds * 1000000000 + nanos;
    start_ms = ticks();
    /* Calibrate both the intercepted value and its textual representation before testing a peer. */
    Hal_setTimeInNs(UINT64_C(1234567890123456789));
    if (atomic_load(&requested_ns) != UINT64_C(1234567890123456789)) return 4;
    printf("SNTP-CLOCK-CAPTURE %" PRIuFAST64 "\n", atomic_load(&requested_ns));
    atomic_store(&requested_ns, 0);
    atomic_store(&sets, 0);
    SNTPClient client = SNTPClient_create();
    if (!client) return 3;
    if (multiple) {
        for (int i = 5; i < 7; i++) {
            unsigned long alternate = strtoul(argv[i], NULL, 10);
            if (!alternate || alternate > 65535) return 2;
            SNTPClient_addServer(client, "127.0.0.1", (int)alternate);
        }
    }
    SNTPClient_addServer(client, "127.0.0.1", (int)port);
    SNTPClient_setPollInterval(client, multiple ? 1 : 15);
    SNTPClient_setUserCallback(client, callback, NULL);
    SNTPClient_start(client);
    bool handles = SNTPClient_getHandleSet(client) != NULL;
    while (ticks() - start_ms < (multiple ? 5000u : 600u) && atomic_load(&sets) == 0) Thread_sleep(1);
    bool state = SNTPClient_isSynchronized(client);
    SNTPClient_stop(client);
    SNTPClient_destroy(client);
    printf("SNTP-SOURCE %s\n", source_text);
    printf("SNTP-RESULT sets=%u synced=%u unsynced=%u state=%u handles=%u received=%u target=%" PRIuFAST64 "\n",
        atomic_load(&sets), atomic_load(&synced), atomic_load(&unsynced), state ? 1u : 0u,
        handles ? 1u : 0u, atomic_load(&received), atomic_load(&requested_ns));
    return 0;
}
