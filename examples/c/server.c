#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
#include <inttypes.h>
static uint8_t admit(void *context, const uint8_t *peer, size_t length) {
    (void)context; (void)peer; (void)length; return 1; /* listener is pinned to loopback below */
}
static uint8_t permit(void *context, uint64_t association, uint32_t service, const uint8_t *name, size_t length) {
    (void)context; (void)association; (void)name; (void)length;
    return (uint8_t)(service == 0 || service == 1); /* read-only example */
}
static void audit(void *context, const OpenIec61850ServerAudit *event) {
    (void)context;
    /* Copy/queue in a production sink; this small console example has no retained pointers. */
    fprintf(stderr, "audit kind=%" PRIu32 " association=%" PRIu64 " decision=%" PRIu32 "\n",
        event->kind, event->association, event->decision);
}
int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: server model.cid IED AP (Ed.2.1, loopback:8102)\n"); return 2; }
    FILE *file = fopen(argv[1], "rb"); if (file == NULL) return 1;
    uint8_t *xml = malloc(4u * 1024u * 1024u + 1u); if (xml == NULL) { fclose(file); return 1; }
    size_t size = fread(xml, 1, 4u * 1024u * 1024u + 1u, file);
    int failed = ferror(file); fclose(file); if (failed || size > 4u * 1024u * 1024u) { free(xml); return 1; }
    OpenIec61850ModelInput input = {{xml, size}, span("cid"), 21, span(argv[2]), span(argv[3])};
    OpenIec61850ServerCallbacks callbacks = {NULL, admit, permit};
    OpenIec61850IedServer *server = NULL;
    int32_t status = openiec61850_ied_server_create_unsecured(input, span("127.0.0.1:8102"), 4, callbacks, &server);
    free(xml);
    if (status == 0) status = openiec61850_ied_server_audit(server, audit, NULL);
    for (unsigned turn = 0; status == 0 && turn < 30000; ++turn) {
        OpenIec61850ServerEvent event = {0}; status = openiec61850_ied_server_poll_event(server, &event); idle();
    }
    if (server != NULL && status == 0) status = openiec61850_ied_server_shutdown(server, 1000);
    for (unsigned turn = 0; status == 0 && turn < 1100; ++turn) { OpenIec61850ServerEvent event = {0}; status = openiec61850_ied_server_poll_event(server, &event); idle(); }
    openiec61850_ied_server_destroy(server); return status == 0 ? 0 : 1;
}
