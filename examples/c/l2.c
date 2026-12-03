#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
static uint8_t delivered(void *context, uint32_t kind, uint32_t count, const uint8_t *bytes, size_t length) {
    (void)context; (void)bytes; printf("kind=%u count=%u bytes=%zu\n", (unsigned)kind, (unsigned)count, length); return 1;
}
int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: l2 frame.bin GOOSE-control-reference dataset-reference\n"); return 2; }
    uint8_t frame[1523]; FILE *file = fopen(argv[1], "rb"); if (file == NULL) return 1;
    size_t count = fread(frame, 1, sizeof frame, file); int failed = ferror(file); fclose(file); if (failed || count > 1522 || count < 14) return 1;
    OpenIec61850L2Config config = {0}; config.protocol = 1; config.app_id = 1; config.vlan_id = 65535;
    config.revision = 1; config.entries = 1; config.maximum_ttl_ms = 60000;
    memcpy(config.destination, frame, 6); config.identifier = span(argv[2]); config.data_set = span(argv[3]);
    OpenIec61850L2Subscriber *subscriber = NULL;
    int32_t status = openiec61850_l2_subscriber_create(config, 0, &subscriber);
    if (status == 0) status = openiec61850_l2_subscriber_feed(subscriber, (OpenIec61850Bytes){frame, count}, 0, 1, delivered, NULL);
    openiec61850_l2_subscriber_destroy(subscriber); return status == 0 ? 0 : 1;
}
