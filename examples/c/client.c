#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: client numeric-address IEC-reference FC\n"); return 2; }
    OpenIec61850IedClient *client = NULL;
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    if (status == 0) status = openiec61850_ied_client_read(client, span(argv[2]), span(argv[3]), 5000);
    size_t size = 0;
    if (status == 0) {
        status = openiec61850_ied_client_result(client, NULL, 0, &size);
        if (status == OPENIEC61850_STATUS_BUFFER_TOO_SMALL && size <= 65000) {
            uint8_t *buffer = malloc(size);
            if (buffer == NULL) status = OPENIEC61850_STATUS_RESOURCE_LIMIT;
            else {
                status = openiec61850_ied_client_result(client, buffer, size, &size);
                if (status == 0) for (size_t i = 0; i < size; ++i) printf("%02x", (unsigned)buffer[i]);
                free(buffer); puts("");
            }
        }
    }
    if (client != NULL) { int32_t closed = openiec61850_ied_client_close(client, 5000); if (status == 0) status = closed; }
    openiec61850_ied_client_destroy(client);
    return status == 0 ? 0 : 1;
}
