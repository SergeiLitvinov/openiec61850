#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
/* Explicit application-constructed Oper/SBOw/Cancel structure; no automatic command retries. */
int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: control address LD/LN.DO.Oper complete-command.ber\n"); return 2; }
    uint8_t command[65001]; FILE *file = fopen(argv[3], "rb"); if (file == NULL) return 1;
    size_t count = fread(command, 1, sizeof command, file); int failed = ferror(file); fclose(file);
    if (failed || count == 0 || count > 65000) return 1;
    OpenIec61850IedClient *client = NULL;
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    if (status == 0) status = openiec61850_ied_client_write(client, span(argv[2]), span("CO"), (OpenIec61850Bytes){command, count}, 5000);
    if (client != NULL) (void)openiec61850_ied_client_close(client, 5000);
    openiec61850_ied_client_destroy(client);
    if (status != 0) fprintf(stderr, "command failed or outcome unknown; reconcile state before retry\n");
    return status == 0 ? 0 : 1;
}
