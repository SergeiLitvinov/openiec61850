#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
static uint8_t discovered(void *user, uint32_t kind, OpenIec61850Bytes domain,
    OpenIec61850Bytes item, OpenIec61850Bytes schema, uint8_t deletable) {
    size_t *variables = user;
    if (kind == 0) { fputs("domain: ", stdout); (void)fwrite(domain.data, 1, domain.length, stdout); puts(""); }
    else {
        ++*variables;
        (void)fwrite(domain.data, 1, domain.length, stdout); putchar('/');
        (void)fwrite(item.data, 1, item.length, stdout);
        printf(" schema-bytes=%zu deletable=%u\n", schema.length, (unsigned)deletable);
    }
    return 1;
}
int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: discovery numeric-address\n"); return 2; }
    OpenIec61850IedClient *client = NULL;
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    size_t variables = 0;
    if (status == 0) status = openiec61850_ied_client_discover(client, discovered, &variables, 60000);
    if (status == 0) printf("complete: %zu variables\n", variables);
    if (client != NULL) { int32_t closed = openiec61850_ied_client_close(client, 5000); if (status == 0) status = closed; }
    openiec61850_ied_client_destroy(client);
    return status == 0 ? 0 : 1;
}
