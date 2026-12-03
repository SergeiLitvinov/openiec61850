#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
static void report(void *context, const uint8_t *bytes, size_t length) {
    (void)context; (void)bytes; printf("report PDU: %zu bytes\n", length);
}
int main(int argc, char **argv) {
    if (argc != 5) { fprintf(stderr, "usage: reports address domain logical-node URCB-instance\n"); return 2; }
    OpenIec61850IedClient *client = NULL;
    OpenIec61850RcbAddress rcb = {span(argv[2]), span(argv[3]), span(argv[4]), 0};
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    if (status == 0) status = openiec61850_ied_client_reports(client, report, NULL);
    const uint8_t yes[] = {0x83, 1, 1}, no[] = {0x83, 1, 0};
    const char *fields[] = {"Resv", "RptEna", "GI"};
    for (size_t i = 0; status == 0 && i < 3; ++i)
        status = openiec61850_ied_client_rcb_write(client, rcb, span(fields[i]), (OpenIec61850Bytes){yes, sizeof yes}, 5000);
    for (unsigned i = 0; status == 0 && i < 1000; ++i) { status = openiec61850_ied_client_poll(client); idle(); }
    if (client != NULL) {
        (void)openiec61850_ied_client_rcb_write(client, rcb, span("RptEna"), (OpenIec61850Bytes){no, sizeof no}, 5000);
        (void)openiec61850_ied_client_rcb_write(client, rcb, span("Resv"), (OpenIec61850Bytes){no, sizeof no}, 5000);
        (void)openiec61850_ied_client_close(client, 5000);
    }
    openiec61850_ied_client_destroy(client); return status == 0 ? 0 : 1;
}
