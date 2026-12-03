#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
#include <inttypes.h>
static int hex_digit(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}
static void report(void *user, const uint8_t *data, size_t length) {
    (void)user; (void)data;
    fprintf(stderr, "unrelated report: %zu bytes\n", length);
}
int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: managed_control address LD/LN.DO ctlVal.ber UTC-16-hex origin-id\n");
        return 2;
    }
    OpenIec61850ControlCommand command = {0};
    if (strlen(argv[4]) != 16 || strlen(argv[5]) > 64) return 2;
    for (size_t i = 0; i < 8; ++i) {
        int high = hex_digit(argv[4][i * 2]), low = hex_digit(argv[4][i * 2 + 1]);
        if (high < 0 || low < 0) return 2;
        command.timestamp[i] = (uint8_t)(high * 16 + low);
    }
    uint8_t encoded[65001];
    FILE *file = fopen(argv[3], "rb"); if (file == NULL) return 1;
    size_t count = fread(encoded, 1, sizeof encoded, file); int failed = ferror(file); fclose(file);
    if (failed || count == 0 || count > 65000) return 1;
    command.value = (OpenIec61850Bytes){encoded, count};
    command.origin_category = 2; /* station-control example profile */
    command.origin_identifier = span(argv[5]);
    command.interlock = 1;
    OpenIec61850IedClient *client = NULL;
    OpenIec61850ControlOutcome outcome = {0};
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    if (status == 0) status = openiec61850_ied_client_reports(client, report, NULL);
    if (status == 0) status = openiec61850_ied_client_control(client, span(argv[2]), command, 10000, &outcome);
    if (outcome.kind == 1) puts("Oper accepted; physical outcome is not confirmed");
    else if (outcome.kind == 2) puts("positive enhanced command termination");
    else if (outcome.kind == 3) fprintf(stderr, "negative termination: error=%" PRId64 " cause=%" PRId64 "\n", outcome.error, outcome.additional_cause);
    else if (status != 0) fputs("No confirmed outcome; reconcile before another command\n", stderr);
    if (client != NULL) (void)openiec61850_ied_client_close(client, 5000);
    openiec61850_ied_client_destroy(client);
    return status == 0 ? 0 : 1;
}
