/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Independent public-API consumer for the caller-memory ObtainFile receiver. */
#include "mms_client_connection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 5)
        return 2;

    MmsConnection client = MmsConnection_create();
    if (!client)
        return 2;
    MmsConnection_setConnectTimeout(client, 2000);
    MmsConnection_setRequestTimeout(client, strcmp(argv[3], "large.bin") == 0 ? 25000 : 3000);
    int budget_recovery = strcmp(argv[4], "budget-recovery") == 0;
    MmsConnection_setLocalDetail(client, budget_recovery || strcmp(argv[4], "budget") == 0 ? 64 : 512);
    MmsConnection_setFilestoreBasepath(client, argv[2]);
    MmsError error = MMS_ERROR_NONE;
    int connected = MmsConnection_connect(client, &error, "127.0.0.1", atoi(argv[1]));
    if (connected)
        MmsConnection_obtainFile(client, &error, argv[3], "destination");

    MmsError expected = MMS_ERROR_FILE_OTHER;
    if (budget_recovery)
        expected = MMS_ERROR_FILE_INSUFFICIENT_SPACE_IN_FILESTORE;
    else if (strcmp(argv[4], "success") == 0)
        expected = MMS_ERROR_NONE;
    else if (strcmp(argv[4], "exists") == 0)
        expected = MMS_ERROR_FILE_DUPLICATE_FILENAME;
    else if (strcmp(argv[4], "cancelled") == 0)
        expected = MMS_ERROR_SERVICE_TIMEOUT;
    int disconnected = strcmp(argv[4], "disconnected") == 0;
    int ok = connected && (disconnected
        ? (error == MMS_ERROR_CONNECTION_LOST || error == MMS_ERROR_SERVICE_TIMEOUT)
        : error == expected);
    int obtain_error = error;
    if (ok && budget_recovery) {
        MmsConnection_obtainFile(client, &error, "data.bin", "destination");
        ok = error == MMS_ERROR_NONE;
        printf("UPSTREAM OBTAIN after budget refusal %s error=%d\n", ok ? "PASS" : "FAIL", error);
    }
    if (ok && !disconnected && strcmp(argv[4], "cancelled") != 0) {
        MmsServerIdentity *identity = MmsConnection_identify(client, &error);
        ok = error == MMS_ERROR_NONE && identity && identity->vendorName &&
            strcmp(identity->vendorName, "open-libiec61850") == 0;
        if (identity)
            MmsServerIdentity_destroy(identity);
        printf("UPSTREAM IDENTIFY after %s %s error=%d\n", argv[3], ok ? "PASS" : "FAIL", error);
    }
    if (ok && strcmp(argv[4], "retry") == 0) {
        MmsConnection_obtainFile(client, &error, argv[3], "destination");
        ok = error == MMS_ERROR_NONE;
        printf("UPSTREAM OBTAIN retry %s error=%d\n", ok ? "PASS" : "FAIL", error);
    }
    MmsConnection_close(client);
    MmsConnection_destroy(client);
    printf("UPSTREAM OBTAIN %s %s error=%d\n", argv[3], ok ? "PASS" : "FAIL", obtain_error);
    return ok ? 0 : 1;
}
