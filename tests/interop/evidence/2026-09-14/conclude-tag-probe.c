/* Project-authored diagnostic wrapper around the public upstream API only.
 * Build with tools/interop on the include path; no upstream implementation included. */
#include "mms_client_connection.h"
#include <stdio.h>
static void raw_message(void *parameter, uint8_t *message, int length, bool received)
{
    (void) parameter;
    if (!received || length < 1 || (message[0] != 0xad && message[0] != 0x8d)) return;
    printf("PUBLIC RAW MMS length=%d bytes=", length);
    for (int index = 0; index < length && index < 32; index++) printf("%02X", message[index]);
    puts("");
}
static MmsConnection create_observed(void)
{
    MmsConnection connection = MmsConnection_create();
    if (connection) MmsConnection_setRawMessageHandler(connection, raw_message, NULL);
    return connection;
}
#define MmsConnection_create create_observed
#include "upstream_client.c"
