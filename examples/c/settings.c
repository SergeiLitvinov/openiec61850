#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
#include <inttypes.h>
int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: settings numeric-address LD/LN.SGCB\n"); return 2; }
    OpenIec61850IedClient *client = NULL;
    int32_t status = openiec61850_ied_client_connect_unsecured(span(argv[1]), 5000, &client);
    OpenIec61850SettingGroupStatus snapshot = {0};
    /* Optional ResvTms is deliberately not requested without a selected peer profile. */
    if (status == 0) status = openiec61850_ied_client_setting_group_read(client, span(argv[2]), 0, 5000, &snapshot);
    if (status == 0) printf("groups=%" PRIu32 " active=%" PRIu32 " edit=%" PRIu32 "\n",
        snapshot.number_of_groups, snapshot.active_group, snapshot.edit_group);
    if (client != NULL) { int32_t closed = openiec61850_ied_client_close(client, 5000); if (status == 0) status = closed; }
    openiec61850_ied_client_destroy(client);
    return status == 0 ? 0 : 1;
}
