/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored public-API comparison fixture; linked separately to the external peer. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include "mms_server.h"
#include "mms_client_connection.h"
#include "hal_thread.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint accesses[5], completed, denied;
static MmsError access_file(void *context, MmsServerConnection connection,
    MmsFileServiceType service, const char *name, const char *other)
{
    (void)context; (void)connection; (void)other;
    if ((unsigned)service >= 5) abort();
    atomic_fetch_add(&accesses[service], 1);
    if (name && !strcmp(name, "denied")) {
        atomic_fetch_add(&denied, 1);
        return MMS_ERROR_FILE_FILE_ACCESS_DENIED;
    }
    return MMS_ERROR_NONE;
}
static void complete_file(void *context, MmsServerConnection connection, const char *name)
{ (void)context; (void)connection; (void)name; atomic_fetch_add(&completed, 1); }
static void probe_empty(int port)
{
    MmsError error; uint32_t size=0; uint64_t modified=0;
    MmsConnection client=MmsConnection_create(); if(!client) abort();
    if(!MmsConnection_connect(client,&error,"127.0.0.1",port) || error!=MMS_ERROR_NONE) abort();
    (void)MmsConnection_fileOpen(client,&error,"empty-probe",0,&size,&modified);
    if(error!=MMS_ERROR_FILE_POSITION_INVALID) abort();
    MmsConnection_fileDelete(client,&error,"empty-probe");
    if(error!=MMS_ERROR_FILE_FILE_ACCESS_DENIED) abort();
    MmsConnection_close(client);MmsConnection_destroy(client);
    Thread_sleep(50);
    client=MmsConnection_create();if(!client)abort();
    if(!MmsConnection_connect(client,&error,"127.0.0.1",port) || error!=MMS_ERROR_NONE)abort();
    MmsConnection_fileDelete(client,&error,"empty-probe");
    if(error!=MMS_ERROR_NONE)abort();
    MmsConnection_close(client);MmsConnection_destroy(client);
    puts("PUBLIC EMPTY PROBE position_invalid=1 same_connection_delete_denied=1 after_close_delete=1");
}
int main(int argc, char **argv)
{
    if (argc != 3 && (argc != 4 || strcmp(argv[3],"--probe-empty"))) return 2;
    char *end = NULL; long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    IedModel *model = IedModel_create("Files");
    if (!model) return 3;
    LogicalDevice *ld = LogicalDevice_create("LD0", model);
    if (!ld || !LogicalNode_create("LLN0", ld)) abort();
    IedServerConfig config = IedServerConfig_create();
    if (!config) abort();
    IedServerConfig_setFileServiceBasePath(config, argv[2]);
    IedServer server = IedServer_createWithConfig(model, NULL, config);
    IedServerConfig_destroy(config);
    if (!server) abort();
    MmsServer mms = IedServer_getMmsServer(server);
    MmsServer_installFileAccessHandler(mms, access_file, NULL);
    MmsServer_installGetFileCompleteHandler(mms, complete_file, NULL);
    IedServer_setLocalIpAddress(server, "127.0.0.1");
    IedServer_start(server, (int)port);
    if (!IedServer_isRunning(server)) abort();
    if(argc==4)probe_empty((int)port);
    printf("LISTENING %ld\n", port); fflush(stdout);
    (void)getchar();
    IedServer_stop(server); IedServer_destroy(server); IedModel_destroy(model);
    printf("FILE PEER directory=%u open=%u obtain=%u delete=%u rename=%u complete=%u denied=%u\n",
        atomic_load(&accesses[0]), atomic_load(&accesses[1]), atomic_load(&accesses[2]),
        atomic_load(&accesses[3]), atomic_load(&accesses[4]), atomic_load(&completed), atomic_load(&denied));
    return 0;
}
