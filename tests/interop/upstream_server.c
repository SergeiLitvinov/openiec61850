/* Project-authored loopback harness; upstream headers/model/library stay external. */
#include "iec61850_server.h"
#include "hal_thread.h"
#include "static_model.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end != '\0' || port < 1024 || port > 65535) return 2;
    IedServerConfig config = IedServerConfig_create();
    if (!config) return 3;
    /* Optional explicit test filestore; the harness never selects a production path. */
    if (argc == 3) IedServerConfig_setFileServiceBasePath(config, argv[2]);
    IedServer server = IedServer_createWithConfig(&iedModel, NULL, config);
    IedServerConfig_destroy(config);
    if (!server) return 3;
    IedServer_setLocalIpAddress(server, "127.0.0.1");
    IedServer_start(server, (int) port);
    if (!IedServer_isRunning(server)) {
        IedServer_destroy(server);
        return 4;
    }
    printf("LISTENING 127.0.0.1:%ld\n", port);
    fflush(stdout);
    /* The supervising test sends one newline after the client exits. */
    (void) getchar();
    IedServer_stop(server);
    IedServer_destroy(server);
    puts("PEER STOPPED");
    return 0;
}