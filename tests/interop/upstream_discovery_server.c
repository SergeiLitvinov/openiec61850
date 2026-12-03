/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original test model built only through the external peer's public API. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include <stdio.h>
#include <stdlib.h>

static void attributes(LogicalNode *ln, const char *name)
{
    DataObject *object = DataObject_create(name, (ModelNode *)ln, 0);
    if (!object || !DataAttribute_create("v", (ModelNode *)object, IEC61850_BOOLEAN,
            IEC61850_FC_ST, 0, 0, 0) ||
        !DataAttribute_create("n", (ModelNode *)object, IEC61850_INT32,
            IEC61850_FC_ST, 0, 0, 0)) abort();
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    IedModel *model = IedModel_create("Refresh");
    if (!model) return 3;
    for (int domain = 0; domain < 2; ++domain) {
        LogicalDevice *ld = LogicalDevice_create(domain ? "LD1" : "LD0", model);
        if (!ld) abort();
        LogicalNode *ln0 = LogicalNode_create("LLN0", ld);
        if (!ln0) abort();
        attributes(ln0, "State");
        DataSet *set = DataSet_create("events", ln0);
        if (!set || !DataSetEntry_create(set, "LLN0$ST$State$v", -1, NULL) ||
            !DataSetEntry_create(set, "LLN0$ST$State$n", -1, NULL)) abort();
        for (int node = 1; node <= 16; ++node) {
            char name[32];
            (void)snprintf(name, sizeof(name), "GGIO%02d", node);
            LogicalNode *ln = LogicalNode_create(name, ld);
            if (!ln) abort();
            attributes(ln, "Ind00");
            attributes(ln, "Ind01");
        }
    }
    IedServer server = IedServer_create(model);
    if (!server) { IedModel_destroy(model); return 3; }
    IedServer_setLocalIpAddress(server, "127.0.0.1");
    IedServer_start(server, (int)port);
    if (!IedServer_isRunning(server)) { IedServer_destroy(server); IedModel_destroy(model); return 4; }
    printf("LISTENING %ld\n", port);
    fflush(stdout);
    (void)getchar();
    IedServer_stop(server);
    IedServer_destroy(server);
    IedModel_destroy(model);
    puts("PEER STOPPED");
    return 0;
}
