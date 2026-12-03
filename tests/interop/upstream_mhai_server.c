/* Loopback interoperability fixture using the pinned example's unmodified static model. */
#include "iec61850_server.h"
#include "static_model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    assert(argc == 3);
    int port = atoi(argv[1]);
    IedServer server = IedServer_create(&iedModel);
    assert(server);
    ModelNode *array = IedModel_getModelNodeByShortObjectReference(
        &iedModel, "ComplexArray/MHAI1.HA.phsAHar");
    assert(array);
    for (int i = 0; i < 16; ++i) {
        ModelNode *element = ModelNode_getChildWithIdx(array, i);
        assert(element);
        DataAttribute *magnitude = (DataAttribute *)ModelNode_getChild(element, "cVal.mag.f");
        assert(magnitude);
        IedServer_updateFloatAttributeValue(server, magnitude, (float)(200 + i));
    }
    DataAttribute *count = IEDMODEL_ComplexArray_MHAI1_HA_numHar;
    DataAttribute *cycles = IEDMODEL_ComplexArray_MHAI1_HA_numCyc;
    IedServer_updateUnsignedAttributeValue(server, count, 16);
    IedServer_updateUnsignedAttributeValue(server, cycles, 3);
    IedServer_setWriteAccessPolicy(server, IEC61850_FC_CF, ACCESS_POLICY_ALLOW);
    IedServer_setLocalIpAddress(server, "127.0.0.1");
    IedServer_start(server, port);
    assert(IedServer_isRunning(server));
    printf("LISTENING %d\n", port);
    fflush(stdout);
    (void)getchar();
    IedServer_stop(server);
    assert(IedServer_getUInt32AttributeValue(server, count) == 16);
    assert(IedServer_getUInt32AttributeValue(server, cycles) == 3);
    for (int i = 0; i < 16; ++i) {
        ModelNode *element = ModelNode_getChildWithIdx(array, i);
        DataAttribute *magnitude = (DataAttribute *)ModelNode_getChild(element, "cVal.mag.f");
        assert(IedServer_getFloatAttributeValue(server, magnitude) == (float)(200 + i));
    }
    IedServer_destroy(server);
    puts("SELECTED PEER PASS mode=mhai-directory columns=5");
    return 0;
}
