/* Owned semantic SCL hierarchy: no application-specific schema or output format. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t source[] =
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"A\">"
        "<Header id=\"station\"/><IED name=\"IED1\"><AccessPoint name=\"AP1\"><Server>"
        "<LDevice inst=\"LD0\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"T0\"/></LDevice>"
        "</Server></AccessPoint></IED><DataTypeTemplates><LNodeType id=\"T0\" lnClass=\"LLN0\">"
        "<DO name=\"Beh\" type=\"D0\"/></LNodeType><DOType id=\"D0\" cdc=\"SPS\">"
        "<DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\" dchg=\"true\"><Val>true</Val></DA>"
        "</DOType></DataTypeTemplates></SCL>";
    const OpenIec61850SclRuntimeConfig config = {
        {OPENIEC61850_SCL_POLICY_EXACT, OPENIEC61850_SCL_EDITION_2_0, {0},
         4096, 16, 16, 128, 1024, 8, 8, 8}, 3, 8, 8, 8, 8
    };
    OpenIec61850SclRuntime *model = NULL;
    OpenIec61850SclRuntimeResult result;
    OpenIec61850SclRuntimeNode node;
    const OpenIec61850SclTypesConfig type_config = {config.core, 3, 16, 8, 32, 16};
    OpenIec61850SclTypes *types = NULL;
    OpenIec61850SclTypesResult type_result;
    OpenIec61850SclTypeNode type_node;
    uint8_t text[64];
    assert(openiec61850_scl_runtime_create(config, source, sizeof(source)-1,
        &model, &result) == OPENIEC61850_STATUS_OK);
    assert(result.node_count == 5 && result.diagnostic == 0);
    assert(openiec61850_scl_types_create(type_config, source, sizeof(source)-1,
        &types, &type_result) == OPENIEC61850_STATUS_OK);
    assert(type_result.node_count == 5);
    {
        OpenIec61850Cancellation *token = NULL;
        OpenIec61850SclRuntime *cancelled_model = NULL;
        OpenIec61850SclTypes *cancelled_types = NULL;
        OpenIec61850SclRuntimeResult cancelled_result;
        OpenIec61850SclTypesResult cancelled_type_result;
        assert(openiec61850_cancellation_create(&token) == OPENIEC61850_STATUS_OK);
        assert(openiec61850_cancellation_request(token) == OPENIEC61850_STATUS_OK);
        assert(openiec61850_scl_runtime_create_cancellable(config, source, sizeof(source)-1,
            token, &cancelled_model, &cancelled_result) == OPENIEC61850_STATUS_CANCELLED);
        assert(cancelled_model == NULL && cancelled_result.diagnostic == 15);
        assert(openiec61850_scl_types_create_cancellable(type_config, source, sizeof(source)-1,
            token, &cancelled_types, &cancelled_type_result) == OPENIEC61850_STATUS_CANCELLED);
        assert(cancelled_types == NULL && cancelled_type_result.diagnostic == 15);
        openiec61850_cancellation_destroy(token);
    }
    memset(source, 0, sizeof(source)); /* The model owns its strings. */
    for (size_t i = 0; i < result.node_count; ++i) {
        assert(openiec61850_scl_runtime_node(model, i, NULL, 0, &node)
            == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(node.text_octets <= sizeof(text));
        assert(openiec61850_scl_runtime_node(model, i, text, sizeof(text), &node)
            == OPENIEC61850_STATUS_OK);
        assert(i == 0 ? node.parent == SIZE_MAX : node.parent < i);
    }
    assert(node.kind == 4 && node.parent == 3);
    assert(node.fields[1].length == 4);
    assert(memcmp(text + node.fields[1].offset, "LLN0", 4) == 0);
    assert(openiec61850_scl_runtime_node(model, result.node_count, NULL, 0, &node)
        == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    openiec61850_scl_runtime_destroy(model);
    assert(openiec61850_scl_types_node(types, 1, NULL, 0, &type_node)
        == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(type_node.kind == 5 && type_node.reference == 2);
    assert(openiec61850_scl_types_node(types, type_node.reference, text, sizeof(text), &type_node)
        == OPENIEC61850_STATUS_OK);
    assert(type_node.kind == 2 && type_node.parent == SIZE_MAX);
    assert(openiec61850_scl_types_node(types, 3, text, sizeof(text), &type_node)
        == OPENIEC61850_STATUS_OK);
    assert(type_node.kind == 7 && type_node.parent == 2 && type_node.flags == 130);
    assert(type_node.fields[1].length == 7);
    assert(memcmp(text + type_node.fields[1].offset, "BOOLEAN", 7) == 0);
    assert(openiec61850_scl_types_node(types, 4, text, sizeof(text), &type_node)
        == OPENIEC61850_STATUS_OK);
    assert(type_node.kind == 10 && type_node.parent == 3);
    assert(type_node.fields[0].length == 4 && memcmp(text, "true", 4) == 0);
    {
        const uint8_t object[] = "Beh";
        const uint8_t attribute[] = "stVal";
        const OpenIec61850SclPathComponent path[] = {
            {{object, sizeof(object)-1}, 0, 0},
            {{attribute, sizeof(attribute)-1}, 0, 0}
        };
        OpenIec61850SclPathResult resolved;
        assert(openiec61850_scl_types_resolve(types, 0, path, 2, &resolved)
            == OPENIEC61850_STATUS_OK);
        assert(resolved.node_index == 3 && resolved.fc_node_index == 3);
        assert(resolved.failed_component == SIZE_MAX && resolved.has_index == 0);
    }
    openiec61850_scl_types_destroy(types);
    puts("owned SCL hierarchy/types ABI smoke passed");
    return 0;
}
