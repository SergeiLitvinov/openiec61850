/* Compile with the process.c produced by the static_process_codegen example. */
#include "process.c"
#include <assert.h>
#include <string.h>

#define SPAN(s) { (const uint8_t *)(s), sizeof(s) - 1 }
#define BUFFER(a) (OpenIec61850Bytes){ (a), sizeof(a) }

static void expect_value(OpenIec61850Model *model, OpenIec61850Bytes name,
                         OpenIec61850Bytes fc, OpenIec61850Bytes expected)
{
    uint8_t bytes[8];
    size_t size = 0;
    assert(openiec61850_model_read(model, name, fc) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_result(model, bytes, sizeof(bytes), &size) == OPENIEC61850_STATUS_OK);
    assert(size == expected.length && memcmp(bytes, expected.data, size) == 0);
}

int main(void)
{
    const OpenIec61850StaticProcessInput input = {
        SPAN("test"), SPAN("enum"), SPAN("1"),
        openiec61850_process_variables, openiec61850_process_variable_count
    };
    const OpenIec61850StaticProcessConfig config = { 1024, 256, 1048576 };
    OpenIec61850Model *model = NULL;
    const OpenIec61850Bytes mode = SPAN("TestIEDLD0/LLN0.Setting.mode");
    const OpenIec61850Bytes mag = SPAN("PROCESS/LLN0.Example.mag");
    const OpenIec61850Bytes cf = SPAN("CF"), mx = SPAN("MX");
    const uint8_t normal[] = {0x85, 1, 0xfd}, alternate[] = {0x85, 1, 7};
    const uint8_t unknown[] = {0x85, 1, 6}, physical[] = {0x85, 1, 10};
    OpenIec61850StaticSubstitution substitutions[] = {
        {SPAN("PROCESS"), SPAN("LLN0$MX$Example$mag"), BUFFER(alternate)},
        {SPAN("TestIEDLD0"), SPAN("LLN0$CF$Setting$mode"), BUFFER(unknown)}
    };
    assert(openiec61850_model_create_static(input, config, &model) == OPENIEC61850_STATUS_OK);
    const OpenIec61850Bytes mode_item = SPAN("LLN0$CF$Setting$mode");
    const OpenIec61850Bytes copy_item = SPAN("LLN0$CF$Setting$copy");
    const OpenIec61850Bytes copy = SPAN("TestIEDLD0/LLN0.Setting.copy");
    OpenIec61850VariableReplacement declaration = {
        {SPAN("TestIEDLD0"), mode_item}, BUFFER(unknown), {NULL, 0}
    };
    for (size_t i = 0; i < input.variable_count; ++i) {
        const OpenIec61850StaticProcessVariable *row = &input.variables[i];
        if (row->item_len == mode_item.length && memcmp(row->item, mode_item.data, row->item_len) == 0) {
            declaration.encoded_type = (OpenIec61850Bytes){row->encoded_type, row->encoded_type_len};
            break;
        }
    }
    assert(declaration.encoded_type.length != 0);
    assert(openiec61850_model_replace_variables(model, &declaration, 1, 4096)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    expect_value(model, mode, cf, BUFFER(normal));
    declaration.encoded_value = BUFFER(alternate);
    assert(openiec61850_model_replace_variables(model, &declaration, 1, 4096) == OPENIEC61850_STATUS_OK);
    expect_value(model, mode, cf, BUFFER(alternate));
    declaration.name.item = copy_item;
    assert(openiec61850_model_add_variables(model, &declaration, 1, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_update(model, copy, cf, BUFFER(unknown)) == OPENIEC61850_STATUS_REMOTE_ERROR);
    expect_value(model, copy, cf, BUFFER(alternate));
    assert(openiec61850_model_update(model, mode, cf, BUFFER(normal)) == OPENIEC61850_STATUS_OK);
    expect_value(model, mode, cf, BUFFER(normal));
    assert(openiec61850_model_update(model, mode, cf, BUFFER(alternate)) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_update(model, mode, cf, BUFFER(unknown)) == OPENIEC61850_STATUS_REMOTE_ERROR);
    expect_value(model, mode, cf, BUFFER(alternate));
    assert(openiec61850_model_apply_static_substitutions(model, substitutions, 2, 4096)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    expect_value(model, mag, mx, BUFFER(physical));
    expect_value(model, mode, cf, BUFFER(alternate));
    substitutions[1].encoded_value = BUFFER(normal);
    assert(openiec61850_model_apply_static_substitutions(model, substitutions, 2, 4096)
           == OPENIEC61850_STATUS_OK);
    expect_value(model, mode, cf, BUFFER(normal));
    expect_value(model, mag, mx, BUFFER(alternate));
    openiec61850_model_destroy(model);
    return 0;
}
