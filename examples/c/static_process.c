/* Static process model and application-driven IED server; no SCL or sockets. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BYTES(text) { (const uint8_t *)(text), sizeof(text) - 1u }
typedef struct { unsigned accepts; unsigned destroys; } Counts;
static int32_t idle_accept(void *context, OpenIec61850Transport *out)
{ (void)out; ((Counts *)context)->accepts++; return 0; }
static void listener_destroy(void *context) { ((Counts *)context)->destroys++; }
static uint64_t now_ms(void *context) { (void)context; return 1; }
static uint8_t admit(void *context, const uint8_t *peer, size_t len)
{ (void)context; (void)peer; (void)len; return 1; }
static uint8_t authorize(void *context, uint64_t association, uint32_t service,
                         const uint8_t *object, size_t len)
{ (void)context; (void)association; (void)service; (void)object; (void)len; return 1; }
/* Explicit immutable caller storage; writes are deliberately denied by this driver.
 * Context is transferable with the server and callbacks do not retain borrowed spans. */
typedef struct { unsigned calls; unsigned destroys; } StoreCounts;
static const uint8_t seed_name[] = "seed.bin";
static const uint8_t seed_data[] = "seed";
static ptrdiff_t file_snapshot(void *context, OpenIec61850Bytes name,
                               uint8_t *out, size_t capacity)
{
    ((StoreCounts *)context)->calls++;
    if (name.length != sizeof(seed_name) - 1u ||
        memcmp(name.data, seed_name, name.length) != 0) return -1;
    if (capacity < sizeof(seed_data) - 1u) return -4;
    memcpy(out, seed_data, sizeof(seed_data) - 1u);
    return (ptrdiff_t)(sizeof(seed_data) - 1u);
}
static int32_t file_commit(void *context, OpenIec61850Bytes name,
                           OpenIec61850Bytes data, uint8_t replace)
{
    (void)name; (void)data; (void)replace;
    ((StoreCounts *)context)->calls++; return -3;
}
static int32_t file_delete(void *context, OpenIec61850Bytes name)
{ (void)name; ((StoreCounts *)context)->calls++; return -3; }
static int32_t file_rename(void *context, OpenIec61850Bytes old_name,
                           OpenIec61850Bytes new_name)
{ (void)old_name; (void)new_name; ((StoreCounts *)context)->calls++; return -3; }
static int32_t file_next(void *context, OpenIec61850Bytes prefix,
                         OpenIec61850Bytes after, uint8_t *out, size_t capacity,
                         size_t *length, uint32_t *size)
{
    const size_t name_size = sizeof(seed_name) - 1u;
    ((StoreCounts *)context)->calls++;
    if (prefix.length > name_size ||
        (prefix.length != 0 && memcmp(seed_name, prefix.data, prefix.length) != 0)) return 0;
    if (after.length != 0) {
        const size_t shared = after.length < name_size ? after.length : name_size;
        const int comparison = memcmp(seed_name, after.data, shared);
        if (comparison < 0 || (comparison == 0 && name_size <= after.length)) return 0;
    }
    if (capacity < name_size) return -4;
    memcpy(out, seed_name, name_size);
    *length = name_size; *size = (uint32_t)(sizeof(seed_data) - 1u); return 1;
}
static void file_destroy(void *context) { ((StoreCounts *)context)->destroys++; }
int main(void)
{
    uint8_t value[] = { 0x83, 1, 0xff };
    const OpenIec61850StaticProcessVariable rows[] = {
        { (const uint8_t *)"IEDLD", 5, (const uint8_t *)"LLN0$CF$Cfg$enabled", 19,
          value, sizeof(value), NULL, 0, NULL, 0, 0 }
    };
    const OpenIec61850StaticProcessInput input = {
        BYTES("vendor"), BYTES("static-process"), BYTES("1"), rows, 1
    };
    const OpenIec61850StaticProcessConfig config = { 16, 256, 4096 };
    const OpenIec61850Bytes name = BYTES("IEDLD/LLN0.Cfg.enabled");
    const OpenIec61850Bytes fc = BYTES("CF");
    OpenIec61850Model *model = NULL;
    size_t required = 0;
    uint8_t copy[3] = { 0 };
    assert(openiec61850_model_create_static(input, config, &model) == OPENIEC61850_STATUS_OK);
    memset(value, 0, sizeof(value)); /* creation copied every value */
    assert(openiec61850_model_read(model, name, fc) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_result(model, NULL, 0, &required) == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(required == sizeof(copy));
    assert(openiec61850_model_result(model, copy, sizeof(copy), &required) == OPENIEC61850_STATUS_OK);
    assert(copy[0] == 0x83 && copy[1] == 1 && copy[2] == 0xff);
    const uint8_t invalid_definition[] = { 0xff };
    const OpenIec61850Bytes definitions[] = { { invalid_definition, sizeof(invalid_definition) } };
    assert(openiec61850_model_apply_static_data_sets(model, NULL, 0, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_apply_static_data_sets(model, definitions, 1, 4096) == OPENIEC61850_STATUS_MALFORMED_INPUT);
    /* Authored DefineNamedVariableList bytes emitted by the library MMS codec. */
    const uint8_t data_set_wire[] = { 160, 63, 2, 1, 0, 171, 58, 161, 20, 26, 5, 73, 69, 68, 76, 68, 26, 11, 76, 76, 78, 48, 36, 101, 118, 101, 110, 116, 115, 160, 34, 48, 32, 160, 30, 161, 28, 26, 5, 73, 69, 68, 76, 68, 26, 19, 76, 76, 78, 48, 36, 67, 70, 36, 67, 102, 103, 36, 101, 110, 97, 98, 108, 101, 100 };
    const OpenIec61850Bytes static_sets[] = { { data_set_wire, sizeof(data_set_wire) } };
    const OpenIec61850StaticReportControl reports[] = {
        { BYTES("IEDLD"), BYTES("LLN0$RP$events"), BYTES("report"), BYTES("IEDLD/LLN0$events"),
          0, 7, 0, 0, 0, 0xf8, { 0x58, 0x80 }, { 16, 256, 4096, 128, 4096, 16, 4096 } }
    };
    assert(openiec61850_model_apply_static_data_sets(model, static_sets, 1, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_set_report_edition(model, OPENIEC61850_SCL_EDITION_2_1,
             OPENIEC61850_REPORT_OWNER) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_set_report_edition(model, OPENIEC61850_SCL_EDITION_1,
             OPENIEC61850_REPORT_OWNER) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_model_set_report_edition(model, OPENIEC61850_SCL_EDITION_2_0, 4)
             == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_model_apply_static_reports(model, reports, 1, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_model_set_report_edition(model, OPENIEC61850_SCL_EDITION_1, 0)
             == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_model_apply_static_reports(model, reports, 1, 4096) == OPENIEC61850_STATUS_MALFORMED_INPUT);
    openiec61850_model_destroy(model);
    value[0] = 0x83; value[1] = 1; value[2] = 0xff;
    OpenIec61850StaticReportControl pair[] = { reports[0], reports[0] };
    pair[1].item = (OpenIec61850Bytes)BYTES("LLN0$BR$buffered");
    pair[1].report_class = 1;
    for (uint8_t edition = OPENIEC61850_SCL_EDITION_1; edition <= OPENIEC61850_SCL_EDITION_2_1; edition++) {
        uint8_t combinations = edition == OPENIEC61850_SCL_EDITION_1 ? 1 : 4;
        for (uint8_t flags = 0; flags < combinations; flags++) {
            assert(openiec61850_model_create_static(input, config, &model) == OPENIEC61850_STATUS_OK);
            assert(openiec61850_model_set_report_edition(model, edition, flags) == OPENIEC61850_STATUS_OK);
            assert(openiec61850_model_set_report_edition(model, OPENIEC61850_SCL_EDITION_2_2, 0)
                     == OPENIEC61850_STATUS_INVALID_ARGUMENT);
            assert(openiec61850_model_apply_static_data_sets(model, static_sets, 1, 4096) == OPENIEC61850_STATUS_OK);
            assert(openiec61850_model_apply_static_reports(model, pair, 2, 4096) == OPENIEC61850_STATUS_OK);
            /* A published RCB member occupies its full MMS identifier. */
            const OpenIec61850Bytes fields[] = { BYTES("LLN0$RP$events$Owner"),
                BYTES("LLN0$BR$buffered$Owner"), BYTES("LLN0$BR$buffered$ResvTms") };
            const uint8_t masks[] = {OPENIEC61850_REPORT_OWNER, OPENIEC61850_REPORT_OWNER,
                                     OPENIEC61850_REPORT_RESV_TMS};
            const uint8_t boolean_type[] = {0x83, 0};
            for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
                OpenIec61850VariableReplacement probe = {
                    {BYTES("IEDLD"), fields[i]}, {value, sizeof(value)}, {boolean_type, sizeof(boolean_type)}
                };
                int expected = flags & masks[i] ? OPENIEC61850_STATUS_MALFORMED_INPUT : OPENIEC61850_STATUS_OK;
                assert(openiec61850_model_add_variables(model, &probe, 1, 4096) == expected);
            }
            openiec61850_model_destroy(model);
        }
    }
    Counts counts = { 0, 0 };
    const OpenIec61850Listener listener = { &counts, idle_accept, listener_destroy };
    const OpenIec61850Clock clock = { NULL, now_ms };
    const OpenIec61850ServerCallbacks callbacks = { NULL, admit, authorize };
    OpenIec61850IedServer *server = NULL;
    uint32_t event = 0;
    assert(openiec61850_ied_server_create_static_transport(input, config, listener,
             clock, 1, callbacks, &server) == OPENIEC61850_STATUS_OK);
    assert(counts.accepts == 0 && counts.destroys == 0);
    assert(openiec61850_ied_server_set_report_edition(server, OPENIEC61850_SCL_EDITION_1, 0)
             == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_apply_static_data_sets(server, NULL, 0, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_apply_static_data_sets(server, static_sets, 1, 4096) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_apply_static_reports(server, reports, 1, 4096) == OPENIEC61850_STATUS_OK);
    StoreCounts store_counts = { 0, 0 };
    StoreCounts rejected_counts = { 0, 0 };
    const OpenIec61850StaticFileServiceProfile file_profile = {
        { 4, 2, 64, 64, 2, 4 }, 32
    };
    OpenIec61850FileStoreDriver driver = {
        &store_counts, file_snapshot, file_commit, file_delete, file_rename, file_next, file_destroy
    };
    const OpenIec61850FileStoreDriver incomplete = {
        &rejected_counts, NULL, file_commit, file_delete, file_rename, file_next, file_destroy
    };
    assert(openiec61850_ied_server_set_file_upload_timeout(server, 5000) == OPENIEC61850_STATUS_INVALID_STATE);
    uint64_t timeout_ms = 42;
    assert(openiec61850_ied_server_get_file_upload_timeout(server, &timeout_ms) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(timeout_ms == 42);
    assert(openiec61850_ied_server_attach_file_store(server, file_profile, incomplete, 4096) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(rejected_counts.calls == 0 && rejected_counts.destroys == 0);
    assert(openiec61850_ied_server_attach_file_store(server, file_profile, driver, 4096) == OPENIEC61850_STATUS_OK);
    assert(store_counts.calls == 0 && store_counts.destroys == 0);
    driver.context = &rejected_counts;
    assert(openiec61850_ied_server_attach_file_store(server, file_profile, driver, 4096) == OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(rejected_counts.calls == 0 && rejected_counts.destroys == 0);
    assert(openiec61850_ied_server_set_file_directory_scan_entries(server, 64) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_set_file_upload_timeout(server, 5000) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_poll(server, &event) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_set_report_edition(server, OPENIEC61850_SCL_EDITION_2_0,
             OPENIEC61850_REPORT_RESV_TMS) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_server_attach_file_store(server, file_profile, driver, 4096) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_server_set_file_directory_scan_entries(server, 128) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_server_set_file_upload_timeout(server, 2500) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_ied_server_set_file_upload_timeout(server, 0) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_ied_server_get_file_upload_timeout(server, &timeout_ms) == OPENIEC61850_STATUS_OK);
    assert(timeout_ms == 2500);

    assert(counts.accepts == 1);
    assert(openiec61850_ied_server_apply_static_controls(server, NULL, 0, NULL, 4096) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_server_apply_static_reports(server, NULL, 0, 4096) == OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_server_apply_static_data_sets(server, NULL, 0, 4096) == OPENIEC61850_STATUS_INVALID_STATE);
    openiec61850_ied_server_destroy(server);
    assert(counts.destroys == 1);
    assert(store_counts.calls == 0 && store_counts.destroys == 1);
    assert(rejected_counts.calls == 0 && rejected_counts.destroys == 0);
    puts("Static model readback and polling server passed");
    return 0;
}
