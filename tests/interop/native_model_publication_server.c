/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-C-ABI server. All library protocol/model storage is caller-owned. */
#include "server_peer_platform.h"
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Alignas(max_align_t) static uint8_t source[65536];
_Alignas(max_align_t) static uint8_t model[65536];
_Alignas(max_align_t) static uint8_t history[8192];
static SOCKET connection;
static uint64_t started;
static size_t dispatched;
static OpenIec61850ArenaModelVersion version;
static OpenIec61850Bytes bytes(const uint8_t *p, size_t n)
{ return (OpenIec61850Bytes){p, n}; }
static OpenIec61850Bytes text(const char *s)
{ return bytes((const uint8_t *)s, strlen(s)); }
static uint64_t now(void) { return GetTickCount64() - started; }
static ptrdiff_t read_bytes(void *context, uint8_t *out, size_t capacity)
{
    (void)context;
    int n = recv(connection, (char *)out, (int)(capacity > 127 ? 127 : capacity), 0);
    return n >= 0 ? n : WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
}
static ptrdiff_t write_bytes(void *context, const uint8_t *p, size_t length)
{
    (void)context;
    int n = send(connection, (const char *)p, (int)(length > 127 ? 127 : length), 0);
    return n >= 0 ? n : WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
}
static OpenIec61850ArenaModelConfig model_config(void)
{
    return (OpenIec61850ArenaModelConfig){4, 4, 64, 256, 128, 512, 8, 1024, 8, 128, 8192};
}
static OpenIec61850ArenaModelVariable array_row(const char *item)
{
    static const uint8_t array_type[] = {0xa1,8,0x81,1,3,0xa2,3,0x85,1,16};
    static const uint8_t array_value[] = {0xa1,9,0x85,1,1,0x85,1,2,0x85,1,3};
    return (OpenIec61850ArenaModelVariable){
        .scope = 1, .writable = 1, .domain = text("LD"), .item = text(item),
        .schema = bytes(array_type, sizeof(array_type)), .value = bytes(array_value, sizeof(array_value))
    };
}
static size_t rows(unsigned phase, OpenIec61850ArenaModelVariable output[3])
{
    static const uint8_t boolean[] = {0x83, 0};
    static const uint8_t int16[] = {0x85, 1, 16};
    static const uint8_t int32[] = {0x85, 1, 32};
    static const uint8_t yes[] = {0x83, 1, 0xff};
    static const uint8_t no[] = {0x83, 1, 0};
    static const uint8_t seven[] = {0x85, 1, 7};
    static const uint8_t minus_nine[] = {0x85, 1, 0xf7};
    output[0] = (OpenIec61850ArenaModelVariable){0};
    output[0].scope = 1;
    output[0].domain = text("LD");
    output[0].item = text("GGIO1$ST$value");
    output[0].schema = phase == 2 ? bytes(int16, sizeof(int16)) : phase == 4
        ? bytes(int32, sizeof(int32)) : bytes(boolean, sizeof(boolean));
    output[0].value = phase == 2 ? bytes(seven, sizeof(seven)) : phase == 4
        ? bytes(minus_nine, sizeof(minus_nine)) : phase == 3 ? bytes(no, sizeof(no)) : bytes(yes, sizeof(yes));
    if (phase == 2 || phase == 4) {
        output[1] = output[0];
        output[1].domain = text(phase == 2 ? "LD" : "LD2");
        output[1].item = text(phase == 2 ? "GGIO1$ST$extra" : "GGIO2$ST$other");
        output[1].schema = bytes(boolean, sizeof(boolean));
        output[1].value = bytes(yes, sizeof(yes));
        output[2] = array_row("GGIO1$ST$live");
        return 3;
    }
    output[1] = array_row("GGIO1$ST$live");
    return 2;
}
static void initialize(void)
{
    OpenIec61850ArenaServerConfig c = {0};
    c.maximum_pdu = 1024; c.maximum_packet = 512; c.maximum_operations = 4; c.deadline_ms = 90000;
    c.policy.services_supported_unused_bits=3;
    c.policy.max_pdu_octets = 1024; c.policy.local_detail_called = 1024;
    c.policy.max_outstanding_calling = 4; c.policy.max_outstanding_called = 4;
    c.policy.max_nesting_level = 8; c.policy.version = 1;
    c.policy.has_local_detail_called = 1; c.policy.has_max_nesting_level = 1;
    uint8_t parameters[] = {0xff, 0};
    /* GetNameList, Read, Write, GetVariableAccessAttributes and named-list services. */
    uint8_t services[11]={0x4e,0x1c};
    OpenIec61850ArenaServerLayout sl = {0};
    assert(openiec61850_arena_server_layout(c, &sl) == 0 && sl.bytes <= sizeof(source));
    assert(sl.alignment <= _Alignof(max_align_t));
    assert(openiec61850_arena_server_init(source, sizeof(source), c,
        bytes(parameters, sizeof(parameters)), bytes(services, sizeof(services))) == 0);
    assert(openiec61850_arena_server_extended_peer_size_offers(source, sizeof(source), 1) == 0);
    OpenIec61850ArenaModelLayout ml = {0};
    assert(openiec61850_arena_model_publication_layout(model_config(), &ml) == 0 && ml.bytes <= sizeof(model));
    assert(ml.alignment <= _Alignof(max_align_t));
    OpenIec61850ArenaModelVariable initial[3];
    size_t count = rows(1, initial);
    initial[count++] = array_row("GGIO1$ST$array");
    assert(openiec61850_arena_model_init(model, sizeof(model), model_config(), initial, count) == 0);
    assert(openiec61850_arena_model_publication_init(model, sizeof(model), 71, &version) == 0);
    assert(openiec61850_arena_model_named_list_namespace(model, sizeof(model), 901) == 0);
    OpenIec61850ArenaBrcbHistoryConfig hc = {0};
    hc.maximum_records = 2; hc.maximum_record_bytes = 512; hc.seed = 11;
    hc.encoding = (OpenIec61850ArenaReportProducerLimits){2, 2, 32, 8, 128, 128};
    OpenIec61850ArenaBrcbHistoryLayout hl = {0};
    assert(openiec61850_arena_brcb_history_layout(hc, &hl) == 0 && hl.bytes <= sizeof(history));
    assert(hl.alignment <= _Alignof(max_align_t));
    OpenIec61850ArenaBrcbHistoryRef retained = {history, sizeof(history)};
    assert(openiec61850_arena_brcb_history_init(retained, hc) == 0);
    OpenIec61850ArenaBrcbRecordInfo absent = {0}; absent.qualified = 77;
    assert(openiec61850_arena_brcb_history_record_info(retained, 0, &absent) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(absent.qualified == 77);
    assert(openiec61850_arena_brcb_history_record_info(retained, 0,
        (OpenIec61850ArenaBrcbRecordInfo *)history) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
}
static void associate(void)
{
    /* Original bounded AARE fixture; the library inserts the negotiated MMS Initiate. */
    static const uint8_t aare[] = {0x61,0x15,0xa1,0x07,0x06,0x05,0x28,0xca,0x22,0x02,0x03,
        0xa2,0x03,0x02,0x01,0x00,0xa3,0x05,0xa1,0x03,0x02,0x01,0x00};
    static const uint8_t syntax[] = {0x51, 1};
    OpenIec61850ArenaServerContextResult results[2] = {{0}};
    results[0].transfer_syntax = bytes(syntax, sizeof(syntax));
    results[1] = results[0];
    assert(openiec61850_arena_server_associate(source, sizeof(source), now(), bytes(aare, sizeof(aare)),
        results, 2, bytes(NULL, 0), bytes(NULL, 0)) == 0);
}
#ifdef _WIN32
static char command(void)
{
    HANDLE handle = GetStdHandle(STD_INPUT_HANDLE);
    DWORD available = 0, used = 0;
    if (!PeekNamedPipe(handle, NULL, 0, NULL, &available, NULL)) return 'x';
    if (!available) return 0;
    char value = 0;
    assert(ReadFile(handle, &value, 1, &used, NULL) && used == 1);
    return value;
}
#endif
static void publish(unsigned phase, bool enable_selection)
{
    OpenIec61850ArenaModelVariable input[3];
    size_t count = rows(phase, input);
    assert(openiec61850_arena_model_publication_stage(model, sizeof(model), input, count, &version) == 0);
    OpenIec61850ArenaEngineeringSource owner = {source, sizeof(source)};
    OpenIec61850ArenaModelPublication request = {0};
    request.allow_branch_structure = enable_selection ? 1 : 0;
    request.expected_namespace = 71; request.expected_generation = phase - 1;
    request.sources = &owner; request.source_count = 1;
    OpenIec61850ArenaModelConsumer consumer = {phase == 2 ? 4 : 5, history, sizeof(history)};
    request.consumers = &consumer; request.consumer_count = 1;
    OpenIec61850ArenaListName name = {2, (const uint8_t *)"LD", 2, (const uint8_t *)"LLN0$set", 8};
    OpenIec61850ArenaNamedListIdentity before = {0}, after = {0};
    assert(openiec61850_arena_model_named_list_identity(model, sizeof(model), name, 1, &before) == 0);
    assert(openiec61850_arena_model_publication_commit(model, sizeof(model), now(), request, &version) == 0);
    assert(version.generation == phase && version.staged == 0);
    OpenIec61850ArenaBrcbHistoryInfo retained = {0};
    assert(openiec61850_arena_brcb_history_inspect((OpenIec61850ArenaBrcbHistoryRef){history, sizeof(history)}, &retained) == 0);
    assert(retained.records == 0 && retained.enabled == 0 && retained.next_entry_id[7] == 11);
    assert(openiec61850_arena_model_named_list_identity(model, sizeof(model), name, 1, &after) == 0);
    assert(before.namespace_ == 901 && before.namespace_ == after.namespace_ &&
        before.slot == after.slot && before.generation == after.generation);
    printf("SERVER PUBLISHED generation=%u rows=%zu dataset_generation=%llu\n", phase, count,
        (unsigned long long)after.generation);
    fflush(stdout);
}
int main(int argc, char **argv)
{
    if (argc != 2 && (argc != 3 || strcmp(argv[2], "--default-selection"))) return 2;
    const bool enable_selection = argc == 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    SOCKET listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener != INVALID_SOCKET);
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET; address.sin_port = htons((unsigned short)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 1) == 0);
    initialize();
    printf("LISTENING %ld\n", port); fflush(stdout);
    connection = accept(listener, NULL, NULL);
    assert(connection != INVALID_SOCKET);
    closesocket(listener); /* This profile admits exactly one original connection. */
    unsigned long nonblocking = 1;
    assert(ioctlsocket(connection, FIONBIO, &nonblocking) == 0);
    int no_delay = 1;
    assert(setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, (const char *)&no_delay, sizeof(no_delay)) == 0);
    started = GetTickCount64();
    OpenIec61850ArenaServerIo io = {NULL, read_bytes, write_bytes};
    unsigned pending = 0, publications = 0;
    for (;;) {
        assert(now() < 85000);
        OpenIec61850ArenaServerEvent event = {0};
        int status = openiec61850_arena_server_poll(source, sizeof(source), io, now(), 0, &event);
        if (status || event.terminal || event.eof) {
            fprintf(stderr, "POLL status=%d terminal=%d phase=%u eof=%u\n", status, event.terminal, event.phase, event.eof);
            abort();
        }
        if (event.kind == 1) associate();
        else if (event.kind == 2) {
            OpenIec61850ArenaModelPolicy policy = {0};
            policy.association = 1; policy.permissions = 127;
            if (enable_selection) policy.selection_policy = 3;
            if (version.generation == 2)
                policy.permissions &= ~(2u | 4u | 8u); /* Read-only during the refusal phase. */
            policy.has_error = 1; policy.error_class = 7; policy.error_value = 3;
            assert(openiec61850_arena_server_dispatch_model(source, sizeof(source), now(), model, sizeof(model), policy) == 0);
            ++dispatched;
        }
        char c = command();
        if (c == 'x') break;
        if (c >= '2' && c <= '4') { assert(!pending); pending = (unsigned)(c - '0'); }
        if (pending) {
            OpenIec61850ArenaServerEngineeringState state = {0};
            assert(openiec61850_arena_server_engineering_state(source, sizeof(source), &state) == 0);
            if (state.ready) { publish(pending, enable_selection); ++publications; pending = 0; }
        }
        Sleep(1);
    }
    assert(publications == 3 && version.generation == 4);
    assert(openiec61850_arena_model_deinit(model, sizeof(model)) == 0);
    assert(openiec61850_arena_brcb_history_deinit((OpenIec61850ArenaBrcbHistoryRef){history, sizeof(history)}) == 0);
    assert(openiec61850_arena_server_deinit(source, sizeof(source)) == 0);
    closesocket(connection); WSACleanup();
    printf("NATIVE PUBLICATION PASS connections=1 publications=%u requests=%zu\n", publications, dispatched);
    return 0;
}
