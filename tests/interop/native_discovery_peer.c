/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* External C consumer of our original caller-region client; no upstream linkage. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET socket_type;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
typedef int socket_type;
#endif
#include "openiec61850.h"
#include "managed_client_aliases.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OPENIEC_MANAGED_CLIENT
static OpenIec61850Client *arena;
#else
_Alignas(max_align_t) static uint8_t arena[2 * 1024 * 1024];
#endif
static socket_type connection;
static OpenIec61850ArenaClientIo io;
static uint32_t invoke_id = 1;
static uint64_t start;
static size_t requests;

static uint64_t clock_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
#endif
}
static uint64_t now(void) { return clock_ms() - start; }
static void pause_turn(void)
{
#ifdef _WIN32
    Sleep(1);
#else
    struct timespec t = {0, 1000000};
    (void)nanosleep(&t, NULL);
#endif
}
static ptrdiff_t read_bytes(void *context, uint8_t *bytes, size_t capacity)
{
    (void)context;
    int n = recv(connection, (char *)bytes, (int)(capacity > 127 ? 127 : capacity), 0);
    if (n >= 0) return n;
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK ? -1 : -2;
#endif
}
static ptrdiff_t write_bytes(void *context, const uint8_t *bytes, size_t length)
{
    (void)context;
    int n = send(connection, (const char *)bytes, (int)(length > 127 ? 127 : length), 0);
    if (n >= 0) return n;
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK ? -1 : -2;
#endif
}
static void wait_event(uint32_t kind)
{
    for (;;) {
        OpenIec61850ArenaClientEvent event = {0};
        assert(now() < 110000);
        int result = openiec61850_arena_client_poll(arena, sizeof(arena), io, now(), 0, &event);
        if (result || event.eof || event.terminal) {
            fprintf(stderr, "poll failure status=%d kind=%u phase=%u terminal=%d\n",
                result, event.kind, event.phase, event.terminal);
            abort();
        }
        if (event.kind == kind) return;
        assert(event.kind == 0 || event.kind == 6);
        pause_turn();
    }
}
static OpenIec61850ArenaDiscoveryProgress progress(void)
{
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_inspect(arena, sizeof(arena), &p) == 0);
    return p;
}
static void step(void)
{
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_next(arena, sizeof(arena), now(), invoke_id++, &p) == 0);
    ++requests;
    wait_event(2);
}
static void complete(void)
{
    while (progress().state != 3) {
        step();
        OpenIec61850ArenaDiscoveryProgress p = {0};
        int result = openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &p);
        if (result) {
            fprintf(stderr, "discovery failure status=%d id=%u phase=%u pages=%zu attrs=%zu\n",
                result, progress().invoke_id, progress().state, progress().pages, progress().attributes);
            abort();
        }
    }
}
static uint64_t generation(void)
{
    uint64_t value = 0;
    assert(openiec61850_arena_client_discovery_generation(arena, sizeof(arena), &value) == 0);
    return value;
}
static void restart(uint64_t expected)
{
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), now(), 115000, &p) == 0);
    assert(generation() == expected && p.state == 1 && p.pages == 0 && p.attributes == 0);
    size_t count = 77;
    assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), 0, &count) == 6 && count == 77);
}
static uint64_t hash_bytes(uint64_t hash, const uint8_t *bytes, size_t n)
{
    while (n--) { hash ^= *bytes++; hash *= UINT64_C(1099511628211); }
    return hash;
}
static uint64_t hash_number(uint64_t hash, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i) { bytes[i] = (uint8_t)value; value >>= 8; }
    return hash_bytes(hash, bytes, sizeof(bytes));
}
static uint64_t inspect(size_t scopes, const char *label)
{
    OpenIec61850ArenaDiscoveryProgress p = progress();
    assert(p.state == 3 && p.scopes == scopes && p.completed_scopes == scopes);
    assert(p.pages > scopes && p.attributes > scopes * 64); /* Require actual paging. */
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t booleans = 0, integers = 0, structures = 0;
    for (size_t scope = 0; scope < scopes; ++scope) {
        size_t count = 0;
        assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), scope, &count) == 0);
        assert(count >= 100 && count <= 192);
        for (size_t item = 0; item < count; ++item) {
            uint8_t names[128];
            OpenIec61850ArenaListName name = {0};
            assert(openiec61850_arena_client_discovery_name(arena, sizeof(arena), scope, item,
                names, sizeof(names), &name) == 0);
            assert(name.scope == 2 && name.domain_length == 10 && name.item_length > 0);
            assert(memcmp(name.domain, "RefreshLD", 9) == 0);
            assert(name.domain[9] == (uint8_t)('0' + scope));
            hash = hash_bytes(hash, name.domain, name.domain_length);
            hash = hash_number(hash, name.item_length);
            hash = hash_bytes(hash, name.item, name.item_length);
            OpenIec61850ArenaTypeNode nodes[128];
            uint8_t bytes[2048];
            OpenIec61850ArenaTypeInfo info = {0};
            assert(openiec61850_arena_client_discovery_type(arena, sizeof(arena), scope, item,
                nodes, 128, bytes, sizeof(bytes), &info) == 0);
            assert(info.nodes > 0);
            hash = hash_number(hash, info.nodes);
            hash = hash_number(hash, info.bytes);
            hash = hash_number(hash, info.deletable);
            for (size_t n = 0; n < info.nodes; ++n) {
                hash = hash_number(hash, nodes[n].parent);
                hash = hash_number(hash, nodes[n].kind);
                hash = hash_number(hash, nodes[n].children);
                hash = hash_number(hash, nodes[n].array_count);
                hash = hash_number(hash, (uint32_t)nodes[n].width);
                hash = hash_number(hash, nodes[n].exponent_width);
                hash = hash_number(hash, nodes[n].has_name);
                hash = hash_number(hash, nodes[n].name_length);
                hash = hash_bytes(hash, nodes[n].name, nodes[n].name_length);
            }
            if (name.item_length >= 2 && name.item[name.item_length - 2] == '$') {
                if (name.item[name.item_length - 1] == 'v') {
                    assert(info.nodes == 1 && nodes[0].kind == 3); ++booleans;
                } else if (name.item[name.item_length - 1] == 'n') {
                    assert(info.nodes == 1 && nodes[0].kind == 5 && nodes[0].width == 32); ++integers;
                }
            }
            if (nodes[0].kind == 2) ++structures;
        }
    }
    assert(booleans == scopes * 33 && integers == booleans && structures > scopes * 32);
    printf("%s generation=%llu scopes=%zu pages=%zu attributes=%zu hash=%llu\n",
        label, (unsigned long long)generation(), scopes, p.pages, p.attributes, (unsigned long long)hash);
    return hash;
}
static OpenIec61850ArenaDiscoveryConfig config(void)
{
    OpenIec61850ArenaDiscoveryConfig c = {0};
    c.names = (OpenIec61850ArenaNameScanConfig){32, 192, 8192, 200000, 192, 64};
    c.maximum_scopes = 2;
    c.maximum_schema_bytes = 1024;
    c.maximum_scope_attribute_bytes = 192 * 1024;
    c.maximum_total_pages = 65;
    c.maximum_total_identifiers = 386;
    c.maximum_total_name_bytes = 32768;
    c.maximum_total_comparisons = 400000;
    c.maximum_total_attribute_bytes = 384 * 1024;
    return c;
}
static void identify(void)
{
    assert(openiec61850_arena_client_identify(arena, sizeof(arena), invoke_id++, 115000) == 0);
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), now(), 115000, &p) == 6);
    wait_event(2);
    OpenIec61850ArenaIdentity info = {0};
    uint8_t bytes[256];
    assert(openiec61850_arena_client_take_identify(arena, sizeof(arena), now(), bytes, sizeof(bytes), &info) == 0);
    assert(info.invoke_id == invoke_id - 1);
}
static void quota(OpenIec61850ArenaDiscoveryConfig c, OpenIec61850ArenaNameScanConfig domains)
{
    c.maximum_total_attribute_bytes = 1;
    assert(openiec61850_arena_client_discovery_domains_begin(arena, sizeof(arena), now(), 115000, c, domains) == 0);
    for (uint64_t attempt = 1; attempt <= 2; ++attempt) {
        assert(generation() == attempt);
        while (progress().state == 1) {
            step();
            OpenIec61850ArenaDiscoveryProgress p = {0};
            assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &p) == 0);
        }
        assert(progress().state == 2);
        step();
        uint32_t pending = invoke_id - 1;
        OpenIec61850ArenaDiscoveryProgress p = {0};
        p.pages = 999;
        assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &p) == 8);
        assert(p.pages == 999); /* No output publication or pending-ID retirement on refusal. */
        p = progress();
        assert(p.invoke_id == pending && p.has_pending == 1 && p.attributes == 0);
        size_t count = 99;
        assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), 0, &count) == 6 && count == 99);
        assert(openiec61850_arena_client_discovery_cancel(arena, sizeof(arena), &p) == 0 && p.state == 4);
        assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), now(), 115000, &p) == 6);
        assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0);
        if (attempt == 1) restart(2);
    }
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
    puts("NATIVE DISCOVERY QUOTA PASS retained=2 partial_publications=0");
}
static void negative(OpenIec61850ArenaDiscoveryConfig c)
{
    OpenIec61850ArenaNameQuery missing = {0, 2, (const uint8_t *)"missing", 7, 0, NULL, 0};
    assert(openiec61850_arena_client_discovery_begin(arena, sizeof(arena), now(), 115000, c, &missing, 1) == 0);
    for (uint64_t attempt = 1; attempt <= 2; ++attempt) {
        step();
        OpenIec61850ArenaNegative error = {0};
        assert(openiec61850_arena_client_take_negative(arena, sizeof(arena), now(), &error) == 0);
        assert(error.invoke_id == invoke_id - 1 && (error.kind == 1 || error.kind == 2));
        assert(progress().state == 4 && progress().has_pending == 0);
        identify(); /* A correlated negative must not destroy the original association. */
        if (attempt == 1) restart(2);
    }
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
    puts("NATIVE DISCOVERY NEGATIVE PASS correlated=2 identify=2");
}
static void refused(void)
{
    OpenIec61850ArenaDiscoveryProgress before = progress(), out;
    unsigned char unchanged[sizeof(out)];
    memset(&out, 0x5a, sizeof(out)); memcpy(unchanged, &out, sizeof(out));
    assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &out) == 8);
    assert(!memcmp(unchanged, &out, sizeof(out)));
    OpenIec61850ArenaDiscoveryProgress after = progress();
    assert(after.invoke_id == before.invoke_id && after.has_pending == 1 && before.has_pending == 1);
    assert(after.state == before.state && after.scopes == before.scopes && after.completed_scopes == before.completed_scopes);
    assert(after.pages == before.pages && after.attributes == before.attributes && after.attribute_bytes == before.attribute_bytes);
    assert(after.identifiers == before.identifiers && after.name_bytes == before.name_bytes && after.comparisons == before.comparisons);
    size_t count = 999;
    assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), 0, &count) == 6 && count == 999);
}
static void faults(OpenIec61850ArenaDiscoveryConfig c, OpenIec61850ArenaNameScanConfig domains)
{
    assert(openiec61850_arena_client_discovery_domains_begin(arena, sizeof(arena), now(), 115000, c, domains) == 0);
    static const size_t calls[] = {1, 2, 3, 1, 4, 6, 1};
    for (unsigned phase = 1; phase <= 7; ++phase) {
        if (phase > 1) restart(phase);
        for (size_t index = 0; index < calls[phase - 1]; ++index) {
            step();
            if (index + 1 != calls[phase - 1]) {
                OpenIec61850ArenaDiscoveryProgress p = {0};
                assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &p) == 0);
            }
        }
        refused(); refused(); /* Retry the same retained DATA, preserving all accounting/output. */
        OpenIec61850ArenaDiscoveryProgress p = progress();
        assert(p.attributes == (phase == 6 ? 1 : 0));
        printf("FAULT REFUSED generation=%u pages=%zu attributes=%zu\n", phase, p.pages, p.attributes);
        assert(openiec61850_arena_client_discovery_cancel(arena, sizeof(arena), &p) == 0 && p.state == 4);
        assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), now(), 115000, &p) == 6);
        assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0);
        identify(); /* Each refusal preserves the real upstream association. */
        fflush(stdout);
    }
    restart(8);
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_next(arena, sizeof(arena), now(), invoke_id++, &p) == 0);
    ++requests;
    uint32_t discovery_id = invoke_id - 1;
    uint32_t identity_id = invoke_id++;
    assert(openiec61850_arena_client_identify(arena, sizeof(arena), identity_id, 115000) == 0);
    wait_event(2); /* Proxy delivers actual upstream Identify before its held directory reply. */
    refused();
    OpenIec61850ArenaIdentity info = {0};
    uint8_t bytes[256];
    assert(openiec61850_arena_client_take_identify(arena, sizeof(arena), now(), bytes, sizeof(bytes), &info) == 0);
    assert(info.invoke_id == identity_id && progress().invoke_id == discovery_id);
    wait_event(2);
    OpenIec61850ArenaNegative negative_reply = {0};
    negative_reply.invoke_id = UINT32_MAX;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        assert(openiec61850_arena_client_take_negative(arena, sizeof(arena), now(), &negative_reply) == 8);
        assert(negative_reply.invoke_id == UINT32_MAX && negative_reply.kind == 0);
        p = progress();
        assert(p.invoke_id == discovery_id && p.has_pending == 1 && p.pages == 0 && p.attributes == 0);
    }
    assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0);
    assert(progress().invoke_id == discovery_id);
    wait_event(2);
    assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), now(), &p) == 0);
    complete();
    p = progress();
    assert(p.state == 3 && p.scopes == 2 && p.completed_scopes == 2 && p.pages == 4 && p.attributes == 2);
    for (size_t scope = 0; scope < 2; ++scope) {
        size_t count = 0;
        assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), scope, &count) == 0 && count == 1);
        OpenIec61850ArenaTypeNode node[1];
        OpenIec61850ArenaTypeInfo type = {0};
        assert(openiec61850_arena_client_discovery_type(arena, sizeof(arena), scope, 0, node, 1, bytes, sizeof(bytes), &type) == 0);
        assert(type.nodes == 1 && node[0].kind == (scope ? 5 : 3) && node[0].width == (scope ? 32 : 0));
    }
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
    printf("NATIVE DISCOVERY FAULTS PASS connections=1 refused=7 identify=8 interleaved=1 uncorrelated_reject=1 requests=%zu\n", requests);
}
static void mutating(OpenIec61850ArenaDiscoveryConfig c, OpenIec61850ArenaNameScanConfig domains)
{
    assert(openiec61850_arena_client_discovery_domains_begin(arena, sizeof(arena), now(), 115000, c, domains) == 0);
    static const size_t scopes[] = {2, 2, 1, 0, 2};
    static const size_t attributes[] = {2, 3, 0, 0, 2};
    static const size_t pages[] = {4, 5, 2, 1, 4};
    for (unsigned phase = 1; phase <= 5; ++phase) {
        if (phase > 1) restart(phase);
        complete();
        OpenIec61850ArenaDiscoveryProgress p = progress();
        assert(generation() == phase && p.state == 3 && p.scopes == scopes[phase - 1]);
        assert(p.completed_scopes == p.scopes && p.attributes == attributes[phase - 1]);
        assert(p.pages == pages[phase - 1]);
        for (size_t scope = 0; scope < p.scopes; ++scope) {
            size_t count = 99;
            assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), scope, &count) == 0);
            assert(count == (phase == 3 ? 0 : phase == 2 && scope == 0 ? 2 : 1));
            for (size_t item = 0; item < count; ++item) {
                uint8_t names[64], bytes[64];
                OpenIec61850ArenaListName name = {0};
                OpenIec61850ArenaTypeNode nodes[4];
                OpenIec61850ArenaTypeInfo info = {0};
                assert(openiec61850_arena_client_discovery_name(arena, sizeof(arena), scope, item, names, sizeof(names), &name) == 0);
                const char *domain = scope == 0 ? "LD0" : phase == 2 ? "LD2" : "LD1";
                const char *variable = scope == 1 ? "n" : phase == 2 && item == 0 ? "extra" : "v";
                assert(name.scope == 2 && name.domain_length == 3 && !memcmp(name.domain, domain, 3));
                assert(name.item_length == strlen(variable) && !memcmp(name.item, variable, name.item_length));
                assert(openiec61850_arena_client_discovery_type(arena, sizeof(arena), scope, item,
                    nodes, 4, bytes, sizeof(bytes), &info) == 0);
                assert(info.nodes == 1 && info.deletable == 0);
                uint32_t kind = scope == 1 ? phase == 2 ? 6 : 5 : phase == 2 && item == 1 ? 5 : 3;
                int32_t width = scope == 1 ? phase == 2 ? 16 : 32 : phase == 2 && item == 1 ? 16 : 0;
                assert(nodes[0].kind == kind && nodes[0].width == width);
            }
        }
        size_t missing = 99;
        assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), p.scopes, &missing) != 0 && missing == 99);
        printf("MUTATED generation=%u scopes=%zu pages=%zu attributes=%zu\n", phase, p.scopes, p.pages, p.attributes);
        fflush(stdout);
    }
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
}
#ifndef OPENIEC_MANAGED_CLIENT
static int32_t authorize(void *context, uint64_t revision)
{
    return revision == *(const uint64_t *)context;
}
static void add_online_dataset(void)
{
    static const uint8_t ref[] = "RefreshLD0/LLN0.State.n";
    OpenIec61850ArenaMember member = {.reference=ref, .reference_length=sizeof(ref)-1, .fc={'S','T'}};
    OpenIec61850ArenaListName name = {.scope=2,.domain=(const uint8_t*)"RefreshLD0",.domain_length=10,
                                      .item=(const uint8_t*)"LLN0$online",.item_length=11};
    uint32_t id = invoke_id++;
    assert(openiec61850_arena_client_define_named(arena,sizeof(arena),id,115000,name,&member,1)==0);
    wait_event(2);
    OpenIec61850ArenaListStatus status={0};
    assert(openiec61850_arena_client_take_list_status(arena,sizeof(arena),now(),&status)==0);
    assert(status.invoke_id==id && status.kind==1);
}
static void model_lists(OpenIec61850ArenaDiscoveryConfig c, OpenIec61850ArenaNameScanConfig domains)
{
    uint64_t allowed = 10;
    uint8_t data[1024];
    size_t used = 0;
    c.maximum_scopes = 4;
    assert(openiec61850_arena_client_discovery_domains_lists_begin(arena, sizeof(arena), now(), 115000, c, domains) == 0);
    for (uint64_t rev = 10; rev <= 11; ++rev) {
        assert(openiec61850_arena_client_discovery_model_changed(arena, sizeof(arena), rev, now(), 115000, authorize, &allowed) == 0);
        complete();
        assert(progress().completed_scopes == 4);
        for (size_t i = 1; i < 4; i += 2) {
            size_t n = 0;
            OpenIec61850ArenaListName name = {0};
            assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), i, &n) == 0);
            const size_t expected = (i == 1 && rev == 11) ? 2 : 1;
            assert(n == expected);
            int events = 0, online = 0;
            for (size_t j=0; j<n; ++j) {
                assert(openiec61850_arena_client_discovery_name(arena,sizeof(arena),i,j,data,sizeof(data),&name)==0);
                assert(name.item_length==11);
                int added = !memcmp(name.item,"LLN0$online",11);
                if (added) ++online;
                else { assert(!memcmp(name.item,"LLN0$events",11)); ++events; }
                assert(openiec61850_arena_client_discovery_list_attributes(arena,sizeof(arena),i,j,data,sizeof(data),&used)==0);
                size_t v=used, npos=used;
                for (size_t k=0;k+15<=used;k++) {
                    if (!memcmp(data+k,"LLN0$ST$State$v",15)) v=k;
                    if (!memcmp(data+k,"LLN0$ST$State$n",15)) npos=k;
                }
                assert(npos<used && (added ? v==used : v<npos));
            }
            assert(events==1 && online==(int)(expected-1));
        }
        if (rev == 10) {
            assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),11,now(),115000,authorize,&allowed)==6);
            assert(progress().state==4);
            assert(openiec61850_arena_client_discovery_list_attributes(arena,sizeof(arena),1,0,data,sizeof(data),&used)==6);
            OpenIec61850ArenaDiscoveryProgress p={0};
            assert(openiec61850_arena_client_discovery_restart(arena,sizeof(arena),now(),115000,&p)==6);
            assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),10,now(),115000,authorize,&allowed)==6);
            add_online_dataset();
            allowed=11;
        }
    }
    allowed = 12;
    assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),12,now(),115000,authorize,&allowed)==0);
    step(); /* Change again while the prior revision's directory response is retained. */
    allowed = 13;
    assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),13,now(),115000,authorize,&allowed)==6);
    assert(progress().state==4 && progress().has_pending==0);
    assert(openiec61850_arena_client_discard_data(arena,sizeof(arena))==0);
    assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),13,now(),115000,authorize,&allowed)==0);
    OpenIec61850ArenaDiscoveryProgress p={0};
    assert(openiec61850_arena_client_discovery_next(arena,sizeof(arena),now(),invoke_id-1,&p)==6);
    assert(openiec61850_arena_client_discovery_cancel(arena,sizeof(arena),&p)==0 && p.state==4);
    assert(openiec61850_arena_client_discovery_model_changed(arena,sizeof(arena),13,now(),115000,authorize,&allowed)==0);
    assert(progress().state==1 && progress().pages==0);
    assert(openiec61850_arena_client_discovery_end(arena,sizeof(arena))==0);
    puts("NATIVE MODEL LISTS PASS revisions=2 domains=2 veto=1 rollback=1");
}
#endif
int main(int argc, char **argv)
{
    if (argc != 2 && (argc != 3 || (strcmp(argv[2], "--mutating") && strcmp(argv[2], "--faults") && strcmp(argv[2], "--lists")))) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
#ifdef _WIN32
    WSADATA data;
    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);
#endif
    connection = socket(AF_INET, SOCK_STREAM, 0);
    assert(connection != (socket_type)-1);
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(connection, (const struct sockaddr *)&address, sizeof(address)) == 0);
    int no_delay = 1;
    assert(setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, (const char *)&no_delay, sizeof(no_delay)) == 0);
#ifdef _WIN32
    u_long nonblocking = 1;
    assert(ioctlsocket(connection, FIONBIO, &nonblocking) == 0);
#else
    assert(fcntl(connection, F_SETFL, O_NONBLOCK) == 0);
#endif
    start = clock_ms();
    io = (OpenIec61850ArenaClientIo){NULL, read_bytes, write_bytes};
    OpenIec61850ArenaClientConfig client = {1024, 512, 4, 120000};
    OpenIec61850ArenaDiscoveryConfig c = config();
    OpenIec61850ArenaNameScanConfig domains = {4, 2, 128, 32, 2, 64};
    int fault_mode = argc == 3 && !strcmp(argv[2], "--faults");
    if (fault_mode) { c.maximum_scopes = 3; domains.maximum_identifiers = 3; domains.maximum_page_identifiers = 3; }
    OpenIec61850ArenaClientLayout layout = {0};
    assert(openiec61850_arena_client_discovery_domains_layout(client, c, domains, &layout) == 0);
#ifdef OPENIEC_MANAGED_CLIENT
    /* Reserve the same fixed workspace as the caller-memory consumer. */
    layout.bytes = layout.bytes > 2 * 1024 * 1024 ? layout.bytes : 2 * 1024 * 1024;
    assert(openiec61850_client_create_with_layout(client, layout, &arena) == 0);
#else
    assert(layout.bytes <= sizeof(arena) && layout.alignment <= _Alignof(max_align_t));
    assert(openiec61850_arena_client_init(arena, sizeof(arena), client) == 0);
#endif
    wait_event(1);
#ifndef OPENIEC_MANAGED_CLIENT
    if (argc == 3 && !strcmp(argv[2], "--lists")) {
        model_lists(c,domains);
        assert(openiec61850_arena_client_deinit(arena,sizeof(arena))==0);
        return 0;
    }
#endif
    if (argc == 3) {
        if (fault_mode) faults(c, domains); else mutating(c, domains);
        assert(openiec61850_arena_client_deinit(arena, sizeof(arena)) == 0);
#ifdef _WIN32
        closesocket(connection); WSACleanup();
#else
        close(connection);
#endif
        if (!fault_mode) printf("NATIVE MUTATING DISCOVERY PASS connections=1 generations=5 requests=%zu\n", requests);
        return 0;
    }
    assert(openiec61850_arena_client_discovery_domains_begin(arena, sizeof(arena), now(), 115000, c, domains) == 0);
    complete();
    uint64_t expected = inspect(2, "OBSERVED");
    restart(2);
    complete();
    assert(inspect(2, "OBSERVED") == expected);
    restart(3);
    step(); /* Hold an actual response from the independent server. */
    uint32_t cancelled_id = invoke_id - 1;
    OpenIec61850ArenaDiscoveryProgress p = {0};
    assert(openiec61850_arena_client_discovery_cancel(arena, sizeof(arena), &p) == 0 && p.state == 4);
    assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), now(), 115000, &p) == 6);
    assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0);
    identify();
    restart(4);
    assert(openiec61850_arena_client_discovery_next(arena, sizeof(arena), now(), cancelled_id, &p) == 6);
    complete();
    assert(inspect(2, "OBSERVED") == expected);
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
    OpenIec61850ArenaNameQuery queries[2] = {
        {0, 2, (const uint8_t *)"RefreshLD0", 10, 0, NULL, 0},
        {0, 2, (const uint8_t *)"RefreshLD1", 10, 0, NULL, 0}
    };
    assert(openiec61850_arena_client_discovery_begin(arena, sizeof(arena), now(), 115000, c, queries, 2) == 0);
    complete();
    assert(inspect(2, "CONFIGURED") == expected);
    assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 0);
#ifndef OPENIEC_MANAGED_CLIENT
    model_lists(c, domains);
#endif
    quota(c, domains);
    negative(c);
    assert(openiec61850_arena_client_deinit(arena, sizeof(arena)) == 0);
#ifdef _WIN32
    closesocket(connection);
    WSACleanup();
#else
    close(connection);
#endif
    printf("NATIVE DISCOVERY REFRESH PASS requests=%zu milliseconds=%llu\n", requests, (unsigned long long)now());
    return 0;
}
