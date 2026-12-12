/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The same application-owned socket and public file API for both memory owners. */
#include "server_peer_platform.h"
#ifndef _WIN32
#define SOCKET_ERROR (-1)
#endif
#include "openiec61850.h"
#include "managed_client_aliases.h"
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BYTES 65539
#define REGION_BYTES (2 * 1024 * 1024)
#ifdef OPENIEC_MANAGED_CLIENT
static OpenIec61850Client *arena;
#else
_Alignas(max_align_t) static uint8_t arena[REGION_BYTES];
#endif
static SOCKET connection;
static uint64_t deadline;
static uint64_t started;
static uint32_t next_id = 1;
static size_t io_calls, io_progress, requests;
static uint8_t data[MAX_BYTES], copied[MAX_BYTES];
static OpenIec61850ArenaClientIo io;
static OpenIec61850ArenaIdentifier text(const char *s)
{ OpenIec61850ArenaIdentifier out = {(const uint8_t *)s, strlen(s)}; return out; }
static ptrdiff_t receive_bytes(void *context, uint8_t *bytes, size_t length)
{
    (void)context; ++io_calls;
    int n = recv(connection, (char *)bytes, (int)(length > 31 ? 31 : length), 0);
    if(n>0)++io_progress;
    return n == SOCKET_ERROR ? (WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2) : n;
}
static ptrdiff_t transmit_bytes(void *context, const uint8_t *bytes, size_t length)
{
    (void)context; ++io_calls;
    int n = send(connection, (const char *)bytes, (int)(length > 29 ? 29 : length), 0);
    if(n>0)++io_progress;
    return n == SOCKET_ERROR ? (WSAGetLastError() == WSAEWOULDBLOCK ? -1 : -2) : n;
}
static int poll_at(uint64_t now, OpenIec61850ArenaClientEvent *event)
{ return openiec61850_arena_client_poll(arena, sizeof(arena), io, now, 0, event); }
static void wait_event(uint32_t kind)
{
    for (;;) {
        if (GetTickCount64() >= deadline) {fprintf(stderr,"wait timeout kind=%u requests=%zu elapsed=%llu\n",kind,requests,(unsigned long long)(GetTickCount64()-started));abort();}
        size_t before=io_progress;
        OpenIec61850ArenaClientEvent event = {0}; int status = poll_at(GetTickCount64(), &event);
        if (status || event.eof) { fprintf(stderr, "poll status=%d kind=%u eof=%u\n", status, event.kind, event.eof); abort(); }
        if (event.kind == kind) return;
        assert(event.kind == 0); if(before==io_progress)Sleep(1);
    }
}
static OpenIec61850ArenaDownloadConfig download_config(void)
{ OpenIec61850ArenaDownloadConfig out = {MAX_BYTES, 2048, 1024}; return out; }
static OpenIec61850ArenaUploadConfig upload_config(void)
{ OpenIec61850ArenaUploadConfig out = {MAX_BYTES, 2048, 1004, 0}; return out; }
static OpenIec61850ArenaDirectoryScanConfig directory_config(void)
{ OpenIec61850ArenaDirectoryScanConfig out = {16, 1024, 128, 64, 4096, 16384, 32768, 1048576}; return out; }
static void connect_client(int port)
{
#ifdef _WIN32
    WSADATA winsock; assert(WSAStartup(MAKEWORD(2,2), &winsock) == 0);
#endif
    connection = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); assert(connection != INVALID_SOCKET);
    struct sockaddr_in address = {0}; address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port); address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(connection, (const struct sockaddr *)&address, sizeof(address)) == 0);
    int no_delay = 1; assert(setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, (const char *)&no_delay, sizeof(no_delay)) == 0);
#ifdef _WIN32
    u_long nonblocking = 1;
#else
    int nonblocking = 1;
#endif
    assert(ioctlsocket(connection, FIONBIO, &nonblocking) == 0);
    started=GetTickCount64();deadline = started + 45000;
    io = (OpenIec61850ArenaClientIo){NULL, receive_bytes, transmit_bytes};
    /* Exercise the original explicit 256-byte TPDU offer, including large files. */
    OpenIec61850ArenaClientConfig config = {1024, 512, 4, deadline};
    OpenIec61850ArenaClientLayout memory = {0}, candidate = {0};
    assert(openiec61850_arena_client_download_layout(config, download_config(), &memory) == 0);
    assert(openiec61850_arena_client_upload_layout(config, upload_config(), &candidate) == 0);
    if (candidate.bytes > memory.bytes) memory.bytes = candidate.bytes;
    if (candidate.alignment > memory.alignment) memory.alignment = candidate.alignment;
    assert(openiec61850_arena_client_directory_scan_layout(config, directory_config(), &candidate) == 0);
    if (candidate.bytes > memory.bytes) memory.bytes = candidate.bytes;
    if (candidate.alignment > memory.alignment) memory.alignment = candidate.alignment;
    assert(memory.bytes <= REGION_BYTES && memory.alignment <= _Alignof(max_align_t));
#ifdef OPENIEC_MANAGED_CLIENT
    assert(openiec61850_client_create_with_layout(config, memory, &arena) == 0 && arena);
#else
    assert(openiec61850_arena_client_init(arena, sizeof(arena), config) == 0);
#endif
    assert(io_calls == 0); wait_event(1);
}
static void finish_client(bool orderly)
{
    if (orderly) {
        assert(openiec61850_arena_client_close(arena, sizeof(arena), 0) == 0); wait_event(3);
        assert(openiec61850_arena_client_close(arena, sizeof(arena), 1) == 0); wait_event(4);
    }
    size_t before = io_calls;
    assert(openiec61850_arena_client_deinit(arena, sizeof(arena)) == 0);
    assert(before == io_calls); closesocket(connection); WSACleanup();
}
static void check_pattern(const uint8_t *bytes, size_t length, size_t offset)
{ for (size_t i = 0; i < length; ++i) assert(bytes[i] == (uint8_t)((offset + i) % 251)); }
static void upload(size_t size, const char *mode)
{
    for (size_t i = 0; i < size; ++i) data[i] = (uint8_t)(i % 251);
    OpenIec61850ArenaIdentifier source = text("source"), destination = text("uploaded");
    OpenIec61850ArenaUploadQuery query = {&source, 1, &destination, 1, size ? data : NULL, size};
    uint64_t transfer_deadline = deadline - 1000;
    assert(openiec61850_arena_client_upload_begin(arena, sizeof(arena), GetTickCount64(), transfer_deadline, upload_config(), query) == 0);
    memset(data, 0xa5, size); /* begin owns an immutable copy, not this input bank. */
    OpenIec61850ArenaUploadProgress p = {0}; uint32_t id = next_id++; ++requests;
    assert(openiec61850_arena_client_upload_start(arena, sizeof(arena), GetTickCount64(), id, &p) == 0);
    bool failure = strcmp(mode, "baseline") != 0;
    for (;;) {
        assert(GetTickCount64() < deadline);
        size_t before=io_progress;
        OpenIec61850ArenaClientEvent event = {0}; int status = poll_at(GetTickCount64(), &event);
        if (status || event.eof) { assert(failure && !strcmp(mode, "lost-ack")); break; }
        bool served_this_turn=false;
        if (event.kind == 2 || p.has_saved_reverse) {
            served_this_turn=true;
            if (!p.has_saved_reverse) {
                int accepted = openiec61850_arena_client_upload_accept(arena, sizeof(arena), GetTickCount64(), &p);
                if (accepted == 0) { assert(!failure); break; }
            }
            int served = openiec61850_arena_client_upload_serve(arena, sizeof(arena), GetTickCount64(), 1004, &p);
            assert(served == 0 || (served == 6 && p.has_saved_reverse));
        }
        else assert(event.kind == 0);
        if (p.phase == 4 && !served_this_turn && event.transmit_idle && failure && strcmp(mode, "lost-ack")) {
            /* Test-process handshake only; driver callbacks never block. The supervisor
             * releases this after observing/dropping the real final ACK from the peer. */
            puts("SOURCE CLOSED"); fflush(stdout); assert(getchar() == '\n');
            if (!strcmp(mode, "cancel-after-close")) {
                assert(openiec61850_arena_client_upload_cancel(arena, sizeof(arena), &p) == 0);
            } else {
                assert(!strcmp(mode, "timeout-after-close"));
                /* Child deadlines are checked by the driven file workflow;
                 * generic poll is bounded by the enclosing connection deadline. */
                size_t before=io_calls;
                assert(openiec61850_arena_client_upload_accept(arena,sizeof(arena),transfer_deadline,&p)!=0);
                assert(io_calls==before);
            }
            break;
        }
        if(before==io_progress)Sleep(1);
    }
    assert(openiec61850_arena_client_upload_inspect(arena, sizeof(arena), &p) == 0);
    if(failure) {
        /* Source history remains inspectable after transport stop. Retire the
         * original local operation explicitly; this cannot resolve remote effects. */
        assert(p.phase!=5 && p.destination_uncertain && p.invoke_id==id);
        size_t before=io_calls;
        assert(openiec61850_arena_client_upload_cancel(arena,sizeof(arena),&p)==0);
        assert(io_calls==before);
    }
    assert(p.invoke_id == id && p.total_bytes == size && p.supplied_bytes == size);
    assert(p.source_opened && p.source_close_queued && p.destination_possible);
    assert(p.destination_uncertain == (uint32_t)failure && p.phase == (failure ? 6u : 5u));
    assert(!p.has_pending && !p.has_saved_reverse);
    printf("UPLOAD size=%zu uncertain=%u chunks=%zu original=%u elapsed=%llu\n", size, p.destination_uncertain, p.chunks, id,(unsigned long long)(GetTickCount64()-started));
    assert(openiec61850_arena_client_upload_end(arena, sizeof(arena), failure ? 1 : 0, &p) == 0);
}
static OpenIec61850ArenaFileResult direct(uint32_t operation, const char *name, const char *renamed, int32_t handle)
{
    OpenIec61850ArenaIdentifier a = text(name ? name : ""), b = text(renamed ? renamed : "");
    OpenIec61850ArenaFileQuery q = {operation, handle, 0, name ? &a : NULL, name ? 1 : 0, renamed ? &b : NULL, renamed ? 1 : 0};
    uint32_t id = next_id++; ++requests;
    assert(openiec61850_arena_client_file_request(arena, sizeof(arena), id, deadline, q) == 0); wait_event(2);
    OpenIec61850ArenaFileResult result = {0};
    int status = openiec61850_arena_client_take_file(arena, sizeof(arena), GetTickCount64(), NULL, 0, &result);
    if (status == 5) {
        assert(result.length && !result.bytes);
        assert(openiec61850_arena_client_take_file(arena, sizeof(arena), GetTickCount64(), copied, sizeof(copied), &result) == 0);
    } else if (status) {
        OpenIec61850ArenaNegative negative = {0};
        int taken = openiec61850_arena_client_take_negative(arena, sizeof(arena), GetTickCount64(), &negative);
        fprintf(stderr,"direct operation=%u status=%d negative=%d class=%u code=%lld\n",operation,status,taken,negative.category,(long long)negative.value);
        abort();
    }
    assert(result.invoke_id == id && result.operation == operation); return result;
}
static void direct_read(size_t size)
{
    OpenIec61850ArenaFileResult r = direct(1, "uploaded", NULL, 0); assert(r.size == size);
    printf("DIRECT OPEN size=%zu elapsed=%llu\n",size,(unsigned long long)(GetTickCount64()-started));
    int32_t handle = r.handle; size_t offset = 0;
    do {
        r = direct(2, NULL, NULL, handle); check_pattern(r.bytes, r.length, offset); offset += r.length;
        assert(offset <= size);
    } while (r.more_follows);
    assert(offset == size); (void)direct(3, NULL, NULL, handle);
}
enum cancel_point { NO_CANCEL, FIRST_CHUNK, AFTER_COMMITTED_CHUNK };
static void download(size_t size, bool streaming, enum cancel_point cancel)
{
    OpenIec61850ArenaIdentifier name = text("uploaded"); OpenIec61850ArenaDownloadProgress p = {0};
    int begin = streaming ? openiec61850_arena_client_download_stream_begin(arena, sizeof(arena), GetTickCount64(), deadline, download_config(), &name, 1)
        : openiec61850_arena_client_download_begin(arena, sizeof(arena), GetTickCount64(), deadline, download_config(), &name, 1);
    assert(begin == 0); size_t offset = 0;
    assert(openiec61850_arena_client_download_inspect(arena, sizeof(arena), &p) == 0);
    while (p.phase != 4 && p.phase != 7) {
        ++requests;
        assert(openiec61850_arena_client_download_next(arena, sizeof(arena), GetTickCount64(), next_id++, &p) == 0); wait_event(2);
        if (streaming && p.phase == 2) {
            OpenIec61850ArenaDownloadChunk chunk = {0};
            int status = openiec61850_arena_client_download_stream_read(arena, sizeof(arena), GetTickCount64(), NULL, 0, &chunk);
            if (chunk.length) assert(status == 5 && !chunk.bytes); else assert(status == 0);
            assert(openiec61850_arena_client_download_stream_read(arena, sizeof(arena), GetTickCount64(), copied, sizeof(copied), &chunk) == 0);
            assert(chunk.offset == offset); check_pattern(copied, chunk.length, offset);
            if (cancel == FIRST_CHUNK || (cancel == AFTER_COMMITTED_CHUNK && offset > 0)) {
                assert(p.accepted_bytes == offset && offset < size);
                assert(openiec61850_arena_client_download_cancel(arena, sizeof(arena), &p) == 0);
                assert(p.phase == 5 && p.has_handle && p.destination_started && !p.has_pending);
                assert(openiec61850_arena_client_download_end(arena, sizeof(arena), 0, &p) == 6);
                assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0);
                assert(openiec61850_arena_client_download_cleanup(arena, sizeof(arena), GetTickCount64(), deadline, &p) == 0);
                streaming = false;
            } else {
                offset += chunk.length;
                size_t before = io_calls;
                OpenIec61850ArenaClientEvent held = {0}; assert(poll_at(GetTickCount64(), &held) == 0 && held.kind == 2 && io_calls == before);
                assert(openiec61850_arena_client_download_stream_commit(arena, sizeof(arena), GetTickCount64(), &p) == 0);
            }
        } else assert(openiec61850_arena_client_download_accept(arena, sizeof(arena), GetTickCount64(), &p) == 0);
    }
    assert(!p.has_pending && !p.has_handle && !p.open_uncertain);
    assert(p.phase == (cancel == NO_CANCEL ? 4u : 7u));
    if (p.phase == 4 && !p.streaming) {
        OpenIec61850ArenaDownloadResult result = {0};
        int status = openiec61850_arena_client_download_take(arena, sizeof(arena), NULL, 0, &result);
        if (size) assert(status == 5 && result.length == size && !result.bytes); else assert(status == 0);
        assert(openiec61850_arena_client_download_take(arena, sizeof(arena), copied, sizeof(copied), &result) == 0);
        assert(result.length == size); check_pattern(copied, size, 0);
    } else if (p.phase == 4) assert(offset == size);
    printf("DOWNLOAD size=%zu streaming=%u phase=%u bytes=%zu\n", size, p.streaming, p.phase, p.accepted_bytes);
    assert(openiec61850_arena_client_download_end(arena, sizeof(arena), 0, &p) == 0);
}
static void directory(bool quota)
{
    OpenIec61850ArenaDirectoryQuery q = {0}; OpenIec61850ArenaDirectoryScanConfig config = directory_config();
    if (quota) config.maximum_entries = 1;
    assert(openiec61850_arena_client_directory_scan_begin(arena, sizeof(arena), GetTickCount64(), deadline, config, q) == 0);
    OpenIec61850ArenaDirectoryScanProgress p = {0};
    for (;;) {
        assert(openiec61850_arena_client_directory_scan_next(arena, sizeof(arena), GetTickCount64(), next_id++, &p) == 0); ++requests; wait_event(2);
        int status = openiec61850_arena_client_directory_scan_accept(arena, sizeof(arena), GetTickCount64(), &p);
        if (quota) {
            assert(status != 0); OpenIec61850ArenaDirectoryPage page = {0};
            assert(openiec61850_arena_client_directory_scan_take(arena, sizeof(arena), NULL,0,NULL,0,NULL,0,&page) == 6);
            assert(openiec61850_arena_client_discard_data(arena, sizeof(arena)) == 0); break;
        }
        assert(status == 0); if (p.phase == 2) break;
    }
    if (!quota) {
        OpenIec61850ArenaDirectoryEntry entries[128]; OpenIec61850ArenaIdentifier names[128]; uint8_t bytes[8192];
        OpenIec61850ArenaDirectoryPage page = {0};
        assert(openiec61850_arena_client_directory_scan_take(arena, sizeof(arena), NULL,0,NULL,0,NULL,0,&page) == 5);
        assert(openiec61850_arena_client_directory_scan_take(arena, sizeof(arena), entries,128,names,128,bytes,sizeof(bytes),&page) == 0);
        assert(page.entries == 81 && p.pages > 1 && !page.more_follows);
        unsigned uploaded = 0;
        for (size_t i = 0; i < page.entries; ++i) {
            assert(entries[i].component_count == 1); OpenIec61850ArenaIdentifier name = names[entries[i].component_start];
            if (name.length == 8 && !memcmp(name.bytes,"uploaded",8)) ++uploaded;
        }
        assert(uploaded == 1);
    }
    printf("DIRECTORY quota=%u pages=%zu entries=%zu\n", quota, p.pages, p.entries);
    assert(openiec61850_arena_client_directory_scan_end(arena, sizeof(arena)) == 0);
}
static void refused(const char *name)
{
    OpenIec61850ArenaIdentifier a = text(name);
    OpenIec61850ArenaFileQuery q = {1,0,0,&a,1,NULL,0}; uint32_t id = next_id++; ++requests;
    assert(openiec61850_arena_client_file_request(arena, sizeof(arena), id, deadline, q) == 0); wait_event(2);
    OpenIec61850ArenaNegative n = {0};
    assert(openiec61850_arena_client_take_negative(arena, sizeof(arena), GetTickCount64(), &n) == 0);
    assert(n.invoke_id == id && n.kind == 1 && n.category == 11);
    assert(n.value == (!strcmp(name,"denied") ? 6 : !strcmp(name,"missing") ? 7 : 5));
    printf("REFUSED name=%s class=%u code=%lld\n",name,n.category,(long long)n.value);
}
static void rename_refused(void)
{
    OpenIec61850ArenaIdentifier a=text("uploaded"), b=text("renamed");
    OpenIec61850ArenaFileQuery q={4,0,0,&a,1,&b,1}; uint32_t id=next_id++; ++requests;
    assert(openiec61850_arena_client_file_request(arena,sizeof(arena),id,deadline,q)==0);wait_event(2);
    OpenIec61850ArenaNegative n={0};
    assert(openiec61850_arena_client_take_negative(arena,sizeof(arena),GetTickCount64(),&n)==0);
    assert(n.invoke_id==id && n.kind==2 && n.category==1 && n.value==1);
    puts("RENAME REFUSED pinned_feature_disabled=1 association_retained=1");
}
static void delete_empty(void)
{
#ifdef _WIN32
    OpenIec61850ArenaIdentifier name=text("uploaded");
    OpenIec61850ArenaFileQuery q={5,0,0,&name,1,NULL,0}; uint32_t id=next_id++; ++requests;
    assert(openiec61850_arena_client_file_request(arena,sizeof(arena),id,deadline,q)==0);wait_event(2);
    OpenIec61850ArenaNegative n={0};
    assert(openiec61850_arena_client_take_negative(arena,sizeof(arena),GetTickCount64(),&n)==0);
    assert(n.invoke_id==id && n.kind==1 && n.category==11 && n.value==6);
    puts("EMPTY DELETE REFUSED peer_open_resource=1 no_handle_guessed=1");
#else
    (void)direct(5,"uploaded",NULL,0);
    puts("EMPTY DELETE ACCEPTED");
#endif
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 4) return 2;
    char *end = NULL; long port = strtol(argv[1], &end, 10); if (*end || port < 1024 || port > 65535) return 2;
    size_t size = (size_t)strtoul(argv[3], &end, 10); if (*end || size > MAX_BYTES) return 2;
    const char *mode = argv[2]; connect_client((int)port);
    bool loss = !strcmp(mode,"lost-ack") || !strcmp(mode,"cancel-after-close") || !strcmp(mode,"timeout-after-close");
    upload(size, loss ? mode : "baseline");
    if (!loss) {
        if (!strcmp(mode,"baseline")) {
            if (size) direct_read(size); else refused("uploaded");
            directory(false);
            if (size) { download(size,false,NO_CANCEL); download(size,true,NO_CANCEL); }
            rename_refused();
            if (size) (void)direct(5,"uploaded",NULL,0); else delete_empty();
        } else if (!strcmp(mode,"stream-cancel")) download(size,true,FIRST_CHUNK);
        else if (!strcmp(mode,"stream-restart")) {
            download(size,true,AFTER_COMMITTED_CHUNK);
            download(size,true,NO_CANCEL);
        }
        else if (!strcmp(mode,"quota")) directory(true);
        else if (!strcmp(mode,"missing")) refused("missing");
        else if (!strcmp(mode,"denied")) refused("denied");
        else abort();
    }
    finish_client(!loss);
#ifdef OPENIEC_MANAGED_CLIENT
    const char *owner = "managed";
#else
    const char *owner = "caller";
#endif
    printf("NATIVE FILE PASS owner=%s mode=%s size=%zu requests=%zu\n", owner, mode, size, requests);
    return 0;
}
