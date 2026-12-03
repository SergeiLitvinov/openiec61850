/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original official-header consumer; linked only to our DLL, never upstream. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
typedef SOCKET native_socket;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <time.h>
#include <unistd.h>
typedef int native_socket;
#endif
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <malloc.h>
#endif
#include <limits.h>
#include "managed_client_aliases.h"

static uint64_t now_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC,&now)==0);
    return (uint64_t)now.tv_sec*1000+(uint64_t)now.tv_nsec/1000000;
#endif
}
static void pause_ms(unsigned duration)
{
#ifdef _WIN32
    Sleep(duration);
#else
    struct timespec delay={(time_t)(duration/1000),(long)(duration%1000)*1000000};
    while(nanosleep(&delay,&delay)!=0) assert(errno==EINTR);
#endif
}
static int would_block(void)
{
#ifdef _WIN32
    return WSAGetLastError()==WSAEWOULDBLOCK;
#else
    return errno==EAGAIN || errno==EWOULDBLOCK;
#endif
}
static void close_socket(native_socket socket)
{
#ifdef _WIN32
    assert(closesocket(socket)==0);
#else
    assert(close(socket)==0);
#endif
}
struct transport { native_socket socket; unsigned tx; };
struct source { int current; };
static ptrdiff_t receive_bytes(void *context,uint8_t *bytes,size_t size)
{
    struct transport *io=context;
    int n=recv(io->socket,(char*)bytes,(int)(size>11?11:size),0);
    if(n<0) return would_block()?-1:-2;
    return n;
}
static ptrdiff_t transmit_bytes(void *context,const uint8_t *bytes,size_t size)
{
    struct transport *io=context;
    int n=send(io->socket,(const char*)bytes,(int)(size>7?7:size),0);
    if(n<0) return would_block()?-1:-2;
    if(n>0) io->tx++;
    return n;
}
static int32_t evidence(void *context,OpenIec61850ArenaSettingEvidence *out)
{
    if(!((struct source*)context)->current) return 1;
    out->association_epoch=9;out->model_version=3;return 0;
}
static OpenIec61850ArenaIdentifier text(const char *s)
{OpenIec61850ArenaIdentifier out={(const uint8_t*)s,strlen(s)};return out;}
static OpenIec61850ArenaClientEvent wait_event(void *arena,size_t length,OpenIec61850ArenaClientIo io,uint32_t kind,uint64_t deadline)
{
    for(;;) {
        assert(now_ms()<deadline);
        OpenIec61850ArenaClientEvent event={0};
        assert(openiec61850_arena_client_poll(arena,length,io,now_ms(),0,&event)==0);
        if(event.kind==kind) return event;
        assert(event.kind==0);
        pause_ms(1);
    }
}
static OpenIec61850ArenaLcbProgress step(void *arena,size_t length,OpenIec61850ArenaClientIo io,uint32_t id,uint64_t deadline,int expected)
{
    OpenIec61850ArenaLcbProgress p={0};
    assert(openiec61850_arena_client_lcb_next(arena,length,now_ms(),id,&p)==0 && p.has_pending && p.invoke_id==id);
    assert(openiec61850_arena_client_identify(arena,length,id+1000,deadline)==OPENIEC61850_STATUS_INVALID_STATE);
    wait_event(arena,length,io,2,deadline);
    if(p.phase==1 || p.phase==6 || p.phase==7 || p.phase==8) {
        OpenIec61850ArenaLcbObservation observed={0};uint8_t bytes[129];
        for(uint32_t attribute=1;attribute<=9;attribute++) {
            assert(openiec61850_arena_client_lcb_read_value(arena,length,now_ms(),attribute,bytes,sizeof bytes,&observed)==0);
            assert(observed.invoke_id==id && observed.attribute==attribute);
            if(attribute==6 || attribute==7) assert(observed.status==0 && observed.value.kind==9 && observed.value.length==8);
            if(attribute==9) assert(observed.status==0 && observed.value.kind==12 && observed.value.length==6);
        }
    }
    int status=openiec61850_arena_client_lcb_accept(arena,length,now_ms(),&p);
    assert((status==0)==(expected==0));
    assert(!p.has_pending && p.continuity==0);return p;
}
static void command(void *arena,size_t length,uint32_t command,int expected)
{
    OpenIec61850ArenaLcbProgress p={0};
    assert(openiec61850_arena_client_lcb_command(arena,length,now_ms(),command,&p)==expected);
}
static void abandon_before_ack(void *arena,size_t length,OpenIec61850ArenaClientIo io,
    uint32_t id,uint64_t deadline,struct source *source,const char *mode)
{
    struct transport *transport=io.context;unsigned before=transport->tx;
    OpenIec61850ArenaLcbProgress p={0};OpenIec61850ArenaClientEvent event={0};
    assert(openiec61850_arena_client_lcb_next(arena,length,now_ms(),id,&p)==0);
    assert(p.admitted==15 && !p.wire_started && p.uncertain==15);
    uint32_t failure=10,wire=0;
    if(!strcmp(mode,"typed-source")) {
        source->current=0;failure=8;
        assert(openiec61850_arena_client_poll(arena,length,io,now_ms(),0,&event)!=0 && before==transport->tx);
    } else if(!strcmp(mode,"typed-deadline")) {
        failure=7;assert(openiec61850_arena_client_poll(arena,length,io,deadline,0,&event)!=0 && before==transport->tx);
    } else if(!strcmp(mode,"typed-loss")) {
        failure=9;wire=15;
        for(;;) {
            assert(now_ms()<deadline);
            int status=openiec61850_arena_client_poll(arena,length,io,now_ms(),0,&event);
            assert(event.kind!=2);
            if(status!=0 || event.eof) break;
            pause_ms(1);
        }
    } else if(!strcmp(mode,"typed-cancel-after-send")) {
        wire=15;wait_event(arena,length,io,2,deadline);
    } else {assert(!strcmp(mode,"typed-cancel"));}
    assert(openiec61850_arena_client_lcb_end(arena,length,1,&p)==0);
    assert(p.failure==failure && p.admitted==15 && p.uncertain==15 && !p.acknowledged && !p.succeeded && !p.has_pending && p.wire_started==wire);
    assert(p.deadline_ms==deadline);
    before=transport->tx;
    assert(openiec61850_arena_client_poll(arena,length,io,now_ms(),0,&event)!=0 && before==transport->tx);
}
static void journal(void *arena,size_t length,OpenIec61850ArenaClientIo io,uint64_t deadline,int empty)
{
    uint8_t begin[6]={0},end[6]={0,0,7,208,0,0};
    OpenIec61850ArenaJournalConfig limits={1,4,4,8,129};
    OpenIec61850ArenaJournalQuery query={0};
    query.name.scope=2;query.name.domain=(const uint8_t*)"PeerLD0";query.name.domain_length=7;
    query.name.item=(const uint8_t*)"LLN0$secondlog";query.name.item_length=14;
    query.start_kind=1;query.start=begin;query.start_length=6;
    query.stop_kind=1;query.stop=end;query.stop_length=6;
    assert(openiec61850_arena_client_journal_request(arena,length,100,deadline,limits,query)==0);
    wait_event(arena,length,io,2,deadline);
    OpenIec61850ArenaJournalEntry entries[4];OpenIec61850ArenaJournalVariable variables[4];uint8_t bytes[512];
    OpenIec61850ArenaJournalPage page={0};
    assert(openiec61850_arena_client_take_journal(arena,length,now_ms(),limits,entries,4,variables,4,bytes,sizeof bytes,&page)==0);
    assert(page.invoke_id==100 && page.entries==(empty?0u:1u) && page.more_follows==0);
    if(!empty) {
        assert(entries[0].entry_id.length==8 && entries[0].time.length==6 && entries[0].variable_count==2);
        assert(variables[0].tag.length==3 && !memcmp(variables[0].tag.bytes,"Ind",3));
        assert(variables[0].value.kind==3 && variables[0].value.unsigned_value==1);
        assert(variables[1].tag.length==10 && !memcmp(variables[1].tag.bytes,"ReasonCode",10));
        assert(variables[1].value.kind==4 && variables[1].value.auxiliary==1 && variables[1].value.length==1 && variables[1].value.bytes[0]==0x80);
    }
}
#ifdef OPENIEC_MANAGED_CLIENT
static void managed_values(OpenIec61850Client *client,size_t length,OpenIec61850ArenaClientIo io,uint64_t deadline)
{
    const char *status="PeerLD0/LLN0.Status.stVal",*input="PeerLD0/LLN0.Input.setVal";
    uint8_t bytes[32];OpenIec61850ArenaAccessResult result={0};
    assert(openiec61850_client_read(client,101,deadline,(const uint8_t*)status,strlen(status),(const uint8_t*)"ST")==0);
    wait_event(client,length,io,2,deadline);
    assert(openiec61850_client_take_access(client,now_ms(),bytes,sizeof bytes,&result)==0);
    assert(result.invoke_id==101 && !result.failed && result.value.kind==3 && result.value.unsigned_value==0);
    OpenIec61850ArenaValue value={0};value.kind=3;value.unsigned_value=1;
    assert(openiec61850_client_write(client,102,deadline,(const uint8_t*)input,strlen(input),(const uint8_t*)"SP",value)==0);
    wait_event(client,length,io,2,deadline);
    assert(openiec61850_client_take_access(client,now_ms(),bytes,sizeof bytes,&result)==0);
    assert(result.invoke_id==102 && !result.failed);
    assert(openiec61850_client_read(client,103,deadline,(const uint8_t*)status,strlen(status),(const uint8_t*)"ST")==0);
    wait_event(client,length,io,2,deadline);
    assert(openiec61850_client_take_access(client,now_ms(),bytes,sizeof bytes,&result)==0);
    assert(result.invoke_id==103 && !result.failed && result.value.kind==3 && result.value.unsigned_value==1);
}
#endif
int main(int argc,char **argv)
{
    if(argc!=3) return 2;
    const char *mode=argv[2];char *end=NULL;long port=strtol(argv[1],&end,10);
    if(*end || port<1024 || port>65535) return 2;
#ifdef _WIN32
    WSADATA data;assert(WSAStartup(MAKEWORD(2,2),&data)==0);
#endif
    struct transport transport={socket(AF_INET,SOCK_STREAM,IPPROTO_TCP),0};
#ifdef _WIN32
    assert(transport.socket!=INVALID_SOCKET);
#else
    assert(transport.socket>=0);
#endif
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_port=htons((uint16_t)port);address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(connect(transport.socket,(const struct sockaddr*)&address,sizeof address)==0);
#ifdef _WIN32
    u_long nonblocking=1;assert(ioctlsocket(transport.socket,FIONBIO,&nonblocking)==0);
#else
    int flags=fcntl(transport.socket,F_GETFL);
    assert(flags>=0 && fcntl(transport.socket,F_SETFL,flags|O_NONBLOCK)==0);
#endif
    uint64_t deadline=now_ms()+15000;
    OpenIec61850ArenaClientConfig config={1024,512,1,deadline};OpenIec61850ArenaClientLayout layout={0};
#ifdef OPENIEC_MANAGED_CLIENT
    OpenIec61850Client *managed=NULL;assert(openiec61850_client_create(config,&managed)==0 && managed);
    void *arena=managed;
#else
    assert(openiec61850_arena_client_layout(config,&layout)==0);
#ifdef _WIN32
    void *arena=_aligned_malloc(layout.bytes,layout.alignment);assert(arena);
#else
    void *arena=NULL;
    assert(posix_memalign(&arena,layout.alignment<sizeof(void*)?sizeof(void*):layout.alignment,layout.bytes)==0);
#endif
    memset(arena,0,layout.bytes);
    assert(openiec61850_arena_client_init(arena,layout.bytes,config)==0);
#endif
    OpenIec61850ArenaClientIo io={&transport,receive_bytes,transmit_bytes};wait_event(arena,layout.bytes,io,1,deadline);
    struct source source={1};OpenIec61850ArenaSettingEngineering guard={&source,evidence,{9,3}};
    OpenIec61850ArenaLcbConfig lcb={0};lcb.domain=text("PeerLD0");lcb.logical_node=text("LLN0");lcb.instance=text("first");
    lcb.data_set=text("PeerLD0/LLN0$alternate");lcb.log_reference=text("PeerLD0/LLN0$secondlog");lcb.trigger_fields=0x40;lcb.integrity_period=250;
    lcb.profile=(OpenIec61850ArenaLcbProfile){21,1,8,6,0,0};
    OpenIec61850ArenaLcbProgress p={0};assert(openiec61850_arena_client_lcb_begin(arena,layout.bytes,now_ms(),deadline,lcb,guard,&p)==0);
    uint32_t id=10;
    p=step(arena,layout.bytes,io,id++,deadline,!strcmp(mode,"typed-deny-core"));
    if(!strcmp(mode,"typed-deny-core")) {
        assert(p.failure==12 && p.failed_attribute==2 && p.access_error==3 && p.admitted==0);
        assert(openiec61850_arena_client_lcb_end(arena,layout.bytes,1,&p)==0);
    } else {
        assert(p.phase==2 && p.has_enabled==1 && p.enabled==(!strcmp(mode,"typed-enabled")?1u:0u) && !p.configuration_verified);
        assert(p.metadata_access==(!strcmp(mode,"typed-deny-optional")?4u:0u));
        if(!strcmp(mode,"typed-enabled")) {
            command(arena,layout.bytes,2,OPENIEC61850_STATUS_INVALID_STATE);
            command(arena,layout.bytes,4,0);step(arena,layout.bytes,io,id++,deadline,0);step(arena,layout.bytes,io,id++,deadline,0);
        }
        command(arena,layout.bytes,2,0);
        if(!strcmp(mode,"typed-source") || !strcmp(mode,"typed-cancel") || !strcmp(mode,"typed-deadline") ||
            !strcmp(mode,"typed-loss") || !strcmp(mode,"typed-cancel-after-send")) {
            abandon_before_ack(arena,layout.bytes,io,id,deadline,&source,mode);
        } else {
            p=step(arena,layout.bytes,io,id++,deadline,!strcmp(mode,"typed-deny-period"));
            assert((p.acknowledged&15)==15 && (p.wire_started&15)==15 && p.uncertain==0);
            if(!strcmp(mode,"typed-deny-period")) {
                assert(p.failure==12 && p.failed_attribute==5 && p.access_error==3 && p.succeeded==7);
                assert(openiec61850_arena_client_lcb_end(arena,layout.bytes,1,&p)==0);
            } else {
                assert(p.phase==6 && (p.succeeded&15)==15);p=step(arena,layout.bytes,io,id++,deadline,0);assert(p.configuration_verified);
                for(uint32_t action=3;action<=4;action++) {
                    command(arena,layout.bytes,action,0);step(arena,layout.bytes,io,id++,deadline,0);p=step(arena,layout.bytes,io,id++,deadline,0);
                    assert(p.enabled==(action==3?1u:0u) && p.configuration_verified);
                }
                command(arena,layout.bytes,5,0);assert(openiec61850_arena_client_lcb_end(arena,layout.bytes,0,&p)==0 && p.phase==10);
                source.current=0;journal(arena,layout.bytes,io,deadline,!strcmp(mode,"typed-empty"));
#ifdef OPENIEC_MANAGED_CLIENT
                managed_values(managed,layout.bytes,io,deadline);
#endif
                assert(openiec61850_arena_client_close(arena,layout.bytes,0)==0);wait_event(arena,layout.bytes,io,3,deadline);
                assert(openiec61850_arena_client_close(arena,layout.bytes,1)==0);wait_event(arena,layout.bytes,io,4,deadline);
            }
        }
    }
    assert(openiec61850_arena_client_deinit(arena,layout.bytes)==0);
#ifndef OPENIEC_MANAGED_CLIENT
#ifdef _WIN32
    _aligned_free(arena);
#else
    free(arena);
#endif
#endif
    close_socket(transport.socket);
#ifdef _WIN32
    WSACleanup();
#endif
    printf("NATIVE TYPED LCB PASS mode=%s original=1 continuity=unknown\n",mode);return 0;
}
