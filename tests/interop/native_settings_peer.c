/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Public C ABI consumer for caller or library-owned memory. No upstream code. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "openiec61850.h"
#include "managed_client_aliases.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

#define REGION_BYTES 65536
#ifndef OPENIEC_MANAGED_CLIENT
_Alignas(max_align_t) static unsigned char regions[2][REGION_BYTES];
#endif
static const uint8_t sgcb[] = "PeerLD0/LLN0.SGCB";
static const uint8_t setting[] = "PeerLD0/LLN0.Setting.setVal";
static const uint8_t committed[] = {'S','G'};
static const OpenIec61850ArenaSettingSessionConfig edit_config = {1,1,1,512,8,32};
static uint64_t next_epoch=1;
struct client {
    void *arena;
    native_socket socket;
    uint64_t deadline, epoch;
    uint32_t next_id;
    size_t io_calls, received, required;
    int withhold, drained, lease_live;
    uint8_t packet[8192];
};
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
static ptrdiff_t receive_bytes(void *context,uint8_t *output,size_t capacity)
{
    struct client *c=context;
    ++c->io_calls;
    uint8_t *destination=output;
    if(c->withhold) { destination=c->packet+c->received; capacity=c->required-c->received; }
    if(capacity>64) capacity=64;
    int count=(int)recv(c->socket,(char*)destination,(int)capacity,0);
    if(count<0) return would_block() ? -1 : -2;
    if(!c->withhold || count==0) return count;
    c->received+=(size_t)count;
    if(c->received==4 && c->required==4) {
        assert(c->packet[0]==3 && c->packet[1]==0);
        c->required=(size_t)c->packet[2]*256+c->packet[3];
        assert(c->required>=8 && c->required<=sizeof(c->packet));
    }
    if(c->received==c->required) { c->drained=1; return 0; }
    return -1;
}
static ptrdiff_t transmit_bytes(void *context,const uint8_t *input,size_t length)
{
    struct client *c=context;
    ++c->io_calls;
    if(length>64) length=64;
    int count=(int)send(c->socket,(const char*)input,(int)length,0);
    return count<0 ? (would_block() ? -1 : -2) : count;
}
/* Immutable disposable fixture model; this is not a production version-sampling lock. */
static int32_t evidence(void *context,OpenIec61850ArenaSettingEvidence *out)
{
    struct client *c=context;
    if(!c->lease_live) return 1;
    out->association_epoch=c->epoch;
    out->model_version=1;
    return 0;
}
static int wait_event(struct client *c,uint32_t kind)
{
    OpenIec61850ArenaClientIo io={c,receive_bytes,transmit_bytes};
    while(now_ms()<c->deadline) {
        OpenIec61850ArenaClientEvent event={0};
        int status=openiec61850_arena_client_poll(c->arena,REGION_BYTES,io,now_ms(),0,&event);
        if(status) return status;
        if(event.kind==kind) return 0;
        assert(event.kind==0 || event.kind==1 || event.kind==6);
        if(!event.kind) pause_ms(1);
    }
    assert(!"Native SGCB deadline expired");
    return 8;
}
static void connect_client(struct client *c,unsigned port,unsigned region)
{
    memset(c,0,sizeof(*c));
#ifdef OPENIEC_MANAGED_CLIENT
    (void)region;
#else
    c->arena=regions[region];
#endif
    c->next_id=1; c->epoch=next_epoch++;
    c->deadline=now_ms()+10000; c->required=4; c->lease_live=1;
    c->socket=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
#ifdef _WIN32
    assert(c->socket!=INVALID_SOCKET);
#else
    assert(c->socket>=0);
#endif
    struct sockaddr_in address={0};
    address.sin_family=AF_INET; address.sin_port=htons((uint16_t)port);
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(connect(c->socket,(const struct sockaddr*)&address,sizeof(address))==0);
    int no_delay=1;
    assert(setsockopt(c->socket,IPPROTO_TCP,TCP_NODELAY,(const char*)&no_delay,sizeof(no_delay))==0);
#ifdef _WIN32
    u_long nonblocking=1;
    assert(ioctlsocket(c->socket,FIONBIO,&nonblocking)==0);
#else
    int flags=fcntl(c->socket,F_GETFL,0);
    assert(flags>=0 && fcntl(c->socket,F_SETFL,flags|O_NONBLOCK)==0);
#endif
    OpenIec61850ArenaClientConfig config={2048,1024,1,c->deadline};
    OpenIec61850ArenaClientLayout layout={0};
    assert(openiec61850_arena_client_setting_snapshot_layout(config,edit_config,6,&layout)==0);
    assert(layout.bytes<=REGION_BYTES && layout.alignment<=_Alignof(max_align_t));
#ifdef OPENIEC_MANAGED_CLIENT
    OpenIec61850Client *handle=NULL;
    layout.bytes=REGION_BYTES;
    assert(openiec61850_client_create_with_layout(config,layout,&handle)==0 && handle);
    c->arena=handle;
#else
    assert(openiec61850_arena_client_init(c->arena,REGION_BYTES,config)==0);
#endif
    assert(c->io_calls==0);
    assert(wait_event(c,1)==0);
}
static void end_client(struct client *c)
{
    size_t before=c->io_calls;
    assert(openiec61850_arena_client_deinit(c->arena,REGION_BYTES)==0);
    assert(c->io_calls==before);
    close_socket(c->socket);
}
static int next(struct client *c,OpenIec61850ArenaSettingSessionProgress *progress)
{
    assert(openiec61850_arena_client_setting_session_next(c->arena,REGION_BYTES,now_ms(),c->next_id++,progress)==0);
    assert(progress->has_pending && progress->invoke_id==c->next_id-1);
    assert(wait_event(c,2)==0);
    return openiec61850_arena_client_setting_session_accept(c->arena,REGION_BYTES,now_ms(),progress);
}
static int command(struct client *c,uint32_t operation,OpenIec61850ArenaSettingSessionProgress *progress)
{
    assert(openiec61850_arena_client_setting_session_command(c->arena,REGION_BYTES,now_ms(),c->next_id++,
        operation,operation==1 ? 0 : c->deadline,progress)==0);
    assert(progress->has_pending && progress->invoke_id==c->next_id-1);
    int status=wait_event(c,2);
    return status ? status : openiec61850_arena_client_setting_session_accept(c->arena,REGION_BYTES,now_ms(),progress);
}
static OpenIec61850ArenaAccessResult take_access(struct client *c)
{
    uint8_t bytes[512]; OpenIec61850ArenaAccessResult result={0};
    assert(openiec61850_arena_client_take_access(c->arena,REGION_BYTES,now_ms(),bytes,sizeof(bytes),&result)==0);
    assert(!result.failed && result.invoke_id==c->next_id-1);
    return result;
}
static void takeover(struct client *owner,unsigned port)
{
    pause_ms(1300);
    connect_client(owner,port,1);
    assert(openiec61850_arena_client_command_setting_group(owner->arena,REGION_BYTES,owner->next_id++,owner->deadline,
        sgcb,sizeof(sgcb)-1,2,1)==0);
    assert(wait_event(owner,2)==0); (void)take_access(owner);
}
#include "native_settings_aggregate.h"
static unsigned active_group(struct client *c)
{
    OpenIec61850ArenaSettingGroupStatus status={0};
    assert(openiec61850_arena_client_read_setting_group(c->arena,REGION_BYTES,c->next_id++,c->deadline,sgcb,sizeof(sgcb)-1,0)==0);
    assert(wait_event(c,2)==0);
    assert(openiec61850_arena_client_take_setting_group(c->arena,REGION_BYTES,now_ms(),&status)==0);
    return status.active_group;
}

static void lost_activation(unsigned port)
{
    struct client sender, observer;
    connect_client(&sender,port,0);
    assert(active_group(&sender)==2);
    sender.withhold=1;
    assert(openiec61850_arena_client_command_setting_group(sender.arena,REGION_BYTES,sender.next_id++,sender.deadline,sgcb,sizeof(sgcb)-1,1,1)==0);
    assert(wait_event(&sender,2)==8 && sender.drained);
    end_client(&sender);
    connect_client(&observer,port,1);
    assert(active_group(&observer)==1);
    assert(openiec61850_arena_client_read(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,setting,sizeof(setting)-1,committed)==0);
    assert(wait_event(&observer,2)==0);
    OpenIec61850ArenaAccessResult value=take_access(&observer);
    assert(value.value.kind==5 && value.value.signed_value==11);
    end_client(&observer);
    puts("NATIVE SGCB lost-activate-ack: active group and SG value reconciled");
}

int main(int argc,char **argv)
{
    assert(argc==3);
    char *end=NULL; unsigned long port=strtoul(argv[1],&end,10);
    assert(end && !*end && port>=1024 && port<=65535);
    const char *mode=argv[2];
    int confirmed=!strcmp(mode,"confirm"), discarded=!strcmp(mode,"release");
    int denied=!strcmp(mode,"deny-select"), expire_stage=!strcmp(mode,"expire-stage");
    int expire_confirm=!strcmp(mode,"expire-confirm"), dropped=!strcmp(mode,"drop-stage");
    int lost_confirm=!strcmp(mode,"lost-confirm-ack"), lost_release=!strcmp(mode,"lost-release-ack");
    int lease_loss=!strcmp(mode,"engineering-loss");
    int takeover_stage=!strcmp(mode,"takeover-stage"), takeover_confirm=!strcmp(mode,"takeover-confirm");
    int takeover_release=!strcmp(mode,"takeover-release"), owner_live=0;
    int aggregate=!strncmp(mode,"aggregate-",10);
    int lost_activate=!strcmp(mode,"lost-activate-ack");
    assert(lost_activate || confirmed || discarded || denied || expire_stage || expire_confirm || dropped || lost_confirm || lost_release || lease_loss ||
        takeover_stage || takeover_confirm || takeover_release || aggregate);
#ifdef _WIN32
    WSADATA startup; assert(WSAStartup(MAKEWORD(2,2),&startup)==0);
#endif
    if(aggregate || lost_activate) {
        if(lost_activate) lost_activation((unsigned)port);
        else aggregate_profile((unsigned)port,mode);
#ifdef _WIN32
        assert(WSACleanup()==0);
#endif
        return 0;
    }
    struct client original; connect_client(&original,(unsigned)port,0);
    struct client owner;
    OpenIec61850ArenaSettingSessionProgress progress={0};
    assert(openiec61850_arena_client_setting_session_begin(original.arena,REGION_BYTES,now_ms(),original.deadline,
        edit_config,sgcb,sizeof(sgcb)-1)==0);
    OpenIec61850ArenaSettingEngineering guard={&original,evidence,{original.epoch,1}};
    assert(openiec61850_arena_client_setting_session_engineering(original.arena,REGION_BYTES,guard)==0);
    assert(next(&original,&progress)==0 && progress.phase==2);
    int selected=next(&original,&progress);
    if(denied) { assert(selected==8 && progress.phase==14 && progress.has_access_error); }
    else {
        assert(selected==0 && progress.phase==3);
        assert(next(&original,&progress)==0 && progress.phase==4);
        assert(progress.status.number_of_groups==2 && progress.status.active_group==2 && progress.status.edit_group==1);
        OpenIec61850ArenaMember member={0};
        member.reference=setting; member.reference_length=sizeof(setting)-1; member.fc[0]='S'; member.fc[1]='E';
        assert(openiec61850_arena_client_setting_session_bind(original.arena,REGION_BYTES,now_ms(),original.next_id++,member,&progress)==0);
        assert(wait_event(&original,2)==0);
        assert(openiec61850_arena_client_setting_session_accept(original.arena,REGION_BYTES,now_ms(),&progress)==0 && progress.has_schema);
        OpenIec61850ArenaValue value={0};
        assert(openiec61850_arena_client_setting_session_value(original.arena,REGION_BYTES,now_ms(),original.next_id++,1,member,value,&progress)==0);
        assert(wait_event(&original,2)==0);
        uint8_t bytes[512]; OpenIec61850ArenaAccessResult result={0};
        assert(openiec61850_arena_client_setting_session_take_value(original.arena,REGION_BYTES,now_ms(),bytes,sizeof(bytes),&result)==0);
        assert(!result.failed && result.invoke_id==original.next_id-1 && result.value.kind==5 && result.value.signed_value==11);
        if(expire_stage) pause_ms(1300);
        if(takeover_stage) { takeover(&owner,(unsigned)port); owner_live=1; }
        value.kind=5; value.signed_value=33;
        assert(openiec61850_arena_client_setting_session_value(original.arena,REGION_BYTES,now_ms(),original.next_id++,2,member,value,&progress)==0);
        assert(wait_event(&original,2)==0);
        int staged=openiec61850_arena_client_setting_session_accept(original.arena,REGION_BYTES,now_ms(),&progress);
        if(expire_stage || takeover_stage) { assert(staged==8 && progress.phase==14 && progress.has_access_error); }
        else {
            assert(staged==0 && progress.phase==4 && progress.writes_admitted==1);
            if(lease_loss) {
                original.lease_live=0;
                assert(openiec61850_arena_client_setting_session_inspect(original.arena,REGION_BYTES,&progress)==8);
                original.lease_live=1;
                assert(openiec61850_arena_client_setting_session_inspect(original.arena,REGION_BYTES,&progress)==8 && progress.phase==14);
            } else if(!dropped) {
                if(expire_confirm) pause_ms(1300);
                if(takeover_confirm || takeover_release) { takeover(&owner,(unsigned)port); owner_live=1; }
                if(lost_confirm || lost_release) original.withhold=1;
                int accepted=command(&original,discarded || lost_release || takeover_release ? 2 : 1,&progress);
                if(expire_confirm || takeover_confirm || takeover_release) { assert(accepted==8 && progress.phase==14 && progress.has_access_error); }
                else if(lost_confirm || lost_release) {
                    assert(accepted==8 && original.drained);
                    assert(openiec61850_arena_client_setting_session_inspect(original.arena,REGION_BYTES,&progress)==0);
                    assert(progress.has_pending && progress.selection_possible && !progress.confirmed);
                    assert(progress.invoke_id==original.next_id-1 && progress.confirmation_possible==(lost_confirm ? 1u : 0u));
                } else {
                    assert(accepted==0);
                    assert(next(&original,&progress)==0);
                    if(progress.phase==10) { assert(command(&original,2,&progress)==0); assert(next(&original,&progress)==0); }
                    assert(progress.phase==13);
                }
            }
        }
    }
    size_t before=original.io_calls;
    if(!confirmed && !discarded) {
        assert(openiec61850_arena_client_setting_session_cancel(original.arena,REGION_BYTES,&progress)==0);
        assert(progress.phase==14 && !progress.has_pending && progress.selection_possible && !progress.confirmed);
        assert(progress.writes_admitted==(denied ? 0u : 1u));
    }
    assert(openiec61850_arena_client_setting_session_end(original.arena,REGION_BYTES,confirmed || discarded ? 0 : 1,&progress)==0);
    assert(original.io_calls==before);
    end_client(&original);
    if(owner_live) {
        OpenIec61850ArenaSettingGroupStatus status={0};
        assert(openiec61850_arena_client_read_setting_group(owner.arena,REGION_BYTES,owner.next_id++,owner.deadline,sgcb,sizeof(sgcb)-1,1)==0);
        assert(wait_event(&owner,2)==0);
        assert(openiec61850_arena_client_take_setting_group(owner.arena,REGION_BYTES,now_ms(),&status)==0);
        assert(status.active_group==2 && status.edit_group==1);
        assert(openiec61850_arena_client_command_setting_group(owner.arena,REGION_BYTES,owner.next_id++,owner.deadline,sgcb,sizeof(sgcb)-1,4,0)==0);
        assert(wait_event(&owner,2)==0); (void)take_access(&owner);
        end_client(&owner);
    }
    struct client observer; connect_client(&observer,(unsigned)port,1);
    OpenIec61850ArenaSettingGroupStatus status={0};
    assert(openiec61850_arena_client_read_setting_group(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,sgcb,sizeof(sgcb)-1,1)==0);
    assert(wait_event(&observer,2)==0);
    assert(openiec61850_arena_client_take_setting_group(observer.arena,REGION_BYTES,now_ms(),&status)==0);
    assert(status.active_group==2 && status.edit_group==0);
    assert(openiec61850_arena_client_command_setting_group(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,sgcb,sizeof(sgcb)-1,1,1)==0);
    assert(wait_event(&observer,2)==0); (void)take_access(&observer);
    assert(openiec61850_arena_client_read(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,setting,sizeof(setting)-1,committed)==0);
    assert(wait_event(&observer,2)==0);
    OpenIec61850ArenaAccessResult value=take_access(&observer);
    assert(value.value.kind==5 && value.value.signed_value==(confirmed || lost_confirm ? 33 : 11));
    end_client(&observer);
    printf("NATIVE SGCB %s: exact C header, caller memory, commit/discard and recovery passed\n",mode);
#ifdef _WIN32
    assert(WSACleanup()==0);
#endif
    return 0;
}
