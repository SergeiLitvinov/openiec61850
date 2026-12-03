/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Official-header managed client consumer, linked only to our DLL. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "openiec61850.h"
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned selected_checks;
struct client {OpenIec61850ReportGroup *group;int group_pressure;unsigned group_refusals;struct pool_route *pool_routes;size_t pool_count;int *selected_lease;OpenIec61850Client *handle;OpenIec61850Report *retained;OpenIec61850ReportQueue *queue;unsigned queue_received,queue_pressure,queue_stream_reports;SOCKET socket;uint64_t deadline;uint32_t id;
    unsigned tx,rx,reports,gi,duplicates,stream_reports;int current,capturing,rebind,have_entry;
    uint32_t report_class,last_sequence,stream_sequence;uint8_t entry_id[8];};
static ptrdiff_t receive_bytes(void *context,uint8_t *bytes,size_t size)
{
    struct client *c=context;int n=recv(c->socket,(char*)bytes,(int)(size>11?11:size),0);
    if(n==SOCKET_ERROR) return WSAGetLastError()==WSAEWOULDBLOCK?-1:-2;
    if(n>0)c->rx++;
    return n;
}
static ptrdiff_t transmit_bytes(void *context,const uint8_t *bytes,size_t size)
{
    struct client *c=context;int n=send(c->socket,(const char*)bytes,(int)(size>7?7:size),0);
    if(n==SOCKET_ERROR)return WSAGetLastError()==WSAEWOULDBLOCK?-1:-2;
    if(n>0)c->tx++;
    return n;
}
static int32_t evidence(void *context,OpenIec61850ArenaSettingEvidence *out)
{struct client *c=context;if(!c->current)return 1;out->association_epoch=1;out->model_version=1;return 0;}
static int32_t selected_evidence(void *context,OpenIec61850ArenaSettingEvidence *out)
{selected_checks++;if(!*(int*)context)return 1;out->association_epoch=1;out->model_version=1;return 0;}
static OpenIec61850ArenaSettingEngineering source(struct client *c)
{OpenIec61850ArenaSettingEngineering out={c,evidence,{1,1}};if(c->selected_lease){out.context=c->selected_lease;out.evidence=selected_evidence;}return out;}
static OpenIec61850ArenaIdentifier text(const char *s)
{OpenIec61850ArenaIdentifier out={(const uint8_t*)s,strlen(s)};return out;}
static void wait_event(struct client *c,uint32_t kind)
{
    for(;;) {
        assert(GetTickCount64()<c->deadline);OpenIec61850ArenaClientEvent event={0};
        OpenIec61850ArenaClientIo io={c,receive_bytes,transmit_bytes};
        unsigned tx=c->tx,rx=c->rx;
        int status=openiec61850_client_poll(c->handle,io,GetTickCount64(),0,&event);
        if(status || event.eof) {fprintf(stderr,"poll status=%d kind=%u phase=%u\n",status,event.kind,event.phase);abort();}
        if(event.kind==kind)return;
        assert(event.kind==0);if(tx==c->tx && rx==c->rx)Sleep(1);
    }
}
static void orderly_close(struct client *c)
{
    assert(openiec61850_client_close(c->handle,0)==0);wait_event(c,3);
    assert(openiec61850_client_close(c->handle,1)==0);wait_event(c,4);
}
static void timestamp(uint8_t out[8])
{
    FILETIME time;ULARGE_INTEGER value;GetSystemTimeAsFileTime(&time);value.LowPart=time.dwLowDateTime;value.HighPart=time.dwHighDateTime;
    uint64_t ms=value.QuadPart/10000-UINT64_C(11644473600000);uint32_t seconds=(uint32_t)(ms/1000),fraction=(uint32_t)((ms%1000)*16777216/1000);
    for(int n=0;n<4;n++)out[n]=(uint8_t)(seconds>>(24-8*n));
    for(int n=0;n<3;n++)out[4+n]=(uint8_t)(fraction>>(16-8*n));
    out[7]=10;
}
static void control_wait(struct client *c,OpenIec61850ArenaControlProgress *p)
{
    while(p->has_pending || p->phase==5) {
        wait_event(c,2);
        int status=openiec61850_client_control_accept(c->handle,GetTickCount64(),p);
        if(!status)continue;
        if(p->phase==10 && p->has_access_error && !p->has_pending)break;
        status=openiec61850_client_control_termination(c->handle,GetTickCount64(),p);
        if(status && !(status==8 && p->termination==2)) {
            fprintf(stderr,"control accept/termination failed status=%d phase=%u pending=%u term=%u access=%lld\n",status,p->phase,p->has_pending,p->termination,(long long)p->access_error);abort();
        }
        /* Correlation deliberately retains DATA for routing; this consumer is done with it. */
        assert(openiec61850_client_discard_data(c->handle)==0);
    }
}
static void control(struct client *c,const char *mode,int model)
{
    const char *reference="PeerLD0/CSWI1.Pos";
    OpenIec61850ArenaControlConfig budget={42,2048,1024,16,128,16};
    OpenIec61850ArenaControlDiscoveryConfig capture={budget,1,6144};
    assert(openiec61850_client_control_discovery_begin(c->handle,GetTickCount64(),c->deadline,capture,(const uint8_t*)reference,strlen(reference))==0);
    assert(openiec61850_client_control_engineering(c->handle,source(c))==0);
    OpenIec61850ArenaControlDiscoveryProgress discovered={0};
    assert(openiec61850_client_control_discovery_inspect(c->handle,&discovered)==0);
    while(discovered.phase!=5) {
        assert(openiec61850_client_control_discovery_next(c->handle,GetTickCount64(),c->id++,&discovered)==0);wait_event(c,2);
        int status=openiec61850_client_control_discovery_accept(c->handle,GetTickCount64(),&discovered);
        if(status){fprintf(stderr,"discovery status=%d phase=%u model=%u access=%lld\n",status,discovered.phase,discovered.model,(long long)discovered.access_error);abort();}
    }
    assert(discovered.published && discovered.guarded && discovered.model==(uint32_t)model && discovered.retained_bytes);
    OpenIec61850ArenaControlCommand command={0};command.value.kind=3;command.value.unsigned_value=1;
    command.origin_category=3;command.origin=(const uint8_t*)"operator";command.origin_length=8;command.synchrocheck=1;timestamp(command.timestamp);
    /* Exact declared fixture token, independently observed through the public peer API. */
    const char *token="PeerLD0/CSWI1$CO$Pos";
    OpenIec61850ArenaControlProgress p={0};
    assert(openiec61850_client_control_discovery_into_control(c->handle,GetTickCount64(),c->deadline,command,
        model==2?(const uint8_t*)token:NULL,model==2?strlen(token):0,&p)==0);
    assert(p.guarded && p.model==(uint32_t)model && !p.number_claimed && p.next_number==42);
    if(model==2 || model==4) {
        assert(openiec61850_client_control_command(c->handle,GetTickCount64(),c->id++,1,0,&p)==0);
        control_wait(c,&p);assert(p.phase==3 && p.number_claimed && p.command_number==42 && p.next_number==43);
    }
    bool cancel=!strncmp(mode,"cancel-",7),failure=!strncmp(mode,"fail-",5);
    assert(openiec61850_client_control_command(c->handle,GetTickCount64(),c->id++,cancel?3:2,cancel?c->deadline:0,&p)==0);
    control_wait(c,&p);
    if(failure) {
        assert(p.phase==8 && p.termination==2 && p.error==1 && p.additional_cause==8 && !p.outcome_possible);
    }
    else {assert(p.phase==(cancel?9u:8u));if(!cancel && model>=3)assert(p.termination==1);}
    assert(!p.has_pending && p.command_number==42 && p.next_number==43);
    assert(openiec61850_client_control_end(c->handle,0,&p)==0);
    {
        uint8_t bytes[16];OpenIec61850ArenaAccessResult value={0};const char *name="PeerLD0/CSWI1.Pos.stVal";
        assert(openiec61850_client_read(c->handle,c->id++,c->deadline,(const uint8_t*)name,strlen(name),(const uint8_t*)"ST")==0);wait_event(c,2);
        assert(openiec61850_client_take_access(c->handle,GetTickCount64(),bytes,sizeof bytes,&value)==0);
        assert(!value.failed && value.value.kind==3 && value.value.unsigned_value==(cancel||failure?0u:1u));
    }
    orderly_close(c);
    printf("MANAGED CONTROL PASS mode=%s model=%d discovered=1 original=1 ctlNum=42 term=%u\n",mode,model,p.termination);
}
static int queue_route(struct client *c);
static int pool_route_data(struct client *c);
static int take_report(struct client *c)
{
    OpenIec61850ArenaReportInfo info={0};OpenIec61850ArenaReportMember member[1];uint8_t bytes[256];
    int status;uint32_t continuity=0;
    if(c->pool_routes)return pool_route_data(c);
    if(c->queue && !c->capturing)return queue_route(c);
    bool unqualified=(c->retained || c->queue) && c->capturing;
    if(c->retained && !unqualified) {
        OpenIec61850ArenaReportEvent event={0};
        status=openiec61850_client_route_report_with_deadline(c->handle,GetTickCount64(),c->retained,c->deadline,&event);
        if(status)return status;
        assert(event.state==2 && event.epoch==1);continuity=event.continuity;
        OpenIec61850ArenaReportInfo short_info={0};memset(member,0xa5,sizeof member);memset(bytes,0xcc,sizeof bytes);
        assert(openiec61850_report_take(c->retained,member,1,bytes,1,&short_info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(short_info.members==1 && short_info.bytes>1 && bytes[0]==0xcc && member[0].index==(size_t)(SIZE_MAX/255*0xa5));
        status=openiec61850_report_take(c->retained,member,1,bytes,sizeof bytes,&info);
    } else status=openiec61850_client_take_ied_report(c->handle,GetTickCount64(),c->report_class,1,member,1,bytes,sizeof bytes,&info);
    if(status)return status;
    if(c->retained && !unqualified) {
        uint32_t mask=c->report_class==1?255u:65535u;
        uint32_t expected=info.buffer_overflow?3u:!c->stream_reports?1u:
            info.sequence==((c->stream_sequence+1)&mask)?2u:3u;
        assert(continuity==expected);c->stream_reports++;c->stream_sequence=info.sequence;
        printf("RETAINED REPORT class=%u overflow=%u continuity=%u\n",c->report_class,info.buffer_overflow,continuity);
    }
    assert(info.class_==c->report_class && info.members==1 && info.data_set_members==1 && !info.more_segments);
    assert(info.report_id_length==12 && !memcmp(info.report_id,"managed-peer",12));
    assert(info.data_set_length==19 && !memcmp(info.data_set,"PeerLD0/LLN0$events",19));
    assert(info.configuration_revision==1 && member[0].index==0 && !member[0].result.failed);
    assert(info.options[0]==(c->report_class==2?0x5bu:0x58u) && info.options[1]==0x80);
    assert(member[0].result.value.kind==3 && member[0].result.value.unsigned_value==1);
    assert(member[0].has_reason);
    bool duplicate=c->rebind && c->report_class==2 && c->have_entry &&
        info.sequence==c->last_sequence && !memcmp(info.entry_id,c->entry_id,8);
    if(unqualified || duplicate) {
        /* A known already delivered record, not an inferred new GI completion. No old
         * stream operation occurs while the replacement metadata is being captured. */
        assert(duplicate && (info.presence&16));c->duplicates++;
        if(!unqualified) {OpenIec61850ArenaReportEvent event={0};assert(openiec61850_report_reset(c->retained,0,&event)==0);}
        printf("KNOWN BUFFERED DUPLICATE unqualified=%d\n",unqualified);return 0;
    }
    if(c->retained && c->report_class==2) {
        assert(info.presence&16);memcpy(c->entry_id,info.entry_id,8);c->last_sequence=info.sequence;c->have_entry=1;
    }
    c->reports++;if(member[0].reason&4)c->gi++;
    return 0;
}
static int rcb_turn(struct client *c,OpenIec61850ArenaRcbProgress *p)
{
    assert(openiec61850_client_rcb_next(c->handle,GetTickCount64(),c->id++,p)==0);
    for(;;) {
        wait_event(c,2);int status=openiec61850_client_rcb_accept(c->handle,GetTickCount64(),p);
        if(!status || p->failure)return status;
        assert(take_report(c)==0);
    }
}
static void readback(struct client *c,const OpenIec61850ArenaRcbConfig *config)
{
    uint32_t attributes[]={2,c->report_class==1?3u:15u,1,4,6,9,7,10};
    OpenIec61850ArenaRcbAddress address={c->report_class,config->domain,config->logical_node,config->instance};
    for(unsigned n=0;n<8;n++) {
        assert(openiec61850_client_read_rcb(c->handle,c->id++,c->deadline,address,attributes[n])==0);wait_event(c,2);
        uint8_t bytes[256];OpenIec61850ArenaAccessResult result={0};
        assert(openiec61850_client_take_access(c->handle,GetTickCount64(),bytes,sizeof bytes,&result)==0 && !result.failed);
        OpenIec61850ArenaValue value=result.value;
        if(n<2) {
            if(n==1 && c->report_class==2)assert(value.kind==5 && value.signed_value==0);
            else assert(value.kind==3 && value.unsigned_value==0);
        } else if(n==2 || n==3) {
            OpenIec61850ArenaIdentifier expected=n==2?config->report_id:config->data_set;
            assert(value.kind==10 && value.length==expected.length && !memcmp(value.bytes,expected.bytes,value.length));
        } else if(n==4)assert(value.kind==4 && value.auxiliary==6 && value.length==2 && !memcmp(value.bytes,config->optional_fields,2));
        else if(n==5)assert(value.kind==4 && value.auxiliary==2 && value.length==1 && value.bytes[0]==config->trigger_fields);
        else assert(value.kind==6 && value.unsigned_value==(n==6?config->buffer_time:config->integrity_period));
    }
}
static OpenIec61850ArenaReportConfig report_budget(struct client *c)
{
    OpenIec61850ArenaReportConfig config={c->report_class,4096,2,1,8192};return config;
}
static OpenIec61850Report *create_retained(struct client *c)
{
    OpenIec61850ArenaReportConfig config=report_budget(c),wrong=config;
    OpenIec61850Report *rejected=NULL;wrong.class_=c->report_class==1?2:1;
    assert(openiec61850_client_report_create(c->handle,GetTickCount64(),config,(OpenIec61850Report**)c->handle)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_client_report_create(c->handle,GetTickCount64(),wrong,&rejected)==OPENIEC61850_STATUS_INVALID_ARGUMENT && !rejected);
    OpenIec61850Report *report=NULL;
    assert(openiec61850_client_report_create(c->handle,GetTickCount64(),config,&report)==0 && report);
    c->stream_reports=0;c->stream_sequence=0;
    OpenIec61850ArenaClientConfig foreign_config={4096,1536,1,c->deadline};OpenIec61850Client *foreign=NULL;
    assert(openiec61850_client_create(foreign_config,&foreign)==0);
    OpenIec61850ArenaReportEvent foreign_event={0};foreign_event.state=12345;
    assert(openiec61850_client_route_report(foreign,GetTickCount64(),report,&foreign_event)==OPENIEC61850_STATUS_INVALID_STATE && foreign_event.state==12345);
    assert(openiec61850_client_destroy(foreign)==0);
    unsigned tx=c->tx,rx=c->rx;
    assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE && c->tx==tx && c->rx==rx);
    uint64_t deadline=99;assert(openiec61850_report_partial_deadline(report,&deadline)==0 && deadline==0);
    return report;
}
static bool configure_report(struct client *c,const char *mode,OpenIec61850ArenaRcbConfig config,OpenIec61850ArenaRcbProgress *p)
{
    c->capturing=1;
    bool deny=!strncmp(mode,"deny-rcb-",9),deny_meta=!strncmp(mode,"deny-meta-",10);
    assert(openiec61850_client_rcb_begin(c->handle,GetTickCount64(),c->deadline,config,p)==0);
    assert(openiec61850_client_rcb_engineering(c->handle,source(c))==0);
    if(!strncmp(mode,"report-",7)) {
        OpenIec61850Report *missing=NULL;
        assert(openiec61850_client_report_create(c->handle,GetTickCount64(),report_budget(c),&missing)==OPENIEC61850_STATUS_INVALID_STATE && !missing);
    }
    while(p->phase!=13 && !p->failure) {
        int status=rcb_turn(c,p);if(status){assert(deny && p->phase==18 && p->failure==1 && p->access_error==3);break;}
    }
    if(deny) {assert(p->phase==18 && p->failure==1);c->capturing=0;return false;}
    OpenIec61850ArenaRcbMetadataConfig bound={1,4096};OpenIec61850ArenaRcbMetadataProgress m={0};
    assert(openiec61850_client_rcb_metadata_begin(c->handle,GetTickCount64(),c->deadline,bound,&m)==0);
    while(m.phase!=5 && m.phase!=6) {
        assert(openiec61850_client_rcb_metadata_next(c->handle,GetTickCount64(),c->id++,&m)==0);
        for(;;) {
            wait_event(c,2);int status=openiec61850_client_rcb_metadata_accept(c->handle,GetTickCount64(),&m);
            if(!status || m.phase==6) {assert(!status || deny_meta);break;}
            assert(take_report(c)==0);
        }
    }
    if(deny_meta) {assert(m.phase==6 && !m.member_count && !m.configuration_revision);c->capturing=0;return false;}
    assert(m.phase==5 && m.member_count==1 && m.configuration_revision==1);c->capturing=0;return true;
}
static void gi_report(struct client *c,OpenIec61850ArenaRcbProgress *p)
{
    unsigned previous=c->gi;
    assert(openiec61850_client_rcb_command(c->handle,GetTickCount64(),1,c->deadline,p)==0);
    assert(rcb_turn(c,p)==0 && p->phase==13);
    while(c->gi==previous) {wait_event(c,2);assert(take_report(c)==0);}
    if(c->retained) {
        uint32_t expired=99;uint64_t deadline=99;
        assert(openiec61850_report_expire_partial(c->retained,GetTickCount64(),&expired)==0 && expired==0);
        assert(openiec61850_report_partial_deadline(c->retained,&deadline)==0 && deadline==0);
    }
}
static void unsubscribe_report(struct client *c,OpenIec61850ArenaRcbProgress *p)
{
    assert(openiec61850_client_rcb_command(c->handle,GetTickCount64(),2,c->deadline,p)==0);
    while(p->phase!=17)assert(rcb_turn(c,p)==0);
    assert(openiec61850_client_rcb_end(c->handle,0,p)==0);
}
static void revoked(struct client *c)
{
    OpenIec61850ArenaReportInfo info={0};OpenIec61850ArenaReportMember member[1];uint8_t bytes[256];
    info.class_=123456;
    assert(openiec61850_report_take(c->retained,member,1,bytes,sizeof bytes,&info)==OPENIEC61850_STATUS_INVALID_STATE && info.class_==123456);
    OpenIec61850ArenaReportEvent event={0};
    assert(openiec61850_report_reset(c->retained,2,&event)==OPENIEC61850_STATUS_INVALID_STATE);
}
static void report(struct client *c,const char *mode,int report_class)
{
    c->report_class=(uint32_t)report_class;
    bool owned=!strncmp(mode,"report-",7),revoke=!strncmp(mode,"report-revoke-",14),rebind=!strncmp(mode,"report-rebind-",14);
    c->rebind=rebind;
    OpenIec61850ArenaRcbConfig config={0};config.class_=(uint32_t)report_class;
    config.domain=text("PeerLD0");config.logical_node=text("LLN0");config.instance=text("report01");
    config.report_id=text("managed-peer");config.data_set=text("PeerLD0/LLN0$events");
    config.optional_fields[0]=report_class==2?0x5b:0x58;config.optional_fields[1]=0x80;config.trigger_fields=0x04;
    config.buffer_time=5;config.has_reservation=report_class==2;config.reservation_seconds=report_class==2?60:0;
    OpenIec61850ArenaRcbProgress p={0};bool ready=configure_report(c,mode,config,&p);
    if(!ready)assert(openiec61850_client_rcb_end(c->handle,1,&p)==0);
    else {
        if(owned)c->retained=create_retained(c);
        gi_report(c,&p);
        if(revoke) {
            c->current=0;revoked(c);c->current=1;revoked(c);
            assert(openiec61850_client_rcb_end(c->handle,1,&p)==0);
        } else {
            unsubscribe_report(c,&p);
            if(rebind) {
                /* No report operation between old end and the fully ready replacement. */
                assert(configure_report(c,mode,config,&p));revoked(c);
                OpenIec61850Report *replacement=create_retained(c);
                assert(openiec61850_report_destroy(c->retained)==0);c->retained=replacement;
                assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE);
                gi_report(c,&p);unsubscribe_report(c,&p);
            }
            if(owned)revoked(c);
            readback(c,&config);orderly_close(c);
        }
        if(owned) {
            unsigned tx=c->tx,rx=c->rx;
            assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE);
            assert(openiec61850_report_destroy(c->retained)==0);c->retained=NULL;
            assert(c->tx==tx && c->rx==rx);
        }
    }
    printf("MANAGED RCB PASS mode=%s class=%d metadata=%d reports=%u gi=%u readback=%d owned=%d revoked=%d rebind=%d duplicates=%u original=1\n",
        mode,report_class,ready,c->reports,c->gi,ready&&!revoke?8:0,owned,revoke||rebind,rebind,c->duplicates);
}

#include "native_managed_queue.h"
#include "native_managed_pool.h"
int main(int argc,char **argv)
{
    if(argc!=3)return 2;
    char *end=NULL;long port=strtol(argv[1],&end,10);if(*end || port<1024 || port>65535)return 2;
    const char *mode=argv[2],*suffix=strrchr(mode,'-');if(!suffix)return 2;int kind=atoi(suffix+1);
    WSADATA data;assert(WSAStartup(MAKEWORD(2,2),&data)==0);
    struct client c={0};c.current=1;c.id=1;c.deadline=GetTickCount64()+15000;
    c.socket=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);assert(c.socket!=INVALID_SOCKET);
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_port=htons((u_short)port);address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(connect(c.socket,(const struct sockaddr*)&address,sizeof address)==0);u_long nonblocking=1;assert(ioctlsocket(c.socket,FIONBIO,&nonblocking)==0);
    OpenIec61850ArenaClientConfig config={4096,1536,1,c.deadline};
    OpenIec61850ArenaControlDiscoveryConfig discovery={{42,2048,1024,16,128,16},1,6144};OpenIec61850ArenaClientLayout layout={0};
    assert(openiec61850_arena_client_control_discovery_layout(config,discovery,&layout)==0);
    assert(openiec61850_client_create_with_layout(config,layout,&c.handle)==0);wait_event(&c,1);
    if(!strncmp(mode,"control-",8)||!strncmp(mode,"cancel-",7)||!strncmp(mode,"fail-",5))control(&c,mode,kind);else if(!strncmp(mode,"pool-",5)||!strncmp(mode,"group-",6))pool_workflow(&c,mode,kind);else if(!strncmp(mode,"queue-",6))queue_workflow(&c,mode,kind);else report(&c,mode,kind);
    unsigned tx=c.tx,rx=c.rx;assert(openiec61850_client_destroy(c.handle)==0);assert(tx==c.tx && rx==c.rx);
    closesocket(c.socket);WSACleanup();return 0;
}
