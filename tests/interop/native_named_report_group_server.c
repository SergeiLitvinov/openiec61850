/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original native application fixture; protocol/model/history use the public library ABI. */
#include "server_peer_platform.h"
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SPACE 65536
#define RECOVERY_RECORDS 24
#define RECOVERY_TOTAL (RECOVERY_RECORDS+2)
_Alignas(max_align_t) static uint8_t server[SPACE], model[SPACE], group_memory[SPACE];
_Alignas(max_align_t) static uint8_t rcbs[2][SPACE], events[2][SPACE], histories[2][SPACE];
_Alignas(max_align_t) static uint8_t snapshots[2][SPACE], scheduler[SPACE], capture_scheduler[SPACE], atomic_capture[SPACE], refused_capture_history[SPACE];
_Alignas(max_align_t) static uint8_t log_memory[SPACE], journal_memory[SPACE], lg_memory[SPACE], log_events[SPACE];
static SOCKET connection;
static uint64_t started;
static bool coarse_clock;
static char mode = 'm';
static unsigned captured[2], delivered[2], pressure, rejected, group_writes, before_loss[2];
static bool recovery, pressure_barrier, reconnect_requested;
static OpenIec61850ArenaNamedListIdentity identities[2];
static OpenIec61850ArenaEventBinding declarations[2];
static OpenIec61850ArenaEventStream streams[2];
static OpenIec61850ArenaServerRcbAssociation owner = {1,1};
static const char *names[2] = {"first", "second"};
static const char *datasets[2] = {"LD/LLN0$first", "LD/LLN0$second"};
static const char *reports[2] = {"group-first", "group-second"};
static OpenIec61850ArenaLcbEndpoint log_endpoint;
static OpenIec61850ArenaJournalBinding journal_binding;
static OpenIec61850Bytes bytes(const uint8_t *p, size_t n) { return (OpenIec61850Bytes){p,n}; }
static OpenIec61850Bytes text(const char *s) { return bytes((const uint8_t*)s,strlen(s)); }
static uint64_t now(void) { uint64_t elapsed=GetTickCount64()-started;return coarse_clock?(elapsed/50)*50:elapsed; }
static OpenIec61850ArenaBrcbHistoryRef history(unsigned i) { return (OpenIec61850ArenaBrcbHistoryRef){histories[i],SPACE}; }
static ptrdiff_t receive_bytes(void *context,uint8_t *out,size_t capacity)
{
    (void)context;
    int n=recv(connection,(char*)out,(int)(capacity>127?127:capacity),0);
    return n>=0?n:WSAGetLastError()==WSAEWOULDBLOCK?-1:-2;
}
static ptrdiff_t send_bytes(void *context,const uint8_t *p,size_t length)
{
    (void)context;
    if(recovery&&mode=='d')return -1;
    int n=send(connection,(const char*)p,(int)(length>127?127:length),0);
    return n>=0?n:WSAGetLastError()==WSAEWOULDBLOCK?-1:-2;
}
#ifdef _WIN32
static char command(void)
{
    DWORD available=0,used=0; HANDLE input=GetStdHandle(STD_INPUT_HANDLE);
    if(!PeekNamedPipe(input,NULL,0,NULL,&available,NULL))return 'x';
    if(!available)return 0;
    char c=0; assert(ReadFile(input,&c,1,&used,NULL)&&used==1); return c;
}
#endif
static OpenIec61850ArenaNamedListIdentity identity(unsigned index)
{
    char item[32]; assert(snprintf(item,sizeof(item),"LLN0$%s",names[index])>0);
    OpenIec61850ArenaListName name={2,(const uint8_t*)"LD",2,(const uint8_t*)item,strlen(item)};
    OpenIec61850ArenaNamedListIdentity result={0};
    assert(openiec61850_arena_model_named_list_identity(model,SPACE,name,owner.id,&result)==0);
    return result;
}
static OpenIec61850ArenaServerRcbState rcb_state(unsigned i)
{
    OpenIec61850ArenaServerRcbState state={0};
    assert(openiec61850_arena_server_rcb_state(rcbs[i],SPACE,&state)==0); return state;
}
static uint64_t wait_integrity_pair(void)
{
    uint64_t due=now(),limit=GetTickCount64()+2000;
    for(unsigned i=0;i<2;i++) {
        OpenIec61850ArenaServerRcbState state=rcb_state(i);
        assert(state.has_wake && state.integrity_period_ms==1);
        if(state.wake_at>due)due=state.wake_at;
    }
    /* Sleep duration is not evidence that the injected/library clock advanced. */
    while(now()<due){assert(GetTickCount64()<limit);Sleep(1);}
    return now();
}
static OpenIec61850ArenaBrcbHistoryInfo history_state(unsigned i)
{
    OpenIec61850ArenaBrcbHistoryInfo state={0};
    assert(openiec61850_arena_brcb_history_inspect(history(i),&state)==0); return state;
}
static void disconnect_group(OpenIec61850ArenaServerRcbAssociation association,uint64_t at)
{
    OpenIec61850ArenaBrcbLifecycleTarget targets[2];
    for(unsigned i=0;i<2;i++)targets[i]=(OpenIec61850ArenaBrcbLifecycleTarget){rcbs[i],SPACE,history(i)};
    assert(openiec61850_arena_server_rcb_history_group_disconnect(targets,2,text("loopback-lab"),association,at)==0);
}
static void initialize_server(void)
{
    OpenIec61850ArenaServerConfig config={0};
    config.maximum_pdu=1024; config.maximum_packet=512; config.maximum_operations=4; config.deadline_ms=60000;
    config.policy.services_supported_unused_bits=3;
    config.policy.max_pdu_octets=1024; config.policy.local_detail_called=1024;
    config.policy.max_outstanding_calling=4; config.policy.max_outstanding_called=4;
    config.policy.max_nesting_level=8; config.policy.version=1;
    config.policy.has_local_detail_called=1; config.policy.has_max_nesting_level=1;
    const uint8_t parameters[]={0xff,0}, services[11]={0x4e,0x1c,0,0,0,0,0,0,0,1,0};
    OpenIec61850ArenaServerLayout sl={0};
    assert(openiec61850_arena_server_layout(config,&sl)==0&&sl.bytes<=SPACE&&sl.alignment<=_Alignof(max_align_t));
    assert(openiec61850_arena_server_init(server,SPACE,config,bytes(parameters,sizeof(parameters)),bytes(services,sizeof(services)))==0);
    assert(openiec61850_arena_server_extended_peer_size_offers(server,SPACE,1)==0);
}
static void initialize(void)
{
    initialize_server();
    OpenIec61850ArenaModelConfig mc={4,4,64,256,128,512,8,1024,8,128,8192};
    OpenIec61850ArenaModelLayout ml={0};
    assert(openiec61850_arena_model_layout(mc,&ml)==0&&ml.bytes<=SPACE&&ml.alignment<=_Alignof(max_align_t));
    const uint8_t boolean[]={0x83,0}, no[]={0x83,1,0};
    OpenIec61850ArenaModelVariable rows[2]={{0}};
    for(unsigned i=0;i<2;i++){
        rows[i].scope=1; rows[i].domain=text("LD"); rows[i].item=text(i?"GGIO1$ST$b":"GGIO1$ST$a");
        rows[i].schema=bytes(boolean,sizeof(boolean)); rows[i].value=bytes(no,sizeof(no)); rows[i].writable=1;
    }
    assert(openiec61850_arena_model_init(model,SPACE,mc,rows,2)==0);
    OpenIec61850ArenaModelVersion version={0};
    assert(openiec61850_arena_model_enable_versioning(model,SPACE,701,&version)==0);
    assert(openiec61850_arena_model_named_list_namespace(model,SPACE,801)==0);
    OpenIec61850ArenaEventConfig ec={2,128,32,8,64,4096,0};
    OpenIec61850ArenaCandidateReportConfig sc={2,2,128,512,2,32,8,64,4096,0};
    for(unsigned i=0;i<2;i++){
        OpenIec61850ArenaServerRcbConfig rc={0};
        rc.class_=2; rc.members=2; rc.maximum_value_bytes=128; rc.maximum_attributes=16;
        rc.maximum_pdu=1024; rc.maximum_depth=8; rc.maximum_nodes=64; rc.buffer_time_ms=recovery?0:5;
        rc.trigger_options=0x44; rc.options[0]=0x7b; rc.options[1]=0x80; rc.configuration_revision=i?9:3;
        OpenIec61850ArenaServerRcbBinding binding={text("LD"),text("LLN0"),text(names[i]),text(reports[i]),text(datasets[i])};
        OpenIec61850ArenaServerRcbMember members[2]={{0}};
        OpenIec61850ArenaServerRcbLayout rl={0};
        assert(openiec61850_arena_server_rcb_layout(rc,&rl)==0&&rl.bytes<=SPACE&&rl.alignment<=_Alignof(max_align_t));
        assert(openiec61850_arena_server_rcb_init(rcbs[i],SPACE,rc,binding,members,2)==0);
        OpenIec61850ArenaReportOutboxLayout el={0};
        assert(openiec61850_arena_events_layout(ec,&el)==0&&el.bytes<=SPACE&&el.alignment<=_Alignof(max_align_t));
        assert(openiec61850_arena_events_init(events[i],SPACE,ec)==0);
        declarations[i].member.index=i; declarations[i].member.source=0;
        declarations[i].declaration=0x40; declarations[i].updated=1;
        streams[i]=(OpenIec61850ArenaEventStream){rcbs[i],SPACE,{events[i],SPACE,&declarations[i],1}};
        assert(openiec61850_arena_snapshot_reports_layout(sc,&el)==0&&el.bytes<=SPACE&&el.alignment<=_Alignof(max_align_t));
        assert(openiec61850_arena_snapshot_reports_init(snapshots[i],SPACE,sc)==0);
        OpenIec61850ArenaBrcbHistoryConfig hc={0};
        hc.maximum_records=recovery?32:4; hc.maximum_record_bytes=1024;
        hc.encoding=(OpenIec61850ArenaReportProducerLimits){2,2,32,8,64,128};
        hc.seed=i?101:11;
        OpenIec61850ArenaBrcbHistoryLayout hl={0};
        assert(openiec61850_arena_brcb_history_layout(hc,&hl)==0&&hl.bytes<=SPACE&&hl.alignment<=_Alignof(max_align_t));
        assert(openiec61850_arena_brcb_history_init(history(i),hc)==0);
    }
    OpenIec61850ArenaReportOutboxLayout gl={0};
    assert(openiec61850_arena_event_group_layout(2,&gl)==0&&gl.bytes<=SPACE&&gl.alignment<=_Alignof(max_align_t));
    assert(openiec61850_arena_event_group_init(group_memory,SPACE,2)==0);
    OpenIec61850ArenaBrcbHistoryLayout dl={0};
    assert(openiec61850_arena_brcb_scheduler_layout(2,&dl)==0&&dl.bytes<=SPACE&&dl.alignment<=_Alignof(max_align_t));
    assert(openiec61850_arena_brcb_scheduler_init(scheduler,SPACE,2)==0);
    OpenIec61850ArenaJournalStoreConfig jc={0};
    jc.maximum_records=32; jc.maximum_record_bytes=128; jc.maximum_total_bytes=4096; jc.maximum_pdu=1024;
    jc.page=(OpenIec61850ArenaJournalConfig){0,32,2,8,64};
    jc.maximum_value_bytes=128; jc.maximum_depth=8; jc.maximum_nodes=64;
    OpenIec61850ArenaJournalStoreLayout jl={0};
    assert(openiec61850_arena_journal_store_layout(jc,&jl)==0&&jl.bytes<=SPACE);
    OpenIec61850ArenaListName jname={2,(const uint8_t*)"LD",2,(const uint8_t*)"log",3};
    assert(openiec61850_arena_journal_store_init(journal_memory,SPACE,jc,jname,0)==0);
    assert(openiec61850_arena_log_control_init(log_memory,SPACE,1,0x44)==0);
    assert(openiec61850_arena_log_control_configure(log_memory,SPACE,0,1,0x44)==0);
    assert(openiec61850_arena_events_init(log_events,SPACE,ec)==0);
    assert(openiec61850_arena_lcb_service_init(lg_memory,SPACE,16)==0);
    log_endpoint=(OpenIec61850ArenaLcbEndpoint){lg_memory,SPACE,
        {log_memory,SPACE,{log_events,SPACE,declarations,1}},text("LD"),text("LLN0"),text("events"),
        text(datasets[0]),text("LD/log"),{owner,7,1,7,3}};
    journal_binding.arena=journal_memory; journal_binding.length=SPACE;
    journal_binding.read.allow_read=1;
}
static void associate(void)
{
    const uint8_t aare[]={0x61,0x15,0xa1,0x07,0x06,0x05,0x28,0xca,0x22,0x02,0x03,0xa2,0x03,0x02,0x01,0x00,0xa3,0x05,0xa1,0x03,0x02,0x01,0x00};
    const uint8_t syntax[]={0x51,1};
    OpenIec61850ArenaServerContextResult results[2]={{0}};
    results[0].transfer_syntax=bytes(syntax,sizeof(syntax)); results[1]=results[0];
    assert(openiec61850_arena_server_associate(server,SPACE,now(),bytes(aare,sizeof(aare)),results,2,bytes(NULL,0),bytes(NULL,0))==0);
}
static void dispatch(void)
{
    if(mode=='a'||mode=='b'){
        unsigned i=mode=='b';
        OpenIec61850ArenaServerRcbPolicy policy={owner,7,1,7,3};
        assert(openiec61850_arena_server_dispatch_rcb_history(server,SPACE,now(),rcbs[i],SPACE,history(i),text("loopback-lab"),policy)==0);
    }else{
        OpenIec61850ArenaModelPolicy policy={0};
        policy.association=owner.id; policy.permissions=127; policy.has_error=1; policy.error_class=7; policy.error_value=3;
        if(mode=='g'||mode=='h'){
            OpenIec61850ArenaServerRcbState before[2]={rcb_state(0),rcb_state(1)};
            OpenIec61850ArenaBrcbHistoryInfo old[2]={history_state(0),history_state(1)};
            OpenIec61850ArenaNamedListIdentity current=identity(1);
            bool stale=current.generation!=identities[1].generation;
            OpenIec61850ArenaEventGroup group={group_memory,SPACE,streams,2};
            size_t before_log=0,after_log=0,used_log=0;
            assert(openiec61850_arena_journal_store_usage(journal_memory,SPACE,&before_log,&used_log)==0);
            uint8_t entry[8]={0},time[4]={0};
            entry[7]=(uint8_t)(group_writes+1); time[3]=entry[7];
            OpenIec61850Bytes tags[]={text("a")};
            journal_binding.record=(OpenIec61850ArenaJournalRecordInput){1,group_writes+1,bytes(entry,8),bytes(time,4),tags,1};
            log_endpoint.policy.association=owner;
            assert(openiec61850_arena_server_dispatch_named_event_group_lcb(server,SPACE,now(),model,SPACE,policy,group,identities,log_endpoint,journal_binding)==0);
            journal_binding.record=(OpenIec61850ArenaJournalRecordInput){0};
            assert(openiec61850_arena_journal_store_usage(journal_memory,SPACE,&after_log,&used_log)==0);
            assert(after_log==before_log+(stale?0u:1u));
            group_writes++;
            if(stale){
                for(unsigned i=0;i<2;i++){
                    OpenIec61850ArenaServerRcbState after=rcb_state(i);
                    OpenIec61850ArenaBrcbHistoryInfo next=history_state(i);
                    assert(after.pending_members==before[i].pending_members&&after.sequence==before[i].sequence);
                    assert(next.records==old[i].records&&!memcmp(next.next_entry_id,old[i].next_entry_id,8));
                }
                rejected++;
            }
        }else assert(openiec61850_arena_server_dispatch_model(server,SPACE,now(),model,SPACE,policy)==0);
    }
}
static void publish(void)
{
    for(unsigned i=0;i<2;i++)if(rcb_state(i).enabled){
        OpenIec61850ArenaBrcbCapturePlan plan={0};
        plan.model=model; plan.model_length=SPACE; plan.workspace=snapshots[i]; plan.workspace_length=SPACE;
        plan.time[3]=(uint8_t)(captured[i]+1);
        OpenIec61850ArenaBrcbCapture capture={0};
        assert(openiec61850_arena_server_rcb_capture_named_history(rcbs[i],SPACE,owner,now(),history(i),plan,identities[i],&capture)==0);
        if(capture.kind){ assert(capture.kind==2&&capture.reason==0x40); captured[i]++; }
    }
}
static void deliver(void)
{
    OpenIec61850ArenaBrcbDestination destinations[2];
    for(unsigned i=0;i<2;i++)destinations[i]=(OpenIec61850ArenaBrcbDestination){history(i),server,SPACE,owner,0x7b80};
    /* Share the original destination scheduler; count lower refusal if one is observed. */
    for(unsigned turn=0;turn<2;turn++){
        OpenIec61850ArenaBrcbSchedule result={0};
        int status=openiec61850_arena_brcb_scheduler_step(scheduler,SPACE,now(),destinations,2,&result);
        /* Every fixture report fits an empty queue. A busy queue preserves the
           selection and returns INVALID_STATE; RESOURCE_LIMIT is a size failure. */
        assert(status==0||(status==OPENIEC61850_STATUS_INVALID_STATE&&result.kind==2&&result.status==status));
        if(result.kind==1){ assert(result.stream<2&&!result.delivery.more_segments); delivered[result.stream]++; }
        if(result.kind==2){ assert(result.stream<2); pressure++; }
    }
}
int main(int argc,char **argv)
{
    if(argc!=2&&argc!=3)return 2;
    recovery=argc==3&&!strcmp(argv[2],"--recovery");
    coarse_clock=getenv("OPENIEC_INTEROP_COARSE_CLOCK")!=NULL;
    if(argc==3&&!recovery)return 2;
    char *end=NULL; long port=strtol(argv[1],&end,10); if(*end||port<1024||port>65535)return 2;
#ifdef _WIN32
    WSADATA winsock; assert(WSAStartup(MAKEWORD(2,2),&winsock)==0);
#endif
    SOCKET listener=socket(AF_INET,SOCK_STREAM,0); assert(listener!=INVALID_SOCKET);
    struct sockaddr_in address={0}; address.sin_family=AF_INET; address.sin_port=htons((unsigned short)port); address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(listener,(struct sockaddr*)&address,sizeof(address))==0&&listen(listener,1)==0);
    initialize(); printf("LISTENING %ld\n",port); fflush(stdout);
    started=GetTickCount64();
    OpenIec61850ArenaServerIo io={NULL,receive_bytes,send_bytes};
    for(unsigned generation=1;generation<=(recovery?2u:1u);generation++){
        if(generation==2){
            initialize_server(); owner.generation=2; mode='m';
            char c=reconnect_requested?'n':0; reconnect_requested=false;
            while(!c&&!(c=command())){ assert(now()<55000); Sleep(1); }
            assert(c=='n'); puts("SERVER MODE n"); fflush(stdout);
        }
        connection=accept(listener,NULL,NULL); assert(connection!=INVALID_SOCKET);
        unsigned long nonblocking=1; assert(ioctlsocket(connection,FIONBIO,&nonblocking)==0);
        int no_delay=1; assert(setsockopt(connection,IPPROTO_TCP,TCP_NODELAY,(const char*)&no_delay,sizeof(no_delay))==0);
        for(;;){
            assert(now()<55000);
            OpenIec61850ArenaServerEvent event={0};
            int status=openiec61850_arena_server_poll(server,SPACE,io,now(),0,&event);
            if(event.eof)break;
            if(recovery&&generation==1&&mode=='d'&&pressure>0&&status==OPENIEC61850_STATUS_OPERATION_FAILED)break;
            assert(status==0&&!event.terminal);
            if(event.kind==1)associate();
            if(event.kind==2)dispatch();
            if(event.kind==3)assert(openiec61850_arena_server_conclude(server,SPACE,now())==0);
            char c=command(); if(c=='x')break;
            if(c=='n'){ assert(recovery&&generation==1&&mode=='d'&&pressure>0&&!pressure_barrier); reconnect_requested=true; c=0; }
            if(c){
                assert(c=='m'||c=='a'||c=='b'||c=='p'||c=='g'||c=='r'||c=='c'||(recovery&&(c=='h'||c=='d'||c=='q'||c=='t')));
                if(c=='q'){
                    assert(generation==1&&mode=='d'); pressure_barrier=true;
                }else{
                    if(c=='p'||c=='r'){ identities[0]=identity(0); identities[1]=identity(1); mode='g'; }
                    else if(c=='t'){
                        assert(generation==2);
                        for(unsigned i=0;i<2;i++){
                            OpenIec61850ArenaServerRcbState old=rcb_state(i);
                            assert(old.enabled&&old.owner_generation==2);
                            disconnect_group((OpenIec61850ArenaServerRcbAssociation){1,1},0);
                            OpenIec61850ArenaServerRcbState next=rcb_state(i);
                            assert(next.enabled&&next.owner_generation==2&&history_state(i).records==RECOVERY_TOTAL);
                        }
                    }else mode=c;
                    printf("SERVER MODE %c\n",c); fflush(stdout);
                }
            }
            if(mode=='c'||mode=='h'||mode=='d')publish();
            if(mode=='c'||mode=='d')deliver();
            if(pressure_barrier&&pressure>0){ pressure_barrier=false; puts("SERVER MODE q"); fflush(stdout); }
            Sleep(1);
        }
        if(recovery&&generation==1){
            assert(pressure>0&&!pressure_barrier&&captured[0]==RECOVERY_RECORDS&&captured[1]==RECOVERY_RECORDS);
            uint64_t future=now()+1000;
            assert(openiec61850_arena_brcb_history_expire(history(1),future)==0);
            OpenIec61850ArenaBrcbLifecycleTarget targets[2];
            for(unsigned i=0;i<2;i++)targets[i]=(OpenIec61850ArenaBrcbLifecycleTarget){rcbs[i],SPACE,history(i)};
            assert(openiec61850_arena_server_rcb_history_group_disconnect(targets,2,text("loopback-lab"),owner,now())==OPENIEC61850_STATUS_INVALID_STATE);
            for(unsigned i=0;i<2;i++)assert(rcb_state(i).enabled&&history_state(i).enabled&&history_state(i).records==RECOVERY_RECORDS);
            while(now()<future)Sleep(1);
            disconnect_group(owner,now());
            for(unsigned i=0;i<2;i++){
                OpenIec61850ArenaBrcbHistoryInfo old=history_state(i);
                assert(!rcb_state(i).enabled&&!old.enabled&&old.records==RECOVERY_RECORDS&&old.lost==0);
                before_loss[i]=delivered[i];
            }
            assert(before_loss[0]<=before_loss[1]+1&&before_loss[1]<=before_loss[0]+1);
            /* Real socket is gone and both MMS owners are retired. Local integrity capture
             * uses the original source clock/history without constructing a peer identity. */
            for(unsigned i=0;i<2;i++){
                OpenIec61850ArenaServerRcbCommand setup[]={{1,1},{5,1},{6,0x48},{1,0}};
                assert(openiec61850_arena_server_rcb_control(rcbs[i],SPACE,owner,now(),setup,4)==0);
                assert(openiec61850_arena_server_rcb_set_buffering(rcbs[i],SPACE,1,now())==0);
            }
            OpenIec61850ArenaReportOutboxLayout capture_layout={0};
            assert(openiec61850_arena_publication_scheduler_layout(&capture_layout)==0&&capture_layout.bytes<=SPACE);
            assert(openiec61850_arena_publication_scheduler_init(capture_scheduler,SPACE,2)==0);
            OpenIec61850ArenaBrcbCaptureTarget capture_targets[2]={0};
            for(unsigned i=0;i<2;i++){
                OpenIec61850ArenaBrcbCapturePlan plan={0};
                plan.model=model; plan.model_length=SPACE; plan.workspace=snapshots[i]; plan.workspace_length=SPACE;
                plan.time[3]=RECOVERY_RECORDS+1;
                capture_targets[i]=(OpenIec61850ArenaBrcbCaptureTarget){rcbs[i],SPACE,history(i),plan,identities[i]};
                assert(!rcb_state(i).enabled&&!rcb_state(i).owner_present&&!history_state(i).enabled);
            }
            uint64_t fair_capture_at=wait_integrity_pair();
            for(unsigned turn=0;turn<2;turn++){
                OpenIec61850ArenaBrcbCaptureSchedule captured_turn={0};
                assert(openiec61850_arena_publication_scheduler_capture_brcb(capture_scheduler,SPACE,fair_capture_at,capture_targets,2,&captured_turn)==0);
                assert(captured_turn.kind==1&&captured_turn.index==turn&&captured_turn.status==0);
                assert(captured_turn.capture.kind==1&&captured_turn.capture.reason==8);
                captured[turn]++;
                assert(history_state(turn).records==RECOVERY_RECORDS+1&&rcb_state(turn).sequence==RECOVERY_RECORDS+1);
            }
            assert(openiec61850_arena_publication_scheduler_deinit(capture_scheduler,SPACE)==0);
            OpenIec61850ArenaBrcbCaptureGroupConfig atomic_config={2,1024};
            OpenIec61850ArenaReportOutboxLayout atomic_layout={0};
            assert(openiec61850_arena_brcb_capture_group_layout(atomic_config,&atomic_layout)==0&&atomic_layout.bytes<=SPACE);
            assert(openiec61850_arena_brcb_capture_group_init(atomic_capture,SPACE,atomic_config)==0);
            OpenIec61850ArenaBrcbHistoryConfig refused_config={0};
            refused_config.maximum_records=2; refused_config.maximum_record_bytes=1024; refused_config.seed=901;
            refused_config.encoding=(OpenIec61850ArenaReportProducerLimits){2,2,2,8,64,128};
            OpenIec61850ArenaBrcbHistoryRef refused={refused_capture_history,SPACE};
            assert(openiec61850_arena_brcb_history_init(refused,refused_config)==0);
            for(unsigned i=0;i<2;i++)capture_targets[i].plan.time[3]=RECOVERY_TOTAL;
            capture_targets[1].history=refused;
            uint64_t capture_at=wait_integrity_pair();
            OpenIec61850ArenaBrcbCapture atomic_receipts[2]={{99,99,{99}},{99,99,{99}}};
            assert(openiec61850_arena_brcb_capture_group(atomic_capture,SPACE,capture_at,capture_targets,2,atomic_receipts)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
            for(unsigned i=0;i<2;i++){
                assert(atomic_receipts[i].kind==99&&history_state(i).records==RECOVERY_RECORDS+1);
                assert(rcb_state(i).sequence==RECOVERY_RECORDS+1);
            }
            capture_targets[1].history=history(1);
            assert(openiec61850_arena_brcb_history_deinit(refused)==0);
            assert(openiec61850_arena_brcb_capture_group(atomic_capture,SPACE,capture_at,capture_targets,2,atomic_receipts)==0);
            for(unsigned i=0;i<2;i++){
                assert(atomic_receipts[i].kind==1&&atomic_receipts[i].reason==8);
                captured[i]++;
                assert(history_state(i).records==RECOVERY_TOTAL&&rcb_state(i).sequence==RECOVERY_TOTAL);
            }
            assert(openiec61850_arena_brcb_capture_group_deinit(atomic_capture,SPACE)==0);

            for(unsigned i=0;i<2;i++){
                assert(openiec61850_arena_server_rcb_set_buffering(rcbs[i],SPACE,0,now())==0);
                OpenIec61850ArenaServerRcbCommand restore[]={{1,1},{5,0},{6,0x40},{1,0}};
                assert(openiec61850_arena_server_rcb_control(rcbs[i],SPACE,owner,now(),restore,4)==0);
            }
            assert(openiec61850_arena_server_deinit(server,SPACE)==0);
        }
        closesocket(connection);
    }
    closesocket(listener);
    size_t log_records=0,log_bytes=0;
    assert(openiec61850_arena_journal_store_usage(journal_memory,SPACE,&log_records,&log_bytes)==0);
    assert(log_records==group_writes-rejected&&log_bytes>0);
    if(recovery){
        assert(group_writes==RECOVERY_RECORDS&&rejected==0&&captured[0]==RECOVERY_TOTAL&&captured[1]==RECOVERY_TOTAL);
        assert(delivered[0]==before_loss[0]+RECOVERY_TOTAL&&delivered[1]==before_loss[1]+RECOVERY_TOTAL&&pressure>0);
        printf("NATIVE RECOVERY PASS captures=%u/%u replay=%u/%u pressure=%u generations=2 stale=1 atomic=1 offline=1 capture_fair=1 capture_atomic=1 logs=%zu\n",captured[0],captured[1],delivered[0]-before_loss[0],delivered[1]-before_loss[1],pressure,log_records);
    }else{
        assert(group_writes==3&&rejected==1&&captured[0]==2&&captured[1]==2);
        assert(delivered[0]==3&&delivered[1]==2);
        printf("NATIVE GROUP PASS writes=%u rejected=%u captures=%u/%u delivery=%u/%u pressure=%u logs=%zu\n",group_writes,rejected,captured[0],captured[1],delivered[0],delivered[1],pressure,log_records);
    }
    fflush(stdout);
    for(unsigned i=0;i<2;i++){
        assert(openiec61850_arena_server_rcb_deinit(rcbs[i],SPACE)==0);
        assert(openiec61850_arena_events_deinit(events[i],SPACE)==0);
        assert(openiec61850_arena_brcb_history_deinit(history(i))==0);
        assert(openiec61850_arena_snapshot_reports_deinit(snapshots[i],SPACE)==0);
    }
    assert(openiec61850_arena_event_group_deinit(group_memory,SPACE)==0);
    assert(openiec61850_arena_brcb_scheduler_deinit(scheduler,SPACE)==0);
    assert(openiec61850_arena_lcb_service_deinit(lg_memory,SPACE)==0);
    assert(openiec61850_arena_events_deinit(log_events,SPACE)==0);
    assert(openiec61850_arena_log_control_deinit(log_memory,SPACE)==0);
    assert(openiec61850_arena_journal_store_deinit(journal_memory,SPACE)==0);
    assert(openiec61850_arena_model_deinit(model,SPACE)==0);
    assert(openiec61850_arena_server_deinit(server,SPACE)==0);
    WSACleanup(); return 0;
}
