/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original consumer of our public C ABI. Reuse the authored single-stream fixture helpers. */
#define main multicast_single_stream_fixture_main
#include "native_multicast_schema_client.c"
#undef main

static OpenIec61850SclMulticastStreamConfig group_config(uint32_t profile)
{
    static const uint8_t types[]={5,3};
    static const OpenIec61850SampleMapping mappings[]={{0,0},{0,1}};
    OpenIec61850SclMulticastStreamConfig c={0};
    c.maximum_frame=1522;c.policy.interface_index=7;
    if(profile==1)c.policy.maximum_ttl_ms=1000;
    else {
        c.sv_numeric_encoding=1;c.policy.sample_count_wrap=4000;
        c.policy.sample_types.data=types;c.policy.sample_types.length=2;
        c.mapping=mappings;c.mapping_count=2;
    }
    return c;
}
static OpenIec61850SclMulticastGroup *group_create(Port *port,size_t connections,size_t inputs)
{
    OpenIec61850SclMulticastGroupLimits limits={0};
    assert(openiec61850_scl_multicast_group_limits_default(&limits)==0);
    limits.maximum_connections=connections;limits.maximum_streams=3;limits.maximum_inputs=inputs;
    OpenIec61850EthernetReceiver rx={port,receive_frame};OpenIec61850Clock clock={0};
    OpenIec61850SclMulticastGroup *group=NULL;
    assert(openiec61850_scl_multicast_group_create(rx,limits,clock,NULL,&group)==0 && group);
    return group;
}
typedef struct {size_t goose,sv;int accept_goose;} Deliveries;
static uint8_t group_delivery(void *context,uint64_t tag,OpenIec61850SclMulticastDelivery e,const OpenIec61850Bytes *rows,size_t count)
{
    Deliveries *d=context;
    if(e.kind==3){assert(tag==10 && count==0);return 1;}
    assert(count==2 && e.count==1 && (e.kind==1 || e.kind==2));
    const uint8_t a[]={0x83,1,0xff},b[]={0x85,1,42};
    assert(rows[0].length==sizeof a && !memcmp(rows[0].data,a,sizeof a));
    assert(rows[1].length==sizeof b && !memcmp(rows[1].data,b,sizeof b));
    if(e.kind==1){assert(tag==10);d->goose++;return (uint8_t)d->accept_goose;}
    assert(tag==20);d->sv++;return 1;
}
static void group_frame(OpenIec61850SclMulticastGroup *group,Port *port,Deliveries *d,uint32_t profile,int invalid)
{
    port->count=port->next=0;encode(port,profile,invalid);
    OpenIec61850SclMulticastGroupPoll turn={0};
    assert(openiec61850_scl_multicast_group_poll(group,5000,group_delivery,d,&turn)==0 && turn.received==1);
}
static void group_schema(OpenIec61850SclMulticastGroup *group,OpenIec61850SclMulticastStreamKey *stream)
{
    uint8_t b[128];memset(b,0xa5,sizeof b);size_t required=999;
    assert(openiec61850_scl_multicast_group_stream_schema(group,stream,0,b,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required==2 && b[0]==0xa5);
    assert(openiec61850_scl_multicast_group_stream_schema(group,stream,0,b,sizeof b,&required)==0 && b[0]==0x83 && b[1]==0);
    assert(openiec61850_scl_multicast_group_stream_identity(group,stream,1,b,sizeof b,&required)==0);
    assert(required==strlen("PeerLD0/LLN0$inputs") && !memcmp(b,"PeerLD0/LLN0$inputs",required));
}
static void release_client(OpenIec61850SclMulticastGroup *group,OpenIec61850SclMulticastConnectionKey *key,OpenIec61850IedClient **client)
{
    OpenIec61850SclMulticastPendingReport *report=NULL;
    assert(openiec61850_scl_multicast_group_release_client(group,key,client,&report)==0 && *client && !report);
}
int main(int argc,char **argv)
{
    assert(argc==4);
    OpenIec61850IedClient *go=connect_peer(argv[1]),*sv=connect_peer(argv[1]),*extra=connect_peer(argv[1]);
    OpenIec61850IedClient *original_go=go,*original_sv=sv,*original_extra=extra;
    OpenIec61850SclMulticastSource *gs=source(argv[3],1),*ss=source(argv[3],3);
    OpenIec61850SclMulticastAdmission *ga=observe(gs,go),*sa=observe(ss,sv),*spare=observe(ss,sv);
    /* Saved facade results must survive transfer/release, rather than a reconstructed facade. */
    assert(openiec61850_ied_client_read(sv,span("PeerLD0/LLN0.Mod.stVal"),span("ST"),5000)==0);
    uint8_t saved[32];size_t saved_n=0;
    assert(openiec61850_ied_client_result(sv,saved,sizeof saved,&saved_n)==0 && saved_n>0);
    OpenIec61850Cancellation *go_token=NULL;assert(openiec61850_cancellation_create(&go_token)==0);
    assert(openiec61850_ied_client_cancellation(go,go_token)==0);
    Port port={0};Deliveries deliveries={0};
    OpenIec61850SclMulticastGroup *group=group_create(&port,2,4);
    OpenIec61850SclMulticastConnectionKey *gk=NULL,*sk=NULL,*ek=NULL;
    assert(openiec61850_scl_multicast_group_take_client(group,&go,100,&gk)==0 && !go && gk);
    assert(openiec61850_scl_multicast_group_take_client(group,&sv,200,&sk)==0 && !sv && sk);
    assert(openiec61850_scl_multicast_group_take_client(group,&extra,300,&ek)==OPENIEC61850_STATUS_RESOURCE_LIMIT && extra==original_extra && !ek);
    OpenIec61850SclProjectionDiagnostic diagnostic={0};
    assert(openiec61850_scl_multicast_group_diagnostic(group,&diagnostic)==0 && diagnostic.reason==12);
    OpenIec61850SclMulticastStreamKey *gstream=NULL,*sstream=NULL,*retry=NULL;
    assert(openiec61850_scl_multicast_group_add_stream(group,gk,ga,group_config(1),10,&gstream)==0);
    assert(openiec61850_scl_multicast_group_add_stream(group,sk,sa,group_config(3),20,&sstream)==0);
    openiec61850_scl_multicast_admission_destroy(ga);openiec61850_scl_multicast_admission_destroy(sa);
    assert(openiec61850_scl_multicast_group_add_stream(group,sk,spare,group_config(3),20,&retry)==OPENIEC61850_STATUS_RESOURCE_LIMIT && !retry);
    schema(spare); /* quota refusal did not consume the admission */
    Port unused={0};OpenIec61850SclMulticastGroup *foreign=group_create(&unused,1,4);
    assert(openiec61850_scl_multicast_group_add_stream(foreign,sk,spare,group_config(3),20,&retry)!=0 && !retry);
    OpenIec61850SclMulticastGroupConnectionInfo ci={0};ci.tag=991;
    assert(openiec61850_scl_multicast_group_connection_info(foreign,sk,&ci)!=0 && ci.tag==991);
    OpenIec61850SclMulticastPendingReport *none=NULL;
    assert(openiec61850_scl_multicast_group_release_client(foreign,sk,&sv,&none)!=0 && !sv && !none);
    openiec61850_scl_multicast_group_destroy(foreign);
    OpenIec61850Cancellation *global=NULL;assert(openiec61850_cancellation_create(&global)==0);
    assert(openiec61850_scl_multicast_group_cancellation(group,global)==0 && openiec61850_cancellation_request(global)==0);
    OpenIec61850SclMulticastGroupPoll turn={0};turn.active_streams=991;
    assert(openiec61850_scl_multicast_group_poll(group,5000,group_delivery,&deliveries,&turn)==OPENIEC61850_STATUS_CANCELLED && turn.active_streams==991 && port.reads==0);
    assert(openiec61850_scl_multicast_group_cancellation(group,NULL)==0);openiec61850_cancellation_destroy(global);
    group_frame(group,&port,&deliveries,1,2);assert(deliveries.goose==0);
    group_frame(group,&port,&deliveries,1,0);assert(deliveries.goose==1); /* refuse */
    group_frame(group,&port,&deliveries,3,0);assert(deliveries.sv==1); /* independent */
    deliveries.accept_goose=1;group_frame(group,&port,&deliveries,1,0);assert(deliveries.goose==2);
    group_frame(group,&port,&deliveries,1,0);assert(deliveries.goose==2); /* duplicate */
    OpenIec61850SclMulticastGroupStreamInfo si={0};
    assert(openiec61850_scl_multicast_group_stream_info(group,gstream,&si)==0 && si.state==1 && si.tag==10 && si.delivered==1 && si.schema_rejected==1 && si.backpressure>=1);
    group_schema(group,gstream);
    assert(openiec61850_cancellation_request(go_token)==0);openiec61850_cancellation_destroy(go_token);
    group_frame(group,&port,&deliveries,3,0);
    assert(openiec61850_scl_multicast_group_connection_info(group,gk,&ci)==0 && ci.failed && !ci.ready && ci.tag==100);
    OpenIec61850ClientError error={0};assert(openiec61850_scl_multicast_group_connection_error(group,gk,&error)==0 && error.kind==4);
    assert(openiec61850_scl_multicast_group_stream_info(group,gstream,&si)==0 && si.state==3 && si.admission.source_current && !si.admission.association_current);
    /* Invalidated history still consumes the aggregate row quota. */
    assert(openiec61850_scl_multicast_group_add_stream(group,sk,spare,group_config(3),20,&retry)==OPENIEC61850_STATUS_RESOURCE_LIMIT && !retry);
    OpenIec61850SclMulticastAdmission *history=NULL;
    assert(openiec61850_scl_multicast_group_remove_stream(group,gstream,&history)==0 && history);
    schema(history);openiec61850_scl_multicast_admission_destroy(history);history=NULL;
    si.tag=991;assert(openiec61850_scl_multicast_group_stream_info(group,gstream,&si)!=0 && si.tag==991);
    /* Raw duplicate subscription refusal also returns the untouched admission. */
    assert(openiec61850_scl_multicast_group_add_stream(group,sk,spare,group_config(3),20,&retry)!=0 && !retry);schema(spare);
    assert(openiec61850_scl_multicast_group_remove_stream(group,sstream,&history)==0 && history);
    openiec61850_scl_multicast_admission_destroy(history);history=NULL;
    assert(openiec61850_scl_multicast_group_add_stream(group,sk,spare,group_config(3),20,&retry)==0 && retry);
    openiec61850_scl_multicast_admission_destroy(spare);
    assert(openiec61850_scl_multicast_group_remove_stream(group,sstream,&history)!=0 && !history);
    group_frame(group,&port,&deliveries,3,0);assert(deliveries.sv==2); /* fresh installation */
    /* An authoritative changed peer retires the source before another Ethernet read. */
    OpenIec61850IedClient *changed=connect_peer(argv[2]);OpenIec61850SclMulticastLimits limits={0};
    assert(openiec61850_scl_multicast_limits_default(&limits)==0);
    assert(openiec61850_ied_client_begin_scl_multicast_admission(changed,ss,limits,5000)==0 && complete(changed).status!=0);
    size_t reads=port.reads;assert(openiec61850_scl_multicast_group_poll(group,5000,group_delivery,&deliveries,&turn)==0 && turn.active_streams==0 && port.reads==reads);
    assert(openiec61850_scl_multicast_group_stream_info(group,retry,&si)==0 && si.state==3 && !si.admission.source_current && si.admission.association_current);
    group_schema(group,retry);
    OpenIec61850SclMulticastGroupInfo info={0};assert(openiec61850_scl_multicast_group_info(group,&info)==0 && info.connections==2 && info.streams==1 && info.inputs==2 && info.active_streams==0);
    release_client(group,gk,&go);assert(go==original_go);
    assert(openiec61850_ied_client_error(go,&error)==0 && error.kind==4);
    release_client(group,sk,&sv);assert(sv==original_sv);
    uint8_t restored[32];size_t restored_n=0;assert(openiec61850_ied_client_result(sv,restored,sizeof restored,&restored_n)==0 && restored_n==saved_n && !memcmp(saved,restored,saved_n));
    assert(openiec61850_ied_client_read(sv,span("PeerLD0/LLN0.Mod.stVal"),span("ST"),5000)==0);
    assert(openiec61850_scl_multicast_group_take_client(group,&sv,201,&ek)==0 && !sv && ek);
    ci.tag=991;assert(openiec61850_scl_multicast_group_connection_info(group,sk,&ci)!=0 && ci.tag==991);
    assert(openiec61850_scl_multicast_group_release_client(group,sk,&sv,&none)!=0 && !sv && !none);
    release_client(group,ek,&sv);assert(sv==original_sv);
    assert(openiec61850_scl_multicast_group_stream_info(group,retry,&si)==0 && !si.admission.association_current);
    group_schema(group,retry);
    openiec61850_scl_multicast_stream_key_destroy(gstream);openiec61850_scl_multicast_stream_key_destroy(sstream);openiec61850_scl_multicast_stream_key_destroy(retry);
    openiec61850_scl_multicast_connection_key_destroy(gk);openiec61850_scl_multicast_connection_key_destroy(sk);openiec61850_scl_multicast_connection_key_destroy(ek);
    openiec61850_scl_multicast_group_destroy(group);openiec61850_scl_multicast_source_destroy(gs);openiec61850_scl_multicast_source_destroy(ss);
    assert(openiec61850_ied_client_close(sv,5000)==0 && openiec61850_ied_client_close(extra,5000)==0 && openiec61850_ied_client_close(changed,5000)==0);
    openiec61850_ied_client_destroy(go);openiec61850_ied_client_destroy(sv);openiec61850_ied_client_destroy(extra);openiec61850_ied_client_destroy(changed);
    puts("MULTICAST C GROUP PASS mixed=1 transfer=2 quota=2 foreign=2 stale_stream=2 stale_connection=1 backpressure=1 cancellation=2 changed=1 history=2 facade=2");
    return 0;
}
