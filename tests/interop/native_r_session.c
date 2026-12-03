/* Original caller-memory protected R-Session lifecycle through the public DLL only. */
#if defined(OPENIEC61850_R_SESSION_LINK_PROBE)
#ifndef OPENIEC61850_CALLER_ONLY
#define OPENIEC61850_CALLER_ONLY
#endif
#endif
#include "openiec61850.h"
#include <stdint.h>
#if !defined(OPENIEC61850_R_SESSION_LINK_PROBE)
#include <stdio.h>
#endif
#include <string.h>
#if defined(OPENIEC61850_R_SESSION_LINK_PROBE)
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#else
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); return 1; } } while (0)
#endif
struct driver { uint8_t packet[512]; size_t length; int ready; unsigned read_calls; };
struct consumer { unsigned calls; uint8_t accept; OpenIec61850RSessionReplaySnapshot saved; };
static intptr_t transmit(void* context,const uint8_t* packet,size_t length)
{
    struct driver* d=context;
    if (!d->ready) return -1;
    if (length>sizeof(d->packet)) return -2;
    memcpy(d->packet,packet,length); d->length=length; return (intptr_t)length;
}
static intptr_t read_datagram(void* context,uint8_t* packet,size_t capacity)
{
    struct driver* d=context;
    d->read_calls++;
    if(d->ready<=0)return d->ready ? d->ready : -1;
    if(d->length>capacity)return -2;
    memcpy(packet,d->packet,d->length);
    return (intptr_t)d->length;
}
static uint8_t consume(void* context,const OpenIec61850RSessionHeader* header,
    const OpenIec61850RSessionPayload* payloads,size_t count)
{
    struct consumer* c=context; c->calls++;
    if (count!=1 || header->kind!=2 || payloads[0].kind!=2 || payloads[0].apdu.length!=3
        || memcmp(payloads[0].apdu.data,"\x60\x01\x00",3)) return 2;
    return c->accept;
}
static uint8_t consume_checkpoint(void* context,const OpenIec61850RSessionHeader* header,
    const OpenIec61850RSessionPayload* payloads,size_t count,const OpenIec61850RSessionReplaySnapshot* snapshot)
{
    struct consumer* c=context;
    if(snapshot->highest!=header->sequence || !snapshot->has_highest || snapshot->seen!=1)return 2;
    uint8_t accepted=consume(context,header,payloads,count);
    if(accepted==1)c->saved=*snapshot;
    return accepted;
}
static int cleared_prefix(const uint8_t* workspace,size_t used,size_t capacity)
{
    for(size_t i=0;i<capacity;i++)
        if(workspace[i]!=(i<used ? 0 : 0xa5))return 0;
    return 1;
}
/* RAM-only test double: verifies callback ordering, not physical persistence. */
struct epoch_store { uint64_t last; unsigned calls; int ready; };
static int32_t reserve_epoch(void* context,uint8_t* output)
{
    struct epoch_store* store=context;store->calls++;
    if(!store->ready)return 0;
    if(store->last==UINT64_MAX)return -1;
    store->last++;
    for(unsigned i=0;i<8;i++)output[7-i]=(uint8_t)(store->last>>(8*i));
    return 1;
}
#if defined(OPENIEC61850_R_SESSION_LINK_PROBE)
int openiec61850_caller_r_session_probe(void)
#else
int main(void)
#endif
{
    OpenIec61850RSessionLayout layout={0};
    CHECK(openiec61850_r_session_layout(&layout)==0);
    CHECK(layout.sender_alignment<=_Alignof(max_align_t) && layout.receiver_alignment<=_Alignof(max_align_t));
    /* Explicit test-application memory; query exact required extents before use. */
    union { max_align_t alignment; uint8_t bytes[4096]; } sender_storage={0},receiver_storage={0};
    CHECK(layout.sender_bytes<=sizeof(sender_storage.bytes)&&layout.receiver_bytes<=sizeof(receiver_storage.bytes));
    void* sender=sender_storage.bytes; void* receiver=receiver_storage.bytes;
    uint8_t packet[512]={0},scratch[512]={0},workspace[512]={0};
    const uint8_t old_key[16]={1},new_key[16]={2},apdu[3]={0x60,1,0};
    OpenIec61850RSessionSecurity security={.key_id=7,.encryption=1,.signature=3,.key={old_key,sizeof(old_key)}};
    OpenIec61850RSessionPolicy policy={.payload_length=2,.limits={512,2,64}};
    OpenIec61850RSessionPolicy pinned=policy;
    pinned.payload_length=1;
    CHECK(openiec61850_r_session_validate_pinned_receiver(2,1,0,0,pinned)==0);
    CHECK(openiec61850_r_session_validate_pinned_receiver(1,0,3,0,pinned)==0);
    CHECK(openiec61850_r_session_validate_pinned_receiver(2,1,2,0,pinned)==OPENIEC61850_STATUS_OPERATION_FAILED);
    CHECK(openiec61850_r_session_validate_pinned_receiver(2,0,0,0,pinned)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    CHECK(openiec61850_r_session_validate_pinned_receiver(2,1,0,0,policy)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850RSessionHeader header={.kind=2,.sequence=UINT32_MAX,.key_id=7};
    OpenIec61850RSessionScope scope={.source=42,.key_id=7,.generation=1};
    OpenIec61850RSessionSenderConfig tx={.abi_version=1,.header=header,.security=security,.policy=policy,
        .packet=packet,.packet_capacity=sizeof(packet)};
    OpenIec61850RSessionReceiverConfig rx={.abi_version=1,.kind=2,.scope=scope,.security=security,.policy=policy};
    struct epoch_store epochs={0};uint8_t epoch_ready=9;
    CHECK(openiec61850_r_session_sender_init_reserved(sender,layout.sender_bytes,tx,reserve_epoch,&epochs,&epoch_ready)==0&&epoch_ready==0&&epochs.calls==1);
    epochs.ready=1;
    CHECK(openiec61850_r_session_sender_init_reserved(sender,layout.sender_bytes,tx,reserve_epoch,&epochs,&epoch_ready)==0&&epoch_ready==1&&epochs.last==1&&epochs.calls==2);
    CHECK(openiec61850_r_session_receiver_init(receiver,layout.receiver_bytes,rx)==0);
    OpenIec61850RSessionPayload payload={.kind=2,.app_id=0x4000,.apdu={apdu,sizeof(apdu)}};
    size_t written=0; uint8_t sent=9;
    CHECK(openiec61850_r_session_sender_prepare(sender,layout.sender_bytes,&payload,1,scratch,sizeof(scratch),&written)==0);
    struct driver driver={0};
    CHECK(openiec61850_r_session_sender_flush(sender,layout.sender_bytes,transmit,&driver,&sent)==0 && sent==0);
    CHECK(epochs.calls==2&&epochs.last==1);
    driver.ready=1;
    CHECK(openiec61850_r_session_sender_flush(sender,layout.sender_bytes,transmit,&driver,&sent)==0 && sent==1 && driver.length==written);
    struct consumer consumer={0};
    OpenIec61850RSessionReceive request={.scope=scope,.packet={driver.packet,driver.length},.workspace=workspace,
        .workspace_capacity=sizeof(workspace),.consumer=consume,.context=&consumer};
    OpenIec61850RSessionCheckpointReceive tracked={.scope=scope,.packet=request.packet,
        .workspace=workspace,.workspace_capacity=sizeof(workspace),.consumer=consume_checkpoint,.context=&consumer};
    memset(workspace,0xa5,sizeof(workspace));
    CHECK(openiec61850_r_session_receiver_receive_checkpointed(receiver,layout.receiver_bytes,tracked)==OPENIEC61850_RSESSION_CONSUMER_REFUSED);
    CHECK(cleared_prefix(workspace,driver.length,sizeof(workspace)));
    OpenIec61850RSessionReplaySnapshot snapshot={0};
    CHECK(openiec61850_r_session_receiver_snapshot(receiver,layout.receiver_bytes,&snapshot)==0 && snapshot.has_highest==0);
    consumer.accept=1;
    CHECK(openiec61850_r_session_receiver_receive_checkpointed(receiver,layout.receiver_bytes,tracked)==0);
    CHECK(cleared_prefix(workspace,driver.length,sizeof(workspace)));
    CHECK(openiec61850_r_session_receiver_snapshot(receiver,layout.receiver_bytes,&snapshot)==0 && snapshot.highest==UINT32_MAX);
    CHECK(openiec61850_r_session_receiver_deinit(receiver,layout.receiver_bytes)==0);
    CHECK(openiec61850_r_session_receiver_init(receiver,layout.receiver_bytes,rx)==0);
    snapshot=consumer.saved;snapshot.protocol_version=1;
    CHECK(openiec61850_r_session_receiver_restore(receiver,layout.receiver_bytes,snapshot)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    snapshot=consumer.saved;snapshot.highest--;
    CHECK(openiec61850_r_session_receiver_restore_at_least(receiver,layout.receiver_bytes,snapshot,consumer.saved)==OPENIEC61850_STATUS_OPERATION_FAILED);
    CHECK(openiec61850_r_session_receiver_restore_at_least(receiver,layout.receiver_bytes,consumer.saved,consumer.saved)==0);
    CHECK(openiec61850_r_session_receiver_receive(receiver,layout.receiver_bytes,request)==OPENIEC61850_STATUS_OPERATION_FAILED && consumer.calls==2);
    scope.generation=2;
    CHECK(openiec61850_r_session_receiver_rekey(receiver,layout.receiver_bytes,scope,security)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    security.key=(OpenIec61850Bytes){new_key,sizeof(new_key)};
    OpenIec61850RSessionSenderEpoch epoch={.header=header,.security=security,.nonce_prefix={0}};
    epoch.header.sequence=0;
    CHECK(openiec61850_r_session_sender_rekey_reserved(sender,layout.sender_bytes,epoch,reserve_epoch,&epochs,&epoch_ready)==0&&epoch_ready==1&&epochs.last==2&&epochs.calls==3);
    CHECK(openiec61850_r_session_receiver_rekey(receiver,layout.receiver_bytes,scope,security)==0);
    request.scope=scope;
    CHECK(openiec61850_r_session_receiver_receive(receiver,layout.receiver_bytes,request)==OPENIEC61850_STATUS_OPERATION_FAILED);
    CHECK(openiec61850_r_session_sender_prepare(sender,layout.sender_bytes,&payload,1,scratch,sizeof(scratch),&written)==0);
    CHECK(openiec61850_r_session_sender_flush(sender,layout.sender_bytes,transmit,&driver,&sent)==0);
    OpenIec61850RSessionPoll poll={.scope=scope,.packet=scratch,.packet_capacity=sizeof(scratch),
        .workspace=workspace,.workspace_capacity=sizeof(workspace),.read=read_datagram,.read_context=&driver,
        .consumer=consume,.consumer_context=&consumer};
    OpenIec61850RSessionCheckpointPoll checkpoint_poll={.scope=scope,.packet=scratch,
        .packet_capacity=sizeof(scratch),.workspace=workspace,.workspace_capacity=sizeof(workspace),
        .read=read_datagram,.read_context=&driver,.consumer=consume_checkpoint,.consumer_context=&consumer};
    uint8_t received=9;
    CHECK(openiec61850_r_session_receiver_poll(receiver,layout.receiver_bytes,poll,scratch)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    CHECK(driver.read_calls==0);
    driver.ready=0;
    memset(workspace,0xa5,sizeof(workspace));
    CHECK(openiec61850_r_session_receiver_poll_checkpointed(receiver,layout.receiver_bytes,checkpoint_poll,&received)==0 && received==0);
    CHECK(cleared_prefix(workspace,0,sizeof(workspace)));
    received=9;driver.ready=-2;
    CHECK(openiec61850_r_session_receiver_poll(receiver,layout.receiver_bytes,poll,&received)==OPENIEC61850_STATUS_RESOURCE_LIMIT && received==9);
    driver.ready=-3;
    CHECK(openiec61850_r_session_receiver_poll(receiver,layout.receiver_bytes,poll,&received)==OPENIEC61850_STATUS_OPERATION_FAILED && received==9);
    CHECK(consumer.calls==2);
    driver.ready=1;consumer.accept=0;
    CHECK(openiec61850_r_session_receiver_poll_checkpointed(receiver,layout.receiver_bytes,checkpoint_poll,&received)==OPENIEC61850_RSESSION_CONSUMER_REFUSED && received==9);
    CHECK(cleared_prefix(workspace,driver.length,sizeof(workspace)));
    consumer.accept=1;
    CHECK(openiec61850_r_session_receiver_poll_checkpointed(receiver,layout.receiver_bytes,checkpoint_poll,&received)==0 && received==1);
    CHECK(cleared_prefix(workspace,driver.length,sizeof(workspace)));
    CHECK(consumer.saved.scope.generation==scope.generation && consumer.saved.highest==0);
    CHECK(openiec61850_r_session_receiver_poll(receiver,layout.receiver_bytes,poll,&received)==OPENIEC61850_STATUS_OPERATION_FAILED && received==1);
    CHECK(driver.read_calls==6 && consumer.calls==4);
    OpenIec61850RSessionReceiverInfo info={0};
    CHECK(openiec61850_r_session_receiver_info(receiver,layout.receiver_bytes,&info)==0 && info.has_highest==1 && info.highest==0);
    CHECK(openiec61850_r_session_sender_deinit(sender,layout.sender_bytes)==0);
    CHECK(openiec61850_r_session_receiver_deinit(receiver,layout.receiver_bytes)==0);
    #if !defined(OPENIEC61850_R_SESSION_LINK_PROBE)
    puts("NATIVE RSESSION PASS protected=1 retry=1 replay=1 rekey=1 old_key=1 exhaustion=1");
    puts("NATIVE RSESSION EPOCH PASS committed=2 would_block=1 no_retry_reservation=1");
    #endif
    return 0;
}
