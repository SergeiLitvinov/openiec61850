/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original caller-memory public-ABI consumer. No device or network access. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static _Alignas(64) unsigned char arena[5120];

static void publish_frames(int emit) {
    OpenIec61850GooseArenaLayout layout={0};
    assert(openiec61850_goose_arena_layout(&layout)==0&&layout.bytes<=sizeof arena);
    uint8_t workspace[OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],wire[1522],retry[1522];
    static const uint8_t data[]={0x83,1,0xff};
    const uint64_t now[]={0,3,14,16,66,67};
    for(unsigned mode=1;mode<=2;mode++) {
        OpenIec61850GooseArenaConfig config={.abi_version=1,.mode=mode,.configuration_revision=1,
            .minimum_interval_ms=1,.maximum_interval_ms=50,.time_allowed_to_live_multiplier=2};
        if(mode==1) {config.interval_count=4;config.intervals_ms[0]=3;config.intervals_ms[1]=11;config.intervals_ms[2]=2;config.intervals_ms[3]=50;}
        assert(openiec61850_goose_arena_init(arena,layout.bytes,config,0)==0);
        const char *reference=mode==1?"LD/LLN0$GO$curve":"LD/LLN0$GO$manual";
        OpenIec61850GoosePublishFrame frame={.destination={1,12,205,1,0,1},.source={2,0,0,0,0,1},.app_id=1,
            .control_block_reference={(const uint8_t*)reference,strlen(reference)},
            .data_set={(const uint8_t*)"LD/LLN0$set",sizeof "LD/LLN0$set"-1},
            .goose_id={(const uint8_t*)"txn",3},.has_goose_id=1,.data_entry_count=1,.all_data={data,sizeof data}};
        for(unsigned i=0;i<(mode==1?6u:3u);i++) {
            uint64_t time=mode==1?now[i]:(i==2?5:0);
            uint32_t manual_ttl=mode==1?0:(i==0?7:(i==1?19:1));
            if((mode==1&&i==5)||(mode==2&&i==2))assert(openiec61850_goose_arena_state_changed(arena,layout.bytes,time)==0);
            OpenIec61850GooseArenaResult pending={0},retained={0};
            assert(openiec61850_goose_arena_prepare(arena,layout.bytes,time,manual_ttl,&pending)==0&&pending.due==1);
            size_t length=77;
            assert(openiec61850_goose_arena_encode_frame(arena,layout.bytes,pending.ticket,frame,workspace,sizeof workspace,NULL,0,&length)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
            assert(length>26&&length<=sizeof wire);
            assert(openiec61850_goose_arena_prepare(arena,layout.bytes,UINT64_MAX,99,&retained)==0&&retained.ticket==pending.ticket);
            assert(openiec61850_goose_arena_encode_frame(arena,layout.bytes,pending.ticket,frame,workspace,sizeof workspace,wire,sizeof wire,&length)==0);
            size_t retry_length=0;
            assert(openiec61850_goose_arena_encode_frame(arena,layout.bytes,pending.ticket,frame,workspace,sizeof workspace,retry,sizeof retry,&retry_length)==0);
            assert(retry_length==length&&!memcmp(wire,retry,length));
            OpenIec61850GooseDecodeConfig limits={1522,1492,256,256,1400};
            OpenIec61850GooseData entry={0};OpenIec61850GooseFrame decoded={0};
            assert(openiec61850_goose_decode_frame(limits,wire,length,&entry,1,&decoded)==0);
            assert(decoded.state_number==pending.state_number&&decoded.sequence_number==pending.sequence_number);
            assert(decoded.time_allowed_to_live_ms==pending.time_allowed_to_live_ms&&decoded.data_entry_count==1);
            if(emit) { putchar(mode==1?'C':'M');putchar(' ');for(size_t n=0;n<length;n++)printf("%02x",wire[n]);putchar('\n'); }
            assert(openiec61850_goose_arena_commit(arena,layout.bytes,pending.ticket,1)==0);
            assert(openiec61850_goose_arena_encode_frame(arena,layout.bytes,pending.ticket,frame,workspace,sizeof workspace,wire,sizeof wire,&length)==OPENIEC61850_STATUS_INVALID_STATE);
        }
        assert(openiec61850_goose_arena_deinit(arena,layout.bytes)==0);
    }
}

struct mock_driver { const uint8_t *expected; size_t length; unsigned calls; };
static intptr_t driver_send(void *context,const uint8_t *wire,size_t length) {
    struct mock_driver *driver=context;
    if(length!=driver->length||memcmp(wire,driver->expected,length))return -2;
    return ++driver->calls==1?-1:(intptr_t)length;
}
static void flush_bound_frame(void) {
    OpenIec61850GooseArenaLayout layout={0};
    assert(openiec61850_goose_arena_bound_frame_layout(&layout)==0&&layout.bytes<=sizeof arena);
    OpenIec61850GooseArenaConfig config={.abi_version=1,.configuration_revision=1,
        .minimum_interval_ms=1,.maximum_interval_ms=50,.time_allowed_to_live_multiplier=2};
    assert(openiec61850_goose_arena_retained_init(arena,layout.bytes,config,0)==0);
    OpenIec61850GooseFramePlan plan={.destination={1,12,205,1,0,1},.source={2,0,0,0,0,1},.app_id=1,
        .configuration_revision=1,.control_block_reference="LD/LLN0$GO$g",.data_set="LD/LLN0$set",
        .reference_lengths={sizeof "LD/LLN0$GO$g"-1,sizeof "LD/LLN0$set"-1,0}};
    assert(openiec61850_goose_arena_bind_frame_plan(arena,layout.bytes,&plan)==0);
    OpenIec61850GoosePublishFrame frame={0};
    assert(openiec61850_goose_frame_plan_view(&plan,&frame)==0);
    static const uint8_t data[]={0x83,1,0xff};
    OpenIec61850GoosePayload sample={.data={data,sizeof data},.count=1};
    OpenIec61850GooseArenaResult ticket={0};
    assert(openiec61850_goose_arena_prepare_retained(arena,layout.bytes,0,0,sample,&ticket)==0);
    uint8_t workspace[OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],wire[1522];size_t length=0;
    assert(openiec61850_goose_arena_encode_frame(arena,layout.bytes,ticket.ticket,frame,workspace,sizeof workspace,wire,sizeof wire,&length)==0);
    struct mock_driver driver={wire,length,0};
    uint8_t sent=77;
    assert(openiec61850_goose_arena_flush_bound_frame(arena,layout.bytes,ticket.ticket,workspace,sizeof workspace,driver_send,&driver,&sent)==0&&sent==0);
    assert(openiec61850_goose_arena_flush_bound_frame(arena,layout.bytes,ticket.ticket,workspace,sizeof workspace,driver_send,&driver,&sent)==0&&sent==1);
    assert(openiec61850_goose_arena_flush_bound_frame(arena,layout.bytes,ticket.ticket,workspace,sizeof workspace,driver_send,&driver,&sent)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(driver.calls==2);
    assert(openiec61850_goose_arena_deinit(arena,layout.bytes)==0);
}

int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--frames")) {publish_frames(1);return 0;}
    assert(argc==1);
    flush_bound_frame();
    assert(openiec61850_build_features()==(OPENIEC61850_BUILD_CALLER_SNTP|OPENIEC61850_BUILD_CALLER_GOOSE));
    OpenIec61850GooseArenaLayout layout={0};
    assert(openiec61850_goose_arena_layout(&layout)==0);
    assert(layout.bytes<=sizeof arena && layout.alignment<=64);
    OpenIec61850GooseArenaConfig config={0};
    config.abi_version=OPENIEC61850_ABI_VERSION_1;
    config.configuration_revision=17;
    config.minimum_interval_ms=1;
    config.maximum_interval_ms=50;
    config.time_allowed_to_live_multiplier=3;
    config.mode=1;
    config.interval_count=4;
    config.intervals_ms[0]=3; config.intervals_ms[1]=11;
    config.intervals_ms[2]=2; config.intervals_ms[3]=50;
    assert(openiec61850_goose_arena_init(arena,layout.bytes,config,0)==0);
    const uint64_t now[]={0,3,14,16,66};
    const uint32_t ttl[]={9,33,6,150,150};
    for(unsigned i=0;i<5;i++) {
        OpenIec61850GooseArenaResult first={0},retry={0};
        assert(openiec61850_goose_arena_prepare(arena,layout.bytes,now[i],0,&first)==0);
        assert(first.due==1 && first.sequence_number==i && first.state_number==1);
        assert(first.configuration_revision==17 && first.time_allowed_to_live_ms==ttl[i]);
        assert(openiec61850_goose_arena_prepare(arena,layout.bytes,UINT64_MAX,99,&retry)==0);
        assert(retry.ticket==first.ticket && retry.sequence_number==first.sequence_number);
        assert(openiec61850_goose_arena_state_changed(arena,layout.bytes,now[i])==OPENIEC61850_STATUS_INVALID_STATE);
        assert(openiec61850_goose_arena_commit(arena,layout.bytes,first.ticket,0)==0);
        assert(openiec61850_goose_arena_prepare(arena,layout.bytes,now[i],0,&retry)==0);
        assert(retry.ticket>first.ticket && retry.sequence_number==first.sequence_number);
        assert(openiec61850_goose_arena_commit(arena,layout.bytes,first.ticket,1)==OPENIEC61850_STATUS_INVALID_STATE);
        assert(openiec61850_goose_arena_commit(arena,layout.bytes,retry.ticket,1)==0);
    }
    assert(openiec61850_goose_arena_deinit(arena,layout.bytes)==0);
    config.mode=2; config.interval_count=0; memset(config.intervals_ms,0,sizeof config.intervals_ms);
    assert(openiec61850_goose_arena_init(arena,layout.bytes,config,0)==0);
    OpenIec61850GooseArenaResult result={0};
    assert(openiec61850_goose_arena_prepare(arena,layout.bytes,0,7,&result)==0);
    assert(result.scheduled==0 && result.next_due_ms==0 && result.time_allowed_to_live_ms==7);
    assert(openiec61850_goose_arena_commit(arena,layout.bytes,result.ticket,1)==0);
    assert(openiec61850_goose_arena_state_changed(arena,layout.bytes,1)==0);
    assert(openiec61850_goose_arena_prepare(arena,layout.bytes,1,19,&result)==0);
    assert(result.state_number==2 && result.sequence_number==0 && result.time_allowed_to_live_ms==19);
    assert(openiec61850_goose_arena_prepare(arena,layout.bytes,1,19,(void*)arena)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_goose_arena_deinit(arena,layout.bytes)==0);
    assert(openiec61850_goose_arena_state_changed(arena,layout.bytes,1)==OPENIEC61850_STATUS_INVALID_STATE);
    publish_frames(0);
    puts("NATIVE CALLER GOOSE PASS curve=1 manual=1 retry=1 tickets=1 alias=1");
    return 0;
}
