/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Private native test helper, independently authored against the public C header. */
static const uint8_t vector_name[]="PeerLD0/LLN0.Vector.setVal";
static const uint8_t profile_name[]="PeerLD0/LLN0.Profile.setVal";
static const uint8_t vector_initial[]={0xa1,9,0x85,1,11,0x85,1,12,0x85,1,13};
static const uint8_t vector_active[]={0xa1,9,0x85,1,21,0x85,1,22,0x85,1,23};
static const uint8_t vector_staged[]={0xa1,9,0x85,1,31,0x85,1,32,0x85,1,33};
static const uint8_t vector_final[]={0xa1,9,0x85,1,66,0x85,1,77,0x85,1,33};
static const uint8_t range_final[]={0xa1,6,0x85,1,66,0x85,1,77};
static const uint8_t profile_initial[]={0xa2,6,0x85,1,5,0x83,1,0};
static const uint8_t profile_active[]={0xa2,6,0x85,1,9,0x83,1,0xff};
static const uint8_t profile_staged[]={0xa2,6,0x85,1,8,0x83,1,0xff};
static const uint8_t profile_final[]={0xa2,6,0x85,1,8,0x83,1,0};

static OpenIec61850ArenaMember root_member(const uint8_t *name,const char *fc)
{
    OpenIec61850ArenaMember member={0};
    member.reference=name; member.reference_length=strlen((const char*)name);
    member.fc[0]=(uint8_t)fc[0]; member.fc[1]=(uint8_t)fc[1];
    return member;
}
static OpenIec61850ArenaValue compound(uint32_t kind,const uint8_t *bytes,size_t size)
{
    OpenIec61850ArenaValue value={0}; value.kind=kind; value.bytes=bytes; value.length=size;
    return value;
}
static void select_root(struct client *c,size_t index,uint64_t generation)
{
    OpenIec61850ArenaSettingSnapshotProgress captured={0}; size_t before=c->io_calls;
    assert(openiec61850_arena_client_setting_snapshot_select(c->arena,REGION_BYTES,now_ms(),index,&captured)==0);
    assert(captured.published && captured.active==index && captured.generation==generation && captured.guarded);
    assert(c->io_calls==before);
}
static int checked_value(struct client *c,OpenIec61850ArenaMember member,OpenIec61850ArenaValue value,
                         uint32_t operation,OpenIec61850ArenaAccessResult *result,uint8_t *bytes,size_t capacity)
{
    OpenIec61850ArenaSettingSessionProgress progress={0};
    assert(openiec61850_arena_client_setting_session_value(c->arena,REGION_BYTES,now_ms(),c->next_id++,operation,
        member,value,&progress)==0);
    assert(progress.has_pending && progress.invoke_id==c->next_id-1);
    assert(wait_event(c,2)==0);
    if(operation==2) {
        int status=openiec61850_arena_client_setting_session_accept(c->arena,REGION_BYTES,now_ms(),&progress);
        if(status) fprintf(stderr,"SGCB write refused: reference=%.*s selection=%u index=%u status=%d invoke=%u phase=%u\n",
            (int)member.reference_length,member.reference,member.selection,(unsigned)member.index,status,
            progress.invoke_id,progress.phase);
        return status;
    }
    int status=openiec61850_arena_client_setting_session_take_value(c->arena,REGION_BYTES,now_ms(),bytes,capacity,result);
    assert(result->invoke_id==c->next_id-1);
    return status;
}
static void stage_value(struct client *c,OpenIec61850ArenaMember member,OpenIec61850ArenaValue value)
{
    assert(checked_value(c,member,value,2,NULL,NULL,0)==0);
}
static void read_compound(struct client *c,OpenIec61850ArenaMember member,uint32_t kind,const uint8_t *expected,size_t length)
{
    OpenIec61850ArenaValue zero={0}; OpenIec61850ArenaAccessResult result={0}; uint8_t bytes[512];
    assert(checked_value(c,member,zero,1,&result,bytes,sizeof(bytes))==0 && !result.failed);
    assert(result.value.kind==kind && result.value.length==length && memcmp(result.value.bytes,expected,length)==0);
}
static void generic_compound(struct client *c,const uint8_t *name,uint32_t kind,const uint8_t *expected,size_t length)
{
    OpenIec61850ArenaAccessResult result={0}; uint8_t bytes[512];
    assert(openiec61850_arena_client_read(c->arena,REGION_BYTES,c->next_id++,c->deadline,name,strlen((const char*)name),committed)==0);
    assert(wait_event(c,2)==0);
    assert(openiec61850_arena_client_take_access(c->arena,REGION_BYTES,now_ms(),bytes,sizeof(bytes),&result)==0);
    assert(result.invoke_id==c->next_id-1 && !result.failed && result.value.kind==kind);
    assert(result.value.length==length && memcmp(result.value.bytes,expected,length)==0);
}
static void aggregate_profile(unsigned port,const char *mode)
{
    int commit=!strcmp(mode,"aggregate-confirm"), discard=!strcmp(mode,"aggregate-release");
    int expired=!strcmp(mode,"aggregate-expire-confirm"), lease_lost=!strcmp(mode,"aggregate-engineering-loss");
    int lost_confirm=!strcmp(mode,"aggregate-lost-confirm-ack"), lost_release=!strcmp(mode,"aggregate-lost-release-ack");
    int all_denied=!strcmp(mode,"aggregate-all-denied");
    assert(commit || discard || expired || lease_lost || lost_confirm || lost_release || all_denied);
    struct client original; connect_client(&original,port,0);
    OpenIec61850ArenaSettingSessionConfig config=edit_config; config.maximum_writes=5;
    OpenIec61850ArenaSettingSessionProgress progress={0};
    assert(openiec61850_arena_client_setting_session_begin(original.arena,REGION_BYTES,now_ms(),original.deadline,config,sgcb,sizeof(sgcb)-1)==0);
    OpenIec61850ArenaSettingEngineering guard={&original,evidence,{original.epoch,1}};
    assert(openiec61850_arena_client_setting_session_engineering(original.arena,REGION_BYTES,guard)==0);
    assert(next(&original,&progress)==0); assert(next(&original,&progress)==0);
    assert(next(&original,&progress)==0 && progress.phase==4);
    OpenIec61850ArenaMember roots[]={root_member(setting,"SG"),root_member(setting,"SE"),
        root_member(vector_name,"SG"),root_member(vector_name,"SE"),root_member(profile_name,"SG"),root_member(profile_name,"SE")};
    OpenIec61850ArenaSettingSnapshotProgress snapshot={0};
    OpenIec61850ArenaMember roster[6]; uint8_t names[6][64];
    for(size_t i=0;i<6;i++) {
        assert(roots[i].reference_length<sizeof(names[i]));
        memcpy(names[i],roots[i].reference,roots[i].reference_length);
        roster[i]=roots[i]; roster[i].reference=names[i];
    }
    size_t before=original.io_calls;
    assert(openiec61850_arena_client_setting_snapshot_begin(original.arena,REGION_BYTES,now_ms(),roster,6,7,&snapshot)==0);
    assert(!snapshot.published && snapshot.roots==6 && snapshot.captured==0 && snapshot.guarded);
    memset(names,'x',sizeof(names)); memset(roster,0,sizeof(roster));
    assert(original.io_calls==before);
    for(unsigned pass=0;pass<(commit?2u:1u);pass++) {
      if(pass) {
        before=original.io_calls;
        assert(openiec61850_arena_client_setting_snapshot_begin(original.arena,REGION_BYTES,now_ms(),roots,6,7,&snapshot)==6);
        memcpy(roster,roots,sizeof(roster));
        roster[5]=roots[0];
        assert(openiec61850_arena_client_setting_snapshot_begin(original.arena,REGION_BYTES,now_ms(),roster,6,8,&snapshot)==1);
        assert(openiec61850_arena_client_setting_snapshot_inspect(original.arena,REGION_BYTES,&snapshot)==0);
        assert(snapshot.generation==7 && snapshot.published && snapshot.captured==6);
        assert(openiec61850_arena_client_setting_snapshot_begin(original.arena,REGION_BYTES,now_ms(),roots,6,8,&snapshot)==0);
        assert(snapshot.generation==8 && !snapshot.published && !snapshot.captured && !snapshot.retained_bytes);
        assert(original.io_calls==before);
      }
      for(size_t i=0;i<6;i++) {
        assert(openiec61850_arena_client_setting_snapshot_select(original.arena,REGION_BYTES,now_ms(),0,&snapshot)==6);
        assert(openiec61850_arena_client_setting_session_command(original.arena,REGION_BYTES,now_ms(),original.next_id,1,0,&progress)==6);
        assert(openiec61850_arena_client_setting_snapshot_next(original.arena,REGION_BYTES,now_ms(),original.next_id++,&progress)==0);
        if(pass && !i)
            assert(openiec61850_arena_client_setting_snapshot_begin(original.arena,REGION_BYTES,now_ms(),roots,6,9,&snapshot)==6);
        assert(wait_event(&original,2)==0);
        assert(openiec61850_arena_client_setting_session_accept(original.arena,REGION_BYTES,now_ms(),&progress)==0);
        assert(openiec61850_arena_client_setting_snapshot_inspect(original.arena,REGION_BYTES,&snapshot)==0);
        assert(snapshot.generation==7+pass && snapshot.captured==i+1 && snapshot.published==(i==5 ? 1u : 0u));
      }
    }
    assert(snapshot.retained_bytes>0 && snapshot.retained_bytes<=6*config.maximum_schema_bytes);
    select_root(&original,2,snapshot.generation); read_compound(&original,roots[2],1,vector_active,sizeof(vector_active));
    before=original.io_calls;
    assert(openiec61850_arena_client_setting_session_value(original.arena,REGION_BYTES,now_ms(),original.next_id,2,
        roots[2],compound(1,vector_staged,sizeof(vector_staged)),&progress)==1);
    assert(original.io_calls==before);
    select_root(&original,3,snapshot.generation); read_compound(&original,roots[3],1,vector_initial,sizeof(vector_initial));
    OpenIec61850ArenaMember middle=roots[3]; middle.selection=1; middle.index=1;
    OpenIec61850ArenaMember range=roots[3]; range.selection=2; range.index=0; range.count=2;
    OpenIec61850ArenaValue value={0}; value.kind=6; value.unsigned_value=77;
    before=original.io_calls;
    assert(openiec61850_arena_client_setting_session_value(original.arena,REGION_BYTES,now_ms(),original.next_id,2,middle,value,&progress)==1);
    assert(original.io_calls==before && progress.writes_admitted==0);
    stage_value(&original,roots[3],compound(1,vector_staged,sizeof(vector_staged)));
    value.kind=5; value.unsigned_value=0; value.signed_value=77; stage_value(&original,middle,value);
    stage_value(&original,range,compound(1,range_final,sizeof(range_final)));
    read_compound(&original,range,1,range_final,sizeof(range_final));
    if(!all_denied) {
        read_compound(&original,roots[3],1,vector_final,sizeof(vector_final));
        select_root(&original,5,snapshot.generation); stage_value(&original,roots[5],compound(2,profile_staged,sizeof(profile_staged)));
        OpenIec61850ArenaMember enabled=roots[5]; enabled.selection=4;
        enabled.component=(const uint8_t*)"enabled"; enabled.component_length=7;
        memset(&value,0,sizeof(value)); value.kind=3; stage_value(&original,enabled,value);
        read_compound(&original,roots[5],2,profile_final,sizeof(profile_final));
        select_root(&original,2,snapshot.generation); read_compound(&original,roots[2],1,vector_active,sizeof(vector_active));
        select_root(&original,4,snapshot.generation); read_compound(&original,roots[4],2,profile_active,sizeof(profile_active));
        select_root(&original,3,snapshot.generation);
        value.kind=5; value.signed_value=77;
        before=original.io_calls;
        assert(openiec61850_arena_client_setting_session_value(original.arena,REGION_BYTES,now_ms(),original.next_id,2,
            middle,value,&progress)==6);
        assert(original.io_calls==before);
    }
    assert(openiec61850_arena_client_setting_session_inspect(original.arena,REGION_BYTES,&progress)==0);
    assert(progress.writes_admitted==(all_denied ? 3u : 5u));
    if(all_denied) {
        OpenIec61850ArenaMember all=roots[3]; all.selection=3;
        OpenIec61850ArenaValue zero={0}; OpenIec61850ArenaAccessResult result={0}; uint8_t bytes[512];
        assert(checked_value(&original,all,zero,1,&result,bytes,sizeof(bytes))==0);
        assert(result.failed && result.access_error==10);
    } else if(lease_lost) {
        original.lease_live=0;
        assert(openiec61850_arena_client_setting_snapshot_inspect(original.arena,REGION_BYTES,&snapshot)==8 && !snapshot.published);
        original.lease_live=1;
        assert(openiec61850_arena_client_setting_snapshot_inspect(original.arena,REGION_BYTES,&snapshot)==8 && !snapshot.published);
        assert(openiec61850_arena_client_setting_snapshot_select(original.arena,REGION_BYTES,now_ms(),0,&snapshot)==8);
    } else {
        if(expired) pause_ms(1300);
        if(lost_confirm || lost_release) original.withhold=1;
        int accepted=command(&original,discard || lost_release ? 2 : 1,&progress);
        if(expired) assert(accepted==8 && progress.has_access_error && progress.phase==14);
        else if(lost_confirm || lost_release) {
            assert(accepted==8 && original.drained);
            assert(openiec61850_arena_client_setting_session_inspect(original.arena,REGION_BYTES,&progress)==0);
            assert(progress.has_pending && progress.invoke_id==original.next_id-1 && !progress.confirmed);
        } else {
            assert(accepted==0); assert(next(&original,&progress)==0);
            if(progress.phase==10) { assert(command(&original,2,&progress)==0); assert(next(&original,&progress)==0); }
            assert(progress.phase==13 && progress.confirmed==(commit ? 1u : 0u));
        }
    }
    before=original.io_calls;
    if(!commit && !discard) {
        assert(openiec61850_arena_client_setting_session_cancel(original.arena,REGION_BYTES,&progress)==0);
        assert(progress.phase==14 && !progress.has_pending && progress.selection_possible && !progress.confirmed);
    }
    assert(openiec61850_arena_client_setting_session_end(original.arena,REGION_BYTES,commit || discard ? 0 : 1,&progress)==0);
    assert(original.io_calls==before); end_client(&original);
    struct client observer; connect_client(&observer,port,1);
    OpenIec61850ArenaSettingGroupStatus status={0};
    assert(openiec61850_arena_client_read_setting_group(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,sgcb,sizeof(sgcb)-1,1)==0);
    assert(wait_event(&observer,2)==0);
    assert(openiec61850_arena_client_take_setting_group(observer.arena,REGION_BYTES,now_ms(),&status)==0);
    assert(status.active_group==2 && status.edit_group==0);
    assert(openiec61850_arena_client_command_setting_group(observer.arena,REGION_BYTES,observer.next_id++,observer.deadline,sgcb,sizeof(sgcb)-1,1,1)==0);
    assert(wait_event(&observer,2)==0); (void)take_access(&observer);
    int applied=commit || lost_confirm;
    generic_compound(&observer,vector_name,1,applied ? vector_final : vector_initial,sizeof(vector_initial));
    generic_compound(&observer,profile_name,2,applied ? profile_final : profile_initial,sizeof(profile_initial));
    end_client(&observer);
    printf("NATIVE SGCB %s: six copied roots, selected index/range/component, guarded aggregate recovery passed\n",mode);
}
