/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original independent consumer of the library's public copied engineering-graph declarations. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int32_t no_accept(void *context,OpenIec61850Transport *out){(void)context;(void)out;return 0;}
static void no_destroy(void *context){(void)context;}
static uint64_t clock_now(void *context){(void)context;return 1;}
static uint8_t admit(void *context,const uint8_t *peer,size_t length){(void)context;(void)peer;(void)length;return 1;}
static uint8_t authorize(void *context,uint64_t association,uint32_t operation,const uint8_t *name,size_t length){(void)context;(void)association;(void)operation;(void)name;(void)length;return 1;}
static const char source[]="\xef\xbb\xbf"
    "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\"><Header id=\"native-engineering\"/>"
    "<Communication><SubNetwork name=\"lan\"><ConnectedAP iedName=\"IED\" apName=\"AP\"><GSE ldInst=\"LD\" cbName=\"goose\"><Address><P type=\"MAC-Address\">01-0c-cd-01-00-01</P><P type=\"APPID\">1001</P></Address></GSE></ConnectedAP></SubNetwork></Communication>"
    "<IED name=\"IED\"><AccessPoint name=\"AP\"><Server><LDevice inst=\"LD\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"T\">"
    "<DataSet name=\"events\"><FCDA ldInst=\"LD\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/>"
    "<FCDA ldInst=\"LD\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"q\" fc=\"ST\"/></DataSet>"
    "<ReportControl name=\"report\" datSet=\"events\" confRev=\"1\" buffered=\"false\" indexed=\"false\"/><GSEControl name=\"goose\" appID=\"goose-stream\" datSet=\"events\" confRev=\"1\"/></LN0></LDevice></Server>"
    "<LN lnClass=\"XCBR\" inst=\"1\" lnType=\"C\"><Inputs><ExtRef intAddr=\"unbound &amp; original\"/>"
    "<ExtRef iedName=\"IED\" ldInst=\"LD\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/>"
    "<ExtRef iedName=\"IED\" ldInst=\"LD\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"GOOSE\" srcCBName=\"goose\"/></Inputs></LN>"
    "</AccessPoint></IED><DataTypeTemplates><LNodeType id=\"T\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"SPS\"/></LNodeType>"
    "<LNodeType id=\"C\" lnClass=\"XCBR\"/><DOType id=\"SPS\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/><DA name=\"q\" bType=\"Quality\" fc=\"ST\"/></DOType></DataTypeTemplates></SCL>";
static OpenIec61850GooseFrame timing_frame(OpenIec61850L2Publisher *publisher) {
    uint8_t frame[2048];size_t length=0;
    assert(openiec61850_l2_publisher_frame(publisher,frame,sizeof frame,&length)==0&&length>14);
    OpenIec61850GooseDecodeConfig limits={2048,1492,129,8,1400};
    OpenIec61850GooseData entries[8];OpenIec61850GooseFrame decoded={0};
    assert(openiec61850_goose_decode_frame(limits,frame,length,entries,8,&decoded)==0);
    assert(decoded.configuration_revision==1&&decoded.data_entry_count==2);
    return decoded;
}
static void project_goose_frame(OpenIec61850SclEngineering *graph,size_t index) {
    OpenIec61850SclGooseFrameSelection select={.control_index=index,.communication_index=SIZE_MAX,.source={2,0,0,0,0,1}};
    OpenIec61850GooseFramePlan plan={0};
    assert(openiec61850_scl_engineering_project_goose_frame(graph,select,&plan)==0);
    assert(plan.app_id==0x1001&&plan.configuration_revision==1&&plan.has_vlan==0);
    const uint8_t destination[]={1,12,205,1,0,1};
    assert(!memcmp(plan.destination,destination,sizeof destination));
    OpenIec61850GoosePublishFrame frame={0};
    assert(openiec61850_goose_frame_plan_view(&plan,&frame)==0);
    assert(frame.control_block_reference.length==sizeof "IEDLD/LLN0$GO$goose"-1);
    assert(!memcmp(frame.control_block_reference.data,"IEDLD/LLN0$GO$goose",frame.control_block_reference.length));
    assert(frame.data_set.length==sizeof "IEDLD/LLN0$events"-1);
    assert(!memcmp(frame.data_set.data,"IEDLD/LLN0$events",frame.data_set.length));
    assert(frame.goose_id.length==sizeof "goose-stream"-1);
    assert(!memcmp(frame.goose_id.data,"goose-stream",frame.goose_id.length));
    select.communication_index=1;
    assert(openiec61850_scl_engineering_project_goose_frame(graph,select,&plan)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(plan.app_id==0x1001&&plan.configuration_revision==1);
    union { max_align_t align; uint8_t bytes[5120]; } arena;
    OpenIec61850GooseArenaLayout layout={0};
    assert(openiec61850_goose_arena_bound_frame_layout(&layout)==0&&layout.bytes<=sizeof arena.bytes);
    OpenIec61850GooseArenaConfig config={.abi_version=1,.configuration_revision=2,
      .minimum_interval_ms=1,.maximum_interval_ms=10,.time_allowed_to_live_multiplier=2};
    assert(openiec61850_goose_arena_retained_init(arena.bytes,layout.bytes,config,0)==0);
    assert(openiec61850_goose_arena_bind_frame_plan(arena.bytes,layout.bytes,&plan)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_goose_arena_deinit(arena.bytes,layout.bytes)==0);
    config.configuration_revision=plan.configuration_revision;
    assert(openiec61850_goose_arena_retained_init(arena.bytes,layout.bytes,config,0)==0);
    assert(openiec61850_goose_arena_bind_frame_plan(arena.bytes,layout.bytes,&plan)==0);
    static const uint8_t value[]={0x83,1,0xff};
    OpenIec61850GoosePayload sample={.data={value,sizeof value},.count=1};
    OpenIec61850GooseArenaResult ticket={0};
    assert(openiec61850_goose_arena_prepare_retained(arena.bytes,layout.bytes,0,0,sample,&ticket)==0);
    uint8_t scratch[OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],wire[1522];size_t length=0;
    assert(openiec61850_goose_arena_encode_frame(arena.bytes,layout.bytes,ticket.ticket,frame,scratch,sizeof scratch,wire,sizeof wire,&length)==0);
    OpenIec61850GooseDecodeConfig limits={1522,1492,256,256,1400};
    OpenIec61850GooseData entry={0};OpenIec61850GooseFrame decoded={0};
    assert(openiec61850_goose_decode_frame(limits,wire,length,&entry,1,&decoded)==0);
    assert(decoded.app_id==plan.app_id&&decoded.configuration_revision==plan.configuration_revision);
    assert(openiec61850_goose_arena_deinit(arena.bytes,layout.bytes)==0);
}
static void timing_publishers(OpenIec61850SclEngineering *graph,OpenIec61850SclEngineering *foreign,
    OpenIec61850PublisherConfig config) {
    for(unsigned mode=1;mode<=2;mode++) {
        OpenIec61850SclEngineeringModelSelection selected={{(const uint8_t*)"IED",3},{(const uint8_t*)"AP",2}};
        OpenIec61850Listener listener={NULL,no_accept,no_destroy};OpenIec61850Clock local_clock={NULL,clock_now};
        OpenIec61850ServerCallbacks callbacks={NULL,admit,authorize};
        OpenIec61850IedServer *server=NULL;OpenIec61850L2Publisher *publisher=NULL;
        assert(openiec61850_scl_engineering_ied_server_create_transport(graph,selected,listener,local_clock,1,callbacks,&server)==0);
        OpenIec61850PublisherGooseTiming timing={.mode=mode,.time_allowed_to_live_multiplier=3};
        if(mode==1) { timing.interval_count=4; timing.intervals_ms[0]=3;timing.intervals_ms[1]=11;timing.intervals_ms[2]=2;timing.intervals_ms[3]=50; }
        assert(openiec61850_scl_engineering_l2_publisher_create_timing(server,foreign,config,timing,0,&publisher)==OPENIEC61850_STATUS_INVALID_STATE&&publisher==NULL);
        OpenIec61850PublisherGooseTiming invalid=timing; invalid.interval_count=33;
        assert(openiec61850_scl_engineering_l2_publisher_create_timing(server,graph,config,invalid,0,&publisher)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&publisher==NULL);
        assert(openiec61850_scl_engineering_l2_publisher_create_timing(server,graph,config,timing,0,&publisher)==0);
        memset(&timing,0,sizeof timing); /* no descriptor/curve pointer is retained */
        assert(openiec61850_l2_publisher_check_engineering(publisher,graph)==0);
        assert(openiec61850_l2_publisher_set_enabled(publisher,server,1)==0);
        if(mode==1) {
            assert(openiec61850_l2_publisher_prepare_manual(publisher,server,0,7)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
            const uint64_t now[]={0,3,14,16,66};const uint32_t ttl[]={9,33,6,150,150};
            for(unsigned i=0;i<5;i++) {
                assert(openiec61850_l2_publisher_prepare(publisher,server,now[i],NULL,NULL)==0);
                OpenIec61850GooseFrame first=timing_frame(publisher);
                assert(first.state_number==1&&first.sequence_number==i&&first.time_allowed_to_live_ms==ttl[i]);
                assert(openiec61850_l2_publisher_prepare(publisher,server,UINT64_MAX,NULL,NULL)==0);
                assert(timing_frame(publisher).sequence_number==i);
                assert(openiec61850_l2_publisher_commit(publisher,0)==0);
                assert(openiec61850_l2_publisher_prepare(publisher,server,now[i],NULL,NULL)==0);
                assert(timing_frame(publisher).sequence_number==i);
                assert(openiec61850_l2_publisher_commit(publisher,1)==0);
            }
        } else {
            assert(openiec61850_l2_publisher_prepare(publisher,server,0,NULL,NULL)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
            assert(openiec61850_l2_publisher_prepare_manual(publisher,server,0,0)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
            for(unsigned i=0;i<2;i++) {
                uint32_t ttl=i?19:7;
                assert(openiec61850_l2_publisher_prepare_manual(publisher,server,0,ttl)==0);
                OpenIec61850GooseFrame first=timing_frame(publisher);
                assert(first.state_number==1&&first.sequence_number==i&&first.time_allowed_to_live_ms==ttl);
                assert(openiec61850_l2_publisher_prepare_manual(publisher,server,UINT64_MAX,99)==0);
                assert(timing_frame(publisher).time_allowed_to_live_ms==ttl);
                assert(openiec61850_l2_publisher_commit(publisher,0)==0);
                assert(openiec61850_l2_publisher_prepare_manual(publisher,server,0,ttl)==0);
                assert(timing_frame(publisher).sequence_number==i);
                assert(openiec61850_l2_publisher_commit(publisher,1)==0);
            }
        }
        openiec61850_l2_publisher_destroy(publisher);openiec61850_ied_server_destroy(server);
    }
}
static OpenIec61850SclEngineeringNode node(OpenIec61850SclEngineering *graph,size_t index)
{ OpenIec61850SclEngineeringNode row={0};assert(openiec61850_scl_engineering_node(graph,index,&row)==0);return row; }
static size_t entry(OpenIec61850SclEngineering *graph,uint32_t kind,size_t index,size_t subindex)
{ size_t id=SIZE_MAX;assert(openiec61850_scl_engineering_entry_node(graph,kind,index,subindex,&id)==0);return id; }
static void source_candidates(OpenIec61850SclEngineering *graph,size_t member,size_t target)
{
    size_t rows[2]={77,88};
    OpenIec61850SclSourceLogicalNodePage page={0};
    OpenIec61850SclEngineeringInfo info={0};
    OpenIec61850SclEngineeringOperation control={NULL,1000000,0};
    OpenIec61850SclSourceLogicalNodeOutput output={rows,1,&page,&info};
    assert(openiec61850_scl_engineering_source_logical_node_candidates(graph,member,0,control,output)==0);
    assert(page.total==1&&page.copied==1&&page.link.state==0&&page.link.logical_node==target);
    assert(rows[0]==target&&rows[1]==88);
    output.rows=NULL;output.capacity=0;
    assert(openiec61850_scl_engineering_source_logical_node_candidates(graph,member,0,control,output)==0);
    assert(page.total==1&&page.copied==0&&page.link.logical_node==target);
    output.rows=rows;output.capacity=1;
    assert(openiec61850_scl_engineering_source_logical_node_candidates(graph,member,SIZE_MAX,control,output)==0);
    assert(page.total==1&&page.copied==0&&rows[0]==target&&rows[1]==88);
    control.max_work_units=1;
    assert(openiec61850_scl_engineering_source_logical_node_candidates(graph,member,0,control,output)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(info.diagnostic==7&&page.total==1&&page.copied==0&&rows[0]==target&&rows[1]==88);
}
int main(void)
{
    OpenIec61850SclEngineeringConfig config={0};
    config.core=(OpenIec61850SclConfig){.compatibility_policy=OPENIEC61850_SCL_POLICY_EXACT,.edition=OPENIEC61850_SCL_EDITION_2_1,
        .max_document_octets=65536,.max_depth=64,.max_attributes=64,.max_name_octets=256,.max_text_octets=65536,
        .max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
    config.document_kind=2;config.max_nodes=4096;
    uint8_t *input=malloc(sizeof source-1);assert(input);memcpy(input,source,sizeof source-1);
    OpenIec61850SclEngineering *graph=NULL;OpenIec61850SclEngineeringInfo info={0};
    OpenIec61850SclEngineeringOperation operation={.max_work_units=128000000};
    assert(openiec61850_scl_engineering_create_cancellable(config,(OpenIec61850Bytes){input,sizeof source-1},operation,&graph,&info)==0&&graph);
    memset(input,0,sizeof source-1);free(input);
    assert(info.inputs==3&&info.data_sets==1&&info.controls==2&&info.nodes>10);
    OpenIec61850SclEngineering *unchanged=graph;OpenIec61850SclEngineeringInfo failure={0};
    operation.max_work_units=1;
    assert(openiec61850_scl_engineering_create_cancellable(config,(OpenIec61850Bytes){(const uint8_t*)source,sizeof source-1},operation,&unchanged,&failure)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(unchanged==graph&&failure.diagnostic==7&&failure.nodes==0);
    OpenIec61850SclInputInspection inspected[3];size_t inspection_count=99;
    assert(openiec61850_scl_engineering_inspect_inputs(graph,NULL,0,NULL,0,&inspection_count)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&inspection_count==3);
    assert(openiec61850_scl_engineering_inspect_inputs(graph,NULL,0,inspected,3,&inspection_count)==0);
    OpenIec61850SclPreparationResult inspection_result={0};
    OpenIec61850SclInspectionControl inspection_control={.preparation={.max_inputs=65536,.max_path_depth=64,.max_work_units=128000000,.max_member_checks=16000000},.max_operation_work_units=128000000};
    OpenIec61850SclInspectionOutput inspection_output={inspected,3,&inspection_count,&inspection_result};
    assert(openiec61850_scl_engineering_inspect_inputs_cancellable(graph,NULL,0,inspection_control,inspection_output)==0&&inspection_result.inputs==3);
    OpenIec61850Cancellation *token=NULL;
    assert(openiec61850_cancellation_create(&token)==0&&openiec61850_cancellation_request(token)==0);
    operation.cancellation=token;operation.max_work_units=128000000;
    assert(openiec61850_scl_engineering_create_cancellable(config,(OpenIec61850Bytes){(const uint8_t*)source,sizeof source-1},operation,&unchanged,&failure)==OPENIEC61850_STATUS_CANCELLED);
    assert(unchanged==graph&&failure.diagnostic==8);
    inspection_control.preparation.cancellation=token;
    assert(openiec61850_scl_engineering_inspect_inputs_cancellable(graph,NULL,0,inspection_control,inspection_output)==OPENIEC61850_STATUS_CANCELLED);
    assert(inspection_result.diagnostic==1&&inspection_count==3);
    openiec61850_cancellation_destroy(token);
    assert(inspected[0].state==1&&inspected[0].issue==0&&inspected[0].control==SIZE_MAX);
    for(size_t index=1;index<3;index++)assert(inspected[index].input==index&&inspected[index].state==3&&inspected[index].issue==0&&inspected[index].data_set==0&&inspected[index].member==0);
    size_t first=entry(graph,1,0,0),second=entry(graph,1,1,0),set=entry(graph,3,0,0);
    assert(node(graph,first).input_state==1&&node(graph,second).input_state==2);
    size_t owner=node(graph,first).owner_node;
    assert(node(graph,second).owner_node==owner&&node(graph,owner).kind==4);
    assert(node(graph,node(graph,owner).parent).kind==2);
    assert(node(graph,entry(graph,2,0,0)).related_node==set&&node(graph,set).members==2);
    for(size_t index=0;index<2;index++)assert(node(graph,entry(graph,4,0,index)).related_node==set);
    OpenIec61850SclSourceLogicalNode source_link={77,88,99};
    OpenIec61850SclEngineeringInfo link_info={0};
    OpenIec61850SclEngineeringOperation link_control={NULL,1000000,0};
    size_t member=entry(graph,4,0,0);
    assert(openiec61850_scl_engineering_source_logical_node(graph,member,link_control,&source_link,&link_info)==0);
    assert(source_link.declaration==member&&source_link.state==0&&node(graph,source_link.logical_node).kind==3);
    size_t target_ln=source_link.logical_node;
    source_candidates(graph,member,target_ln);
    link_control.max_work_units=1;
    assert(openiec61850_scl_engineering_source_logical_node(graph,member,link_control,&source_link,&link_info)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(link_info.diagnostic==7&&source_link.logical_node==target_ln&&source_link.state==0);
    OpenIec61850SclInspectionConfig path_config={
        .types={.core=config.core,.document_kind=config.document_kind,.max_array_count=1000,
                .max_types_per_kind=128,.max_members=1024,.max_initial_values=1024},
        .max_diagnostics=128,.max_work=1000000};
    OpenIec61850SclFcdaPathStep path_steps[3];memset(path_steps,0xa5,sizeof path_steps);
    OpenIec61850SclFcdaPathResult path_result={0};size_t path_required=99;
    link_control.max_work_units=1000000;
    assert(openiec61850_scl_engineering_fcda_path(graph,member,path_config,link_control,NULL,0,NULL,0,&path_required,&path_result,&link_info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(path_required==2);
    assert(openiec61850_scl_engineering_fcda_path(graph,member,path_config,link_control,NULL,0,path_steps,3,&path_required,&path_result,&link_info)==0);
    assert(path_required==2&&path_result.diagnostic==0&&path_result.logical_node==target_ln);
    assert(path_steps[0].kind==5&&path_steps[1].kind==7&&path_result.terminal==path_steps[1].declaration);
    assert(path_result.fc_source==path_steps[1].declaration&&node(graph,path_steps[0].declaration).parent==path_steps[0].owner_type);
    assert(path_steps[2].declaration==((size_t)-1/255)*165);
    size_t required=99;uint8_t decoded[64];
    assert(openiec61850_scl_engineering_attribute_text(graph,first,0,2,decoded,sizeof decoded,&required)==0);
    assert(required==strlen("unbound & original")&&!memcmp(decoded,"unbound & original",required));
    uint8_t restored[sizeof source];memset(restored,0xa5,sizeof restored);
    assert(openiec61850_scl_engineering_source(graph,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&required==sizeof source-1);
    assert(openiec61850_scl_engineering_source(graph,restored,sizeof restored,&required)==0&&!memcmp(restored,source,required)&&restored[required]==0xa5);
    for(size_t index=0;index<info.nodes;index++) {
        OpenIec61850SclEngineeringNode row=node(graph,index);
        assert(row.source.offset+row.source.length<=sizeof source-1);
        assert(openiec61850_scl_engineering_node_text(graph,index,2,restored,sizeof restored,&required)==0&&required==row.source.length);
        assert(!memcmp(restored,source+row.source.offset,required));
        for(size_t child=0;child<row.children;child++) {
            size_t next=SIZE_MAX;assert(openiec61850_scl_engineering_child(graph,index,child,&next)==0&&next>index&&node(graph,next).parent==index);
        }
    }
    size_t sentinel=77;assert(openiec61850_scl_engineering_entry_node(graph,4,0,2,&sentinel)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&sentinel==77);
    OpenIec61850SclEngineering *foreign=NULL;
    assert(openiec61850_scl_engineering_create(config,(OpenIec61850Bytes){(const uint8_t*)source,sizeof source-1},&foreign,&info)==0);
    OpenIec61850Model *model=NULL;
    OpenIec61850SclEngineeringModelSelection model_selection={{(const uint8_t*)"IED",3},{(const uint8_t*)"AP",2}};
    assert(openiec61850_scl_engineering_model_create(graph,model_selection,&model)==0&&model);
    assert(openiec61850_model_check_engineering(model,graph)==0);
    assert(openiec61850_model_check_engineering(model,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850SclDataSetPlan *definition=NULL;
    assert(openiec61850_scl_engineering_data_set_plan_create(graph,model_selection,(OpenIec61850Bytes){(const uint8_t*)"IEDLD/LLN0$events",sizeof "IEDLD/LLN0$events"-1},&definition)==0);
    assert(openiec61850_scl_data_set_plan_check_engineering(definition,graph)==0);
    assert(openiec61850_scl_data_set_plan_check_engineering(definition,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850IedServer *server=NULL;
    OpenIec61850Listener listener={NULL,no_accept,no_destroy};OpenIec61850Clock local_clock={NULL,clock_now};
    OpenIec61850ServerCallbacks callbacks={NULL,admit,authorize};
    assert(openiec61850_scl_engineering_ied_server_create_transport(graph,model_selection,listener,local_clock,1,callbacks,&server)==0);
    OpenIec61850PublisherConfig publisher_config={.protocol=1,.control_index=1,.source={2,0,0,0,0,1},.goose_minimum_ms=1,.goose_maximum_ms=100};
    project_goose_frame(graph,publisher_config.control_index);
    timing_publishers(graph,foreign,publisher_config);
    OpenIec61850L2Publisher *publisher=NULL;
    assert(openiec61850_scl_engineering_l2_publisher_create(server,foreign,publisher_config,0,&publisher)==OPENIEC61850_STATUS_INVALID_STATE&&publisher==NULL);
    assert(openiec61850_scl_engineering_l2_publisher_create(server,graph,publisher_config,0,&publisher)==0);
    assert(openiec61850_l2_publisher_check_engineering(publisher,graph)==0);
    size_t report_row=1,goose_row=2;
    OpenIec61850SclEngineeringSelection selected={.rows=&report_row,.row_count=1};
    OpenIec61850SclReportInputs *report=NULL;OpenIec61850SclMulticastInputs *multicast=NULL;
    assert(openiec61850_scl_engineering_report_inputs_create(graph,selected,0,&report)==0&&report);
    selected.rows=&goose_row;
    assert(openiec61850_scl_engineering_multicast_inputs_create(graph,selected,0,&multicast)==0&&multicast);
    assert(openiec61850_scl_report_inputs_check_engineering(report,graph)==0);
    assert(openiec61850_scl_multicast_inputs_check_engineering(multicast,graph)==0);
    assert(openiec61850_scl_report_inputs_check_engineering(report,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_scl_multicast_inputs_check_engineering(multicast,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    openiec61850_scl_engineering_destroy(graph);openiec61850_scl_engineering_destroy(foreign);
    assert(openiec61850_l2_publisher_set_enabled(publisher,server,1)==0);
    assert(openiec61850_l2_publisher_prepare(publisher,server,0,NULL,NULL)==0);
    size_t frame_octets=0;
    assert(openiec61850_l2_publisher_frame(publisher,NULL,0,&frame_octets)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&frame_octets>14);
    assert(openiec61850_l2_publisher_set_enabled(publisher,server,0)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_l2_publisher_commit(publisher,1)==0);
    assert(openiec61850_l2_publisher_set_enabled(publisher,server,0)==0);
    openiec61850_l2_publisher_destroy(publisher);openiec61850_ied_server_destroy(server);
    size_t definition_octets=0;
    assert(openiec61850_scl_data_set_plan_copy(definition,1,0,NULL,0,&definition_octets)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&definition_octets>0);
    openiec61850_scl_data_set_plan_destroy(definition);
    assert(openiec61850_model_read(model,(OpenIec61850Bytes){(const uint8_t*)"IEDLD/LLN0.Mod.stVal",sizeof "IEDLD/LLN0.Mod.stVal"-1},(OpenIec61850Bytes){(const uint8_t*)"ST",2})==0);
    openiec61850_model_destroy(model);
    OpenIec61850SclReportProjection rp={0};OpenIec61850SclMulticastProjection mp={0};
    assert(openiec61850_scl_report_inputs_projection(report,0,&rp)==0&&rp.input==1&&rp.members==2&&rp.inputs==1);
    assert(openiec61850_scl_multicast_inputs_projection(multicast,0,&mp)==0&&mp.input==2&&mp.members==2&&mp.inputs==1&&mp.app_id==0x1001);
    openiec61850_scl_report_inputs_destroy(report);openiec61850_scl_multicast_inputs_destroy(multicast);
    puts("NATIVE SCL ENGINEERING PASS client_owner=1 inputs=3 members=2 source=1 detached=1 report_origin=1 multicast_origin=1 controlled=1 inspection=1 source_link=1 fcda_path=1");return 0;
}
