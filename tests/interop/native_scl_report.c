/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original native consumer of our DLL. No upstream source or linkage. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
static OpenIec61850Bytes span(const char *s)
{ OpenIec61850Bytes value={(const uint8_t *)s,strlen(s)}; return value; }
static uint8_t admit(void *p,const uint8_t *name,size_t n)
{ (void)p;(void)name;(void)n;return 1; }
static uint8_t authorize(void *p,uint64_t owner,uint32_t service,const uint8_t *name,size_t n)
{ (void)p;(void)owner;(void)service;(void)name;(void)n;return 1; }
static OpenIec61850SclProjectionDiagnostic diagnostic(OpenIec61850IedClient *client)
{
    OpenIec61850SclProjectionDiagnostic result={0},saved;
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&result)==0);
    saved=result;
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,(OpenIec61850SclProjectionDiagnostic*)client)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&result)==0 && saved.stage==result.stage && saved.reason==result.reason && saved.present==result.present && saved.input==result.input && saved.member==result.member && saved.selection==result.selection && saved.expected_revision==result.expected_revision && saved.observed_revision==result.observed_revision && saved.expected_count==result.expected_count && saved.observed_count==result.observed_count && saved.peer_code==result.peer_code && saved.peer_category==result.peer_category);
    size_t required=999;uint8_t bytes[512];memset(bytes,0xa5,sizeof bytes);
    assert(openiec61850_ied_client_scl_projection_diagnostic_bytes(client,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required>0 && required<=sizeof bytes);
    assert(openiec61850_ied_client_scl_projection_diagnostic_bytes(client,0,bytes,1,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && bytes[0]==0xa5);
    assert(openiec61850_ied_client_scl_projection_diagnostic_bytes(client,0,bytes,sizeof bytes,&required)==0);
    required=999;bytes[0]=0xa5;
    assert(openiec61850_ied_client_scl_projection_diagnostic_bytes(client,3,bytes,sizeof bytes,&required)==OPENIEC61850_STATUS_INVALID_ARGUMENT && required==999 && bytes[0]==0xa5);
    return result;
}
typedef struct {uint8_t raw[65000];size_t length;} ReportSink;
static void report(void *p,const uint8_t *data,size_t n)
{ ReportSink *sink=p;assert(n<=sizeof sink->raw);memcpy(sink->raw,data,n);sink->length=n; }
static void xml(char *out,size_t size,int buffered,int mismatch,int array)
{
    int n=snprintf(out,size,
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
        "<Header id=\"authored-scl-report\"/><IED name=\"TestIED\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
        "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\">"
        "<Inputs><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/></Inputs>"
        "<DataSet name=\"events\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"%s\" fc=\"ST\"/></DataSet>"
        "<ReportControl name=\"report\" datSet=\"events\" confRev=\"%u\" buffered=\"%s\" indexed=\"true\">"
        "<TrgOps gi=\"true\"/><OptFields/><RptEnabled max=\"1\"/></ReportControl>"
        "</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates>"
        "<LNodeType id=\"ln0\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
        "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"%s><Val>false</Val></DA>"
        "<DA name=\"other\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates></SCL>",
        mismatch==2?"other":"stVal",mismatch==1?2u:1u,buffered?"true":"false",array?" count=\"2\"":"");
    assert(n>0 && (size_t)n<size);
}
static OpenIec61850SclReportInputs *prepare(char *source,int array)
{
    size_t row=0;
    OpenIec61850SclInputSelection choice={0,1};
    OpenIec61850SclReportInput input={0};
    input.xml=span(source);input.kind=span("cid");input.edition=21;
    input.rows=&row;input.row_count=1;input.instance=1;
    if (array) {input.selections=&choice;input.selection_count=1;}
    OpenIec61850SclReportInputs *plan=NULL;
    assert(openiec61850_scl_report_inputs_create(input,&plan)==0);
    OpenIec61850SclReportInputs *sentinel=plan;
    input.row_count=0;
    assert(openiec61850_scl_report_inputs_create(input,&sentinel)!=0 && sentinel==plan);
    input.row_count=1;input.instance=0;
    assert(openiec61850_scl_report_inputs_create(input,&sentinel)!=0 && sentinel==plan);
    OpenIec61850SclReportProjection projection={0};
    assert(openiec61850_scl_report_inputs_projection(plan,0,&projection)==0);
    assert(projection.configuration_revision==1 && projection.members==1 && projection.inputs==1);
    assert(projection.member==0 && projection.input==0 && projection.components==0);
    assert(projection.has_array_index==(array?1:0) && projection.has_payload_index==(array?1:0));
    if (array) assert(projection.array_index==1 && projection.payload_index==1);
    assert(openiec61850_scl_report_inputs_projection(plan,1,&projection)!=0);
    assert(projection.members==1);
    size_t required=0;
    assert(openiec61850_scl_report_inputs_text(plan,0,0,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    char name[64]={0};
    assert(openiec61850_scl_report_inputs_text(plan,0,0,0,(uint8_t *)name,sizeof(name)-1,&required)==0);
    assert(required==strlen("TestIEDLD0/LLN0$events") && !strcmp(name,"TestIEDLD0/LLN0$events"));
    assert(openiec61850_scl_report_inputs_text(plan,1,0,0,(uint8_t *)name,sizeof(name)-1,&required)==0);
    assert(required==2 && !memcmp(name,"ST",2));
    if (!array) {
        uint8_t boolean_schema[]={0x83,0};OpenIec61850Bytes schema={boolean_schema,sizeof boolean_schema};
        OpenIec61850SclValueProjection *typed=NULL;
        assert(openiec61850_scl_report_value_projection_create(plan,span("native-report"),&schema,1,&typed)==0);
        uint8_t boolean_data[]={0x83,1,0};OpenIec61850Bytes data={boolean_data,sizeof boolean_data};
        OpenIec61850ProjectedValues *selected=NULL;
        assert(openiec61850_scl_value_projection_columns(typed,&data,1,&selected)==0);
        OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(selected,0,&scalar)==0 && scalar.kind==3 && scalar.unsigned_value==0);
        openiec61850_scl_value_projection_destroy(typed);openiec61850_projected_values_destroy(selected);
    }
    return plan;
}
static OpenIec61850ClientEvent complete(OpenIec61850IedClient *client,uint32_t operation)
{
    ULONGLONG end=GetTickCount64()+5000;
    for (;;) {
        assert(GetTickCount64()<end);
        OpenIec61850ClientEvent event={0};
        assert(openiec61850_ied_client_poll_event(client,&event)==0);
        if (event.kind==2) { assert(event.operation==operation);return event; }
        Sleep(1);
    }
}
static void binding_projection(OpenIec61850IedClient *client,OpenIec61850SclReportInputs *plan)
{
    assert(openiec61850_ied_client_begin_scl_report_binding_projection(client,plan,span("wrong"),5000)==0);
    assert(complete(client,28).status!=0);
    OpenIec61850SclProjectionDiagnostic mismatch=diagnostic(client);
    assert(mismatch.stage==11 && mismatch.reason==23 && !(mismatch.present&7) && (mismatch.present&1536)==1536);
    OpenIec61850SclValueProjection *projection=NULL;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&projection)==OPENIEC61850_STATUS_INVALID_STATE && projection==NULL);
    assert(openiec61850_ied_client_begin_scl_report_binding_projection(client,plan,span("native_scl_input"),5000)==0);
    assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(complete(client,28).status==0);
    assert(openiec61850_ied_client_take_scl_value_projection(client,&projection)==0 && projection);
    OpenIec61850SclProjectionInfo info={0};
    assert(openiec61850_scl_value_projection_info(projection,&info)==0 && info.admission==1 && info.rcb_configuration_verified==1);
    assert(openiec61850_scl_value_projection_check_client(projection,client)==0);
    uint8_t bytes[129];size_t required=999;
    assert(openiec61850_scl_value_projection_source(projection,4,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required==strlen("native_scl_input"));
    memset(bytes,0xa5,sizeof bytes);
    assert(openiec61850_scl_value_projection_source(projection,4,bytes,1,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && bytes[0]==0xa5);
    assert(openiec61850_scl_value_projection_source(projection,4,bytes,sizeof bytes,&required)==0 && required==strlen("native_scl_input") && !memcmp(bytes,"native_scl_input",required));
    assert(openiec61850_scl_value_projection_source(projection,5,bytes,sizeof bytes,&required)==0 && required==strlen("TestIEDLD0/LLN0$events") && !memcmp(bytes,"TestIEDLD0/LLN0$events",required));
    OpenIec61850SclValueProjection *held=projection;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&held)==OPENIEC61850_STATUS_INVALID_STATE && held==projection);
    openiec61850_scl_value_projection_destroy(projection);
}
int main(int argc,char **argv)
{
    assert(argc==5);
    const uint8_t coordinate_source[]={0xef,0xbb,0xbf,'<','x','>',0xc3,0xa9,0xf0,0x9f,0x98,0x80,'\r','\n','<','/','x','>'};
    OpenIec61850Bytes coordinate_input={coordinate_source,sizeof coordinate_source};
    OpenIec61850FrameSpan coordinate_span={8,4};OpenIec61850SourceRange coordinates={0};
    assert(openiec61850_scl_locate_source(coordinate_input,coordinate_span,&coordinates)==0);
    assert(coordinates.start.line==1 && coordinates.start.byte_column==9 && coordinates.start.scalar_column==5 && coordinates.start.utf16_column==5 && coordinates.end.utf16_column==7);
    coordinate_span.offset=9;
    assert(openiec61850_scl_locate_source(coordinate_input,coordinate_span,&coordinates)==OPENIEC61850_STATUS_INVALID_ARGUMENT && coordinates.start.offset==8);
    char address[64],source[4096];
    snprintf(address,sizeof address,"127.0.0.1:%s",argv[2]);
    int buffered=atoi(argv[3]),mismatch=atoi(argv[4]);
    if (!strcmp(argv[1],"server")) {
        xml(source,sizeof source,buffered,mismatch,0);
        OpenIec61850ModelInput input={span(source),span("cid"),21,span("TestIED"),span("AP1")};
        OpenIec61850ServerCallbacks callbacks={NULL,admit,authorize};
        OpenIec61850IedServer *server=NULL;
        if(buffered) {
            OpenIec61850SclEngineeringConfig config={0};
            config.core=(OpenIec61850SclConfig){.edition=OPENIEC61850_SCL_EDITION_2_1,
                .max_document_octets=1048576,.max_depth=64,.max_attributes=64,.max_name_octets=128,
                .max_text_octets=65536,.max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
            config.document_kind=2;config.max_nodes=4096;
            OpenIec61850SclEngineering *graph=NULL;OpenIec61850SclEngineeringInfo info={0};
            assert(openiec61850_scl_engineering_create(config,span(source),&graph,&info)==0);
            OpenIec61850SclEngineeringModelSelection selected={span("TestIED"),span("AP1")};
            assert(openiec61850_scl_engineering_ied_server_create_unsecured(graph,selected,span(address),1,callbacks,&server)==0);
            assert(openiec61850_ied_server_check_engineering(server,graph)==0);
            openiec61850_scl_engineering_destroy(graph);
            memset(source,0,sizeof source);
        } else {
            assert(openiec61850_ied_server_create_unsecured(input,span(address),1,callbacks,&server)==0);
        }
        uint8_t utc[]={0x65,0x53,0xf1,0x00,0,0,0,0};OpenIec61850Bytes clock={utc,sizeof utc};
        assert(openiec61850_ied_server_set_utc(server,clock)==0);
        puts("LISTENING");fflush(stdout);
        ULONGLONG end=GetTickCount64()+15000;
        for (;;) {uint32_t event=0;assert(GetTickCount64()<end);assert(openiec61850_ied_server_poll(server,&event)==0);if(event==3)break;Sleep(1);}
        openiec61850_ied_server_destroy(server);return 0;
    }
    xml(source,sizeof source,buffered,0,1);
    OpenIec61850SclReportInputs *array=prepare(source,1);
    openiec61850_scl_report_inputs_destroy(array);
    xml(source,sizeof source,buffered,0,0);
    OpenIec61850SclReportInputs *plan=prepare(source,0);
    uint8_t boolean_schema[]={0x83,0};OpenIec61850Bytes schema={boolean_schema,sizeof boolean_schema};
    OpenIec61850SclReportState *state=NULL;
    assert(openiec61850_scl_report_state_create(plan,span("native_scl_input"),&schema,1,&state)==0);
    OpenIec61850ReportMonitor *monitor=NULL;
    assert(openiec61850_report_monitor_create(span("native_scl_input"),span("TestIEDLD0/LLN0$events"),(uint32_t)buffered,1,&monitor)==0);
    ReportSink sink={0};
    memset(source,0,sizeof source); /* Plan must own all input data. */
    OpenIec61850IedClient *client=NULL;
    assert(openiec61850_ied_client_connect_unsecured(span(address),5000,&client)==0);
    OpenIec61850SclValueProjection *live=NULL,*audit=NULL;
    if (!mismatch) {
        xml(source,sizeof source,buffered,0,1);array=prepare(source,1);
        assert(openiec61850_ied_client_begin_scl_value_projection(client,array,span("native_scl_input"),5000)==0);
        openiec61850_scl_report_inputs_destroy(array);memset(source,0,sizeof source);
        assert(complete(client,27).status!=0); /* Actual scalar schema differs from declared array. */
        OpenIec61850SclProjectionDiagnostic refused=diagnostic(client);
        assert(refused.stage==9 && refused.reason==8 && (refused.present&3)==3 && refused.input==0 && refused.member==0 && !(refused.present&4));
        assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==OPENIEC61850_STATUS_INVALID_STATE && live==NULL);
    }
    assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),0)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850SclProjectionDiagnostic local=diagnostic(client);
    assert(local.stage==1 && local.reason==1 && local.present==0);
    assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==OPENIEC61850_STATUS_INVALID_STATE && live==NULL);
    assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==0);
    assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==OPENIEC61850_STATUS_INVALID_STATE && live==NULL);
    OpenIec61850SclProjectionDiagnostic cleared={0};cleared.stage=999;
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&cleared)==OPENIEC61850_STATUS_INVALID_STATE && cleared.stage==999);
    OpenIec61850ClientEvent schema_event=complete(client,27);
    assert(schema_event.invoke_id==0 && (schema_event.status!=0)==(mismatch!=0));
    if (mismatch) {
        OpenIec61850SclProjectionDiagnostic refused=diagnostic(client);
        if(mismatch==1) assert(refused.stage==2 && refused.reason==4 && refused.present==24 && refused.expected_revision==1 && refused.observed_revision==2);
        else assert(refused.stage==3 && refused.reason==6 && (refused.present&98)==98 && refused.member==0 && refused.expected_count==1 && refused.observed_count==1 && !(refused.present&1));
    }
    if (!mismatch) {
        assert(openiec61850_ied_client_take_scl_value_projection(client,NULL)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==OPENIEC61850_STATUS_INVALID_STATE);
        assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==0 && live!=NULL);
        OpenIec61850SclProjectionInfo info={0};
        assert(openiec61850_scl_value_projection_info(live,&info)==0);
        assert(info.members==1 && info.inputs==1 && info.admission==1 && info.rcb_configuration_verified==0 && info.source_kind==(buffered?2u:1u) && info.configuration_revision==1);
        assert(openiec61850_scl_value_projection_check_client(live,client)==0);
        uint8_t exported[129];size_t octets=999;
        assert(openiec61850_scl_value_projection_schema(live,0,NULL,0,&octets)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && octets==2);
        assert(openiec61850_scl_value_projection_schema(live,0,exported,sizeof exported,&octets)==0 && octets==2 && exported[0]==0x83 && exported[1]==0);
        assert(openiec61850_scl_value_projection_source(live,0,exported,sizeof exported,&octets)==0 && octets==strlen("native_scl_input") && !memcmp(exported,"native_scl_input",octets));
        assert(openiec61850_scl_value_projection_source(live,2,exported,sizeof exported,&octets)==0 && octets==strlen("TestIEDLD0") && !memcmp(exported,"TestIEDLD0",octets));
        const char *item=buffered?"LLN0$BR$report01":"LLN0$RP$report01";
        assert(openiec61850_scl_value_projection_source(live,3,exported,sizeof exported,&octets)==0 && octets==strlen(item) && !memcmp(exported,item,octets));
        OpenIec61850SclValueProjection *sentinel=live;
        assert(openiec61850_ied_client_take_scl_value_projection(client,&sentinel)==OPENIEC61850_STATUS_INVALID_STATE && sentinel==live);
        assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==0);
        assert(openiec61850_ied_client_discard_scl_value_projection(client)==OPENIEC61850_STATUS_INVALID_STATE);
        assert(complete(client,27).status==0);
        assert(openiec61850_ied_client_take_scl_value_projection(client,&audit)==0 && audit!=NULL);
        assert(openiec61850_scl_value_projection_check_client(audit,client)==0);
        assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==0);
        assert(complete(client,27).status==0);
        assert(openiec61850_ied_client_discard_scl_value_projection(client)==0);
        assert(openiec61850_ied_client_take_scl_value_projection(client,&sentinel)==OPENIEC61850_STATUS_INVALID_STATE && sentinel==live);
        uint8_t value[]={0x83,1,1};OpenIec61850Bytes column={value,sizeof value};OpenIec61850ProjectedValues *selected=NULL;
        assert(openiec61850_scl_value_projection_columns(live,&column,1,&selected)==0);
        OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(selected,0,&scalar)==0 && scalar.unsigned_value==1);
        openiec61850_projected_values_destroy(selected);
        openiec61850_scl_report_state_destroy(state);state=NULL;
        assert(openiec61850_scl_report_state_take_projection(&live,&state)==0 && live==NULL && state!=NULL);
    } else {assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==OPENIEC61850_STATUS_INVALID_STATE && live==NULL);}
    OpenIec61850BrcbSubscriptionConfig config={0};
    config.data_set=span("TestIEDLD0/LLN0$events");config.report_id=span("native_scl_input");
    assert(openiec61850_ied_client_begin_scl_report_subscription(client,plan,config,5000)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_ied_client_reports(client,report,&sink)==0);
    config.optional_fields[0]=(uint8_t)(0x58|(buffered?3:0));config.optional_fields[1]=0x80;
    config.trigger_options=4;
    config.data_set=span("wrong");
    assert(openiec61850_ied_client_begin_scl_report_subscription(client,plan,config,5000)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    config.data_set=span("TestIEDLD0/LLN0$events");
    assert(openiec61850_ied_client_begin_scl_report_subscription(client,plan,config,5000)==0);
    assert(openiec61850_ied_client_begin_scl_report_subscription(client,plan,config,5000)==OPENIEC61850_STATUS_INVALID_STATE);
    openiec61850_scl_report_inputs_destroy(plan);
    OpenIec61850ClientEvent event=complete(client,25);
    assert((event.status!=0)==(mismatch!=0));
    OpenIec61850RcbAddress rcb={span("TestIEDLD0"),span("LLN0"),span("report01"),(uint8_t)buffered};
    if (!mismatch) {
        for (unsigned iteration=0;iteration<3;iteration++) {
            sink.length=0;uint8_t gi[]={0x83,1,0xff};OpenIec61850Bytes command={gi,sizeof gi};
            int gi_status=openiec61850_ied_client_rcb_write(client,rcb,span("GI"),command,5000);
            if (gi_status) {OpenIec61850ClientError error={0};assert(openiec61850_ied_client_error(client,&error)==0);fprintf(stderr,"GI failed: status=%d kind=%u category=%u code=%lld\n",gi_status,error.kind,error.category,(long long)error.code);}
            assert(gi_status==0);
            ULONGLONG end=GetTickCount64()+5000;
            while (!sink.length) {OpenIec61850ClientEvent progress={0};assert(GetTickCount64()<end);assert(openiec61850_ied_client_poll_event(client,&progress)==0);Sleep(1);}
            OpenIec61850Bytes raw={sink.raw,sink.length};uint32_t disposition=0;
            assert(openiec61850_report_monitor_feed(monitor,raw,&disposition)==0 && disposition==(iteration==1?2u:4u));
            int applied=openiec61850_scl_report_state_apply(state,monitor);
            if (applied) {OpenIec61850ReportMetadata metadata={0};assert(openiec61850_report_monitor_metadata(monitor,&metadata)==0);fprintf(stderr,"state apply failed: class=%d iteration=%u status=%d flags=%u sequence=%u revision=%u included=%zu\n",buffered,iteration,applied,metadata.flags,metadata.sequence,metadata.configuration_revision,metadata.included);}
            assert(applied==0);
            uint8_t ready=0;assert(openiec61850_scl_report_state_ready(state,&ready)==0 && ready==1);
            OpenIec61850ProjectedValues *values=NULL;assert(openiec61850_scl_report_state_values(state,&values)==0);
            OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(values,0,&scalar)==0 && scalar.kind==3 && scalar.unsigned_value==0);
            openiec61850_projected_values_destroy(values);
            if (iteration==1) {assert(openiec61850_scl_report_state_apply(state,monitor)==OPENIEC61850_STATUS_INVALID_STATE);assert(openiec61850_scl_report_state_ready(state,&ready)==0 && ready==0);}
            assert(openiec61850_report_monitor_consume(monitor)==0);
            if (iteration==1) {assert(openiec61850_report_monitor_reset(monitor)==0);assert(openiec61850_scl_report_state_reset(state)==0);}
        }
        assert(openiec61850_ied_client_begin_scl_report_release(client,5000)==0);
        assert(complete(client,26).status==0);
        assert(openiec61850_ied_client_begin_scl_report_release(client,5000)==OPENIEC61850_STATUS_INVALID_STATE);
    }
    OpenIec61850ClientEvent idle={0};
    assert(openiec61850_ied_client_poll_event(client,&idle)==0 && idle.kind!=2);
    assert(openiec61850_ied_client_rcb_read(client,rcb,span("RptEna"),5000)==0);
    uint8_t value[16];size_t required=0;
    assert(openiec61850_ied_client_result(client,value,sizeof value,&required)==0);
    assert(required==3 && value[0]==0x83 && value[1]==1 && value[2]==0);
    xml(source,sizeof source,buffered,0,0);plan=prepare(source,0);
    if(!mismatch) binding_projection(client,plan);
    OpenIec61850Cancellation *cancel=NULL;assert(openiec61850_cancellation_create(&cancel)==0);
    assert(openiec61850_ied_client_cancellation(client,cancel)==0);
    assert(openiec61850_ied_client_begin_scl_value_projection(client,plan,span("native_scl_input"),5000)==0);
    openiec61850_scl_report_inputs_destroy(plan);
    assert(openiec61850_cancellation_request(cancel)==0);openiec61850_cancellation_destroy(cancel);
    assert(complete(client,27).status!=0);
    OpenIec61850SclProjectionDiagnostic cancelled=diagnostic(client);
    assert(cancelled.stage==2 && cancelled.reason==16 && cancelled.present==0);
    OpenIec61850ClientError stopped={0};assert(openiec61850_ied_client_error(client,&stopped)==0 && stopped.kind==4);
    assert(openiec61850_ied_client_take_scl_value_projection(client,&live)==OPENIEC61850_STATUS_INVALID_STATE && live==NULL);
    if(audit) {
        assert(openiec61850_scl_value_projection_check_client(audit,client)==OPENIEC61850_STATUS_INVALID_STATE);
        openiec61850_ied_client_destroy(client);client=NULL;
        uint8_t retained[2];size_t size=0;
        assert(openiec61850_scl_value_projection_schema(audit,0,retained,sizeof retained,&size)==0 && size==2 && retained[0]==0x83);
        openiec61850_scl_value_projection_destroy(audit);
    } else {openiec61850_ied_client_destroy(client);}
    openiec61850_report_monitor_destroy(monitor);openiec61850_scl_report_state_destroy(state);
    puts("PASS native SCL report plan, setup/refusal and release");return 0;
}
