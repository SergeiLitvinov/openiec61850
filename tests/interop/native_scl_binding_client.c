/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original consumer of our official ABI; no upstream headers or linkage. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#include <errno.h>
#endif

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


static OpenIec61850Bytes span(const char *s)
{ OpenIec61850Bytes result={(const uint8_t*)s,strlen(s)};return result; }
static OpenIec61850ClientEvent complete(OpenIec61850IedClient *client,uint32_t operation)
{
    uint64_t end=now_ms()+7000;
    for(;;) {
        assert(now_ms()<end);
        OpenIec61850ClientEvent event={0};
        assert(openiec61850_ied_client_poll_event(client,&event)==0);
        if(event.kind==2) {assert(event.operation==operation);return event;}
        pause_ms(1);
    }
}
static OpenIec61850SclReportInputs *plan(int buffered)
{
    char xml[4096];int length=snprintf(xml,sizeof xml,
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
        "<Header id=\"authored-binding-peer\"/><IED name=\"TestIED\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
        "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"><Inputs>"
        "<ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/>"
        "<ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"details.value\" serviceType=\"MMS\" srcCBName=\"report\"/>"
        "<ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"samples\" serviceType=\"MMS\" srcCBName=\"report\"/></Inputs>"
        "<DataSet name=\"events\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/>"
        "<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"details\" fc=\"ST\"/>"
        "<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"samples\" fc=\"ST\" ix=\"1\"/></DataSet>"
        "<ReportControl name=\"report\" rptID=\"binding-peer\" datSet=\"events\" confRev=\"1\" buffered=\"%s\" indexed=\"true\">"
        "<TrgOps gi=\"true\"/><OptFields/><RptEnabled max=\"1\"/></ReportControl></LN0></LDevice></Server></AccessPoint></IED>"
        "<DataTypeTemplates><LNodeType id=\"ln0\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
        "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/>"
        "<DA name=\"details\" bType=\"Struct\" type=\"details\" fc=\"ST\"/><DA name=\"samples\" bType=\"BOOLEAN\" count=\"2\" fc=\"ST\"/></DOType>"
        "<DAType id=\"details\"><BDA name=\"value\" bType=\"BOOLEAN\"/><BDA name=\"count\" bType=\"INT16\" count=\"3\"/></DAType></DataTypeTemplates></SCL>",buffered?"true":"false");
    assert(length>0 && (size_t)length<sizeof xml);
    size_t rows[]={0,1,2};OpenIec61850SclInputSelection selection={2,1};
    OpenIec61850SclReportInput input={0};
    input.xml=span(xml);input.kind=span("cid");input.edition=21;input.rows=rows;input.row_count=3;
    input.selections=&selection;input.selection_count=1;input.instance=1;
    OpenIec61850SclReportInputs *result=NULL;
    assert(openiec61850_scl_report_inputs_create(input,&result)==0 && result);
    memset(xml,0,sizeof xml);return result;
}
static void text(OpenIec61850SclValueProjection *projection,uint32_t field,const char *expected)
{
    uint8_t bytes[129];size_t required=999;
    assert(openiec61850_scl_value_projection_source(projection,field,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required==strlen(expected));
    memset(bytes,0xa5,sizeof bytes);
    assert(openiec61850_scl_value_projection_source(projection,field,bytes,1,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && bytes[0]==0xa5);
    assert(openiec61850_scl_value_projection_source(projection,field,bytes,sizeof bytes,&required)==0 && required==strlen(expected) && !memcmp(bytes,expected,required));
}
static void selected(OpenIec61850SclValueProjection *projection,const OpenIec61850Bytes *columns)
{
    OpenIec61850ProjectedValues *values=NULL;
    assert(openiec61850_scl_value_projection_columns(projection,columns,3,&values)==0 && values);
    size_t count=0;assert(openiec61850_projected_values_count(values,&count)==0 && count==3);
    for(size_t index=0;index<3;index++) {
        OpenIec61850ProjectedValue value={0};
        assert(openiec61850_projected_values_get(values,index,&value)==0 && value.kind==3 && value.unsigned_value==(index==1?0u:1u));
    }
    openiec61850_projected_values_destroy(values);
}
static void admitted(OpenIec61850IedClient *client,OpenIec61850SclReportInputs *source,int buffered,const char *address)
{
    OpenIec61850SclValueProjection *projection=NULL;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&projection)==0 && projection);
    OpenIec61850SclProjectionInfo info={0};
    assert(openiec61850_scl_value_projection_info(projection,&info)==0 && info.members==3 && info.inputs==3 && info.admission==1 && info.rcb_configuration_verified==1 && info.configuration_revision==1 && info.source_kind==(buffered?2u:1u));
    text(projection,0,"binding-peer");text(projection,4,"binding-peer");text(projection,5,"TestIEDLD0/LLN0$events");
    text(projection,2,"TestIEDLD0");text(projection,3,buffered?"LLN0$BR$report01":"LLN0$RP$report01");
    assert(openiec61850_scl_value_projection_check_client(projection,client)==0);
    uint8_t *storage[3];OpenIec61850Bytes schemas[3];
    for(size_t member=0;member<3;member++) {
        size_t required=0;
        assert(openiec61850_scl_value_projection_schema(projection,member,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required>0 && required<=4096);
        storage[member]=malloc(required);assert(storage[member]);
        assert(openiec61850_scl_value_projection_schema(projection,member,storage[member],required,&required)==0);
        schemas[member].data=storage[member];schemas[member].length=required;
        assert(storage[member][0]==(member==1?0xa2:0x83));
    }
    OpenIec61850SclValueProjection *manual=NULL;
    assert(openiec61850_scl_report_value_projection_create(source,span("binding-peer"),schemas,3,&manual)==0 && manual);
    for(size_t member=0;member<3;member++) { memset(storage[member],0,schemas[member].length);free(storage[member]); }
    assert(openiec61850_scl_value_projection_info(manual,&info)==0 && info.admission==0 && info.rcb_configuration_verified==0);
    OpenIec61850SclProjectionLimits limits={0};
    assert(openiec61850_scl_projection_limits_default(&limits)==0);limits.max_value_octets=1;
    assert(openiec61850_ied_client_begin_scl_value_projection_with_limits(client,source,span("binding-peer"),limits,5000)==0 && complete(client,27).status==0);
    OpenIec61850SclValueProjection *limited=NULL;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&limited)==0 && limited);
    assert(openiec61850_scl_value_projection_info(limited,&info)==0 && info.admission==1 && info.rcb_configuration_verified==0);
    assert(openiec61850_ied_client_begin_read_data_set(client,span("TestIEDLD0/LLN0.events"),5000)==0 && complete(client,18).status==0);
    OpenIec61850DataSetResult *result=NULL;
    assert(openiec61850_ied_client_take_data_set_result(client,&result)==0 && result);
    OpenIec61850DataSetResultInfo result_info={0};
    assert(openiec61850_data_set_result_info(result,&result_info)==0 && result_info.kind==1 && result_info.members==3);
    OpenIec61850Bytes columns[3];
    for(size_t member=0;member<3;member++) {
        OpenIec61850DataSetResultEntry entry={0};
        assert(openiec61850_data_set_result_entry(result,member,&entry)==0 && entry.success && entry.value.length);
        columns[member]=entry.value;
    }
    selected(projection,columns);selected(manual,columns);
    /* The unselected named sibling is also schema-checked before publishing output. */
    OpenIec61850ProjectedValues *previous=NULL;
    assert(openiec61850_scl_value_projection_columns(projection,columns,3,&previous)==0 && previous);
    OpenIec61850ProjectedValues *unchanged=previous;
    const uint8_t short_array[]={0xa2,11,0x83,1,0,0xa1,6,0x85,1,1,0x85,1,2};
    OpenIec61850Bytes stale[]={columns[0],{short_array,sizeof(short_array)},columns[2]};
    assert(openiec61850_scl_value_projection_columns(projection,stale,3,&unchanged)!=0 && unchanged==previous);
    size_t still_available=0;
    assert(openiec61850_projected_values_count(previous,&still_available)==0 && still_available==3);
    openiec61850_projected_values_destroy(previous);
    OpenIec61850ProjectedValues *refused=NULL;
    assert(openiec61850_scl_value_projection_columns(limited,columns,3,&refused)!=0 && refused==NULL);
    openiec61850_scl_value_projection_destroy(limited);
    OpenIec61850IedClient *foreign=NULL;
    assert(openiec61850_ied_client_connect_unsecured(span(address),5000,&foreign)==0 && foreign);
    assert(openiec61850_scl_value_projection_check_client(projection,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_scl_value_projection_check_client(manual,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850Cancellation *cancel=NULL;assert(openiec61850_cancellation_create(&cancel)==0);
    assert(openiec61850_ied_client_cancellation(client,cancel)==0);
    assert(openiec61850_ied_client_begin_scl_report_binding_projection(client,source,span("binding-peer"),5000)==0);
    assert(openiec61850_cancellation_request(cancel)==0);openiec61850_cancellation_destroy(cancel);
    assert(complete(client,28).status!=0);
    OpenIec61850SclProjectionDiagnostic diagnostic={0};
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&diagnostic)==0 && diagnostic.reason==16);
    OpenIec61850SclValueProjection *held=projection;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&held)==OPENIEC61850_STATUS_INVALID_STATE && held==projection);
    assert(openiec61850_scl_value_projection_check_client(projection,client)==OPENIEC61850_STATUS_INVALID_STATE);
    openiec61850_ied_client_destroy(client);openiec61850_ied_client_destroy(foreign);
    text(projection,4,"binding-peer");selected(projection,columns);selected(manual,columns);
    openiec61850_data_set_result_destroy(result);openiec61850_scl_report_inputs_destroy(source);
    openiec61850_scl_value_projection_destroy(projection);openiec61850_scl_value_projection_destroy(manual);
    puts("ADMITTED members=3 inputs=3 schemas=3 values=3 named=1 indexed=1 foreign=1 cancelled=1 detached=1 limits=1");
}
int main(int argc,char **argv)
{
    if(argc!=4) return 2;
    int buffered=atoi(argv[2]),mode=atoi(argv[3]);char address[64];
    if((buffered!=0 && buffered!=1) || mode<0 || mode>29) return 2;
    snprintf(address,sizeof address,"127.0.0.1:%s",argv[1]);
    OpenIec61850SclReportInputs *source=plan(buffered);
    OpenIec61850IedClient *client=NULL;
    assert(openiec61850_ied_client_connect_unsecured(span(address),5000,&client)==0 && client);
    OpenIec61850SclProjectionLimits limits={0};
    assert(openiec61850_scl_projection_limits_default(&limits)==0 && limits.max_members>=3 && limits.max_type_depth>1);
    limits.max_type_depth=0;
    assert(openiec61850_ied_client_begin_scl_report_binding_projection_with_limits(client,source,span("binding-peer"),limits,5000)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850SclProjectionDiagnostic admission={0};
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&admission)==0 && admission.stage==1 && admission.reason==1);
    assert(openiec61850_scl_projection_limits_default(&limits)==0);limits.max_members=2;
    assert(openiec61850_ied_client_begin_scl_report_binding_projection_with_limits(client,source,span("binding-peer"),limits,5000)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_ied_client_scl_projection_diagnostic(client,&admission)==0 && admission.stage==1 && admission.reason==12);
    assert(openiec61850_scl_projection_limits_default(&limits)==0);
    if(mode==18) limits.max_schema_octets=1;
    if(mode==19) limits.max_type_nodes=1;
    if(mode==20) limits.max_type_depth=1;
    uint32_t timeout=(mode==16 || mode==17)?2000u:5000u;
    if(mode==0 || mode>=18) assert(openiec61850_ied_client_begin_scl_report_binding_projection_with_limits(client,source,span("binding-peer"),limits,timeout)==0);
    else assert(openiec61850_ied_client_begin_scl_report_binding_projection(client,source,span("binding-peer"),timeout)==0);
    OpenIec61850SclValueProjection *projection=NULL;
    assert(openiec61850_ied_client_take_scl_value_projection(client,&projection)==OPENIEC61850_STATUS_INVALID_STATE && projection==NULL);
    OpenIec61850ClientEvent event=complete(client,28);
    if(!mode) {assert(event.status==0);admitted(client,source,buffered,address);}
    else {
        static const uint32_t stages[]={0,2,10,11,3,3,9,9,5,11,10,4,6,8,12,13,12,11,5,5,5,2,3,7,13,12,6,3,7,7};
        static const uint32_t reasons[]={0,4,22,23,6,5,8,9,11,13,13,13,13,13,13,13,17,17,12,12,12,13,14,14,23,22,4,15,6,5};
        OpenIec61850SclProjectionDiagnostic diagnostic={0};
        assert(event.status!=0 && openiec61850_ied_client_scl_projection_diagnostic(client,&diagnostic)==0);
        if(diagnostic.stage!=stages[mode] || diagnostic.reason!=reasons[mode]) fprintf(stderr,"actual stage=%u reason=%u expected=%u/%u\n",diagnostic.stage,diagnostic.reason,stages[mode],reasons[mode]);
        assert(diagnostic.stage==stages[mode] && diagnostic.reason==reasons[mode]);
        if(mode==1) assert(diagnostic.expected_revision==1 && diagnostic.observed_revision==2 && (diagnostic.present&24)==24);
        if(mode==5) assert(diagnostic.expected_count==3 && diagnostic.observed_count==2 && !(diagnostic.present&7));
        if(mode==8) assert(diagnostic.input==2 && diagnostic.member==2 && diagnostic.expected_count==2 && diagnostic.observed_count==3 && (diagnostic.present&99)==99);
        if((mode>=9 && mode<=15)||mode==21) assert(diagnostic.peer_code==3 && (diagnostic.present&128));
        if(mode>=18 && mode<=20) assert((diagnostic.present&2) && diagnostic.member==(mode==18?0u:1u) && !(diagnostic.present&1));
        if(mode==22||mode==23) assert(diagnostic.peer_code==3 && diagnostic.peer_category==7 && (diagnostic.present&384)==384);
        if(mode==27) assert(diagnostic.peer_code==1 && diagnostic.peer_category==1 && (diagnostic.present&384)==384);
        if(mode==26) assert(diagnostic.expected_revision==1 && diagnostic.observed_revision==2 && (diagnostic.present&24)==24);
        if(mode==28) assert(diagnostic.member==0 && (diagnostic.present&2) && !(diagnostic.present&1) && diagnostic.expected_count==3 && diagnostic.observed_count==3);
        if(mode==29) assert(diagnostic.expected_count==3 && diagnostic.observed_count==2 && !(diagnostic.present&7));
        assert(openiec61850_ied_client_take_scl_value_projection(client,&projection)==OPENIEC61850_STATUS_INVALID_STATE && projection==NULL);
        OpenIec61850RcbAddress rcb={span("TestIEDLD0"),span("LLN0"),span("report01"),(uint8_t)buffered};
        int ready=!(mode==16 || mode==17 || mode==19 || mode==20);
        int read_status=openiec61850_ied_client_rcb_read(client,rcb,span("RptEna"),5000);
        if(ready) {
            assert(read_status==0);uint8_t bytes[4];size_t required=0;
            assert(openiec61850_ied_client_result(client,bytes,sizeof bytes,&required)==0 && required==3 && bytes[0]==0x83 && bytes[2]==0);
        } else assert(read_status!=0);
        openiec61850_ied_client_destroy(client);openiec61850_scl_report_inputs_destroy(source);
        printf("REFUSED mode=%d stage=%u reason=%u ready=%d partial=0\n",mode,diagnostic.stage,diagnostic.reason,ready);
    }
    printf("NATIVE BINDING PASS buffered=%d mode=%d\n",buffered,mode);return 0;
}
