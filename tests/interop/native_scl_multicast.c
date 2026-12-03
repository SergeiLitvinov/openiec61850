/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original local C ABI consumer. No upstream source/linkage or capture interface. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static OpenIec61850Bytes span(const char *value)
{ OpenIec61850Bytes result={(const uint8_t *)value,strlen(value)};return result; }
typedef struct {unsigned values,expired;int refuse;unsigned protocol;uint8_t samples[2];} Sink;
static uint8_t deliver(void *context,uint32_t kind,uint32_t count,const uint8_t *payload,size_t length)
{
    Sink *sink=context;
    if (sink->refuse) return 0;
    if (kind==3) {assert(count==0 && length==0);sink->expired++;return 1;}
    assert(kind==sink->protocol);
    if (kind==1) {assert(count==1 && length==3 && payload[0]==0x83 && payload[2]==0);}
    else {assert(count==sink->values && length==1 && payload[0]==count && sink->values<2);sink->samples[sink->values]=payload[0];}
    sink->values++;return 1;
}
static void fixture(char *out,size_t capacity,int protocol,int tagged)
{
    int n=snprintf(out,capacity,
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
        "<Header id=\"authored-multicast-input\"/><Communication><SubNetwork name=\"primary\"><ConnectedAP iedName=\"TestIED\" apName=\"AP1\">"
        "<%s ldInst=\"LD0\" cbName=\"publisher\"><Address><P type=\"MAC-Address\">01-0c-cd-01-00-01</P><P type=\"APPID\">%s</P>%s</Address></%s>"
        "</ConnectedAP></SubNetwork></Communication><IED name=\"TestIED\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
        "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"><Inputs><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"%s\" srcCBName=\"publisher\"/></Inputs>"
        "<DataSet name=\"events\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>"
        "%s</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id=\"ln0\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
        "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates></SCL>",
        protocol==1?"GSE":"SMV",protocol==1?"0001":"4001",
        tagged?"<P type=\"VLAN-ID\">0064</P><P type=\"VLAN-PRIORITY\">4</P>":"",
        protocol==1?"GSE":"SMV",protocol==1?"GOOSE":"SMV",
        protocol==1?"<GSEControl name=\"publisher\" type=\"GOOSE\" appID=\"native-goose\" datSet=\"events\" confRev=\"3\"/>":
        "<SampledValueControl name=\"publisher\" smvID=\"native-sv\" datSet=\"events\" confRev=\"3\" nofASDU=\"2\" smpRate=\"4000\" smpMod=\"SmpPerSec\" multicast=\"true\"/>");
    assert(n>0 && (size_t)n<capacity);
}
static void profile(int protocol,int tagged,int present,uint32_t sv_encoding)
{
    char xml[4096];fixture(xml,sizeof xml,protocol,tagged);
    size_t row=0;
    OpenIec61850SclMulticastInput input={0};
    input.xml=span(xml);input.kind=span("cid");input.edition=21;input.rows=&row;input.row_count=1;
    OpenIec61850SclMulticastInputs *plan=NULL;
    assert(openiec61850_scl_multicast_inputs_create(input,&plan)==0);
    OpenIec61850SclMulticastInputs *sentinel=plan;
    input.endpoint=1;
    assert(openiec61850_scl_multicast_inputs_create(input,&sentinel)!=0 && sentinel==plan);
    memset(xml,0,sizeof xml);
    OpenIec61850SclMulticastProjection projection={0};
    assert(openiec61850_scl_multicast_inputs_projection(plan,0,&projection)==0);
    assert(projection.protocol==(unsigned)protocol && projection.revision==3 && projection.members==1 && projection.inputs==1);
    assert(projection.member==0 && projection.input==0 && projection.components==0 && !projection.has_array_index && !projection.has_payload_index);
    assert(projection.vlan_id==(tagged?100:65535));
    /* Typed values detach from input spans, compiled projection and engineering plan. */
    uint8_t boolean_schema[]={0x83,0};
    OpenIec61850Bytes schemas={boolean_schema,sizeof boolean_schema};
    OpenIec61850SclValueProjection *typed=NULL;
    assert(openiec61850_scl_multicast_value_projection_create(plan,&schemas,1,&typed)==0);
    OpenIec61850SclValueProjection *typed_sentinel=typed;
    assert(openiec61850_scl_multicast_value_projection_create(plan,&schemas,0,&typed_sentinel)!=0 && typed_sentinel==typed);
    uint8_t boolean_data[]={0x83,1,1};OpenIec61850Bytes column={boolean_data,sizeof boolean_data};
    OpenIec61850ProjectedValues *selected=NULL;
    assert(openiec61850_scl_value_projection_columns(typed,&column,1,&selected)==0);
    OpenIec61850ProjectedValues *selected_sentinel=selected;
    assert(openiec61850_scl_value_projection_columns(typed,&column,0,&selected_sentinel)!=0 && selected_sentinel==selected);
    assert(openiec61850_scl_value_projection_columns(typed,&column,1,(OpenIec61850ProjectedValues **)typed)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    int typed_status=openiec61850_scl_value_projection_goose(typed,column,1,&selected_sentinel);
    if (protocol==1) {assert(typed_status==0);openiec61850_projected_values_destroy(selected_sentinel);}
    else {assert(typed_status==OPENIEC61850_STATUS_INVALID_STATE && selected_sentinel==selected);}
    uint8_t raw_type=5;OpenIec61850Bytes raw_types={&raw_type,1};OpenIec61850SampleMapping mapping={0,0};
    OpenIec61850SclSampleProjection *raw_projection=NULL;
    int raw_status=openiec61850_scl_sample_projection_create(plan,&schemas,1,raw_types,&mapping,1,&raw_projection);
    if (protocol==2) {assert(raw_status==0 && raw_projection!=NULL);
        OpenIec61850SclSampleProjection *raw_sentinel=raw_projection;mapping.kind=9;
        assert(openiec61850_scl_sample_projection_create(plan,&schemas,1,raw_types,&mapping,1,&raw_sentinel)!=0 && raw_sentinel==raw_projection);
        mapping.kind=0;raw_type=0;
        assert(openiec61850_scl_sample_projection_create(plan,&schemas,1,raw_types,&mapping,1,&raw_sentinel)==OPENIEC61850_STATUS_INVALID_ARGUMENT && raw_sentinel==raw_projection);
    } else {assert(raw_status!=0 && raw_projection==NULL);}
    raw_type=5;mapping.value=999;
    memset(boolean_data,0,sizeof boolean_data);memset(boolean_schema,0,sizeof boolean_schema);
    openiec61850_scl_value_projection_destroy(typed);
    size_t selected_count=0;assert(openiec61850_projected_values_count(selected,&selected_count)==0 && selected_count==1);
    OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(selected,0,&scalar)==0);
    assert(scalar.kind==3 && scalar.unsigned_value==1 && scalar.encoded_octets==3 && scalar.content_octets==1);
    assert(openiec61850_projected_values_get(selected,1,&scalar)!=0 && scalar.kind==3);
    uint8_t copied[4]={0x55,0x55,0x55,0x55};size_t selected_required=0;
    assert(openiec61850_projected_values_copy(selected,0,0,copied,2,&selected_required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && selected_required==3 && copied[0]==0x55);
    assert(openiec61850_projected_values_copy(selected,0,0,copied,sizeof copied,&selected_required)==0 && copied[0]==0x83 && copied[2]==0xff);
    assert(openiec61850_projected_values_copy(selected,0,1,copied,sizeof copied,&selected_required)==0 && selected_required==1 && copied[0]==0xff);
    openiec61850_projected_values_destroy(selected);
    assert(openiec61850_scl_multicast_inputs_projection(plan,1,&projection)!=0 && projection.members==1);
    char identifier[130]={0},dataset[130]={0};size_t required=0;
    assert(openiec61850_scl_multicast_inputs_text(plan,0,0,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(required<sizeof identifier);
    assert(openiec61850_scl_multicast_inputs_text(plan,0,0,0,(uint8_t *)identifier,sizeof identifier-1,&required)==0);
    assert(openiec61850_scl_multicast_inputs_text(plan,1,0,0,(uint8_t *)dataset,sizeof dataset-1,&required)==0);
    assert(!strcmp(dataset,"TestIEDLD0/LLN0$events"));
    OpenIec61850SclMulticastPolicy policy={0};
    uint8_t field=5; /* Explicit one-octet 0/1 application representation. */
    policy.interface_index=7;policy.has_source=1;policy.source[0]=2;policy.source[5]=1;
    policy.maximum_ttl_ms=100;policy.sample_count_wrap=4000;policy.data_set_present=(uint8_t)present;
    policy.sample_types.data=&field;policy.sample_types.length=1;
    OpenIec61850L2Subscriber *subscriber=NULL;
    policy.has_source=2;
    assert(openiec61850_l2_subscriber_create_from_scl(plan,policy,0,&subscriber)==OPENIEC61850_STATUS_INVALID_ARGUMENT && subscriber==NULL);
    policy.has_source=1;
    if(sv_encoding==OPENIEC61850_SV_NUMERIC_FIXED_MODE8)
        assert(openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(plan,policy,sv_encoding,0,&subscriber)==0);
    else
        assert(openiec61850_l2_subscriber_create_from_scl(plan,policy,0,&subscriber)==0);
    openiec61850_scl_multicast_inputs_destroy(plan);
    field=255; /* Subscriber must own the checked schema. */
    OpenIec61850MulticastLimits limits={1522,1492,128,64,1400};
    OpenIec61850MulticastHeader header={0};
    memcpy(header.destination,projection.destination,6);memcpy(header.source,policy.source,6);
    header.app_id=projection.app_id;header.has_vlan=(uint8_t)tagged;header.vlan_id=(uint16_t)(tagged?100:0);header.vlan_priority=4;
    uint8_t frame[1522],wrong[1522];size_t length=0,wrong_length=0;
    if (protocol==1) {
        uint8_t data[]={0x83,1,0};
        OpenIec61850GooseEncodeInput value={0};
        value.control_block_reference=span(identifier);value.data_set=span(dataset);value.all_data.data=data;value.all_data.length=sizeof data;
        value.time_allowed_to_live_ms=10;value.state_number=1;value.configuration_revision=3;value.data_entry_count=1;
        assert(openiec61850_goose_encode_frame(limits,header,value,frame,sizeof frame,&length)==0);
        value.configuration_revision=4;
        assert(openiec61850_goose_encode_frame(limits,header,value,wrong,sizeof wrong,&wrong_length)==0);
    } else {
        uint8_t samples[2]={0,1};OpenIec61850SvEncodeAsdu values[2];memset(values,0,sizeof values);
        for (unsigned i=0;i<2;i++) {values[i].stream_id=span(identifier);values[i].data_set=span(dataset);values[i].sample.data=&samples[i];values[i].sample.length=1;
            values[i].configuration_revision=3;values[i].sample_count=(uint16_t)i;values[i].synchronization=2;
            values[i].sample_mode=1;values[i].flags=(uint8_t)(present|8);}
        assert(openiec61850_sv_encode_frame(limits,header,sv_encoding,values,2,frame,sizeof frame,&length)==0);
        if(sv_encoding==OPENIEC61850_SV_NUMERIC_FIXED_MODE8){
            OpenIec61850SvDecodedFrame decoded={0};
            OpenIec61850SvDecodedAsdu asdus[2]={0};
            assert(openiec61850_sv_decode_frame(limits,sv_encoding,frame,length,asdus,2,&decoded)==0);
            assert(decoded.asdu_count==2);
            for(unsigned i=0;i<2;i++){
                assert(asdus[i].sample_mode==1 && asdus[i].fields[8].length==1);
                assert(asdus[i].sample_count==i);
            }
            assert(openiec61850_sv_decode_frame(limits,OPENIEC61850_SV_NUMERIC_FIXED,frame,length,asdus,2,&decoded)==OPENIEC61850_STATUS_MALFORMED_INPUT);
        }
        for (unsigned i=0;i<2;i++) values[i].configuration_revision=4;
        assert(openiec61850_sv_encode_frame(limits,header,sv_encoding,values,2,wrong,sizeof wrong,&wrong_length)==0);
    }
    Sink sink={0};sink.protocol=(unsigned)protocol;
    OpenIec61850Bytes packet={frame,length},bad={wrong,wrong_length};
    assert(openiec61850_l2_subscriber_feed(subscriber,packet,8,0,deliver,&sink)==0 && sink.values==0);
    frame[6]=4;
    assert(openiec61850_l2_subscriber_feed(subscriber,packet,7,0,deliver,&sink)==0 && sink.values==0);
    frame[6]=2;
    assert(openiec61850_l2_subscriber_feed(subscriber,bad,7,1,deliver,&sink)==0 && sink.values==0);
    sink.refuse=1;
    assert(openiec61850_l2_subscriber_feed(subscriber,packet,7,2,deliver,&sink)==0 && sink.values==0);
    sink.refuse=0;
    assert(openiec61850_l2_subscriber_feed(subscriber,packet,7,3,deliver,&sink)==0 && sink.values==(protocol==1?1u:2u));
    assert(openiec61850_l2_subscriber_feed(subscriber,packet,7,4,deliver,&sink)==0 && sink.values==(protocol==1?1u:2u));
    if (protocol==2) {
        OpenIec61850ProjectedValues *detached=NULL;
        for (unsigned i=0;i<2;i++) {OpenIec61850Bytes raw={&sink.samples[i],1};
            OpenIec61850ProjectedValues *values=NULL;assert(openiec61850_scl_sample_projection_decode(raw_projection,raw,&values)==0);
            OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(values,0,&scalar)==0 && scalar.kind==3 && scalar.unsigned_value==i);
            if (i) detached=values;else openiec61850_projected_values_destroy(values);
        }
        uint8_t invalid=2;OpenIec61850Bytes raw={&invalid,1};OpenIec61850ProjectedValues *unchanged=detached;
        assert(openiec61850_scl_sample_projection_decode(raw_projection,raw,&unchanged)!=0 && unchanged==detached);
        raw.length=0;assert(openiec61850_scl_sample_projection_decode(raw_projection,raw,&unchanged)!=0 && unchanged==detached);
        openiec61850_scl_sample_projection_destroy(raw_projection);memset(sink.samples,0,sizeof sink.samples);
        OpenIec61850ProjectedValue scalar={0};assert(openiec61850_projected_values_get(detached,0,&scalar)==0 && scalar.unsigned_value==1);
        openiec61850_projected_values_destroy(detached);
    }
    if (protocol==1) {
        OpenIec61850Bytes empty={NULL,0};
        assert(openiec61850_l2_subscriber_feed(subscriber,empty,7,13,deliver,&sink)==0 && sink.expired==1);
        assert(openiec61850_l2_subscriber_feed(subscriber,empty,7,14,deliver,&sink)==0 && sink.expired==1);
    }
    openiec61850_l2_subscriber_destroy(subscriber);
    printf("PASS protocol=%d tagged=%d dataset_present=%d\n",protocol,tagged,present);
}
static void typed_sample_buffers(void)
{
    const uint8_t fields[]={13,14,8,11,12};
    const OpenIec61850Bytes layout={fields,sizeof fields};
    uint64_t values[]={UINT64_MAX,UINT64_C(0xffffff),UINT64_C(0x7fc01234),
        UINT64_C(0x0102030405060708),UINT64_MAX};
    uint64_t decoded[5]={0};
    uint8_t wire[26]={0};
    const uint8_t expected[]={255,255,255,255,255,255,0x7f,0xc0,0x12,0x34,
        1,2,3,4,5,6,7,8,255,255,255,255,255,255,255,255};
    const OpenIec61850Bytes sample={wire,sizeof wire};
    assert(openiec61850_sv_sample_encode(layout,values,5,wire,sizeof wire)==0);
    assert(memcmp(wire,expected,sizeof wire)==0);
    assert(openiec61850_sv_sample_decode(layout,sample,decoded,5)==0);
    assert(memcmp(decoded,values,sizeof values)==0);
    assert(openiec61850_sv_sample_encode(layout,values,5,(uint8_t *)values,sizeof wire)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(memcmp(decoded,values,sizeof values)==0);
    const OpenIec61850Bytes alias={(const uint8_t *)decoded,sizeof wire};
    assert(openiec61850_sv_sample_decode(layout,alias,decoded,5)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(memcmp(decoded,values,sizeof values)==0);
    values[2]=UINT64_C(1)<<32;
    assert(openiec61850_sv_sample_encode(layout,values,5,wire,sizeof wire)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(memcmp(wire,expected,sizeof wire)==0);
    const OpenIec61850Bytes short_sample={wire,sizeof wire-1};
    assert(openiec61850_sv_sample_decode(layout,short_sample,decoded,5)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(decoded[2]==UINT64_C(0x7fc01234));
    puts("PASS typed SV sample buffers");
}

int main(void)
{
    typed_sample_buffers();
    for (int tagged=0;tagged<2;tagged++) {
        profile(1,tagged,0,OPENIEC61850_SV_NUMERIC_BER);
        profile(2,tagged,0,OPENIEC61850_SV_NUMERIC_BER);
        profile(2,tagged,1,OPENIEC61850_SV_NUMERIC_BER);
        profile(2,tagged,0,OPENIEC61850_SV_NUMERIC_FIXED_MODE8);
        profile(2,tagged,1,OPENIEC61850_SV_NUMERIC_FIXED_MODE8);
    }
    puts("PASS 10 native SCL multicast profiles, including 4 fixed mode8");return 0;
}
