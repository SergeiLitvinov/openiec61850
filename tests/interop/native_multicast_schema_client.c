/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original C consumer of our ABI only. Native upstream remains a separate MMS server. */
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
#endif

static uint32_t source_edition = 21;
static uint64_t now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
#endif
}
static OpenIec61850Bytes span(const char *s) {OpenIec61850Bytes v={(const uint8_t*)s,strlen(s)};return v;}
static OpenIec61850ClientEvent complete(OpenIec61850IedClient *client) {
    uint64_t end = now_ms() + 7000;
    for (;;) {
        OpenIec61850ClientEvent event = {0};
        assert(now_ms() < end);
        assert(openiec61850_ied_client_poll_event(client, &event) == 0);
        if (event.kind == 2) {
            assert(event.operation == 29 && event.invoke_id == 0);
            return event;
        }
#ifdef _WIN32
        Sleep(1);
#else
        nanosleep(&(const struct timespec){0, 1000000}, NULL);
#endif
    }
}
static OpenIec61850IedClient *connect_peer(const char *address) {
    OpenIec61850IedClient *client=NULL;assert(openiec61850_ied_client_connect_unsecured(span(address),5000,&client)==0 && client);return client;
}
static OpenIec61850SclMulticastSource *source(const char *fixture,uint32_t profile) {
    FILE *file=fopen(fixture,"rb");assert(file);char xml[32768];size_t n=fread(xml,1,sizeof xml,file);assert(n>0 && n<sizeof xml && !ferror(file));assert(fclose(file)==0);
    size_t rows[]={profile==1?0:2,profile==1?1:3};OpenIec61850SclInputSelection choices[]={{1,1},{3,1}};
    OpenIec61850SclMulticastInput input={0};input.xml.data=(const uint8_t*)xml;input.xml.length=n;input.kind=span("cid");input.edition=source_edition;
    input.rows=rows;input.row_count=2;input.selections=choices;input.selection_count=2;
    OpenIec61850SclMulticastSource *owner=NULL;assert(openiec61850_scl_multicast_source_create(input,profile,NULL,&owner)==0 && owner);
    OpenIec61850SclMulticastSource *sentinel = owner;
    input.edition = source_edition == 21 ? 20 : 21;
    assert(openiec61850_scl_multicast_source_create(input, profile, NULL, &sentinel) != 0 && sentinel == owner);
    input.edition = 0;
    assert(openiec61850_scl_multicast_source_create(input, profile, NULL, &sentinel)
        == OPENIEC61850_STATUS_INVALID_ARGUMENT && sentinel == owner);
    memset(xml,0,sizeof xml);return owner;
}
static OpenIec61850SclMulticastAdmission *observe(OpenIec61850SclMulticastSource *owner,OpenIec61850IedClient *client) {
    OpenIec61850SclMulticastLimits limits={0};assert(openiec61850_scl_multicast_limits_default(&limits)==0);
    assert(openiec61850_ied_client_begin_scl_multicast_admission(client,owner,limits,5000)==0);assert(complete(client).status==0);
    assert(openiec61850_ied_client_begin_scl_multicast_admission(client,owner,limits,5000)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850SclMulticastAdmission *admitted=NULL;assert(openiec61850_ied_client_take_scl_multicast_admission(client,&admitted)==0 && admitted);
    OpenIec61850SclMulticastAdmission *sentinel=admitted;
    assert(openiec61850_ied_client_take_scl_multicast_admission(client,&sentinel)==OPENIEC61850_STATUS_INVALID_STATE && sentinel==admitted);return admitted;
}
static void schema(OpenIec61850SclMulticastAdmission *admitted) {
    uint8_t bytes[128];memset(bytes,0xa5,sizeof bytes);size_t required=999;
    assert(openiec61850_scl_multicast_admission_schema(admitted,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required>0);
    assert(openiec61850_scl_multicast_admission_schema(admitted,0,bytes,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && bytes[0]==0xa5);
    assert(openiec61850_scl_multicast_admission_schema(admitted,0,bytes,sizeof bytes,&required)==0);
    assert(required==2 && bytes[0]==0x83 && bytes[1]==0);
    assert(openiec61850_scl_multicast_admission_identity(admitted,1,bytes,sizeof bytes,&required)==0);
    assert(required==strlen("PeerLD0/LLN0$inputs") && !memcmp(bytes,"PeerLD0/LLN0$inputs",required));
}
typedef struct {uint8_t frames[5][1522];size_t lengths[5],count,next,reads,calls;int accept;} Port;
static ptrdiff_t receive_frame(void *context,uint8_t *buffer,size_t capacity,uint32_t *interface_index) {
    Port *p=context;p->reads++;if(p->next==p->count)return -1;
    assert(p->lengths[p->next]<=capacity);*interface_index=7;
    size_t count=p->lengths[p->next];memcpy(buffer,p->frames[p->next++],count);return (ptrdiff_t)count;
}
static uint8_t delivery(void *context,OpenIec61850SclMulticastDelivery event,const OpenIec61850Bytes *rows,size_t count) {
    Port *p=context;p->calls++;assert(event.kind==1 || event.kind==2);assert(count==2 && event.count==1);
    const uint8_t a[]={0x83,1,0xff},b[]={0x85,1,42};
    assert(rows[0].length==sizeof a && !memcmp(rows[0].data,a,sizeof a));assert(rows[1].length==sizeof b && !memcmp(rows[1].data,b,sizeof b));return (uint8_t)p->accept;
}
static void encode(Port *p,uint32_t profile,int invalid) {
    OpenIec61850MulticastLimits limits={1522,1492,129,64,1400};
    OpenIec61850MulticastHeader header={0};uint8_t destination[]={1,12,205,profile==1?1:4,0,1},src[]={2,0,0,0,0,1};
    memcpy(header.destination,destination,6);memcpy(header.source,src,6);header.app_id=profile==1?0x1000:0x4000;header.has_vlan=1;header.vlan_priority=4;
    size_t written=999;
    if(profile==1){const uint8_t good[]={0x83,1,1,0x85,1,42},bad[]={0x85,1,1,0x85,1,42};
        OpenIec61850GooseEncodeInput input={0};input.control_block_reference=span("PeerLD0/LLN0$GO$gcb");input.data_set=span("PeerLD0/LLN0$inputs");
        input.goose_id=span(invalid==2?"native-wrong":"native-goose");input.has_goose_id=1;input.time_allowed_to_live_ms=1000;input.state_number=1;input.configuration_revision=7;input.data_entry_count=2;
        input.all_data.data=invalid==1?bad:good;input.all_data.length=sizeof good;
        assert(openiec61850_goose_encode_frame(limits,header,input,p->frames[p->count],1522,&written)==0);
    } else {const uint8_t good[]={1,0,0,0,42},bad[]={2,0,0,0,42};OpenIec61850SvEncodeAsdu input={0};
        input.stream_id=span("native-sv");input.configuration_revision=11;input.sample_count=1;input.synchronization=2;
        input.sample.data=invalid?bad:good;input.sample.length=sizeof good;
        assert(openiec61850_sv_encode_frame(limits,header,1,&input,1,p->frames[p->count],1522,&written)==0);
    }p->lengths[p->count++]=written;
}
static OpenIec61850SclMulticastStream *apply(OpenIec61850SclMulticastAdmission *admitted,OpenIec61850IedClient *client,Port *port,uint32_t profile) {
    const uint8_t types[]={5,3};OpenIec61850SampleMapping mappings[]={{0,0},{0,1}};
    OpenIec61850SclMulticastStreamConfig config={0};config.maximum_frame=1522;config.policy.interface_index=7;
    if(profile==1)config.policy.maximum_ttl_ms=1000;
    else {config.sv_numeric_encoding=1;config.policy.sample_count_wrap=4000;config.policy.sample_types.data=types;config.policy.sample_types.length=2;config.mapping=mappings;config.mapping_count=2;}
    OpenIec61850EthernetReceiver receiver={port,receive_frame};OpenIec61850SclMulticastStream *result=NULL;
    OpenIec61850SclMulticastStreamConfig invalid=config;invalid.policy.has_source=2;
    assert(openiec61850_scl_multicast_stream_create(admitted,client,receiver,invalid,&result)==OPENIEC61850_STATUS_INVALID_ARGUMENT && result==NULL);
    assert(openiec61850_scl_multicast_stream_create(admitted,client,receiver,config,&result)==0 && result);return result;
}
static void pending_drop(const char *address,const char *fixture,uint32_t profile) {
    OpenIec61850IedClient *client=connect_peer(address);OpenIec61850SclMulticastSource *owner=source(fixture,profile);
    OpenIec61850SclMulticastLimits limits={0};assert(openiec61850_scl_multicast_limits_default(&limits)==0);
    assert(openiec61850_ied_client_begin_scl_multicast_admission(client,owner,limits,5000)==0);
    openiec61850_scl_multicast_source_destroy(owner);assert(complete(client).status!=0);
    OpenIec61850SclProjectionDiagnostic diagnostic={0};assert(openiec61850_ied_client_scl_projection_diagnostic(client,&diagnostic)==0 && diagnostic.reason==25);
    OpenIec61850SclMulticastAdmission *out=NULL;assert(openiec61850_ied_client_take_scl_multicast_admission(client,&out)==OPENIEC61850_STATUS_INVALID_STATE && out==NULL);
    openiec61850_ied_client_destroy(client);
}
static OpenIec61850SclPhysicalMapping *physical_mapping(OpenIec61850SclMulticastSource *source,uint32_t profile) {
    OpenIec61850SclEngineeringOperation operation={NULL,128000000,0};OpenIec61850SclPhysicalInfo info={0};
    OpenIec61850SclPhysicalRole *role=NULL;
    assert(openiec61850_scl_physical_role_create(source,profile==1?1:3,operation,&role,&info)==0&&role);
    OpenIec61850SclPhysicalSpec spec={0};spec.value=role;
    spec.configuration=(OpenIec61850MeasurementConfig){1,0,2.0,1.0,0.0,0,1,0x1ffc,24,6};
    OpenIec61850SclPhysicalLimits limits={8,16*1024*1024,16*1024*1024};OpenIec61850SclPhysicalMapping *mapping=NULL;
    assert(openiec61850_scl_physical_mapping_create(source,&spec,1,limits,operation,&mapping,&info)==0&&mapping);
    openiec61850_scl_physical_role_destroy(role);
    OpenIec61850SclPhysicalDefinition definition={0};
    assert(openiec61850_scl_physical_mapping_definition(mapping,0,&definition)==0);
    assert(definition.metadata_origin==1&&definition.configuration.scale==2.0&&definition.configuration.offset==1.0);
    assert(definition.flags==0&&definition.value.array_count==3&&definition.value.has_array_index==1&&definition.value.array_index==1&&definition.value.member==1);
    size_t required=0;assert(openiec61850_scl_physical_mapping_source(mapping,operation,NULL,0,&required,&info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&required>0);
    char *xml=calloc(required+1,1);assert(xml);assert(openiec61850_scl_physical_mapping_source(mapping,operation,(uint8_t*)xml,required,&required,&info)==0);
    assert(strstr(xml,"bType=\"INT32\"")&&definition.value.declaration_span.offset+definition.value.declaration_span.length<=required);free(xml);
    return mapping;
}
static uint8_t physical_delivery(void *context,OpenIec61850SclPhysicalMetadata metadata,const OpenIec61850SclPhysicalMeasurement *rows,size_t count,OpenIec61850Bytes report) {
    Port *port=context;assert((metadata.kind==1||metadata.kind==2)&&count==1&&report.length==0);
    assert(rows[0].measurement==0&&rows[0].assessment.state==1&&rows[0].assessment.numeric_kind==1&&rows[0].assessment.numeric_bits==42&&rows[0].assessment.physical==85.0);
    assert((rows[0].assessment.flags&3)==3&&(rows[0].assessment.flags&24)==0);
    assert(metadata.sample_sync==(metadata.kind==2?2:-1));assert(metadata.has_packet_time==(metadata.kind==1));
    port->calls++;return port->accept;
}
static void pending_cancel(const char *address,const char *fixture,uint32_t profile) {
    OpenIec61850IedClient *client=connect_peer(address);OpenIec61850SclMulticastSource *owner=source(fixture,profile);
    OpenIec61850Cancellation *token=NULL;assert(openiec61850_cancellation_create(&token)==0);
    assert(openiec61850_ied_client_cancellation(client,token)==0);
    OpenIec61850SclMulticastLimits limits={0};assert(openiec61850_scl_multicast_limits_default(&limits)==0);
    assert(openiec61850_ied_client_begin_scl_multicast_admission(client,owner,limits,5000)==0);
    assert(openiec61850_cancellation_request(token)==0);
    assert(openiec61850_ied_client_cancellation(client,NULL)==0); /* original operation token cannot be replaced */
    openiec61850_cancellation_destroy(token);assert(complete(client).status!=0);
    OpenIec61850SclProjectionDiagnostic diagnostic={0};assert(openiec61850_ied_client_scl_projection_diagnostic(client,&diagnostic)==0 && diagnostic.reason==16);
    openiec61850_scl_multicast_source_destroy(owner);openiec61850_ied_client_destroy(client);
}
int main(int argc,char **argv) {
    assert(argc == 4 || argc == 5);
    if (argc == 5) source_edition = (uint32_t)atoi(argv[4]);
    for(uint32_t family=0;family<2;family++) {
        uint32_t profile=family?3:1;OpenIec61850IedClient *client=connect_peer(argv[1]),*foreign=connect_peer(argv[1]);
        OpenIec61850SclMulticastSource *owner=source(argv[3],profile);
        OpenIec61850SclMulticastLimits short_limits={0};assert(openiec61850_scl_multicast_limits_default(&short_limits)==0);short_limits.projection.max_inputs=1;
        assert(openiec61850_ied_client_begin_scl_multicast_admission(client,owner,short_limits,5000)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
        OpenIec61850SclProjectionDiagnostic quota={0};assert(openiec61850_ied_client_scl_projection_diagnostic(client,&quota)==0 && quota.reason==12);
        OpenIec61850SclMulticastAdmission *history=observe(owner,client);
        OpenIec61850SclMulticastSource *copy=source(argv[3],profile);uint8_t matches=9;
        assert(openiec61850_scl_multicast_admission_matches_source(history,owner,&matches)==0 && matches==1);
        assert(openiec61850_scl_multicast_admission_matches_source(history,copy,&matches)==0 && matches==0);openiec61850_scl_multicast_source_destroy(copy);
        OpenIec61850SclMulticastAdmission *admitted=observe(owner,client);OpenIec61850SclMulticastAdmissionInfo metadata={0};
        assert(openiec61850_scl_multicast_admission_info(admitted,client,&metadata)==0 && metadata.applicable && metadata.members==2 && metadata.inputs==2 && metadata.configuration_revision==(family?11:7));
        assert(openiec61850_scl_multicast_admission_info(admitted,foreign,&metadata)==0 && !metadata.association_current && !metadata.applicable && metadata.source_current);schema(admitted);
        Port port={0};if(!family)encode(&port,profile,2);encode(&port,profile,1);encode(&port,profile,0);encode(&port,profile,0);encode(&port,profile,0);
        OpenIec61850SclMulticastStream *stream=apply(admitted,client,&port,profile);openiec61850_scl_multicast_admission_destroy(admitted);
        OpenIec61850SclPhysicalMapping *physical=physical_mapping(owner,profile);OpenIec61850SclPhysicalBinding *binding=NULL;
        assert(openiec61850_scl_physical_bind(physical,stream,client,2,5000,&binding)==OPENIEC61850_STATUS_INVALID_STATE&&binding==NULL&&port.reads==0);
        assert(openiec61850_scl_physical_bind(physical,stream,client,1,5000,&binding)==0&&binding);
        OpenIec61850SclPhysicalBindingInfo physical_info={0};
        assert(openiec61850_scl_physical_binding_info(binding,stream,foreign,&physical_info)==0&&physical_info.state==3);
        assert(openiec61850_scl_physical_poll(binding,stream,foreign,5000,physical_delivery,&port)!=0&&port.reads==0);
        assert(openiec61850_scl_multicast_stream_poll(stream,foreign,5000,delivery,&port)!=0 && port.reads==0);
        size_t refused=family?1:2;for(size_t i=0;i<refused;i++){assert(openiec61850_scl_multicast_stream_poll(stream,client,5000,delivery,&port)==0 && port.calls==0);}
        assert(openiec61850_scl_physical_poll(binding,stream,client,5000,physical_delivery,&port)==0 && port.calls==1);
        port.accept=1;assert(openiec61850_scl_physical_poll(binding,stream,client,5000,physical_delivery,&port)==0 && port.calls==2);
        assert(openiec61850_scl_multicast_stream_poll(stream,client,5000,delivery,&port)==0 && port.calls==2);
        OpenIec61850SclMulticastStreamInfo info={0};assert(openiec61850_scl_multicast_stream_info(stream,client,&info)==0 && info.state==1 && info.delivered==1 && info.stale==1 && info.schema_rejected==refused);
        assert(openiec61850_scl_physical_mapping_retire(physical)==0);
        assert(openiec61850_scl_physical_binding_info(binding,stream,client,&physical_info)==0&&physical_info.state==4);
        size_t physical_reads=port.reads;assert(openiec61850_scl_physical_poll(binding,stream,client,5000,physical_delivery,&port)!=0&&port.reads==physical_reads);
        openiec61850_scl_physical_mapping_destroy(physical);
        {
            OpenIec61850PhysicalMeaning m={1,2,0,1,0};
            OpenIec61850PhysicalEvidence e={0};
            assert(openiec61850_scl_physical_binding_evidence(binding,0,m,&e)==0 && e.declared==107 && e.confirmed==0 && e.meaning.form==2);
            unsigned char saved[sizeof(e)];
            memcpy(saved,&e,sizeof(e));
            m.quantity=2;
            assert(openiec61850_scl_physical_binding_evidence(binding,0,m,&e)!=0 && !memcmp(saved,&e,sizeof(e)));
            m.quantity=1; m.phase=4;
            assert(openiec61850_scl_physical_binding_evidence(binding,0,m,&e)!=0 && !memcmp(saved,&e,sizeof(e)));
        }
        OpenIec61850SclPhysicalDefinition historical={0};assert(openiec61850_scl_physical_binding_definition(binding,0,&historical)==0&&historical.value.array_index==1&&historical.metadata_origin==1&&historical.configuration.scale==2.0);
        openiec61850_scl_physical_binding_destroy(binding);binding=NULL;
        physical=physical_mapping(owner,profile);assert(openiec61850_scl_physical_bind(physical,stream,client,1,5000,&binding)==0);
        OpenIec61850IedClient *changed=connect_peer(argv[2]);OpenIec61850SclMulticastLimits limits={0};assert(openiec61850_scl_multicast_limits_default(&limits)==0);
        assert(openiec61850_ied_client_begin_scl_multicast_admission(changed,owner,limits,5000)==0 && complete(changed).status!=0);
        OpenIec61850SclProjectionDiagnostic diagnostic={0};assert(openiec61850_ied_client_scl_projection_diagnostic(changed,&diagnostic)==0 && diagnostic.reason==4);
        assert(openiec61850_scl_multicast_stream_info(stream,client,&info)==0 && info.state==3 && !info.admission.source_current && info.admission.association_current);
        assert(openiec61850_scl_physical_binding_info(binding,stream,client,&physical_info)==0&&physical_info.state==5);
        physical_reads=port.reads;assert(openiec61850_scl_physical_poll(binding,stream,client,5000,physical_delivery,&port)!=0&&port.reads==physical_reads);
        openiec61850_scl_physical_binding_destroy(binding);openiec61850_scl_physical_mapping_destroy(physical);
        size_t reads=port.reads;assert(openiec61850_scl_multicast_stream_poll(stream,client,5000,delivery,&port)!=0 && port.reads==reads);
        assert(openiec61850_scl_multicast_source_retire(owner)==0);openiec61850_scl_multicast_source_destroy(owner);
        schema(history);assert(openiec61850_scl_multicast_admission_info(history,client,&metadata)==0 && !metadata.source_current && metadata.association_current && !metadata.applicable);
        openiec61850_scl_multicast_admission_destroy(history);openiec61850_scl_multicast_stream_destroy(stream);
        assert(openiec61850_ied_client_close(changed,5000)==0);assert(openiec61850_ied_client_close(foreign,5000)==0);assert(openiec61850_ied_client_close(client,5000)==0);
        openiec61850_ied_client_destroy(changed);openiec61850_ied_client_destroy(foreign);openiec61850_ied_client_destroy(client);
        pending_drop(argv[1],argv[3],profile);pending_cancel(argv[1],argv[3],profile);
    }
    puts("MULTICAST C ABI PASS families=2 admitted=4 typed=2 identity=1 backpressure=2 foreign=2 changed=2 pending_drop=2 cancellation=2 short_output=2 source_identity=2 quota=2 history=2");
    puts("PHYSICAL C ABI PASS families=2 provenance=2 arrays=2 backpressure=2 foreign=2 mapping_retired=2 source_retired=2 history=2");return 0;
}
