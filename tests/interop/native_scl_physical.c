/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original portable C consumer: frozen source roles/proofs and atomic lifecycle refusals. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc,char **argv)
{
    assert(argc==2);FILE *file=fopen(argv[1],"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long size=ftell(file);assert(size>0&&size<4*1024*1024);rewind(file);
    char *xml=calloc((size_t)size+1,1);assert(xml);assert(fread(xml,1,(size_t)size,file)==(size_t)size);assert(fclose(file)==0);
    /* Add an authored numeric template value without changing the shared fixture file. */
    const char *needle="<DA name=\"values\" bType=\"INT32\" fc=\"MX\" count=\"3\"/>";
    const char *replacement="<DA name=\"values\" bType=\"INT32\" fc=\"MX\" count=\"3\"><Val>17</Val></DA>";
    char *at=strstr(xml,needle);assert(at);size_t prefix=(size_t)(at-xml),old=(size_t)size;
    size_t new_size=old-strlen(needle)+strlen(replacement);char *updated=calloc(new_size+1,1);assert(updated);
    memcpy(updated,xml,prefix);memcpy(updated+prefix,replacement,strlen(replacement));
    memcpy(updated+prefix+strlen(replacement),at+strlen(needle),old-prefix-strlen(needle));free(xml);xml=updated;size=(long)new_size;
    size_t selected=1;OpenIec61850SclInputSelection selection[]={{1,1},{3,1}};
    OpenIec61850SclMulticastInput input={0};input.xml=(OpenIec61850Bytes){(const uint8_t*)xml,(size_t)size};input.kind=(OpenIec61850Bytes){(const uint8_t*)"cid",3};input.edition=21;
    input.rows=&selected;input.row_count=1;input.selections=selection;input.selection_count=2;
    OpenIec61850SclMulticastSource *source=NULL,*foreign=NULL;
    assert(openiec61850_scl_multicast_source_create(input,1,NULL,&source)==0);
    assert(openiec61850_scl_multicast_source_create(input,1,NULL,&foreign)==0);
    OpenIec61850SclPhysicalInfo info={0};OpenIec61850SclEngineeringOperation control={NULL,128000000,0};
    OpenIec61850SclPhysicalRole *role=NULL,*other=NULL;
    assert(openiec61850_scl_physical_role_create(source,1,control,&role,&info)==0&&role);
    assert(openiec61850_scl_physical_role_create(foreign,1,control,&other,&info)==0&&other);
    OpenIec61850SclPhysicalSpec spec={0};spec.value=other;spec.configuration=(OpenIec61850MeasurementConfig){1,0,1.0,0.0,0.0,0,1,0x1ffc,24,6};
    OpenIec61850SclPhysicalLimits limits={8,16*1024*1024,16*1024*1024};OpenIec61850SclPhysicalMapping *mapping=NULL;
    assert(openiec61850_scl_physical_mapping_create(source,&spec,1,limits,control,&mapping,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&mapping==NULL);
    spec.value=role;assert(openiec61850_scl_physical_mapping_create(source,&spec,1,limits,control,&mapping,&info)==0&&mapping);
    OpenIec61850SclPhysicalDefinition proof={0};assert(openiec61850_scl_physical_mapping_definition(mapping,0,&proof)==0);
    assert(proof.metadata_origin==1&&proof.configuration.unit==1&&proof.configuration.scale==1.0);
    assert(proof.flags==0&&proof.value.array_count==3&&proof.value.array_index==1&&proof.value.has_array_index==1&&proof.value.member==1);
    assert(proof.value.declaration_span.offset+proof.value.declaration_span.length<=(size_t)size);
    assert(!memcmp(xml+proof.value.declaration_span.offset,"<DA ",4));
    size_t parameters=99;assert(openiec61850_scl_physical_mapping_parameter_count(mapping,&parameters)==0&&parameters==0);
    OpenIec61850SclPhysicalParameter parameter={0};parameter.field=1;parameter.fcda=proof.value.fcda;parameter.query.limit=1;parameter.query.allow_template_defaults=1;
    OpenIec61850SclPhysicalMapping *derived=NULL;
    assert(openiec61850_scl_physical_mapping_create_parameters(source,&spec,1,&parameter,1,limits,control,&derived,&info)==0&&derived);
    memset(&parameter,0,sizeof(parameter)); /* Descriptors are borrowed only during creation. */
    assert(openiec61850_scl_physical_mapping_parameter_count(derived,&parameters)==0&&parameters==1);
    OpenIec61850SclPhysicalParameterInfo parameter_info={0};assert(openiec61850_scl_physical_mapping_parameter(derived,0,&parameter_info)==0);
    assert(parameter_info.field==1&&parameter_info.origin==2&&parameter_info.number_kind==1&&parameter_info.number_bits==17);
    assert(parameter_info.source.offset+parameter_info.source.length<=(size_t)size);
    {
            OpenIec61850PhysicalMeaning m={1,2,0,1,0};
            OpenIec61850PhysicalEvidence e={0};
            assert(openiec61850_scl_physical_mapping_evidence(derived,0,m,&e)==0 && e.declared==107 && e.confirmed==0 && e.meaning.form==2);
            unsigned char saved[sizeof(e)];
            memcpy(saved,&e,sizeof(e));
            m.quantity=2;
            assert(openiec61850_scl_physical_mapping_evidence(derived,0,m,&e)!=0 && !memcmp(saved,&e,sizeof(e)));
            m.quantity=1; m.phase=4;
            assert(openiec61850_scl_physical_mapping_evidence(derived,0,m,&e)!=0 && !memcmp(saved,&e,sizeof(e)));
        }
        OpenIec61850SclPhysicalDefinition numeric={0};assert(openiec61850_scl_physical_mapping_definition(derived,0,&numeric)==0);
    assert(numeric.metadata_origin==2&&numeric.configuration.scale==17.0);
    assert(openiec61850_scl_physical_mapping_parameter(derived,1,&parameter_info)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&parameter_info.number_bits==17);
    assert(openiec61850_scl_physical_binding_parameter_count(NULL,&parameters)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_scl_physical_binding_parameter(NULL,0,&parameter_info)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    char reference[]="PeerLD0/LLN0.Samples.values(1)";
    OpenIec61850SclPhysicalPathParameter path_parameter={0};path_parameter.field=1;path_parameter.reference=(OpenIec61850Bytes){(const uint8_t*)reference,strlen(reference)};path_parameter.access_point=SIZE_MAX;
    path_parameter.query.limit=1;path_parameter.query.allow_template_defaults=1;
    OpenIec61850SclPhysicalMapping *path_mapping=NULL;
    OpenIec61850SclPhysicalParameter base_parameter={0};base_parameter.field=3;base_parameter.fcda=proof.value.fcda;base_parameter.query.limit=1;base_parameter.query.allow_template_defaults=1;
    assert(openiec61850_scl_physical_mapping_create_parameter_paths(source,&spec,1,&base_parameter,1,&path_parameter,1,limits,control,&path_mapping,&info)==0&&path_mapping);
    memset(reference,'x',sizeof(reference)-1);
    assert(openiec61850_scl_physical_mapping_parameter(path_mapping,1,&parameter_info)==0&&parameter_info.fcda==SIZE_MAX&&(parameter_info.flags&4)==4);
    size_t path_required=0;OpenIec61850SclPhysicalPathInfo path_info={SIZE_MAX,SIZE_MAX};info.diagnostic=333;
    assert(openiec61850_scl_physical_mapping_parameter_path(path_mapping,0,control,NULL,0,&path_required,&path_info,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&path_required==0);
    assert(openiec61850_scl_physical_mapping_parameter_path(path_mapping,1,control,NULL,0,&path_required,&path_info,&info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(path_required==strlen("PeerLD0/LLN0.Samples.values(1)")&&path_info.parameter==SIZE_MAX&&info.diagnostic==333);
    uint8_t path_copy[128]={0};assert(openiec61850_scl_physical_mapping_parameter_path(path_mapping,1,control,path_copy,sizeof(path_copy),&path_required,&path_info,&info)==0);
    assert(!memcmp(path_copy,"PeerLD0/LLN0.Samples.values(1)",path_required)&&path_info.parameter==1&&path_info.access_point==SIZE_MAX);
    assert(openiec61850_scl_physical_binding_parameter_path(NULL,0,control,path_copy,sizeof(path_copy),&path_required,&path_info,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850Cancellation *cancel=NULL;assert(openiec61850_cancellation_create(&cancel)==0);assert(openiec61850_cancellation_request(cancel)==0);
    OpenIec61850SclPhysicalMapping *untouched=mapping;control.cancellation=cancel;
    assert(openiec61850_scl_physical_mapping_create(source,&spec,1,limits,control,&untouched,&info)==OPENIEC61850_STATUS_CANCELLED&&untouched==mapping&&info.diagnostic==18);
    openiec61850_cancellation_destroy(cancel);control.cancellation=NULL;
    openiec61850_scl_physical_role_destroy(role);openiec61850_scl_physical_role_destroy(other);
    openiec61850_scl_multicast_source_destroy(source);openiec61850_scl_multicast_source_destroy(foreign);
    size_t required=0;assert(openiec61850_scl_physical_mapping_source(mapping,control,NULL,0,&required,&info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&required==(size_t)size);
    uint8_t *copy=calloc(required,1);assert(copy);assert(openiec61850_scl_physical_mapping_source(mapping,control,copy,required,&required,&info)==0);assert(!memcmp(copy,xml,required));free(copy);free(xml);
    OpenIec61850SclPhysicalDefinition historical={0};assert(openiec61850_scl_physical_mapping_definition(mapping,0,&historical)==0&&historical.value.ext_ref==proof.value.ext_ref);
    assert(openiec61850_scl_physical_mapping_parameter(derived,0,&parameter_info)==0&&parameter_info.number_bits==17);
    assert(openiec61850_scl_physical_mapping_parameter_path(path_mapping,1,control,path_copy,sizeof(path_copy),&path_required,&path_info,&info)==0);
    assert(!memcmp(path_copy,"PeerLD0/LLN0.Samples.values(1)",path_required));
    openiec61850_scl_physical_mapping_destroy(path_mapping);
    openiec61850_scl_physical_mapping_destroy(derived);
    openiec61850_scl_physical_mapping_destroy(mapping);
    puts("NATIVE PHYSICAL MAPPING PASS source=1 roles=1 original=1 arrays=1 foreign=1 cancel=1 atomic=1 history=1 parameters=1 paths=1");return 0;
}
