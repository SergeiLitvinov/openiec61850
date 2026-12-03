/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored public C consumer; unverified metadata never becomes a validated model source. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static OpenIec61850Bytes text(const char* value) {return (OpenIec61850Bytes){(const uint8_t*)value,strlen(value)};}
static void omitted_duplicates(OpenIec61850SclInspectionConfig config)
{
    const char* input="<SCL><DataTypeTemplates><LNodeType id='LN' lnClass='LLN0'><DO name='ambiguous' type='T'/><DO name='good' type='G'/></LNodeType><DOType id='T' cdc='SPS'><DA name='stVal' bType='BOOLEAN' fc='ST'/></DOType><DOType id='T'/><DOType id='G' cdc='SPS'><DA name='stVal' bType='BOOLEAN' fc='ST'/></DOType></DataTypeTemplates></SCL>";
    OpenIec61850SclTypes* model=NULL;OpenIec61850SclTypesResult result={0};
    assert(openiec61850_scl_types_create_inspection_profile(config,1,(const uint8_t*)input,strlen(input),NULL,&model,&result)==0&&model);
    OpenIec61850SclInspectionInfo info={0};assert(openiec61850_scl_types_inspection_info(model,&info)==0);
    size_t duplicates=0;for(size_t i=0;i<info.diagnostics;i++){
        OpenIec61850SclTypeDiagnostic diagnostic={0};assert(openiec61850_scl_types_diagnostic(model,i,&diagnostic)==0);
        if(diagnostic.diagnostic==202){duplicates++;assert(diagnostic.node_index==SIZE_MAX&&diagnostic.source.offset==(size_t)(strstr(input,"<DOType id='T'/>")-input));}
    }
    assert(duplicates==1);
    OpenIec61850SclPathComponent path[]={{.name=text("ambiguous")},{.name=text("stVal")}};
    OpenIec61850SclPathResult resolved={0};
    assert(openiec61850_scl_types_resolve_with_fc(model,0,path,2,text("ST"),&resolved)==OPENIEC61850_STATUS_MALFORMED_INPUT&&resolved.diagnostic==7);
    path[0].name=text("good");assert(openiec61850_scl_types_resolve_with_fc(model,0,path,2,text("ST"),&resolved)==0);
    openiec61850_scl_types_destroy(model);
    input="<SCL><DataTypeTemplates><DOType id='T'/><DOType id='T'/></DataTypeTemplates></SCL>";
    model=NULL;assert(openiec61850_scl_types_create_inspection_profile(config,1,(const uint8_t*)input,strlen(input),NULL,&model,&result)==0);
    assert(openiec61850_scl_types_inspection_info(model,&info)==0&&info.nodes==0&&info.diagnostics==4);
    OpenIec61850SclTypeDiagnostic diagnostic={0};assert(openiec61850_scl_types_diagnostic(model,2,&diagnostic)==0&&diagnostic.diagnostic==202&&diagnostic.node_index==SIZE_MAX);
    openiec61850_scl_types_destroy(model);
    config.types.max_types_per_kind=1;model=(OpenIec61850SclTypes*)(uintptr_t)1;
    assert(openiec61850_scl_types_create_inspection_profile(config,1,(const uint8_t*)input,strlen(input),NULL,&model,&result)==OPENIEC61850_STATUS_RESOURCE_LIMIT&&model==(OpenIec61850SclTypes*)(uintptr_t)1&&result.diagnostic==14);
}
int main(int argc,char** argv)
{
    assert(argc==2);FILE* file=fopen(argv[1],"rb");assert(file);
    uint8_t* xml=malloc(65536);assert(xml);size_t length=fread(xml,1,65536,file);assert(length>0&&length<65536&&!ferror(file));fclose(file);
    OpenIec61850SclInspectionConfig config={0};
    config.types.core=(OpenIec61850SclConfig){.max_document_octets=65536,.max_depth=64,.max_attributes=64,.max_name_octets=256,.max_text_octets=65536,.max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
    config.types.max_array_count=64;config.types.max_types_per_kind=64;config.types.max_members=256;config.types.max_initial_values=256;
    config.max_diagnostics=64;config.max_work=100000;
    OpenIec61850SclTypes* model=NULL;OpenIec61850SclTypesResult result={0};
    assert(openiec61850_scl_types_create_inspection_profile(config,OPENIEC61850_SCL_INSPECTION_LEGACY_NO_NAMESPACE,xml,length,NULL,&model,&result)==0&&model);
    OpenIec61850SclTypes* unchanged=model;OpenIec61850SclTypesConfig strict=config.types;
    strict.core.edition=OPENIEC61850_SCL_EDITION_2_0;strict.document_kind=3;
    assert(openiec61850_scl_types_create(strict,xml,length,&unchanged,&result)==OPENIEC61850_STATUS_MALFORMED_INPUT&&unchanged==model);
    OpenIec61850SclInspectionSource source={0};assert(openiec61850_scl_types_inspection_source(model,&source)==0);
    assert(source.profile==1&&source.edition==0&&source.flags==15&&memcmp(xml+source.source.offset,"<SCL ",5)==0);
    memset(xml,0,length);free(xml);
    OpenIec61850SclInspectionInfo info={0};assert(openiec61850_scl_types_inspection_info(model,&info)==0&&info.profile==1&&info.diagnostics==1&&info.nodes==18);
    OpenIec61850SclTypeDiagnostic diagnostic={0};assert(openiec61850_scl_types_diagnostic(model,0,&diagnostic)==0&&diagnostic.diagnostic==212&&diagnostic.node_index==SIZE_MAX);
    uint8_t buffer[32]={0};size_t required=0;
    assert(openiec61850_scl_types_inspection_source_text(model,3,buffer,sizeof(buffer),&required)==0&&required==7&&memcmp(buffer,"Z&amp;1",7)==0);
    OpenIec61850SclPathComponent path[]={
        {.name=text("Mod")},{.name=text("child"),.index=1,.has_index=1},
        {.name=text("magnitude")},{.name=text("more"),.index=2,.has_index=1},{.name=text("flag")}};
    OpenIec61850SclPathResult resolved={0};
    assert(openiec61850_scl_types_resolve_with_fc(model,0,path,5,text("MX"),&resolved)==0&&resolved.diagnostic==0);
    assert(openiec61850_scl_types_resolve_with_fc(model,0,path,5,text("ST"),&resolved)==OPENIEC61850_STATUS_MALFORMED_INPUT&&resolved.diagnostic==9);
    assert(openiec61850_scl_types_resolve(model,0,path,1,&resolved)==0);
    path[1].has_index=0;path[1].index=0;
    assert(openiec61850_scl_types_resolve(model,0,path,5,&resolved)==OPENIEC61850_STATUS_MALFORMED_INPUT&&resolved.diagnostic==4);
    openiec61850_scl_types_destroy(model);
    omitted_duplicates(config);
    puts("NATIVE SCL LEGACY INSPECTION PASS unverified=1 edition_unknown=1 source=1 opaque=1 nested=1 fc=1 whole=1 strict=1 duplicate=1");return 0;
}
