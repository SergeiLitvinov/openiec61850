/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Authored portable public-ABI consumer; structural array proof, no normative claim. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv) {
    assert(argc==2); FILE *file=fopen(argv[1],"rb"); assert(file);
    assert(fseek(file,0,SEEK_END)==0); long length=ftell(file); assert(length>0 && length<4*1024*1024);rewind(file);
    uint8_t *xml=malloc((size_t)length);assert(xml);assert(fread(xml,1,(size_t)length,file)==(size_t)length);assert(fclose(file)==0);
    size_t rows[]={0,1,2};OpenIec61850SclPathArraySelection choices[9];
    for(size_t r=0;r<3;r++) {choices[3*r]=(OpenIec61850SclPathArraySelection){r,1,1,1};choices[3*r+1]=(OpenIec61850SclPathArraySelection){r,2,0,2};choices[3*r+2]=(OpenIec61850SclPathArraySelection){r,2,1,3};}
    OpenIec61850SclMulticastInput input={0};input.xml=(OpenIec61850Bytes){xml,(size_t)length};input.kind=(OpenIec61850Bytes){(const uint8_t*)"cid",3};input.edition=21;input.rows=rows;input.row_count=3;
    OpenIec61850SclMulticastSource *source=NULL;
    assert(openiec61850_scl_multicast_source_create(input,1,NULL,&source)!=0&&source==NULL);
    assert(openiec61850_scl_multicast_source_create_paths(input,1,NULL,choices,9,&source)==0&&source);
    OpenIec61850SclPhysicalRole *roles[3]={0};OpenIec61850SclEngineeringOperation control={NULL,128000000,0};OpenIec61850SclPhysicalInfo info={0};
    for(size_t r=0;r<3;r++)assert(openiec61850_scl_physical_role_create(source,r,control,&roles[r],&info)==0);
    OpenIec61850SclPhysicalSpec spec={0};spec.value=roles[0];spec.quality=roles[1];spec.utc=roles[2];spec.configuration=(OpenIec61850MeasurementConfig){1,0,1,0,0,0,1,0x1ffc,24,6};
    OpenIec61850SclPhysicalLimits limits={8,16*1024*1024,16*1024*1024};OpenIec61850SclPhysicalMapping *mapping=NULL;
    assert(openiec61850_scl_physical_mapping_create(source,&spec,1,limits,control,&mapping,&info)==0&&mapping);
    for(size_t r=0;r<3;r++)for(size_t step=0;step<3;step++) {OpenIec61850SclArrayProjection proof={0};assert(openiec61850_scl_physical_mapping_array_projection(mapping,r,step,&proof)==0);assert(proof.steps==3&&proof.has_step==1&&proof.before_component==step+1&&proof.count==step+2&&proof.index==step+1);}
    OpenIec61850SclMulticastSource *saved=source;assert(openiec61850_scl_multicast_source_create_paths(input,1,NULL,choices,8,&saved)!=0&&saved==source);
    choices[0].index=2;assert(openiec61850_scl_multicast_source_create_paths(input,1,NULL,choices,9,&saved)!=0&&saved==source);choices[0].index=1;
    OpenIec61850SclArrayProjection untouched={0};untouched.steps=999;assert(openiec61850_scl_physical_mapping_array_projection(mapping,0,3,&untouched)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&untouched.steps==999);
    for(size_t r=0;r<3;r++){openiec61850_scl_physical_role_destroy(roles[r]);}
    openiec61850_scl_multicast_source_destroy(source);free(xml);
    OpenIec61850SclArrayProjection historical={0};assert(openiec61850_scl_physical_mapping_array_projection(mapping,2,2,&historical)==0&&historical.count==4&&historical.index==3);
    openiec61850_scl_physical_mapping_destroy(mapping);
    puts("NATIVE PHYSICAL PATHS PASS roles=3 dimensions=9 omitted=1 bounds=1 atomic=1 history=1");return 0;
}
