/* Authored C ABI consumer; MIT OR Apache-2.0. No copied IEC/upstream implementation. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t member(OpenIec61850SclEngineering *graph,size_t index)
{ size_t node=SIZE_MAX;assert(openiec61850_scl_engineering_entry_node(graph,4,0,index,&node)==0);return node; }
int main(int argc,char **argv)
{
    assert(argc==2);FILE *file=fopen(argv[1],"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long end=ftell(file);assert(end>0&&end<8000000);
    size_t length=(size_t)end;rewind(file);uint8_t *input=malloc(length);assert(input);
    assert(fread(input,1,length,file)==length);assert(fclose(file)==0);
    OpenIec61850SclEngineeringConfig config={0};
    config.core.edition=OPENIEC61850_SCL_EDITION_2_1;
    config.core.max_document_octets=8000000;config.core.max_depth=64;config.core.max_attributes=64;
    config.core.max_name_octets=128;config.core.max_text_octets=65536;
    config.core.max_ieds=32;config.core.max_substations=32;config.core.max_connected_ap_references=32;
    config.document_kind=3;config.max_nodes=4096;
    OpenIec61850SclEngineering *graph=NULL;OpenIec61850SclEngineeringInfo info={0};
    assert(openiec61850_scl_engineering_create(config,(OpenIec61850Bytes){input,length},&graph,&info)==0);
    memset(input,0,length);free(input);
    OpenIec61850SclInspectionConfig inspection={.types={.core=config.core,.document_kind=3,
        .max_array_count=1000,.max_types_per_kind=128,.max_members=1024,.max_initial_values=1024},
        .max_diagnostics=128,.max_work=1000000};
    OpenIec61850SclEngineeringOperation control={NULL,1000000,0};
    OpenIec61850SclFcdaArraySelection choices[]={{1,1},{2,2}};
    OpenIec61850SclFcdaPathStep steps[5];memset(steps,0xa5,sizeof steps);
    OpenIec61850SclFcdaPathResult result={0};size_t required=99;
    size_t node=member(graph,0);
    assert(openiec61850_scl_engineering_fcda_path(graph,node,inspection,control,choices,2,NULL,0,&required,&result,&info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(required==4&&result.declaration==0);
    assert(openiec61850_scl_engineering_fcda_path(graph,node,inspection,control,choices,2,steps,5,&required,&result,&info)==0);
    assert(required==4&&result.source_state==0&&result.diagnostic==0);
    assert(result.terminal==steps[3].declaration&&result.fc_source==steps[2].declaration);
    const uint32_t counts[]={0,2,3,4},indices[]={0,1,2,1},selected[]={0,1,1,1};
    const char *names[]={"Mod","items","samples","value"};
    for(size_t index=0;index<4;index++) {
        assert(steps[index].kind==5+index&&steps[index].count==counts[index]);
        assert(steps[index].index==indices[index]&&steps[index].has_index==selected[index]);
        OpenIec61850SclEngineeringNode original={0};
        assert(openiec61850_scl_engineering_node(graph,steps[index].declaration,&original)==0);
        assert(original.parent==steps[index].owner_type);
        uint8_t source[256]={0};size_t octets=0;
        assert(openiec61850_scl_engineering_node_text(graph,steps[index].declaration,2,source,sizeof source-1,&octets)==0);
        assert(octets<sizeof source&&strstr((char*)source,names[index]));
    }
    assert(steps[4].declaration==((size_t)-1/255)*165);
    OpenIec61850SclFcdaPathResult before=result;
    control.max_work_units=1;required=99;
    assert(openiec61850_scl_engineering_fcda_path(graph,node,inspection,control,choices,2,steps,5,&required,&result,&info)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(required==99&&result.terminal==before.terminal&&info.diagnostic==7);
    control.max_work_units=1000000;
    OpenIec61850Cancellation *token=NULL;assert(openiec61850_cancellation_create(&token)==0);
    assert(openiec61850_cancellation_request(token)==0);control.cancellation=token;
    assert(openiec61850_scl_engineering_fcda_path(graph,node,inspection,control,choices,2,steps,5,&required,&result,&info)==OPENIEC61850_STATUS_CANCELLED);
    assert(required==99&&result.terminal==before.terminal&&info.diagnostic==8);
    control.cancellation=NULL;openiec61850_cancellation_destroy(token);
    assert(openiec61850_scl_engineering_fcda_path(graph,member(graph,3),inspection,control,NULL,0,steps,5,&required,&result,&info)==0);
    assert(required==0&&result.diagnostic==9&&result.terminal==SIZE_MAX);
    assert(openiec61850_scl_engineering_fcda_path(graph,member(graph,6),inspection,control,choices,2,steps,5,&required,&result,&info)==0);
    assert(required==4&&result.diagnostic==0&&steps[3].count==4&&steps[3].has_index==0);
    OpenIec61850SclFcdaProjectionNode nodes[6];memset(nodes,0xa5,sizeof nodes);size_t nodes_required=99;
    OpenIec61850SclFcdaProjectionOutput projection={.steps=steps,.capacity=5,.required=&required,
        .nodes=nodes,.node_capacity=0,.nodes_required=&nodes_required,.result=&result,.info=&info};
    before=result;
    assert(openiec61850_scl_engineering_fcda_projection(graph,member(graph,2),inspection,control,NULL,0,projection)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(required==1&&nodes_required==5&&result.terminal==before.terminal);
    projection.node_capacity=6;
    assert(openiec61850_scl_engineering_fcda_projection(graph,member(graph,2),inspection,control,NULL,0,projection)==0);
    assert(required==1&&nodes_required==5&&result.diagnostic==0&&result.fc_source==SIZE_MAX);
    assert(nodes[0].parent==SIZE_MAX&&nodes[0].declaration==result.terminal);
    assert(nodes[1].count==2&&nodes[2].count==3&&nodes[3].count==4&&nodes[3].fc_source==nodes[2].declaration);
    for(size_t index=1;index<nodes_required;index++)assert(nodes[index].parent<index);
    assert(nodes[5].declaration==((size_t)-1/255)*165);
    openiec61850_scl_engineering_destroy(graph);
    puts("NATIVE SCL FCDA PATHS PASS source=1 dimensions=3 fc=1 capacity=1 cancellation=1 quota=1 whole_array=1 fc_tree=1");return 0;
}
