/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original strict C consumer: copied path indices and detached plan metadata. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv)
{
    assert(argc==2);
    FILE *file=fopen(argv[1],"rb");assert(file);
    unsigned char *xml=malloc(65536);assert(xml);
    size_t size=fread(xml,1,65536,file);assert(size>0 && size<65536 && !ferror(file));fclose(file);
    OpenIec61850SclEngineeringConfig config={0};
    config.core=(OpenIec61850SclConfig){.compatibility_policy=OPENIEC61850_SCL_POLICY_EXACT,
        .edition=OPENIEC61850_SCL_EDITION_2_1,.max_document_octets=65536,.max_depth=64,
        .max_attributes=64,.max_name_octets=256,.max_text_octets=65536,
        .max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
    config.document_kind=2;config.max_nodes=4096;
    OpenIec61850SclEngineering *graph=NULL;OpenIec61850SclEngineeringInfo info={0};
    assert(openiec61850_scl_engineering_create(config,(OpenIec61850Bytes){xml,size},&graph,&info)==0);
    free(xml);assert(graph && info.inputs==1);
    size_t rows[]={0};
    OpenIec61850SclPathArraySelection arrays[]={
        {.input=0,.kind=1,.component=1,.index=1},
        {.input=0,.kind=2,.component=0,.index=2},
        {.input=0,.kind=2,.component=1,.index=3}};
    OpenIec61850SclEngineeringPathSelection selection={rows,1,arrays,3};
    OpenIec61850SclReportInputs *plan=NULL;
    OpenIec61850SclPreparationControl control={.max_inputs=65536,.max_path_depth=64,
        .max_work_units=128000000,.max_member_checks=16000000};
    OpenIec61850SclPreparationResult prepared={0};
    assert(openiec61850_scl_engineering_report_inputs_create_paths_cancellable(graph,selection,1,control,&plan,&prepared)==0 && plan);
    assert(prepared.inputs==1 && prepared.diagnostic==0);
    assert(openiec61850_scl_report_inputs_check_engineering(plan,graph)==0);
    OpenIec61850SclInputInspection inspected={0};size_t required=0;
    OpenIec61850SclInspectionControl inspection_control={.preparation=control,.max_operation_work_units=128000000};
    OpenIec61850SclInspectionOutput inspection_output={&inspected,1,&required,&prepared};
    assert(openiec61850_scl_engineering_inspect_inputs_paths_cancellable(graph,arrays,3,inspection_control,inspection_output)==0);
    assert(required==1&&inspected.state==3&&inspected.member==0&&prepared.inputs==1);
    OpenIec61850SclReportInputs *unchanged=plan;
    OpenIec61850Cancellation *token=NULL;
    assert(openiec61850_cancellation_create(&token)==0 && openiec61850_cancellation_request(token)==0);
    control.cancellation=token;
    assert(openiec61850_scl_engineering_report_inputs_create_paths_cancellable(graph,selection,1,control,&unchanged,&prepared)==OPENIEC61850_STATUS_CANCELLED);
    assert(unchanged==plan && prepared.diagnostic==1 && prepared.inputs==0);
    openiec61850_cancellation_destroy(token);control.cancellation=NULL;control.max_work_units=1;
    assert(openiec61850_scl_engineering_report_inputs_create_paths_cancellable(graph,selection,1,control,&unchanged,&prepared)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(unchanged==plan && prepared.diagnostic==3);
    arrays[0].index=99;
    assert(openiec61850_scl_engineering_report_inputs_create_paths(graph,selection,1,&unchanged)!=0);
    assert(unchanged==plan);
    openiec61850_scl_engineering_destroy(graph);
    OpenIec61850SclArrayProjection projection={0};
    for(size_t step=0;step<3;step++) {
        assert(openiec61850_scl_report_inputs_array_projection(plan,0,step,&projection)==0);
        assert(projection.steps==3 && projection.has_step==1 && projection.has_indexed_count==0);
        assert(projection.before_component==step+1 && projection.count==step+2 && projection.index==step+1);
    }
    assert(openiec61850_scl_report_inputs_array_projection(plan,0,3,&projection)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(projection.index==3);
    openiec61850_scl_report_inputs_destroy(plan);
    puts("NATIVE SCL ARRAY PATHS PASS steps=3 index=1,2,3 source=1 detached=1 refusal=1 cancellation=1 quota=1 inspection=1");return 0;
}
