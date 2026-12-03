/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored official-header consumer; fixtures are original project code, not IEC components. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static OpenIec61850Bytes text(const char *value)
{ return (OpenIec61850Bytes){(const uint8_t*)value,strlen(value)}; }
static void *aligned_zero(size_t bytes,size_t alignment,void **allocation)
{
    *allocation=calloc(1,bytes+alignment-1);assert(*allocation);
    return (void*)(((uintptr_t)*allocation+alignment-1)&~(uintptr_t)(alignment-1));
}
static OpenIec61850SclEngineering *graph(OpenIec61850SclEngineeringConfig config,const uint8_t *input,size_t length)
{
    OpenIec61850SclEngineering *out=NULL;OpenIec61850SclEngineeringInfo info={0};
    assert(openiec61850_scl_engineering_create(config,(OpenIec61850Bytes){input,length},&out,&info)==0&&out);
    return out;
}
/* Copy offline declarations into plain C-owned bytes. Runtime initialization receives no SCL handle. */
struct native_control_plan {
    OpenIec61850ArenaControlPlanAttribute rows[4];
    uint8_t fields[4][3][1024];
    OpenIec61850ArenaControlPlan plan;
};
static void native_control_copy(const OpenIec61850SclControlPlan *source,struct native_control_plan *out)
{
    OpenIec61850SclControlPlanInfo info={0};
    assert(openiec61850_scl_control_plan_info(source,&info)==0&&info.attributes<=4);
    memset(out,0,sizeof *out);
    for(size_t i=0;i<info.attributes;i++) {
        OpenIec61850SclControlAttributeInfo row={0};
        assert(openiec61850_scl_control_plan_attribute_info(source,i,&row)==0);
        out->rows[i].role=row.role;
        OpenIec61850Bytes spans[3];
        for(size_t field=0;field<3;field++) {
            size_t used=0;
            assert(openiec61850_scl_control_plan_copy(source,(uint32_t)(field+2),i,out->fields[i][field],1024,&used)==0);
            spans[field]=(OpenIec61850Bytes){out->fields[i][field],used};
        }
        out->rows[i].domain=spans[0];out->rows[i].item=spans[1];out->rows[i].schema=spans[2];
    }
    out->plan=(OpenIec61850ArenaControlPlan){.mode=info.mode,.maximum_encoded_bytes=sizeof out->fields,.attributes=out->rows,.count=info.attributes};
}
/* Offline fixture memory. The SGCB initializer itself receives only borrowed C tables. */
struct native_setting_plan {
    OpenIec61850ArenaSettingBinding bindings[8];
    OpenIec61850ArenaSettingAttribute attributes[6];
    OpenIec61850Bytes values[64];
    uint8_t binding_bytes[8][5][1024],attribute_bytes[6][3][1024],value_bytes[64][1024];
    OpenIec61850ArenaSettingPlan plan;
};
static OpenIec61850Bytes native_setting_field(const OpenIec61850SclCallerPlan *source,
    uint32_t kind,size_t element,size_t field,uint8_t *bytes)
{
    size_t used=0;
    assert(openiec61850_scl_caller_plan_setting_copy(source,0,kind,element,field,bytes,1024,&used)==0);
    return (OpenIec61850Bytes){bytes,used};
}
static void native_setting_copy(const OpenIec61850SclCallerPlan *source,struct native_setting_plan *out)
{
    OpenIec61850SclCallerSettingInfo info={0};
    assert(openiec61850_scl_caller_plan_setting_info(source,0,&info)==0);
    assert(info.bindings<=8&&info.attributes<=6&&info.values<=64);
    memset(out,0,sizeof *out);
    for(size_t i=0;i<info.bindings;i++) {
        OpenIec61850Bytes f[5];
        for(size_t j=0;j<5;j++)f[j]=native_setting_field(source,1,i,j,out->binding_bytes[i][j]);
        out->bindings[i]=(OpenIec61850ArenaSettingBinding){f[0],f[1],f[2],f[3],f[4]};
    }
    for(size_t i=0;i<info.attributes;i++) {
        OpenIec61850SclCallerSettingAttributeInfo meta={0};
        assert(openiec61850_scl_caller_plan_setting_attribute_info(source,0,i,&meta)==0);
        OpenIec61850Bytes f[3];
        for(size_t j=0;j<3;j++)f[j]=native_setting_field(source,2,i,j,out->attribute_bytes[i][j]);
        out->attributes[i]=(OpenIec61850ArenaSettingAttribute){meta.role,f[0],f[1],f[2]};
    }
    for(size_t i=0;i<info.values;i++)out->values[i]=native_setting_field(source,3,i,0,out->value_bytes[i]);
    out->plan=(OpenIec61850ArenaSettingPlan){.bindings=out->bindings,.binding_count=info.bindings,
        .attributes=out->attributes,.attribute_count=info.attributes,.values=out->values,.value_count=info.values,
        .groups=info.groups,.active_group=info.active_group,.maximum_source_bytes=sizeof *out};
}
/* Independent plain C inputs; offline export allocates outside every library runtime operation. */
struct producer_seed_bytes {
    uint8_t definition[4096],schemas[16][1024],report[5][256],references[16][129],journal[3][256],log[5][256];
    OpenIec61850Bytes schema_rows[16];
    OpenIec61850ArenaServerRcbMember members[16];
};
static OpenIec61850ArenaDataSetSeed producer_set(const OpenIec61850SclCallerPlan *plan,size_t index,size_t members,struct producer_seed_bytes *b)
{
    OpenIec61850SclDataSetPlan *set=NULL;assert(members<=16);
    assert(openiec61850_scl_caller_plan_data_set(plan,index,&set)==0);
    size_t n=0;assert(openiec61850_scl_data_set_plan_copy(set,1,0,b->definition,sizeof b->definition,&n)==0);
    OpenIec61850Bytes definition={b->definition,n};
    for(size_t i=0;i<members;i++) {assert(openiec61850_scl_data_set_plan_copy(set,2,i,b->schemas[i],1024,&n)==0);b->schema_rows[i]=(OpenIec61850Bytes){b->schemas[i],n};}
    openiec61850_scl_data_set_plan_destroy(set);
    return (OpenIec61850ArenaDataSetSeed){definition,b->schema_rows,members,sizeof *b};
}
static void direct_producer_smoke(const OpenIec61850SclCallerPlan *plan,void *model,size_t model_length)
{
    struct producer_seed_bytes *b=calloc(1,sizeof *b);assert(b);
    OpenIec61850SclCallerReportInfo info={0};assert(openiec61850_scl_caller_plan_report_info(plan,0,&info)==0&&info.members<=16);
    OpenIec61850Bytes fields[5];size_t n=0;
    for(size_t i=0;i<5;i++){assert(openiec61850_scl_caller_plan_report_copy(plan,0,(uint32_t)i,0,b->report[i],256,&n)==0);fields[i]=(OpenIec61850Bytes){b->report[i],n};}
    for(size_t i=0;i<info.members;i++){assert(openiec61850_scl_caller_plan_report_copy(plan,0,5,i,b->references[i],129,&n)==0);b->members[i]=(OpenIec61850ArenaServerRcbMember){n!=0,{b->references[i],n}};}
    OpenIec61850ArenaServerRcbConfig config={.class_=info.class_,.members=info.members,.maximum_value_bytes=1024,.maximum_attributes=16,
        .maximum_pdu=4096,.maximum_depth=16,.maximum_nodes=1024,.buffer_time_ms=info.buffer_time_ms,.integrity_period_ms=info.integrity_period_ms,
        .trigger_options=info.trigger_options,.configuration_revision=info.configuration_revision};memcpy(config.options,info.options,2);
    OpenIec61850ArenaReportSeed report={.instance_namespace=95001,.config=config,.binding={fields[0],fields[1],fields[2],fields[3],fields[4]},.members=b->members,.data_set=producer_set(plan,info.data_set,info.members,b)};
    assert(openiec61850_arena_model_install_data_set_seed(model,model_length,report.data_set,NULL)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850ArenaSclReportLayout rl={0};assert(openiec61850_arena_report_seed_layout(report,info.members,&rl)==0&&rl.data_set==SIZE_MAX);
    void *ra=NULL,*rsa=NULL,*rcb=aligned_zero(rl.rcb.bytes,rl.rcb.alignment,&ra),*receipt=aligned_zero(rl.source_bytes,rl.source_alignment,&rsa);
    OpenIec61850ArenaServerRcbMember workspace[16]={0};
    assert(openiec61850_arena_report_seed_init(report,info.members,model,model_length,rcb,rl.rcb.bytes,receipt,rl.source_bytes,workspace,16)==0);
    OpenIec61850SclCallerLogInfo li={0};assert(openiec61850_scl_caller_plan_log_info(plan,0,&li)==0);
    OpenIec61850Bytes jf[3],lf[5];
    for(size_t i=0;i<3;i++){assert(openiec61850_scl_caller_plan_log_text(plan,2,li.journal,i,b->journal[i],256,&n)==0);jf[i]=(OpenIec61850Bytes){b->journal[i],n};}
    for(size_t i=0;i<5;i++){assert(openiec61850_scl_caller_plan_log_text(plan,1,0,i,b->log[i],256,&n)==0);lf[i]=(OpenIec61850Bytes){b->log[i],n};}
    OpenIec61850ArenaJournalSeed journal_seed={95002,jf[0],jf[1],jf[2]};
    OpenIec61850ArenaJournalStoreConfig jc={.maximum_records=4,.maximum_record_bytes=2048,.maximum_total_bytes=8192,.maximum_pdu=4096,
        .page={.encoding=1,.maximum_entries=4,.maximum_variables=16,.maximum_entry_id=8,.maximum_text=128},.maximum_value_bytes=1024,.maximum_depth=16,.maximum_nodes=1024};
    OpenIec61850ArenaSclJournalLayout jl={0};assert(openiec61850_arena_journal_seed_layout(journal_seed,jc,&jl)==0);
    void *ja=NULL,*jsa=NULL,*journal=aligned_zero(jl.journal.bytes,jl.journal.alignment,&ja),*journal_source=aligned_zero(jl.source_bytes,jl.source_alignment,&jsa);
    assert(openiec61850_arena_journal_seed_init(journal_seed,jc,journal,jl.journal.bytes,journal_source,jl.source_bytes)==0);
    OpenIec61850ArenaLogSeed log={.domain=lf[0],.logical_node=lf[1],.name=lf[2],.data_set_reference=lf[3],.log_reference=lf[4],.data_set=producer_set(plan,li.data_set,li.members,b),.journal=journal_seed,.integrity_period=li.integrity_period_ms,.trigger_options=li.trigger_options};
    OpenIec61850ArenaSclLogConfig lc={16,{8,1,3}};OpenIec61850ArenaSclLogLayout ll={0};
    assert(openiec61850_arena_log_seed_layout(log,lc,2,&ll)==0);
    void *ca=NULL,*sa=NULL,*ta=NULL,*wa=NULL,*pa=NULL;
    void *control=aligned_zero(ll.control.bytes,ll.control.alignment,&ca),*service=aligned_zero(ll.service.bytes,ll.service.alignment,&sa),*catalog=aligned_zero(ll.catalog.bytes,ll.catalog.alignment,&ta),*scratch=aligned_zero(ll.schema_bytes,ll.schema_alignment,&wa);
    OpenIec61850ArenaReportOutboxLayout pl={0};assert(openiec61850_arena_scl_log_source_layout(&pl)==0);void *checkpoint=aligned_zero(pl.bytes,pl.alignment,&pa);
    OpenIec61850ArenaSclLogInstance owner={model,model_length,journal,jl.journal.bytes,journal_source,jl.source_bytes,control,ll.control.bytes,service,ll.service.bytes,catalog,ll.catalog.bytes};
    assert(openiec61850_arena_log_seed_init(log,lc,2,owner,95003,checkpoint,pl.bytes,scratch,ll.schema_bytes)==0);
    memset(b,0,sizeof *b);free(b);
    assert(openiec61850_arena_scl_report_check(receipt,rl.source_bytes,rcb,rl.rcb.bytes,model,model_length,NULL)==0);
    assert(openiec61850_arena_scl_journal_check(journal_source,jl.source_bytes,journal,jl.journal.bytes,NULL)==0);
    assert(openiec61850_arena_scl_log_check(checkpoint,pl.bytes,owner,NULL)==0);
    assert(openiec61850_arena_scl_log_source_deinit(checkpoint,pl.bytes)==0);assert(openiec61850_arena_log_control_deinit(control,ll.control.bytes)==0);
    assert(openiec61850_arena_lcb_service_deinit(service,ll.service.bytes)==0);assert(openiec61850_arena_lcb_catalog_deinit(catalog,ll.catalog.bytes)==0);
    assert(openiec61850_arena_scl_report_source_deinit(receipt,rl.source_bytes)==0);assert(openiec61850_arena_server_rcb_deinit(rcb,rl.rcb.bytes)==0);
    assert(openiec61850_arena_scl_journal_source_deinit(journal_source,jl.source_bytes)==0);assert(openiec61850_arena_journal_store_deinit(journal,jl.journal.bytes)==0);
    free(pa);free(wa);free(ta);free(sa);free(ca);free(jsa);free(ja);free(rsa);free(ra);
}
static uint16_t setting_activate(void *context,uint32_t group,const OpenIec61850Bytes *values,size_t count)
{
    size_t *calls=context;(*calls)++;
    assert(group==1&&count==1&&values[0].length==3&&values[0].data[0]==0x85&&values[0].data[2]==33);
    return 0;
}
static void setting_startup(const char *path,OpenIec61850SclEngineeringConfig config,
                            OpenIec61850ArenaModelConfig model_config)
{
    OpenIec61850ArenaBrcbCapture capture;
    uint8_t original_capture[sizeof(capture)];
    memset(&capture,0xa5,sizeof(capture)); memcpy(original_capture,&capture,sizeof(capture));
    assert(openiec61850_arena_server_rcb_capture_buffered_history(NULL,0,0,
        (OpenIec61850ArenaBrcbHistoryRef){0},(OpenIec61850ArenaBrcbCapturePlan){0},&capture)!=0);
    assert(memcmp(original_capture,&capture,sizeof(capture))==0);
    FILE *file=fopen(path,"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long length=ftell(file);assert(length>0&&length<1048576);
    assert(fseek(file,0,SEEK_SET)==0);uint8_t *input=malloc((size_t)length+1);assert(input);
    assert(fread(input,1,(size_t)length,file)==(size_t)length);assert(fclose(file)==0);
    input[length]=0;
    const char *reports_xml="<DataSet name=\"settings\"><FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Setting\" daName=\"setVal\" fc=\"SG\"/></DataSet>"
        "<ReportControl name=\"u\" datSet=\"settings\" confRev=\"17\" bufTime=\"1\" rptID=\"settings-u\" buffered=\"false\" indexed=\"false\"><TrgOps dchg=\"true\" dupd=\"true\"/></ReportControl>"
        "<ReportControl name=\"b\" datSet=\"settings\" confRev=\"18\" bufTime=\"1\" rptID=\"settings-b\" buffered=\"true\" indexed=\"false\"><TrgOps dchg=\"true\" dupd=\"true\"/></ReportControl>";
    const uint8_t *end=(const uint8_t*)strstr((const char*)input,"</LN0>");assert(end);
    size_t prefix=(size_t)(end-input),extra=strlen(reports_xml);
    uint8_t *expanded=malloc((size_t)length+extra);assert(expanded);
    memcpy(expanded,input,prefix);memcpy(expanded+prefix,reports_xml,extra);
    memcpy(expanded+prefix+extra,input+prefix,(size_t)length-prefix);
    free(input);input=expanded;length+=(long)extra;
    OpenIec61850SclEngineering *original=graph(config,input,(size_t)length);free(input);
    OpenIec61850SclCallerPlan *plan=NULL;
    assert(openiec61850_scl_engineering_caller_plan_create(original,
        (OpenIec61850SclEngineeringModelSelection){text("I"),text("A")},
        (OpenIec61850SclCallerPlanPolicy){.maximum_source_octets=4194304},&plan)==0);
    OpenIec61850SclCallerSettingInfo info={0};
    assert(openiec61850_scl_caller_plan_setting_info(plan,0,&info)==0);
    assert(info.groups==2&&info.bindings==1&&info.values==2&&info.active_group==2);
    OpenIec61850ArenaModelLayout ml={0};OpenIec61850SclCallerStartupLayout sl={0};
    assert(openiec61850_arena_model_layout(model_config,&ml)==0);
    assert(openiec61850_scl_caller_startup_layout(plan,&sl)==0);
    void *ma=NULL,*sa=NULL;void *model=aligned_zero(ml.bytes,ml.alignment,&ma);
    void *startup=aligned_zero(sl.bytes,sl.alignment,&sa);
    OpenIec61850ArenaModelVariable *rows=calloc(sl.variables,sizeof *rows);assert(rows);
    uint8_t scratch[1024];OpenIec61850SclCallerStartupWorkspace work={rows,sl.variables,scratch,sizeof scratch};
    assert(openiec61850_arena_model_init_scl_caller_plan(model,ml.bytes,model_config,plan,35001,startup,sl.bytes,work)==0);
    free(rows);
    OpenIec61850ArenaSclSettingConfig limits={8,8,16,4096,100};
    OpenIec61850ArenaReportOutboxLayout layout={0};
    assert(openiec61850_arena_scl_setting_layout(plan,0,limits,&layout)==0);
    size_t legacy_bytes=layout.bytes;
    assert(openiec61850_arena_scl_setting_layout_with_declarations(plan,0,limits,2048,&layout)==0);
    assert(layout.bytes>legacy_bytes);
    void *allocation=NULL;void *settings=aligned_zero(layout.bytes,layout.alignment,&allocation);
    assert(openiec61850_arena_scl_setting_init_with_declarations(plan,0,limits,2048,model,ml.bytes,settings,layout.bytes)==0);
    assert(openiec61850_arena_scl_setting_stage_declaration(settings,layout.bytes,plan,SIZE_MAX)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_arena_scl_setting_stage_declaration(settings,layout.bytes,plan,0)==0);
    OpenIec61850ArenaReportOutboxLayout tiny_layout={0};
    assert(openiec61850_arena_scl_setting_layout_with_declarations(plan,0,limits,1,&tiny_layout)==0);
    void *tiny_allocation=NULL,*tiny=aligned_zero(tiny_layout.bytes,tiny_layout.alignment,&tiny_allocation);
    assert(openiec61850_arena_scl_setting_init_with_declarations(plan,0,limits,1,model,ml.bytes,tiny,tiny_layout.bytes)==0);
    assert(openiec61850_arena_scl_setting_stage_declaration(tiny,tiny_layout.bytes,plan,0)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_arena_scl_setting_check(tiny,tiny_layout.bytes,model,ml.bytes,original)==0);
    assert(openiec61850_arena_scl_setting_deinit(tiny,tiny_layout.bytes)==0);free(tiny_allocation);
    assert(openiec61850_arena_scl_setting_check(settings,layout.bytes,model,ml.bytes,original)==0);
    struct native_setting_plan *native_settings=malloc(sizeof *native_settings);assert(native_settings);
    native_setting_copy(plan,native_settings);
    OpenIec61850ArenaReportOutboxLayout native_layout={0};
    assert(openiec61850_arena_setting_layout(native_settings->plan,limits,2048,&native_layout)==0);
    assert(native_layout.bytes==layout.bytes&&native_layout.alignment==layout.alignment);
    void *native_allocation=NULL,*native_owner=aligned_zero(native_layout.bytes,native_layout.alignment,&native_allocation);
    assert(openiec61850_arena_setting_init(native_settings->plan,limits,2048,model,ml.bytes,native_owner,native_layout.bytes)==0);
    assert(openiec61850_arena_scl_setting_check(native_owner,native_layout.bytes,model,ml.bytes,original)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_arena_setting_stage_declaration(native_owner,native_layout.bytes,native_settings->plan)==0);
    memset(native_settings,0,sizeof *native_settings);free(native_settings);
    assert(openiec61850_arena_scl_setting_check(native_owner,native_layout.bytes,model,ml.bytes,NULL)==0);
    assert(openiec61850_arena_scl_setting_deinit(native_owner,native_layout.bytes)==0);free(native_allocation);

    OpenIec61850ArenaServerControlGroupConfig cc={.maximum_controls=1,.maximum_batch=8,
        .endpoint={.maximum_command_bytes=1024,.maximum_origin_bytes=64,.maximum_information_bytes=4096,
        .maximum_reference_bytes=256,.maximum_pdu=4096,.selection_timeout=100,.cancel_scheduled_on_disconnect=1,.application_error=1}};
    OpenIec61850ArenaServerControlGroupLayout cl={0};assert(openiec61850_arena_server_control_group_layout(cc,&cl)==0);
    void *ca=NULL,*controls=aligned_zero(cl.bytes,cl.alignment,&ca);
    assert(openiec61850_arena_server_control_group_init_scl(controls,cl.bytes,cc,model,ml.bytes,plan)==0);
    OpenIec61850ArenaServerIedWorkspaceConfig ic={8,1024,4096};OpenIec61850ArenaServerIedWorkspaceLayout il={0};
    assert(openiec61850_arena_server_ied_workspace_layout(ic,&il)==0);void *ia=NULL,*ied=aligned_zero(il.bytes,il.alignment,&ia);
    assert(openiec61850_arena_server_ied_workspace_init(ied,il.bytes,ic)==0);
    OpenIec61850ArenaIedSettingsWorkspaceConfig mc={1,8,1024,4096};OpenIec61850ArenaReportOutboxLayout mw={0};
    assert(openiec61850_arena_ied_settings_workspace_layout(mc,&mw)==0);void *wa=NULL,*workspace=aligned_zero(mw.bytes,mw.alignment,&wa);
    assert(openiec61850_arena_ied_settings_workspace_init(workspace,mw.bytes,mc)==0);
    /* Install actual source-qualified URCB/BRCB owners before releasing the plan. */
    OpenIec61850ArenaSclReportLayout installed_layouts[2]={0};
    void *installed_reports[2],*installed_sources[2],*installed_allocations[2],*source_allocations[2];
    for(size_t i=0;i<2;i++) {
        OpenIec61850ArenaSclReportConfig c={.instance_namespace=36001+i,.maximum_value_bytes=128,
            .maximum_attributes=16,.maximum_pdu=4096,.maximum_depth=8,.maximum_nodes=64};
        assert(openiec61850_arena_scl_report_layout(plan,i,c,&installed_layouts[i])==0);
        installed_reports[i]=aligned_zero(installed_layouts[i].rcb.bytes,installed_layouts[i].rcb.alignment,&installed_allocations[i]);
        installed_sources[i]=aligned_zero(installed_layouts[i].source_bytes,installed_layouts[i].source_alignment,&source_allocations[i]);
        OpenIec61850ArenaServerRcbMember member={0};
        assert(openiec61850_arena_scl_report_init(plan,i,c,model,ml.bytes,installed_reports[i],installed_layouts[i].rcb.bytes,
            installed_sources[i],installed_layouts[i].source_bytes,&member,1)==0);
    }
    openiec61850_scl_caller_plan_destroy(plan);openiec61850_scl_engineering_destroy(original);
    OpenIec61850ArenaServerRcbAssociation owner={17,1};
    uint8_t value[16];size_t used=999;
    assert(openiec61850_arena_scl_setting_value(settings,layout.bytes,owner,0,2,0,value,sizeof value,&used)==0);
    assert(used==3&&value[0]==0x85&&value[1]==1&&value[2]==22);
    assert(openiec61850_arena_scl_setting_command(settings,layout.bytes,owner,1,1,1)==0);
    uint8_t changed[]={0x85,1,33};
    assert(openiec61850_arena_scl_setting_write(settings,layout.bytes,owner,2,0,(OpenIec61850Bytes){changed,sizeof changed})==0);
    assert(openiec61850_arena_scl_setting_command(settings,layout.bytes,owner,3,2,0)==0);
    assert(openiec61850_arena_scl_setting_value(settings,layout.bytes,owner,3,1,0,value,sizeof value,&used)==0&&used==3&&value[2]==33);
    OpenIec61850ArenaSclSettingState state={0};
    assert(openiec61850_arena_scl_setting_state(settings,layout.bytes,3,&state)==0&&state.active_group==2&&state.edit_group==0);
    uint8_t utc[]={1,2,3,4,5,6,7,0x60};size_t calls=0;
    assert(openiec61850_arena_scl_setting_activate(settings,layout.bytes,1,4,(OpenIec61850Bytes){utc,sizeof utc},setting_activate,&calls)==0&&calls==1);
    assert(openiec61850_arena_scl_setting_state(settings,layout.bytes,4,&state)==0&&state.active_group==1);
    OpenIec61850ArenaIedSettingEndpoint endpoint={settings,layout.bytes,setting_activate,&calls};
    OpenIec61850ArenaIedSettings table={.workspace=workspace,.workspace_length=mw.bytes,.endpoints=&endpoint,.count=1,.permissions=3,
        .activation_utc={1,2,3,4,5,6,7,0x60},.failures={3,7,10,11}};
    OpenIec61850ArenaServerIedPolicy permission={.data={.association=17,.permissions=127},.controls={.association=owner,.member_error=3}};
    const uint8_t request[]={0xa0,0x2c,0x02,0x01,0x47,0xa5,0x27,0xa0,0x20,0x30,0x1e,0xa0,0x1c,0xa1,0x1a,0x1a,0x04,0x47,0x52,0x49,0x44,0x1a,0x12,0x4c,0x4c,0x4e,0x30,0x24,0x53,0x50,0x24,0x53,0x47,0x43,0x42,0x24,0x41,0x63,0x74,0x53,0x47,0xa0,0x03,0x86,0x01,0x01};
    uint8_t response[4096];size_t response_length=999;
    assert(openiec61850_arena_server_ied_handle_settings(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        (OpenIec61850ArenaIedReports){0},table,permission,5,(OpenIec61850Bytes){request,sizeof request},response,sizeof response,&response_length)==0&&calls==2&&response_length>0);
    /* The coordinated profile requires installed source-qualified reports: never silently
       fall back to a model-only activation when the publication table is absent. */
    OpenIec61850ArenaServerIedWorkspaceLayout publication_layout={0};
    assert(openiec61850_arena_ied_setting_reports_layout(2,&publication_layout)==0);
    void *publication_allocation=NULL,*publication_workspace=aligned_zero(publication_layout.bytes,publication_layout.alignment,&publication_allocation);
    assert(openiec61850_arena_ied_setting_reports_init(publication_workspace,publication_layout.bytes,2)==0);
    OpenIec61850ArenaIedSettingReports report_publication={publication_workspace,publication_layout.bytes,NULL,0};
    response_length=999;
    assert(openiec61850_arena_server_ied_handle_settings_reports(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        (OpenIec61850ArenaIedReports){0},table,report_publication,permission,5,(OpenIec61850Bytes){request,sizeof request},response,sizeof response,&response_length)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&calls==2&&response_length==999);
    /* Explicit local update publication uses the same SGCB and original report runtime. */
    OpenIec61850ArenaServerRcbConfig rc={.class_=1,.members=1,.maximum_value_bytes=128,
        .maximum_attributes=16,.maximum_pdu=1024,.maximum_depth=8,.maximum_nodes=64,
        .buffer_time_ms=1,.trigger_options=0x50,.configuration_revision=1};
    OpenIec61850ArenaServerRcbLayout rl={0};assert(openiec61850_arena_server_rcb_layout(rc,&rl)==0);
    void *ra=NULL,*report=aligned_zero(rl.bytes,rl.alignment,&ra);
    OpenIec61850ArenaServerRcbBinding rb={text("GRID"),text("LLN0"),text("settings"),text("settings"),text("GRID/settings")};
    OpenIec61850ArenaServerRcbMember rm={1,text("GRID/LLN0$SG$Setting$setVal")};
    assert(openiec61850_arena_server_rcb_init(report,rl.bytes,rc,rb,&rm,1)==0);
    OpenIec61850ArenaServerRcbCommand enable={9,0};
    assert(openiec61850_arena_server_rcb_control(report,rl.bytes,owner,0,&enable,1)==0);
    OpenIec61850ArenaEventConfig ec={.maximum_members=1,.maximum_value_bytes=128,
        .maximum_fields=16,.maximum_depth=8,.maximum_nodes=64,.maximum_work=4096};
    OpenIec61850ArenaReportOutboxLayout el={0};assert(openiec61850_arena_events_layout(ec,&el)==0);
    void *ea=NULL,*events=aligned_zero(el.bytes,el.alignment,&ea);
    assert(openiec61850_arena_events_init(events,el.bytes,ec)==0);
    OpenIec61850ArenaEventBinding mapping={.member={.index=0,.source=0},.declaration=0x50,.updated=1};
    OpenIec61850ArenaEventStream stream={report,rl.bytes,{events,el.bytes,&mapping,1}};
    OpenIec61850ArenaLcbGroupConfig gc={1,1,3,0,256};
    OpenIec61850ArenaReportOutboxLayout gl={0};assert(openiec61850_arena_lcb_group_layout(gc,&gl)==0);
    void *ga=NULL,*publication=aligned_zero(gl.bytes,gl.alignment,&ga);
    assert(openiec61850_arena_lcb_group_init(publication,gl.bytes,gc)==0);
    OpenIec61850ArenaLcbGroup participants={publication,gl.bytes,NULL,0,&stream,1};
    assert(openiec61850_arena_scl_setting_activate_publication(settings,layout.bytes,1,6,
        (OpenIec61850Bytes){utc,sizeof utc},permission.data,participants,NULL,setting_activate,&calls)==0&&calls==3);
    OpenIec61850ArenaServerRcbState published={0};
    assert(openiec61850_arena_server_rcb_state(report,rl.bytes,&published)==0&&published.pending_members==1);
    /* Positive official-header common-IED publication after source release, on both classes. */
    OpenIec61850ArenaIedReportEndpoint installed_endpoints[2]={0};
    for(size_t i=0;i<2;i++) {
        installed_endpoints[i]=(OpenIec61850ArenaIedReportEndpoint){.rcb=installed_reports[i],.rcb_length=installed_layouts[i].rcb.bytes,
            .source=installed_sources[i],.source_length=installed_layouts[i].source_bytes,.permissions=31};
        assert(openiec61850_arena_server_rcb_control(installed_reports[i],installed_layouts[i].rcb.bytes,owner,0,&enable,1)==0);
    }
    OpenIec61850ArenaIedReportsWorkspaceConfig report_limits={2,8};
    OpenIec61850ArenaServerIedWorkspaceLayout report_layout={0};
    assert(openiec61850_arena_ied_reports_workspace_layout(report_limits,&report_layout)==0);
    void *report_allocation=NULL,*report_workspace=aligned_zero(report_layout.bytes,report_layout.alignment,&report_allocation);
    assert(openiec61850_arena_ied_reports_workspace_init(report_workspace,report_layout.bytes,report_limits)==0);
    OpenIec61850ArenaIedReports installed={report_workspace,report_layout.bytes,installed_endpoints,2};
    void *second_event_allocation=NULL,*second_events=aligned_zero(el.bytes,el.alignment,&second_event_allocation);
    assert(openiec61850_arena_events_init(second_events,el.bytes,ec)==0);
    OpenIec61850ArenaEventBinding source_mapping={.member={.index=0,.source=0,.has_reference=1,
        .reference=text("GRID/LLN0$SG$Setting$setVal")},.declaration=0x50,.updated=1};
    OpenIec61850ArenaEventStream installed_streams[2]={
        {installed_reports[0],installed_layouts[0].rcb.bytes,{events,el.bytes,&source_mapping,1}},
        {installed_reports[1],installed_layouts[1].rcb.bytes,{second_events,el.bytes,&source_mapping,1}}};
    report_publication.streams=installed_streams;report_publication.count=2;
    response_length=999;
    assert(openiec61850_arena_server_ied_handle_settings_reports(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        installed,table,report_publication,permission,7,(OpenIec61850Bytes){request,sizeof request},response,sizeof response,&response_length)==0&&calls==4&&response_length>0);
    const uint8_t expected_response[]={0xa1,0x07,0x02,0x01,0x47,0xa5,0x02,0x81,0x00};
    assert(response_length==sizeof expected_response&&memcmp(response,expected_response,sizeof expected_response)==0);
    for(size_t i=0;i<2;i++) {
        assert(openiec61850_arena_server_rcb_state(installed_reports[i],installed_layouts[i].rcb.bytes,&published)==0&&published.pending_members==1);
    }
    /* Explicit installed log/history publication on the same original SGCB and report owners. */
    OpenIec61850ArenaReportOutboxLayout lc_layout={0},ls_layout={0},lg_layout={0};
    assert(openiec61850_arena_log_control_layout(&lc_layout)==0);
    assert(openiec61850_arena_lcb_service_layout(8,&ls_layout)==0);
    OpenIec61850ArenaLcbGroupConfig lg_config={1,0,8,0,1024};
    assert(openiec61850_arena_lcb_ied_group_layout(lg_config,0,64,&lg_layout)==0);
    void *lc_allocation=NULL,*ls_allocation=NULL,*lg_allocation=NULL,*le_allocation=NULL,*j_allocation=NULL;
    void *lc=aligned_zero(lc_layout.bytes,lc_layout.alignment,&lc_allocation);
    void *ls=aligned_zero(ls_layout.bytes,ls_layout.alignment,&ls_allocation);
    void *lg=aligned_zero(lg_layout.bytes,lg_layout.alignment,&lg_allocation);
    void *le=aligned_zero(el.bytes,el.alignment,&le_allocation);
    assert(openiec61850_arena_log_control_init(lc,lc_layout.bytes,1,0x50)==0);
    assert(openiec61850_arena_log_control_configure(lc,lc_layout.bytes,7,1,0x50)==0);
    assert(openiec61850_arena_lcb_service_init(ls,ls_layout.bytes,8)==0);
    assert(openiec61850_arena_lcb_service_metadata(ls,ls_layout.bytes,(OpenIec61850ArenaLcbMetadataConfig){8,0,3})==0);
    assert(openiec61850_arena_lcb_ied_group_init(lg,lg_layout.bytes,lg_config,0,64)==0);
    assert(openiec61850_arena_events_init(le,el.bytes,ec)==0);
    OpenIec61850ArenaJournalStoreConfig j_config={.maximum_records=4,.maximum_record_bytes=1024,.maximum_total_bytes=4096,
        .maximum_pdu=4096,.page={.encoding=0,.maximum_entries=4,.maximum_variables=8,.maximum_entry_id=8,.maximum_text=64},
        .maximum_value_bytes=128,.maximum_depth=8,.maximum_nodes=64};
    OpenIec61850ArenaJournalStoreLayout j_layout={0};
    assert(openiec61850_arena_journal_store_layout(j_config,&j_layout)==0);
    void *j=aligned_zero(j_layout.bytes,j_layout.alignment,&j_allocation);
    OpenIec61850ArenaListName j_name={.scope=2,.domain=(const uint8_t*)"GRID",.domain_length=4,.item=(const uint8_t*)"combined",.item_length=8};
    assert(openiec61850_arena_journal_store_init(j,j_layout.bytes,j_config,j_name,0)==0);
    OpenIec61850ArenaLcbJournal log={.endpoint={.arena=ls,.length=ls_layout.bytes,
        .log={lc,lc_layout.bytes,{le,el.bytes,&source_mapping,1}},.domain=text("GRID"),.logical_node=text("LLN0"),.name=text("combined"),
        .data_set=text("GRID/settings"),.log_reference=text("GRID/combined"),.policy={.association=owner,.permissions=7}},
        .journal={.arena=j,.length=j_layout.bytes,.read={.allow_read=1}}};
    OpenIec61850ArenaIedLogs live_logs={.group={lg,lg_layout.bytes,&log,1,NULL,0}};
    OpenIec61850Bytes tags[]={text("value"),text("active"),text("utc")};
    const uint8_t mms_time[]={0,0,0,8};
    OpenIec61850ArenaLcbJournal source_log=log;
    source_log.journal.record=(OpenIec61850ArenaJournalRecordInput){.present=1,.time_key=8,.entry_id=text("ied-one"),
        .time={mms_time,sizeof mms_time},.tags=tags,.count=3};
    OpenIec61850ArenaIedLogs source_logs=live_logs;source_logs.group.endpoints=&source_log;
    OpenIec61850ArenaIedSettingLogs combined={report_publication,&source_logs,1};
    response_length=999;
    /* Stay inside the existing buffer window; serving a due report is an explicit runner step. */
    int combined_status=openiec61850_arena_server_ied_handle_settings_logs(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        installed,table,live_logs,combined,permission,7,(OpenIec61850Bytes){request,sizeof request},response,sizeof response,&response_length);
    if(combined_status!=0||calls!=5) fprintf(stderr,"combined status=%d calls=%zu length=%zu\n",combined_status,calls,response_length);
    assert(combined_status==0&&calls==5);
    assert(response_length==sizeof expected_response&&memcmp(response,expected_response,sizeof expected_response)==0);
    OpenIec61850ArenaIedNamedSettingLogs named={.publication=combined,.data_sets=NULL,.count=0};
    uint8_t protected_response[sizeof response];
    memcpy(protected_response,response,sizeof response); response_length=999;
    assert(openiec61850_arena_server_ied_handle_named_settings_logs(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        installed,table,live_logs,named,permission,7,(OpenIec61850Bytes){request,sizeof request},
        response,sizeof response,&response_length)!=0);
    assert(response_length==999&&memcmp(protected_response,response,sizeof response)==0&&calls==5);
    size_t retained_records=999,retained_bytes=999;
    assert(openiec61850_arena_journal_store_usage(j,j_layout.bytes,&retained_records,&retained_bytes)==0&&retained_records==1&&retained_bytes>0);
    for(size_t i=0;i<2;i++) {
        assert(openiec61850_arena_server_rcb_state(installed_reports[i],installed_layouts[i].rcb.bytes,&published)==0&&published.pending_members==1);
    }
    assert(openiec61850_arena_lcb_group_deinit(lg,lg_layout.bytes)==0);free(lg_allocation);
    assert(openiec61850_arena_lcb_service_deinit(ls,ls_layout.bytes)==0);free(ls_allocation);
    assert(openiec61850_arena_log_control_deinit(lc,lc_layout.bytes)==0);free(lc_allocation);
    assert(openiec61850_arena_events_deinit(le,el.bytes)==0);free(le_allocation);
    assert(openiec61850_arena_journal_store_deinit(j,j_layout.bytes)==0);free(j_allocation);
    assert(openiec61850_arena_events_deinit(second_events,el.bytes)==0);free(second_event_allocation);
    assert(openiec61850_arena_ied_reports_workspace_deinit(report_workspace,report_layout.bytes)==0);free(report_allocation);
    assert(openiec61850_arena_ied_setting_reports_deinit(publication_workspace,publication_layout.bytes)==0);free(publication_allocation);
    for(size_t i=0;i<2;i++) {
        assert(openiec61850_arena_scl_report_source_deinit(installed_sources[i],installed_layouts[i].source_bytes)==0);free(source_allocations[i]);
        assert(openiec61850_arena_server_rcb_deinit(installed_reports[i],installed_layouts[i].rcb.bytes)==0);free(installed_allocations[i]);
    }
    assert(openiec61850_arena_lcb_group_deinit(publication,gl.bytes)==0);free(ga);
    assert(openiec61850_arena_events_deinit(events,el.bytes)==0);free(ea);
    assert(openiec61850_arena_server_rcb_deinit(report,rl.bytes)==0);free(ra);
    assert(openiec61850_arena_ied_settings_workspace_deinit(workspace,mw.bytes)==0);free(wa);
    assert(openiec61850_arena_server_ied_workspace_deinit(ied,il.bytes)==0);free(ia);
    assert(openiec61850_arena_server_control_group_deinit(controls,cl.bytes)==0);free(ca);
    assert(openiec61850_arena_scl_setting_deinit(settings,layout.bytes)==0);free(allocation);
    assert(openiec61850_scl_caller_startup_deinit(startup,sl.bytes)==0);free(sa);
    assert(openiec61850_arena_model_deinit(model,ml.bytes)==0);free(ma);
}
static void report_startup(const char *path,OpenIec61850SclEngineeringConfig config,
                           OpenIec61850ArenaModelConfig model_config)
{
    FILE *file=fopen(path,"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long length=ftell(file);assert(length>0&&length<1048576);
    assert(fseek(file,0,SEEK_SET)==0);uint8_t *input=malloc((size_t)length);assert(input);
    assert(fread(input,1,(size_t)length,file)==(size_t)length);assert(fclose(file)==0);
    OpenIec61850SclEngineering *original=graph(config,input,(size_t)length);free(input);
    OpenIec61850SclCallerPlan *plan=NULL;
    assert(openiec61850_scl_engineering_caller_plan_create(original,
        (OpenIec61850SclEngineeringModelSelection){text("I"),text("A")},
        (OpenIec61850SclCallerPlanPolicy){.maximum_source_octets=4194304},&plan)==0);
    OpenIec61850SclCallerPlanInfo info={0};assert(openiec61850_scl_caller_plan_info(plan,&info)==0);
    assert(info.reports==2&&info.remaining_reports==0);
    OpenIec61850ArenaModelLayout ml={0};OpenIec61850SclCallerStartupLayout sl={0};
    assert(openiec61850_arena_model_layout(model_config,&ml)==0);
    assert(openiec61850_scl_caller_startup_layout(plan,&sl)==0);
    void *ma=NULL,*sa=NULL;void *model=aligned_zero(ml.bytes,ml.alignment,&ma);
    void *startup=aligned_zero(sl.bytes,sl.alignment,&sa);
    OpenIec61850ArenaModelVariable *rows=calloc(sl.variables,sizeof *rows);assert(rows);
    uint8_t scratch[1024];OpenIec61850SclCallerStartupWorkspace work={rows,sl.variables,scratch,sizeof scratch};
    assert(openiec61850_arena_model_init_scl_caller_plan(model,ml.bytes,model_config,plan,31002,startup,sl.bytes,work)==0);
    direct_producer_smoke(plan,model,ml.bytes);
    free(rows);
    OpenIec61850ArenaSclReportLayout layouts[2];void *rcbs[2],*sources[2],*ra[2],*ca[2];
    for(size_t i=0;i<2;i++) {
        OpenIec61850SclCallerReportInfo report={0};
        assert(openiec61850_scl_caller_plan_report_info(plan,i,&report)==0);
        assert(report.class_==i+1&&report.members==1&&report.configuration_revision==11+i);
        OpenIec61850ArenaSclReportConfig resources={.instance_namespace=32001+i,
            .maximum_value_bytes=1024,.maximum_attributes=16,.maximum_pdu=4096,
            .maximum_depth=16,.maximum_nodes=1024};
        assert(openiec61850_arena_scl_report_capacity_layout(plan,i,resources,3,&layouts[i])==0);
        rcbs[i]=aligned_zero(layouts[i].rcb.bytes,layouts[i].rcb.alignment,&ra[i]);
        sources[i]=aligned_zero(layouts[i].source_bytes,layouts[i].source_alignment,&ca[i]);
        OpenIec61850ArenaServerRcbMember member={0};
        assert(openiec61850_arena_scl_report_capacity_init(plan,i,resources,3,model,ml.bytes,
            rcbs[i],layouts[i].rcb.bytes,sources[i],layouts[i].source_bytes,&member,1)==0);
        assert(member.reference.data==NULL&&member.reference.length==0&&member.present==0);
        uint8_t name[16];size_t used=0;
        assert(openiec61850_scl_caller_plan_report_copy(plan,i,2,0,name,sizeof name,&used)==0);
        assert(used==1&&name[0]==(i==0?'r':'b'));
        assert(openiec61850_arena_scl_report_check(sources[i],layouts[i].source_bytes,
            rcbs[i],layouts[i].rcb.bytes,model,ml.bytes,original)==0);
        OpenIec61850ArenaServerRcbAssociation owner={17,3};
        OpenIec61850ArenaServerRcbCommand reserve={1,1};
        assert(openiec61850_arena_server_rcb_control(rcbs[i],layouts[i].rcb.bytes,owner,0,&reserve,1)==0);
        OpenIec61850ArenaNamedListIdentity identity={0},result={0};
        assert(openiec61850_scl_caller_startup_data_set(startup,sl.bytes,report.data_set,&identity)==0);
        OpenIec61850ArenaReportOutboxConfig queue_config={.maximum_reports=1,.maximum_report_bytes=4096,
            .maximum_total_bytes=4096,.maximum_members=1,.maximum_fields=32,.maximum_depth=16,
            .maximum_nodes=1024,.maximum_value_bytes=1024};
        OpenIec61850ArenaReportOutboxLayout ql={0},tl={0},pl={0};
        assert(openiec61850_arena_report_outbox_layout(queue_config,&ql)==0);
        OpenIec61850ArenaReconfigurationConfig tc={1,1,3,1024,1};
        assert(openiec61850_arena_reconfiguration_layout(tc,&tl)==0);
        assert(openiec61850_arena_scl_report_rebind_layout(1,&pl)==0);
        void *qa=NULL,*ta=NULL,*pa=NULL,*next_allocation=NULL;
        void *q=aligned_zero(ql.bytes,ql.alignment,&qa),*transaction=aligned_zero(tl.bytes,tl.alignment,&ta);
        void *proof=aligned_zero(pl.bytes,pl.alignment,&pa);
        void *next=aligned_zero(layouts[i].source_bytes,layouts[i].source_alignment,&next_allocation);
        assert(openiec61850_arena_report_outbox_init(q,ql.bytes,queue_config,37001+i,1)==0);
        assert(openiec61850_arena_reconfiguration_init(transaction,tl.bytes,tc)==0);
        assert(openiec61850_arena_scl_report_rebind_init(proof,pl.bytes,1)==0);
        OpenIec61850ArenaServerRcbMember retained={1,text("GRID/LLN0$ST$Mod$stVal")};
        OpenIec61850ArenaRcbReconfiguration target={.arena=rcbs[i],.length=layouts[i].rcb.bytes,
            .outbox={q,ql.bytes},.binding={text("GRID"),text("LLN0"),text(i==0?"r":"b"),
                text(i==0?"unbuffered":"buffered"),text("GRID/LLN0$values")},.members=&retained,.count=1,
            .configuration_revision=report.configuration_revision,.expected=identity,.definition_update=SIZE_MAX,.association=owner};
        memcpy(target.options,report.options,sizeof target.options);
        OpenIec61850ArenaProducerReconfiguration request={.reports=&target,.report_count=1,.report_identities=&result};
        OpenIec61850ArenaSclReportRebind receipt={.report_index=0,.source=sources[i],.source_length=layouts[i].source_bytes,
            .namespace_=33001+i,.plan=plan,.index=i,.checkpoint=next,.checkpoint_length=layouts[i].source_bytes};
        OpenIec61850ArenaSclReportRebindings receipts={proof,pl.bytes,&receipt,1};
        assert(openiec61850_arena_reconfiguration_commit_scl_reports(transaction,tl.bytes,model,ml.bytes,1,request,receipts)==0);
        assert(result.namespace_==identity.namespace_&&result.slot==identity.slot&&result.generation==identity.generation);
        assert(openiec61850_arena_scl_report_check(sources[i],layouts[i].source_bytes,
            rcbs[i],layouts[i].rcb.bytes,model,ml.bytes,original)==OPENIEC61850_STATUS_INVALID_STATE);
        assert(openiec61850_arena_scl_report_check(next,layouts[i].source_bytes,
            rcbs[i],layouts[i].rcb.bytes,model,ml.bytes,original)==0);
        assert(openiec61850_arena_scl_report_source_deinit(sources[i],layouts[i].source_bytes)==0);free(ca[i]);
        sources[i]=next;ca[i]=next_allocation;
        assert(openiec61850_arena_scl_report_rebind_deinit(proof,pl.bytes)==0);free(pa);
        assert(openiec61850_arena_reconfiguration_deinit(transaction,tl.bytes)==0);free(ta);
        assert(openiec61850_arena_report_outbox_deinit(q,ql.bytes)==0);free(qa);
    }
    OpenIec61850ArenaServerControlGroupConfig cc={.maximum_controls=1,.maximum_batch=8,
        .endpoint={.maximum_command_bytes=1024,.maximum_origin_bytes=64,.maximum_information_bytes=4096,
            .maximum_reference_bytes=256,.maximum_pdu=4096,.selection_timeout=100,
            .cancel_scheduled_on_disconnect=1,.application_error=1}};
    OpenIec61850ArenaServerControlGroupLayout cl={0};
    assert(openiec61850_arena_server_control_group_layout(cc,&cl)==0);
    void *ga=NULL,*controls=aligned_zero(cl.bytes,cl.alignment,&ga);
    assert(openiec61850_arena_server_control_group_init_scl(controls,cl.bytes,cc,model,ml.bytes,plan)==0);
    OpenIec61850ArenaServerIedWorkspaceConfig ic={8,1024,4096};
    OpenIec61850ArenaServerIedWorkspaceLayout il={0},rl={0};
    assert(openiec61850_arena_server_ied_workspace_layout(ic,&il)==0);
    void *ia=NULL,*ied=aligned_zero(il.bytes,il.alignment,&ia);
    assert(openiec61850_arena_server_ied_workspace_init(ied,il.bytes,ic)==0);
    OpenIec61850ArenaIedReportsWorkspaceConfig rc={2,8};
    assert(openiec61850_arena_ied_reports_workspace_layout(rc,&rl)==0);
    void *wa=NULL,*report_scratch=aligned_zero(rl.bytes,rl.alignment,&wa);
    assert(openiec61850_arena_ied_reports_workspace_init(report_scratch,rl.bytes,rc)==0);
    OpenIec61850ArenaIedReportEndpoint endpoints[2]={0};
    for(size_t i=0;i<2;i++)endpoints[i]=(OpenIec61850ArenaIedReportEndpoint){.rcb=rcbs[i],
        .rcb_length=layouts[i].rcb.bytes,.source=sources[i],.source_length=layouts[i].source_bytes,.permissions=1};
    OpenIec61850ArenaIedReports reports={report_scratch,rl.bytes,endpoints,2};
    OpenIec61850SclCallerLogInfo log_info={0};OpenIec61850SclCallerJournalInfo journal_info={0};
    assert(openiec61850_scl_caller_plan_log_info(plan,0,&log_info)==0&&log_info.members==1&&log_info.integrity_period_ms==100);
    assert(openiec61850_scl_caller_plan_journal_info(plan,0,&journal_info)==0&&journal_info.text_octets[2]>0);
    OpenIec61850ArenaJournalStoreConfig jc={.maximum_records=4,.maximum_record_bytes=2048,.maximum_total_bytes=8192,.maximum_pdu=4096,
        .page={.encoding=1,.maximum_entries=4,.maximum_variables=16,.maximum_entry_id=8,.maximum_text=128},
        .maximum_value_bytes=1024,.maximum_depth=16,.maximum_nodes=1024};
    OpenIec61850ArenaSclJournalLayout jl={0};assert(openiec61850_arena_scl_journal_layout(plan,0,jc,&jl)==0);
    void *ja=NULL,*jsa=NULL,*journal=aligned_zero(jl.journal.bytes,jl.journal.alignment,&ja);
    void *journal_source=aligned_zero(jl.source_bytes,jl.source_alignment,&jsa);
    assert(openiec61850_arena_scl_journal_init(plan,0,jc,33001,journal,jl.journal.bytes,journal_source,jl.source_bytes)==0);
    OpenIec61850ArenaSclLogConfig lc={.maximum_attributes=16,.metadata={.maximum_entry_id=8,.includes_date=1,.permissions=3}};
    OpenIec61850ArenaSclLogLayout ll={0};assert(openiec61850_arena_scl_log_capacity_layout(plan,0,lc,2,&ll)==0);
    void *lca=NULL,*lsa=NULL,*lta=NULL,*lra=NULL;
    void *log_control=aligned_zero(ll.control.bytes,ll.control.alignment,&lca);
    void *log_service=aligned_zero(ll.service.bytes,ll.service.alignment,&lsa);
    void *log_catalog=aligned_zero(ll.catalog.bytes,ll.catalog.alignment,&lta);
    void *schema_scratch=aligned_zero(ll.schema_bytes,ll.schema_alignment,&lra);
    OpenIec61850ArenaReportOutboxLayout source_layout={0};
    assert(openiec61850_arena_scl_log_source_layout(&source_layout)==0);
    void *source_allocation=NULL,*log_source=aligned_zero(source_layout.bytes,source_layout.alignment,&source_allocation);
    OpenIec61850ArenaSclLogInstance instance={.model=model,.model_length=ml.bytes,.journal=journal,.journal_length=jl.journal.bytes,
        .journal_source=journal_source,.journal_source_length=jl.source_bytes,.control=log_control,.control_length=ll.control.bytes,
        .service=log_service,.service_length=ll.service.bytes,.catalog=log_catalog,.catalog_length=ll.catalog.bytes};
    assert(openiec61850_arena_scl_log_capacity_init_tracked(plan,0,lc,2,instance,34001,log_source,source_layout.bytes,schema_scratch,ll.schema_bytes)==0);
    assert(openiec61850_arena_scl_log_check(log_source,source_layout.bytes,instance,original)==0);
    OpenIec61850ArenaServerIedPolicy permissions={.data={.association=17,.permissions=1},.controls={.association={17,3}}};
    openiec61850_scl_caller_plan_destroy(plan);openiec61850_scl_engineering_destroy(original);
    assert(openiec61850_arena_scl_journal_check(journal_source,jl.source_bytes,journal,jl.journal.bytes,NULL)==0);
    assert(openiec61850_arena_scl_log_check(log_source,source_layout.bytes,instance,NULL)==0);
    uint8_t copied_name[16];size_t copied_octets=0;
    assert(openiec61850_arena_scl_log_source_text(log_source,source_layout.bytes,2,copied_name,sizeof copied_name,&copied_octets)==0&&copied_octets==6&&memcmp(copied_name,"logger",6)==0);
    OpenIec61850ArenaLogSchedule log_schedule={0};
    assert(openiec61850_arena_log_control_schedule(log_control,ll.control.bytes,&log_schedule)==0&&log_schedule.period==100&&log_schedule.armed==0);
    /* Original tracked LCB/journal join the existing report/CO/model IED after source release. */
    uint8_t log_fields[5][129];OpenIec61850Bytes log_text[5];
    for(size_t i=0;i<5;i++) {size_t used=0;
        assert(openiec61850_arena_scl_log_source_text(log_source,source_layout.bytes,i,log_fields[i],sizeof log_fields[i],&used)==0);
        log_text[i]=(OpenIec61850Bytes){log_fields[i],used};
    }
    OpenIec61850ArenaEventConfig event_config={.maximum_members=0,.maximum_value_bytes=128,.maximum_fields=16,
        .maximum_depth=8,.maximum_nodes=64,.maximum_work=4096};
    OpenIec61850ArenaReportOutboxLayout event_layout={0};assert(openiec61850_arena_events_layout(event_config,&event_layout)==0);
    void *event_allocation=NULL,*log_events=aligned_zero(event_layout.bytes,event_layout.alignment,&event_allocation);
    assert(openiec61850_arena_events_init(log_events,event_layout.bytes,event_config)==0);
    OpenIec61850ArenaLcbJournal log_endpoint={
        .endpoint={.arena=log_service,.length=ll.service.bytes,.log={log_control,ll.control.bytes,{log_events,event_layout.bytes,NULL,0}},
            .domain=log_text[0],.logical_node=log_text[1],.name=log_text[2],.data_set=log_text[3],.log_reference=log_text[4],
            .policy={.association={17,3},.permissions=1}},
        .journal={.arena=journal,.length=jl.journal.bytes,.read={.allow_read=1}}};
    OpenIec61850ArenaLcbDestinationInput checked_input={log_endpoint.journal,log_endpoint.endpoint.log.events};
    OpenIec61850ArenaLcbCatalog checked_catalog={log_catalog,ll.catalog.bytes,&checked_input,1};
    assert(openiec61850_arena_server_dispatch_scl_log_catalog(log_source,source_layout.bytes,1,log_source,source_layout.bytes,
        permissions.data,log_endpoint.endpoint.policy,checked_catalog)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850ArenaLcbGroupConfig log_group_config={1,0,8,0,1024};
    OpenIec61850ArenaReportOutboxLayout log_group_layout={0};
    assert(openiec61850_arena_lcb_ied_group_layout(log_group_config,0,16,&log_group_layout)==0);
    void *group_allocation=NULL,*log_group=aligned_zero(log_group_layout.bytes,log_group_layout.alignment,&group_allocation);
    assert(openiec61850_arena_lcb_ied_group_init(log_group,log_group_layout.bytes,log_group_config,0,16)==0);
    OpenIec61850ArenaIedLogs installed_logs={.group={log_group,log_group_layout.bytes,&log_endpoint,1,NULL,0},.catalogs=NULL};
    const uint8_t log_read[]={0xa0,0x2c,0x02,0x01,0x49,0xa4,0x27,0xa1,0x25,0xa0,0x23,0x30,0x21,0xa0,0x1f,0xa1,0x1d,0x1a,0x04,0x47,0x52,0x49,0x44,0x1a,0x15,0x4c,0x4c,0x4e,0x30,0x24,0x4c,0x47,0x24,0x6c,0x6f,0x67,0x67,0x65,0x72,0x24,0x49,0x6e,0x74,0x67,0x50,0x64};
    const uint8_t expected_log_read[]={0xa1,0x0a,0x02,0x01,0x49,0xa4,0x05,0xa1,0x03,0x86,0x01,0x64};
    uint8_t log_reply[4096];size_t log_reply_length=999;
    assert(openiec61850_arena_server_ied_handle_logs(model,ml.bytes,controls,cl.bytes,ied,il.bytes,reports,
        (OpenIec61850ArenaIedSettings){0},installed_logs,permissions,1,(OpenIec61850Bytes){log_read,sizeof log_read},
        log_reply,sizeof log_reply,&log_reply_length)==0);
    assert(log_reply_length==sizeof expected_log_read&&memcmp(log_reply,expected_log_read,sizeof expected_log_read)==0);
    assert(openiec61850_arena_scl_log_check(log_source,source_layout.bytes,instance,NULL)==0);
    /* Managed source renewal is part of the original producer commit, not a stale-receipt fix. */
    file=fopen(path,"rb");assert(file);assert(fseek(file,0,SEEK_END)==0);length=ftell(file);
    assert(length>0&&length<1048576&&fseek(file,0,SEEK_SET)==0);
    input=malloc((size_t)length);assert(input);assert(fread(input,1,(size_t)length,file)==(size_t)length);assert(fclose(file)==0);
    OpenIec61850SclEngineering *renewal_graph=graph(config,input,(size_t)length);free(input);
    OpenIec61850SclCallerPlan *renewal_plan=NULL;
    assert(openiec61850_scl_engineering_caller_plan_create(renewal_graph,
        (OpenIec61850SclEngineeringModelSelection){text("I"),text("A")},
        (OpenIec61850SclCallerPlanPolicy){.maximum_source_octets=4194304},&renewal_plan)==0);
    OpenIec61850ArenaReportOutboxLayout rebind_layout={0},renewal_layout={0};
    OpenIec61850ArenaReconfigurationConfig rebind_config={1,1,1,1024,1};
    assert(openiec61850_arena_reconfiguration_layout(rebind_config,&rebind_layout)==0);
    assert(openiec61850_arena_scl_log_rebind_layout(1,&renewal_layout)==0);
    void *rebind_allocation=NULL,*renewal_allocation=NULL,*next_source_allocation=NULL;
    void *rebind=aligned_zero(rebind_layout.bytes,rebind_layout.alignment,&rebind_allocation);
    void *renewal=aligned_zero(renewal_layout.bytes,renewal_layout.alignment,&renewal_allocation);
    void *next_source=aligned_zero(source_layout.bytes,source_layout.alignment,&next_source_allocation);
    assert(openiec61850_arena_reconfiguration_init(rebind,rebind_layout.bytes,rebind_config)==0);
    assert(openiec61850_arena_scl_log_rebind_init(renewal,renewal_layout.bytes,1)==0);
    OpenIec61850ArenaNamedListIdentity previous={0},current={0};
    assert(openiec61850_scl_caller_startup_data_set(startup,sl.bytes,0,&previous)==0);
    OpenIec61850ArenaLcbDestinationConfig proposed={log_text[3],log_text[4],log_info.members,lc.metadata};
    OpenIec61850ArenaLcbDestinationInput original_input={log_endpoint.journal,log_endpoint.endpoint.log.events};
    OpenIec61850ArenaLogCommand period={3,250};
    OpenIec61850ArenaLcbReconfiguration control_update={.endpoint=log_endpoint.endpoint,
        .catalog={log_catalog,ll.catalog.bytes,&original_input,1},.entries=&proposed,.inputs=&original_input,
        .selected=0,.expected=previous,.definition_update=SIZE_MAX,.commands=&period,.command_count=1};
    OpenIec61850ArenaProducerReconfiguration transaction={.definitions={.controls=&control_update,.control_count=1,.control_identities=&current}};
    OpenIec61850ArenaSclLogRebind renewal_source={.control_index=0,.source=log_source,.source_length=source_layout.bytes,
        .expected=instance,.replacement=instance,.namespace_=34002,.plan=renewal_plan,.index=0,
        .checkpoint=next_source,.checkpoint_length=source_layout.bytes};
    assert(openiec61850_arena_reconfiguration_commit_scl_logs(rebind,rebind_layout.bytes,renewal,renewal_layout.bytes,
        model,ml.bytes,2,transaction,NULL,&renewal_source,1)==0);
    assert(current.namespace_==previous.namespace_&&current.slot==previous.slot&&current.generation==previous.generation);
    assert(openiec61850_arena_scl_log_check(log_source,source_layout.bytes,instance,NULL)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_arena_scl_log_check(next_source,source_layout.bytes,instance,renewal_graph)==0);
    void *refresh_allocation=NULL;
    void *refresh_checkpoint=aligned_zero(source_layout.bytes,source_layout.alignment,&refresh_allocation);
    OpenIec61850ArenaSclLogModelRefresh refresh={.source=next_source,.source_length=source_layout.bytes,
        .expected=instance,.namespace_=34003,.plan=renewal_plan,.index=0,
        .checkpoint=refresh_checkpoint,.checkpoint_length=source_layout.bytes};
    OpenIec61850ArenaModelPublication publication={.expected_namespace=7001,.expected_generation=1};
    OpenIec61850ArenaModelVersion publication_result={.namespace_=99,.generation=99};
    assert(openiec61850_arena_model_publication_commit_scl_logs(model,ml.bytes,2,publication,
        renewal,renewal_layout.bytes,&refresh,1,&publication_result)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(publication_result.namespace_==99&&publication_result.generation==99);
    renewal_source.source=next_source;
    renewal_source.checkpoint=refresh_checkpoint;
    renewal_source.namespace_=34004;
    OpenIec61850ArenaModelProducerReconfiguration combined={transaction,publication,&publication_result};
    assert(openiec61850_arena_reconfiguration_publish_scl_logs(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,NULL,&renewal_source,1)
        ==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(publication_result.namespace_==99&&publication_result.generation==99);
    assert(current.namespace_==previous.namespace_&&current.slot==previous.slot&&current.generation==previous.generation);
    OpenIec61850ArenaModelServiceOwners service_owners={.controls=controls,.controls_length=cl.bytes};
    assert(openiec61850_arena_reconfiguration_publish_scl_services(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,service_owners,NULL,&renewal_source,1)
        ==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(publication_result.namespace_==99&&publication_result.generation==99);
    assert(openiec61850_arena_scl_log_check(next_source,source_layout.bytes,instance,renewal_graph)==0);
    assert(openiec61850_arena_reconfiguration_publish_scl_graph(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,service_owners,NULL,&renewal_source,1,
        (OpenIec61850ArenaSclReportRebindings){0})==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_arena_reconfiguration_publish_scl_graph_history(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,service_owners,NULL,&renewal_source,1,
        (OpenIec61850ArenaSclReportRebindings){0},
        (OpenIec61850ArenaBrcbHistoryReconfigurations){0})==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_arena_reconfiguration_publish_scl_control_graph(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,service_owners,NULL,&renewal_source,1,
        (OpenIec61850ArenaSclReportRebindings){0},(OpenIec61850ArenaBrcbHistoryReconfigurations){0},
        (OpenIec61850ArenaSclControlRebindings){0})==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_arena_reconfiguration_publish_control_bindings(rebind,rebind_layout.bytes,
        model,ml.bytes,2,combined,service_owners,NULL,(OpenIec61850ArenaSclControlRebindings){0})
        ==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_arena_reconfiguration_publish_control_plans(rebind,rebind_layout.bytes,
        model,ml.bytes,2,combined,service_owners,NULL,(OpenIec61850ArenaControlRebindings){0},2)
        ==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_arena_reconfiguration_publish_setting_declarations(rebind,rebind_layout.bytes,
        model,ml.bytes,2,combined,service_owners,NULL)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_arena_reconfiguration_publish_scl_service_declarations_graph(rebind,rebind_layout.bytes,
        renewal,renewal_layout.bytes,model,ml.bytes,2,combined,service_owners,NULL,&renewal_source,1,
        (OpenIec61850ArenaSclReportRebindings){0},(OpenIec61850ArenaBrcbHistoryReconfigurations){0},
        (OpenIec61850ArenaSclControlRebindings){0})==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(publication_result.namespace_==99&&publication_result.generation==99);
    free(refresh_allocation);
    assert(openiec61850_arena_log_control_schedule(log_control,ll.control.bytes,&log_schedule)==0&&log_schedule.period==250);
    openiec61850_scl_caller_plan_destroy(renewal_plan);openiec61850_scl_engineering_destroy(renewal_graph);
    assert(openiec61850_arena_scl_log_check(next_source,source_layout.bytes,instance,NULL)==0);
    assert(openiec61850_arena_scl_log_source_deinit(next_source,source_layout.bytes)==0);free(next_source_allocation);
    assert(openiec61850_arena_scl_log_rebind_deinit(renewal,renewal_layout.bytes)==0);free(renewal_allocation);
    assert(openiec61850_arena_reconfiguration_deinit(rebind,rebind_layout.bytes)==0);free(rebind_allocation);
    assert(openiec61850_arena_lcb_group_deinit(log_group,log_group_layout.bytes)==0);free(group_allocation);
    assert(openiec61850_arena_events_deinit(log_events,event_layout.bytes)==0);free(event_allocation);
    assert(openiec61850_arena_scl_log_source_deinit(log_source,source_layout.bytes)==0);free(source_allocation);
    assert(openiec61850_arena_log_control_deinit(log_control,ll.control.bytes)==0);
    assert(openiec61850_arena_lcb_service_deinit(log_service,ll.service.bytes)==0);
    assert(openiec61850_arena_lcb_catalog_deinit(log_catalog,ll.catalog.bytes)==0);
    assert(openiec61850_arena_scl_journal_source_deinit(journal_source,jl.source_bytes)==0);
    assert(openiec61850_arena_journal_store_deinit(journal,jl.journal.bytes)==0);
    free(lca);free(lsa);free(lta);free(lra);free(jsa);free(ja);
    uint8_t bad[]={0},response[4096];size_t unchanged=99;
    assert(openiec61850_arena_server_ied_handle_reports(model,ml.bytes,controls,cl.bytes,ied,il.bytes,
        reports,permissions,1,(OpenIec61850Bytes){bad,sizeof bad},response,sizeof response,&unchanged)==OPENIEC61850_STATUS_MALFORMED_INPUT&&unchanged==99);
    assert(openiec61850_arena_ied_reports_workspace_deinit(report_scratch,rl.bytes)==0);free(wa);
    assert(openiec61850_arena_server_ied_workspace_deinit(ied,il.bytes)==0);free(ia);
    assert(openiec61850_arena_server_control_group_deinit(controls,cl.bytes)==0);free(ga);
    for(size_t i=0;i<2;i++) {
        assert(openiec61850_arena_scl_report_check(sources[i],layouts[i].source_bytes,
            rcbs[i],layouts[i].rcb.bytes,model,ml.bytes,NULL)==0);
        assert(openiec61850_arena_scl_report_source_deinit(sources[i],layouts[i].source_bytes)==0);
        assert(openiec61850_arena_server_rcb_deinit(rcbs[i],layouts[i].rcb.bytes)==0);
        free(ca[i]);free(ra[i]);
    }
    assert(openiec61850_scl_caller_startup_deinit(startup,sl.bytes)==0);
    assert(openiec61850_arena_model_deinit(model,ml.bytes)==0);free(sa);free(ma);
}
int main(int argc,char **argv)
{
    assert(argc==4);FILE *file=fopen(argv[1],"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long length=ftell(file);assert(length>0&&length<1048576);
    assert(fseek(file,0,SEEK_SET)==0);uint8_t *input=malloc((size_t)length);assert(input);
    assert(fread(input,1,(size_t)length,file)==(size_t)length);assert(fclose(file)==0);
    OpenIec61850SclEngineeringConfig config={0};
    config.core=(OpenIec61850SclConfig){.edition=OPENIEC61850_SCL_EDITION_2_0,
        .max_document_octets=1048576,.max_depth=64,.max_attributes=64,.max_name_octets=128,
        .max_text_octets=65536,.max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
    config.document_kind=1;config.max_nodes=4096;
    OpenIec61850SclEngineering *original=graph(config,input,(size_t)length),*foreign=graph(config,input,(size_t)length);
    memset(input,0,(size_t)length);free(input);
    OpenIec61850SclEngineeringModelSelection selected={text("I"),text("A")};
    OpenIec61850SclCallerPlanPolicy policy={.maximum_source_octets=4194304};
    assert(openiec61850_scl_engineering_prepare_model(original)==0);
    assert(openiec61850_scl_engineering_prepare_model(original)==0);
    OpenIec61850SclCallerPlan *plan=NULL;
    assert(openiec61850_scl_engineering_caller_plan_create(original,selected,policy,&plan)==0&&plan);
    assert(openiec61850_scl_caller_plan_check_engineering(plan,original)==0);
    assert(openiec61850_scl_caller_plan_check_engineering(plan,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850SclCallerPlanInfo info={0};
    assert(openiec61850_scl_caller_plan_info(plan,&info)==0);
    assert(info.variables==7&&info.controls==1&&info.data_sets==0&&info.source_octets>0);
    assert(info.remaining_reports+info.remaining_log_controls+info.remaining_journals+info.remaining_setting_groups==0);
    size_t required=99;
    assert(openiec61850_scl_caller_plan_copy(plan,0,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&required==info.source_octets);
    char *source=malloc(required+1);assert(source);size_t capacity=required;
    memset(source,0,capacity+1);
    assert(openiec61850_scl_caller_plan_copy(plan,0,0,(uint8_t*)source,capacity,&required)==0);
    assert(strstr(source,"PROCESS_SEEDS")&&strstr(source,"CONTROL_ATTRIBUTES"));free(source);
    for(size_t index=0;index<info.variables;index++) {
        OpenIec61850SclCallerSeedInfo seed={0};
        assert(openiec61850_scl_caller_plan_seed_info(plan,index,&seed)==0);
        assert(seed.writable==0&&seed.domain_octets&&seed.item_octets&&seed.value_octets&&seed.type_octets);
    }
    OpenIec61850SclControlPlan *control=NULL,*standalone=NULL;
    assert(openiec61850_scl_caller_plan_control(plan,0,&control)==0&&control);
    OpenIec61850SclControlPlanInfo control_info={0};
    assert(openiec61850_scl_control_plan_info(control,&control_info)==0&&control_info.mode==4&&control_info.attributes==4);
    assert(openiec61850_scl_control_plan_check_engineering(control,original)==0);
    assert(openiec61850_scl_control_plan_check_engineering(control,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    uint8_t reference[128];
    assert(openiec61850_scl_control_plan_copy(control,0,0,reference,sizeof reference,&required)==0);
    assert(openiec61850_scl_engineering_control_plan_create(original,selected,(OpenIec61850Bytes){reference,required},1048576,&standalone)==0);
    assert(openiec61850_scl_control_plan_check_engineering(standalone,original)==0);
    for(size_t index=0;index<control_info.attributes;index++) {
        OpenIec61850SclControlAttributeInfo attribute={0};
        assert(openiec61850_scl_control_plan_attribute_info(control,index,&attribute)==0);
        assert(attribute.role>=1&&attribute.role<=5&&attribute.domain_octets&&attribute.item_octets&&attribute.type_octets);
    }
    OpenIec61850SclRuntimeConfig hierarchy_config={.core=config.core,.document_kind=1,
        .max_access_points=8,.max_logical_devices=8,.max_logical_nodes=32,.max_lnode_types=32};
    OpenIec61850SclRuntime *hierarchy=NULL;OpenIec61850SclRuntimeResult result={0};
    assert(openiec61850_scl_engineering_runtime_create(original,hierarchy_config,&hierarchy,&result)==0&&result.node_count==6);
    assert(openiec61850_scl_runtime_check_engineering(hierarchy,original)==0);
    assert(openiec61850_scl_runtime_check_engineering(hierarchy,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850SclCallerPlan *retained=plan;policy.maximum_source_octets=1;
    assert(openiec61850_scl_engineering_caller_plan_create(original,selected,policy,&retained)==OPENIEC61850_STATUS_RESOURCE_LIMIT&&retained==plan);
    assert(openiec61850_scl_caller_plan_control(plan,0,(OpenIec61850SclControlPlan**)plan)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850ArenaModelConfig model_config={.maximum_variables=16,.maximum_lists=4,.maximum_identifier_bytes=64,
        .maximum_schema_bytes=1024,.maximum_value_bytes=1024,.maximum_definition_bytes=1024,.maximum_batch=16,
        .maximum_pdu=4096,.maximum_depth=16,.maximum_nodes=1024,.maximum_work=100000};
    OpenIec61850ArenaModelLayout model_layout={0};OpenIec61850SclCallerStartupLayout startup_layout={0};
    assert(openiec61850_arena_model_layout(model_config,&model_layout)==0);
    assert(openiec61850_scl_caller_startup_layout(plan,&startup_layout)==0&&startup_layout.variables==7&&startup_layout.controls==1);
    void *model_allocation=NULL,*checkpoint_allocation=NULL;
    void *model=aligned_zero(model_layout.bytes,model_layout.alignment,&model_allocation);
    void *checkpoint=aligned_zero(startup_layout.bytes,startup_layout.alignment,&checkpoint_allocation);
    OpenIec61850ArenaModelVariable *rows=calloc(startup_layout.variables,sizeof *rows);assert(rows);
    uint8_t reference_scratch[1024];
    OpenIec61850SclCallerStartupWorkspace workspace={rows,startup_layout.variables,reference_scratch,sizeof reference_scratch};
    assert(openiec61850_arena_model_init_scl_caller_plan(model,model_layout.bytes,model_config,plan,31001,checkpoint,startup_layout.bytes,workspace)==0);
    for(size_t index=0;index<startup_layout.variables;index++)assert(rows[index].domain.data==NULL&&rows[index].item.data==NULL&&rows[index].schema.data==NULL&&rows[index].value.data==NULL);
    free(rows);
    assert(openiec61850_scl_caller_startup_check(checkpoint,startup_layout.bytes,model,model_layout.bytes,original)==0);
    assert(openiec61850_scl_caller_startup_check(checkpoint,startup_layout.bytes,model,model_layout.bytes,foreign)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850ArenaServerControlConfig command_config={.maximum_command_bytes=1024,.maximum_origin_bytes=64,
        .maximum_information_bytes=4096,.maximum_reference_bytes=256,.maximum_pdu=4096,
        .selection_timeout=100,.cancel_scheduled_on_disconnect=1,.application_error=1};
    OpenIec61850ArenaServerControlLayout command_layout={0};
    assert(openiec61850_arena_server_control_layout(command_config,&command_layout)==0);
    void *command_allocation=NULL;
    void *command=aligned_zero(command_layout.bytes,command_layout.alignment,&command_allocation);
    assert(openiec61850_arena_server_control_init_scl(command,command_layout.bytes,command_config,model,model_layout.bytes,control)==0);
    OpenIec61850ArenaServerControlGroupConfig group_config={.endpoint=command_config,.maximum_controls=2,.maximum_batch=8};
    OpenIec61850ArenaServerControlGroupLayout group_layout={0};
    assert(openiec61850_arena_server_control_group_layout(group_config,&group_layout)==0);
    void *group_allocation=NULL;
    void *group=aligned_zero(group_layout.bytes,group_layout.alignment,&group_allocation);
    assert(openiec61850_arena_server_control_group_init_scl(group,group_layout.bytes,group_config,model,model_layout.bytes,plan)==0);
    struct native_control_plan native;
    native_control_copy(control,&native);
    assert(openiec61850_arena_server_control_deinit(command,command_layout.bytes)==0);
    assert(openiec61850_arena_server_control_group_deinit(group,group_layout.bytes)==0);
    assert(openiec61850_arena_server_control_init(command,command_layout.bytes,command_config,model,model_layout.bytes,native.plan)==0);
    assert(openiec61850_arena_server_control_group_init(group,group_layout.bytes,group_config,model,model_layout.bytes,&native.plan,1)==0);
    memset(&native,0,sizeof native); /* Neither endpoint retains a descriptor/name/schema pointer. */

    OpenIec61850ArenaServerIedWorkspaceConfig ied_config={8,1024,4096};
    OpenIec61850ArenaServerIedWorkspaceLayout ied_layout={0};
    assert(openiec61850_arena_server_ied_workspace_layout(ied_config,&ied_layout)==0);
    void *ied_allocation=NULL;void *ied=aligned_zero(ied_layout.bytes,ied_layout.alignment,&ied_allocation);
    assert(openiec61850_arena_server_ied_workspace_init(ied,ied_layout.bytes,ied_config)==0);
    openiec61850_scl_caller_plan_destroy(plan);openiec61850_scl_engineering_destroy(original);openiec61850_scl_engineering_destroy(foreign);
    OpenIec61850SclCallerStartupInfo startup_info={0};
    assert(openiec61850_scl_caller_startup_info(checkpoint,startup_layout.bytes,&startup_info)==0);
    assert(startup_info.namespace_==31001&&startup_info.generation==1&&startup_info.variables==7&&startup_info.validated_controls==1&&startup_info.pending_controls==1);
    assert(openiec61850_scl_caller_startup_check(checkpoint,startup_layout.bytes,model,model_layout.bytes,NULL)==0);
    uint8_t value[1024];
    assert(openiec61850_arena_model_copy_value(model,model_layout.bytes,0,value,sizeof value,&required)==0&&required>0);
    OpenIec61850ArenaServerControlState command_state={0};
    assert(openiec61850_arena_server_control_state(command,command_layout.bytes,(OpenIec61850ArenaServerRcbAssociation){17,3},&command_state)==0&&command_state.kind==0);
    assert(openiec61850_arena_server_control_deinit(command,command_layout.bytes)==0);free(command_allocation);
    assert(openiec61850_arena_server_control_group_state(group,group_layout.bytes,0,(OpenIec61850ArenaServerRcbAssociation){17,3},&command_state)==0&&command_state.kind==0);
    OpenIec61850ArenaServerIedPolicy ied_policy={.data={.association=17},.controls={.association={17,3}}};
    uint8_t malformed[]={0};size_t untouched=99;
    assert(openiec61850_arena_server_ied_handle(model,model_layout.bytes,group,group_layout.bytes,ied,ied_layout.bytes,ied_policy,1,(OpenIec61850Bytes){malformed,sizeof malformed},value,sizeof value,&untouched)==OPENIEC61850_STATUS_MALFORMED_INPUT&&untouched==99);
    assert(openiec61850_arena_server_ied_workspace_deinit(ied,ied_layout.bytes)==0);free(ied_allocation);
    assert(openiec61850_arena_server_control_group_deinit(group,group_layout.bytes)==0);free(group_allocation);
    assert(openiec61850_scl_caller_startup_deinit(checkpoint,startup_layout.bytes)==0);
    assert(openiec61850_arena_model_deinit(model,model_layout.bytes)==0);
    free(checkpoint_allocation);free(model_allocation);
    assert(openiec61850_scl_control_plan_copy(control,1,0,NULL,0,&required)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&required>0);
    uint8_t names[128];OpenIec61850SclRuntimeNode node={0};
    assert(openiec61850_scl_runtime_node(hierarchy,5,names,sizeof names,&node)==0&&node.kind==5);
    openiec61850_scl_control_plan_destroy(control);openiec61850_scl_control_plan_destroy(standalone);openiec61850_scl_runtime_destroy(hierarchy);
    report_startup(argv[2],config,model_config);
    setting_startup(argv[3],config,model_config);
    puts("NATIVE SCL CALLER PLAN PASS variables=7 controls=1 mode=4 hierarchy=6 detached=1 quota=1 startup=1 reports=2 logging=1 settings=1 settings_mms=1 settings_publication=1 settings_ied_publication=1 ied_logs=1 settings_ied_logs_publication=1 scl_log_rebind=1 scl_log_model_refresh_refusal=1 scl_log_producer_publication_refusal=1 scl_services_publication_refusal=1 scl_report_rebind=1 scl_graph_publication_refusal=1");return 0;
}
