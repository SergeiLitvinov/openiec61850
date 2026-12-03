/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored consumer of original instance/default navigation; no normative acceptance claim. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct Page {
    OpenIec61850SclInstanceSizes size;
    OpenIec61850SclInstanceResult result;
    OpenIec61850SclInstanceRow *rows;
    OpenIec61850SclInstanceTrace *traces;
    OpenIec61850SclInspectionNodeId *candidates;
    uint8_t *text;
} Page;
static OpenIec61850SclEngineeringOperation operation(void)
{ OpenIec61850SclEngineeringOperation c={.max_work_units=64000000};return c; }
static OpenIec61850SclInstanceQuery request(void)
{ OpenIec61850SclInstanceQuery q={.limit=65536,.allow_template_defaults=1};return q; }
static OpenIec61850SclInstanceOutput output(Page *p,OpenIec61850SclInspectionGraphInfo *info)
{
    OpenIec61850SclInstanceOutput out={p->rows,p->size.rows,p->traces,p->size.traces,
        p->candidates,p->size.candidates,p->text,p->size.text,&p->size,&p->result,info};return out;
}
static Page fetch(OpenIec61850SclInspectionTypes *owner,OpenIec61850SclInspectionNodeId member,OpenIec61850SclInstanceQuery q)
{
    Page p={0};OpenIec61850SclInspectionGraphInfo info={0};
    int32_t status=openiec61850_scl_inspection_types_fcda_instances(owner,member,q,operation(),output(&p,&info));
    if(status==0){assert(p.size.rows==0);return p;}
    assert(status==OPENIEC61850_STATUS_BUFFER_TOO_SMALL&&p.size.rows>0);
    p.rows=calloc(p.size.rows,sizeof *p.rows);p.traces=calloc(p.size.traces?p.size.traces:1,sizeof *p.traces);
    p.candidates=calloc(p.size.candidates?p.size.candidates:1,sizeof *p.candidates);p.text=calloc(p.size.text?p.size.text:1,1);
    assert(p.rows&&p.traces&&p.candidates&&p.text);
    assert(openiec61850_scl_inspection_types_fcda_instances(owner,member,q,operation(),output(&p,&info))==0);
    return p;
}
static void release(Page *p){free(p->rows);free(p->traces);free(p->candidates);free(p->text);memset(p,0,sizeof *p);}
static void lexical(const Page *p,size_t row,const char *text)
{
    assert(row<p->size.rows);OpenIec61850FrameSpan span=p->rows[row].lexical;
    assert(span.offset+span.length<=p->size.text&&span.length==strlen(text)&&!memcmp(p->text+span.offset,text,span.length));
}
static void objrefs(OpenIec61850SclInspectionTypes *owner)
{
    const char *values[]={"NavLD0", "NavLD0/LLN0.Mod.absent", "NavLD0/LLN0.Mod.cfg.sample(1)",
        "NavLD0/LLN0.Mod.child(1).mag", "NavLD0/LLN0.Mod.arr(1000000)", "Other/LLN0.Mod", "", "not a path", "NavLD0/LLN0$ST$Mod"};
    const uint32_t states[]={0,0,0,0,8,4,1,6,5};
    char text[1024];size_t used=0;
    OpenIec61850SclObjRefRequest requests[9];
    for(size_t i=0;i<9;i++){
        size_t n=strlen(values[i]);assert(used+n<=sizeof text);memcpy(text+used,values[i],n);
        requests[i].lexical=(OpenIec61850FrameSpan){used,n};
        requests[i].access_point=(OpenIec61850SclInspectionNodeId){0,SIZE_MAX};used+=n;
    }
    OpenIec61850SclObjRefResult results[9]={0};OpenIec61850SclObjRefTarget targets[16]={0};
    OpenIec61850SclObjRefSizes sizes={0};OpenIec61850SclInspectionGraphInfo info={0};
    OpenIec61850SclObjRefOutput out={NULL,0,NULL,0,&sizes,&info};
    assert(openiec61850_scl_inspection_types_resolve_objrefs(owner,0,(OpenIec61850Bytes){(const uint8_t*)text,used},requests,9,operation(),out)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(sizes.results==9&&sizes.targets==5);
    out.results=results;out.result_capacity=9;out.targets=targets;out.target_capacity=16;
    assert(openiec61850_scl_inspection_types_resolve_objrefs(owner,0,(OpenIec61850Bytes){(const uint8_t*)text,used},requests,9,operation(),out)==0);
    for(size_t i=0;i<9;i++)assert(results[i].state==states[i]);
    assert(targets[2].kind==8&&targets[2].index==1&&targets[2].count==2&&targets[2].has_index==1);
    OpenIec61850SclObjRefResult before[9];memcpy(before,results,sizeof before);
    OpenIec61850SclEngineeringOperation tiny=operation();tiny.max_work_units=1;
    assert(openiec61850_scl_inspection_types_resolve_objrefs(owner,0,(OpenIec61850Bytes){(const uint8_t*)text,used},requests,9,tiny,out)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(!memcmp(before,results,sizeof before));
    puts("NATIVE SCL OBJREF PASS profile=0 batch=9 exact=1 arrays=1 atomic=1");
}
static OpenIec61850SclScalarMetadata objmeta(OpenIec61850SclInspectionTypes *types,uint32_t mode,const char *path)
{
    OpenIec61850SclScalarMetadata m={0};
    OpenIec61850SclInspectionGraphInfo info={0};
    OpenIec61850SclInstanceQuery q={.allow_template_defaults=1};
    assert(!openiec61850_scl_inspection_types_objref_metadata(types,mode,
        (OpenIec61850Bytes){(const uint8_t*)path,strlen(path)},(OpenIec61850SclInspectionNodeId){0,SIZE_MAX},
        q,operation(),&m,&info));
    return m;
}
static void enum_choices(OpenIec61850SclInspectionGraphConfig config)
{
    static const char xml[] =
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
        "<Header id=\"enum\"/><IED name=\"M\"><AccessPoint name=\"AP\"><Server><LDevice inst=\"LD\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln\"/></LDevice></Server></AccessPoint></IED>"
        "<DataTypeTemplates><LNodeType id=\"ln\" lnClass=\"LLN0\"><DO name=\"Cfg\" type=\"cfg\"/></LNodeType><DOType id=\"cfg\" cdc=\"SPS\">"
        "<DA name=\"mode\" fc=\"CF\" bType=\"Enum\" type=\"Mode\"><Val>On</Val></DA>"
        "<DA name=\"big\" fc=\"CF\" bType=\"INT32U\"><Val>4294967295</Val></DA>"
        "<DA name=\"wide\" fc=\"CF\" bType=\"INT64\"><Val>-9223372036854775808</Val></DA>"
        "<DA name=\"zero\" fc=\"CF\" bType=\"FLOAT32\"><Val>-0.0</Val></DA>"
        "<DA name=\"factor\" fc=\"CF\" bType=\"FLOAT64\"><Val>2.5</Val></DA></DOType><EnumType id=\"Mode\">"
        "<EnumVal ord=\"-2\"> Off &amp; idle </EnumVal><EnumVal ord=\"7\"><![CDATA[On]]></EnumVal>"
        "</EnumType><EnumType id=\"Invalid\"><EnumVal ord=\"1\">One</EnumVal><EnumVal ord=\"1\">Two</EnumVal>"
        "</EnumType></DataTypeTemplates></SCL>";
    OpenIec61850SclInspectionGraph *graph=NULL;
    OpenIec61850SclInspectionGraphInfo summary={0},info={0};
    assert(!openiec61850_scl_inspection_graph_create(config,(OpenIec61850Bytes){(const uint8_t*)xml,sizeof xml-1},operation(),&graph,&summary));
    OpenIec61850SclInspectionNodeId enums[2];size_t found=0;
    for(size_t i=0;i<summary.nodes;i++){
        uint8_t name[32];size_t len=0;
        OpenIec61850SclInspectionNodeId node={summary.document,i};
        OpenIec61850SclInspectionTextOutput out={name,sizeof name,&len,&info};
        assert(!openiec61850_scl_inspection_graph_node_text(graph,node,2,operation(),out));
        if(len==8 && !memcmp(name,"EnumType",8)){assert(found<2);enums[found++]=node;}
    }
    assert(found==2);
    OpenIec61850SclInspectionTypes *types=NULL;OpenIec61850SclInspectionPreparationInfo prepared={0};
    OpenIec61850SclInspectionPreparationConfig cfg={0,4*1048576,64,65536};
    assert(!openiec61850_scl_inspection_types_prepare(graph,cfg,operation(),&types,&prepared,&info));
    openiec61850_scl_inspection_graph_destroy(graph);
    OpenIec61850SclEnumChoice rows[2]={0};
    uint8_t text[13]={0};size_t count=0,bytes=0;
    for(unsigned attempt=0;attempt<2;attempt++){
        assert(openiec61850_scl_inspection_types_enum_choices(types,enums[0],operation(),rows,attempt?2:1,text,attempt?11:13,&count,&bytes,&info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(count==2 && bytes==12 && rows[0].ordinal==0 && !text[0]);
    }
    assert(!openiec61850_scl_inspection_types_enum_choices(types,enums[0],operation(),rows,2,text,sizeof text,&count,&bytes,&info));
    assert(rows[0].ordinal==-2 && rows[1].ordinal==7 && rows[0].label.offset==0 && rows[0].label.length==10);
    assert(rows[1].label.offset==10 && rows[1].label.length==2 && !memcmp(text,"Off & idleOn",12) && !text[12]);
    assert(rows[0].declaration.document==summary.document && rows[1].declaration.index==rows[0].declaration.index+1);
    count=bytes=77;
    assert(openiec61850_scl_inspection_types_enum_choices(types,enums[1],operation(),rows,2,text,sizeof text,&count,&bytes,&info)!=0);
    OpenIec61850SclInspectionNodeId foreign=enums[0];foreign.document++;
    assert(openiec61850_scl_inspection_types_enum_choices(types,foreign,operation(),rows,2,text,sizeof text,&count,&bytes,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850SclEngineeringOperation tiny=operation();tiny.max_work_units=1;
    assert(openiec61850_scl_inspection_types_enum_choices(types,enums[0],tiny,rows,2,text,sizeof text,&count,&bytes,&info)==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(bytes==77 && count==77 && rows[0].ordinal==-2 && !memcmp(text,"Off & idleOn",12));
    OpenIec61850SclScalarMetadata m=objmeta(types,1,"MLD/LLN0.Cfg.mode");
    assert(m.kind==5 && !m.refusal && m.signed_value==7 && m.enum_type.index==enums[0].index &&
        m.enum_value.index==rows[1].declaration.index && m.selected_value.index!=SIZE_MAX);
    m=objmeta(types,0,"MLD/LLN0.Cfg.big");
    assert(m.kind==2 && m.unsigned_value==UINT32_MAX);
    m=objmeta(types,0,"MLD/LLN0.Cfg.wide");
    assert(m.kind==1 && m.signed_value==INT64_MIN);
    m=objmeta(types,0,"MLD/LLN0.Cfg.zero");
    assert(m.kind==3 && m.float_bits==UINT32_C(0x80000000));
    m=objmeta(types,0,"MLD/LLN0.Cfg.factor");
    assert(m.kind==4 && m.float_bits==UINT64_C(0x4004000000000000));
    m=objmeta(types,1,"MLD/LLN0.Cfg.factor");
    assert(!m.kind && m.refusal==5 && m.enum_value.index==SIZE_MAX);
    m=objmeta(types,0,"Unknown/LLN0.Cfg.factor");
    assert(!m.kind && m.refusal==1 && m.source_state!=0);
    openiec61850_scl_inspection_types_destroy(types);
    puts("NATIVE SCL ENUM CHOICES PASS");
}
int main(int argc,char **argv)
{
    assert(argc==2);FILE *file=fopen(argv[1],"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long length=ftell(file);assert(length>0&&length<1048576);assert(fseek(file,0,SEEK_SET)==0);
    size_t size=(size_t)length;uint8_t *source=malloc(size);assert(source);assert(fread(source,1,size,file)==size);assert(fclose(file)==0);
    OpenIec61850SclInspectionGraphConfig c={0};
    c.inspection.types.core=(OpenIec61850SclConfig){.edition=OPENIEC61850_SCL_EDITION_2_1,
        .max_document_octets=1048576,.max_depth=64,.max_attributes=64,.max_name_octets=256,.max_text_octets=65536,
        .max_ieds=32,.max_substations=32,.max_connected_ap_references=32};
    c.inspection.types.document_kind=2;c.inspection.types.max_types_per_kind=128;c.inspection.types.max_members=4096;
    c.inspection.types.max_array_count=1000000;c.inspection.types.max_initial_values=4096;
    c.inspection.max_diagnostics=256;c.inspection.max_work=4000000;c.max_nodes=4096;c.max_retained_bytes=4*1048576;
    enum_choices(c);
    OpenIec61850SclInspectionGraph *graph=NULL;OpenIec61850SclInspectionGraphInfo summary={0},info={0};
    assert(openiec61850_scl_inspection_graph_create(c,(OpenIec61850Bytes){source,size},operation(),&graph,&summary)==0);
    memset(source,0,size);free(source);
    OpenIec61850SclInspectionNodeId members[64];size_t count=0;
    for(size_t index=0;index<summary.nodes;index++) {
        OpenIec61850SclInspectionNodeId id={summary.document,index};OpenIec61850SclInspectionGraphNode node={0};
        assert(openiec61850_scl_inspection_graph_node(graph,id,operation(),&node,&info)==0);
        uint8_t name[64];size_t required=0;OpenIec61850SclInspectionTextOutput text={name,sizeof name,&required,&info};
        assert(openiec61850_scl_inspection_graph_node_text(graph,id,2,operation(),text)==0);
        if(!node.opaque&&required==4&&!memcmp(name,"FCDA",4)){assert(count<64);members[count++]=id;}
    }
    assert(count==13);
    OpenIec61850SclInspectionTypes *owner=NULL;OpenIec61850SclInspectionPreparationInfo prepared={0};
    OpenIec61850SclInspectionPreparationConfig limits={0,4*1048576,65536,4*1048576};
    assert(openiec61850_scl_inspection_types_prepare(graph,limits,operation(),&owner,&prepared,&info)==0);
    assert(prepared.document==summary.document&&prepared.retained_bytes>0);
    openiec61850_scl_inspection_graph_destroy(graph);graph=NULL;
    assert(openiec61850_scl_inspection_types_graph(owner,operation(),&graph,&info)==0);
    OpenIec61850SclInstanceQuery scalar={.has_setting_group=1,.setting_group=2};
    OpenIec61850SclScalarMetadata m={0};
    assert(!openiec61850_scl_inspection_types_fcda_numeric_metadata(owner,members[4],scalar,operation(),&m,&info));
    assert(m.kind==1 && m.signed_value==21 && m.value_origin==1 && m.declaration.document==summary.document);
    assert(!openiec61850_scl_inspection_types_fcda_numeric_metadata(owner,members[3],scalar,operation(),&m,&info));
    assert(!m.kind && m.refusal==2 && m.declaration.index==SIZE_MAX);
    OpenIec61850SclInspectionNodeId wrong=members[4];wrong.document++;
    m.kind=99;
    assert(openiec61850_scl_inspection_types_fcda_numeric_metadata(owner,wrong,scalar,operation(),&m,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT && m.kind==99);
    OpenIec61850SclEngineeringOperation quota=operation();quota.max_work_units=1;
    assert(openiec61850_scl_inspection_types_fcda_numeric_metadata(owner,members[4],scalar,quota,&m,&info)==OPENIEC61850_STATUS_RESOURCE_LIMIT && m.kind==99);
    puts("NATIVE SCL SCALAR METADATA PASS");
    OpenIec61850SclInstanceQuery q=request();Page p=fetch(owner,members[0],q);
    assert(p.size.rows==1&&p.size.traces==2&&p.rows[0].state==0&&p.rows[0].value_origin==1);
    assert(p.rows[0].declaration_val_kind==2&&p.rows[0].instance_val_kind==3&&p.rows[0].flags==105);lexical(&p,0,"true");
    OpenIec61850SclInspectionNodeId value=p.rows[0].selected_value;
    OpenIec61850SclInstanceResult before=p.result;OpenIec61850SclInstanceSizes sizes=p.size;
    OpenIec61850SclInstanceRow row=p.rows[0];OpenIec61850SclEngineeringOperation short_op=operation();short_op.max_work_units=1;
    assert(openiec61850_scl_inspection_types_fcda_instances(owner,members[0],q,short_op,output(&p,&info))==OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(!memcmp(&p.result,&before,sizeof before)&&!memcmp(&p.size,&sizes,sizeof sizes)&&!memcmp(&p.rows[0],&row,sizeof row));
    OpenIec61850SclInspectionNodeId foreign=members[0];foreign.document++;
    assert(openiec61850_scl_inspection_types_fcda_instances(owner,foreign,q,operation(),output(&p,&info))==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(!memcmp(&p.result,&before,sizeof before));release(&p);
    q.has_setting_group=1;q.setting_group=2;p=fetch(owner,members[0],q);lexical(&p,0,"false");assert(p.rows[0].setting_group==2);release(&p);
    q.setting_group=3;p=fetch(owner,members[0],q);assert(p.rows[0].value_origin==4&&p.size.text==0);release(&p);
    q=request();p=fetch(owner,members[1],q);assert(p.rows[0].state==1&&p.rows[0].value_origin==2);lexical(&p,0,"default & literal");release(&p);
    p=fetch(owner,members[2],q);assert(p.rows[0].value_origin==0&&p.size.text==0);release(&p);
    p=fetch(owner,members[3],q);assert(p.size.rows==2);lexical(&p,0,"11");lexical(&p,1,"33");
    assert(p.traces[p.rows[0].trace.offset+1].count==1000000&&(p.rows[0].flags&2));release(&p);
    p=fetch(owner,members[4],q);assert(p.size.rows==1);lexical(&p,0,"11");release(&p);
    p=fetch(owner,members[5],q);assert(p.result.path_diagnostic==3&&p.size.rows==0);release(&p);
    p=fetch(owner,members[6],q);assert(p.size.rows==4);lexical(&p,0,"false");release(&p);
    p=fetch(owner,members[7],q);assert(p.result.path_diagnostic==4&&p.size.rows==0);release(&p);
    OpenIec61850SclFcdaArraySelection choice={1,1};q.choices=&choice;q.choice_count=1;
    p=fetch(owner,members[7],q);lexical(&p,0,"20");release(&p);
    q=request();p=fetch(owner,members[8],q);assert(p.size.rows==2);lexical(&p,0,"10");lexical(&p,1,"20");release(&p);
    p=fetch(owner,members[9],q);assert(p.size.rows==7);release(&p);
    p=fetch(owner,members[10],q);lexical(&p,0,"6");release(&p);
    p=fetch(owner,members[11],q);assert(p.result.path_diagnostic==9&&p.size.rows==0);release(&p);
    p=fetch(owner,members[12],q);assert(p.result.path_diagnostic==1&&p.size.rows==0);release(&p);
    size_t required=0;OpenIec61850SclInstanceReferenceResult reverse={0};
    OpenIec61850SclInstanceReferenceOutput out={NULL,0,&required,&reverse,&info};
    assert(openiec61850_scl_inspection_types_instance_references(owner,value,q,operation(),out)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    OpenIec61850SclInstanceReference *references=calloc(required,sizeof *references);assert(references);
    out.rows=references;out.capacity=required;
    assert(openiec61850_scl_inspection_types_instance_references(owner,value,q,operation(),out)==0);
    assert(reverse.matched==2&&reverse.unresolved>=3&&reverse.total==required);free(references);
    q=request();q.choices=&choice;q.choice_count=1;
    p=fetch(owner,members[7],q);OpenIec61850SclInspectionNodeId child_value=p.rows[0].selected_value;release(&p);
    OpenIec61850SclInstanceReferenceSelection scoped={members[7],1,1};
    OpenIec61850SclInstanceReference scoped_rows[32]={0};
    out.rows=scoped_rows;out.capacity=32;q=request();
    assert(openiec61850_scl_inspection_types_instance_references_scoped(owner,child_value,q,&scoped,1,operation(),out)==0);
    int found=0;for(size_t i=0;i<required;i++)if(scoped_rows[i].declaration.index==members[7].index){
        assert(scoped_rows[i].matched_rows==1&&scoped_rows[i].path_diagnostic==0);found=1;
    }assert(found);
    objrefs(owner);
    openiec61850_scl_inspection_types_destroy(owner);
    OpenIec61850SclInspectionGraphNode original={0};assert(openiec61850_scl_inspection_graph_node(graph,value,operation(),&original,&info)==0);
    openiec61850_scl_inspection_graph_destroy(graph);
    puts("NATIVE SCL INSTANCES PASS prepared=1 ownership=1 source=1 profiles=13 arrays=1 defaults=1 groups=1 reverse=1 quota=1 foreign=1");
    return 0;
}
