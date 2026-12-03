/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored public ABI consumer. No normative/vendor acceptance claim. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static OpenIec61850SclInspectionGraphConfig config(void)
{
    OpenIec61850SclInspectionGraphConfig c={0};
    c.inspection.types.core=(OpenIec61850SclConfig){
        .edition=OPENIEC61850_SCL_EDITION_2_1,.max_document_octets=1048576,.max_depth=64,
        .max_attributes=64,.max_name_octets=256,.max_text_octets=65536,
        .max_ieds=32,.max_substations=32,.max_connected_ap_references=32};
    c.inspection.types.document_kind=3;c.inspection.types.max_types_per_kind=128;
    c.inspection.types.max_members=4096;c.inspection.types.max_array_count=1024;
    c.inspection.types.max_initial_values=4096;c.inspection.max_diagnostics=128;
    c.inspection.max_work=1000000;c.max_nodes=4096;c.max_retained_bytes=4*1048576;
    return c;
}
int main(int argc,char **argv)
{
    assert(argc==2);
    FILE *file=fopen(argv[1],"rb");assert(file);
    assert(fseek(file,0,SEEK_END)==0);long length=ftell(file);assert(length>0&&length<1048576);
    assert(fseek(file,0,SEEK_SET)==0);size_t size=(size_t)length;
    uint8_t *source=malloc(size),*input=malloc(size);assert(source&&input);
    assert(fread(source,1,size,file)==size);assert(fclose(file)==0);memcpy(input,source,size);
    OpenIec61850SclInspectionGraph *graph=NULL;
    OpenIec61850SclInspectionGraphInfo summary={0},info={0};
    OpenIec61850SclEngineeringOperation op={.max_work_units=32000000};
    OpenIec61850SclInspectionGraphConfig c=config();
    assert(openiec61850_scl_inspection_graph_create(c,(OpenIec61850Bytes){input,size},op,&graph,&summary)==0);
    memset(input,0,size);free(input);
    assert(summary.nodes>20&&summary.diagnostics>=5&&summary.edition==21&&summary.document!=0);
    OpenIec61850SclInspectionNodeId first={0},target={0};
    uint32_t expected[]={0,2,2,5,1};size_t refs=0,opaque=0,incomplete=0,unicode=0;
    for(size_t index=0;index<summary.nodes;index++) {
        OpenIec61850SclInspectionNodeId id={summary.document,index};
        OpenIec61850SclInspectionGraphNode node={0};
        assert(openiec61850_scl_inspection_graph_node(graph,id,op,&node,&info)==0);
        assert(node.source.offset+node.source.length<=size&&source[node.source.offset]=='<');
        for(size_t child=0;child<node.children;child++) {
            OpenIec61850SclInspectionNodeId next={0};OpenIec61850SclInspectionGraphNode nested={0};
            assert(openiec61850_scl_inspection_graph_child(graph,id,child,op,&next,&info)==0);
            assert(next.document==id.document&&next.index>index&&next.index<summary.nodes);
            assert(openiec61850_scl_inspection_graph_node(graph,next,op,&nested,&info)==0);
            assert(nested.parent.document==id.document&&nested.parent.index==index);
        }
        for(size_t attribute=0;attribute<node.attributes;attribute++) {
            uint8_t key[64]={0},value[128]={0};size_t key_size=0,value_size=0;
            OpenIec61850SclInspectionTextOutput key_out={key,sizeof key,&key_size,&info};
            OpenIec61850SclInspectionTextOutput value_out={value,sizeof value,&value_size,&info};
            assert(openiec61850_scl_inspection_graph_attribute_text(graph,id,attribute,1,op,key_out)==0);
            assert(openiec61850_scl_inspection_graph_attribute_text(graph,id,attribute,2,op,value_out)==0);
            if(key_size==4&&!memcmp(key,"desc",4)) {
                static const char exact[]="\xD0\xA2\xD0\xBE\xD0\xBA \xE2\x9A\xA1";
                assert(value_size==sizeof exact-1&&!memcmp(value,exact,value_size));unicode++;
            }
        }
        opaque+=node.opaque!=0;
        uint8_t name[64]={0};size_t required=0;
        OpenIec61850SclInspectionTextOutput text={name,sizeof name,&required,&info};
        assert(openiec61850_scl_inspection_graph_node_text(graph,id,2,op,text)==0);
        if(!node.opaque&&required==2&&!memcmp(name,"DO",2)&&node.attributes==1)incomplete++;
        if(node.opaque||required!=5||memcmp(name,"LNode",5))continue;
        OpenIec61850SclInspectionNodeId candidates[2]={{77,88},{77,88}};
        OpenIec61850SclInspectionLinkResult link={0};
        OpenIec61850SclInspectionLinkOutput out={candidates,1,&link,&info};
        assert(openiec61850_scl_inspection_graph_source_links(graph,id,0,op,out)==0);
        assert(refs<sizeof expected/sizeof expected[0]&&link.state==expected[refs]);
        if(refs++==0) {first=id;target=link.logical_node;assert(link.total==1&&link.copied==1&&candidates[0].index==target.index);}
        assert(candidates[1].document==77&&candidates[1].index==88);
    }
    assert(refs==5&&opaque>=4&&incomplete==1&&unicode==1);
    size_t missing=0,unavailable=0;
    for(size_t index=0;index<summary.diagnostics;index++) {
        OpenIec61850SclInspectionGraphDiagnostic diagnostic={0};
        assert(openiec61850_scl_inspection_graph_diagnostic(graph,index,op,&diagnostic,&info)==0);
        assert(diagnostic.kind>=1&&diagnostic.kind<=13);
        assert(diagnostic.source.offset+diagnostic.source.length<=size);
        assert(diagnostic.node.document==summary.document);
        assert(diagnostic.node.index==SIZE_MAX||diagnostic.node.index<summary.nodes);
        missing+=diagnostic.kind==10;unavailable+=diagnostic.kind==12;
    }
    assert(missing>0&&unavailable>0);
    OpenIec61850SclInspectionReference back[3]={0};
    OpenIec61850SclInspectionReferenceResult result={0};
    OpenIec61850SclInspectionReferenceOutput reverse={back,3,&result,&info};
    assert(openiec61850_scl_inspection_graph_source_references(graph,target,0,op,reverse)==0);
    assert(result.total==2&&result.copied==2&&back[0].declaration.index==first.index&&back[0].state==0);
    size_t required=0;uint8_t *restored=malloc(size);assert(restored);
    OpenIec61850SclInspectionTextOutput text={restored,size,&required,&info};
    assert(openiec61850_scl_inspection_graph_node_text(graph,first,5,op,text)==0);
    assert(required==size&&!memcmp(restored,source,size));free(restored);
    OpenIec61850SclEngineering *strict=NULL;OpenIec61850SclEngineeringInfo refusal={0};
    OpenIec61850SclEngineeringConfig strict_config={c.inspection.types.core,3,4096};
    assert(openiec61850_scl_engineering_create(strict_config,(OpenIec61850Bytes){source,size},&strict,&refusal)!=0&&strict==NULL);
    OpenIec61850SclInspectionGraph *foreign=NULL;OpenIec61850SclInspectionGraphInfo other={0};
    assert(openiec61850_scl_inspection_graph_create(c,(OpenIec61850Bytes){source,size},op,&foreign,&other)==0);
    OpenIec61850SclInspectionGraphNode unchanged={0};unchanged.opaque=77;
    assert(openiec61850_scl_inspection_graph_node(foreign,first,op,&unchanged,&info)==OPENIEC61850_STATUS_INVALID_ARGUMENT&&unchanged.opaque==77);
    c.max_retained_bytes=1;OpenIec61850SclInspectionGraph *preserved=foreign;
    assert(openiec61850_scl_inspection_graph_create(c,(OpenIec61850Bytes){source,size},op,&preserved,&info)==OPENIEC61850_STATUS_RESOURCE_LIMIT&&preserved==foreign&&info.diagnostic==7);
    openiec61850_scl_inspection_graph_destroy(foreign);openiec61850_scl_inspection_graph_destroy(graph);free(source);
    puts("NATIVE SCL INSPECTION GRAPH PASS unverified=1 strict=1 source=1 opaque=1 incomplete=1 forward=5 reverse=2 foreign=1 quota=1");
    return 0;
}
