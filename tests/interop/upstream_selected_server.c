/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored model/public-state observer; only this executable links the external peer. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
static atomic_uint report_writes;
static void report_event(void *context,ReportControlBlock *rcb,ClientConnection connection,
    IedServer_RCBEventType event,const char *name,MmsDataAccessError error)
{
    (void)context;(void)rcb;(void)connection;(void)name;(void)error;
    if(event==RCB_EVENT_SET_PARAMETER)atomic_fetch_add(&report_writes,1);
}
static DataAttribute *profile(ModelNode *parent,const char *name,int count)
{
    DataAttribute *root=DataAttribute_create(name,parent,IEC61850_CONSTRUCTED,IEC61850_FC_SP,0,count,0);
    assert(root);
    for(int i=0;i<(count?count:1);i++) {
        ModelNode *element=count?ModelNode_getChildWithIdx((ModelNode*)root,i):(ModelNode*)root;
        assert(element);
        assert(DataAttribute_create("gain",element,IEC61850_INT32,IEC61850_FC_SP,0,0,0));
        assert(DataAttribute_create("enabled",element,IEC61850_BOOLEAN,IEC61850_FC_SP,0,0,0));
    }
    return root;
}
static void set_profile(MmsValue *value,int gain,bool enabled)
{
    assert(value && MmsValue_getType(value)==MMS_STRUCTURE && MmsValue_getArraySize(value)==2);
    assert(MmsValue_getElement(value,0) && MmsValue_getType(MmsValue_getElement(value,0))==MMS_INTEGER);
    assert(MmsValue_getElement(value,1) && MmsValue_getType(MmsValue_getElement(value,1))==MMS_BOOLEAN);
    MmsValue_setInt32(MmsValue_getElement(value,0),gain);MmsValue_setBoolean(MmsValue_getElement(value,1),enabled);
}
int main(int argc,char **argv)
{
    if(argc!=3)return 2;
    int port=atoi(argv[1]);const char *mode=argv[2];assert(port>1023 && port<65536);
    IedModel *model=IedModel_create("Peer");assert(model);
    LogicalDevice *ld=LogicalDevice_create("LD0",model);assert(ld);
    assert(LogicalNode_create("LLN0",ld));
    LogicalNode *ln=LogicalNode_create("GGIO1",ld);assert(ln);
    DataObject *object=DataObject_create("Settings",(ModelNode*)ln,0);assert(object);
    DataAttribute *vector=DataAttribute_create("vector",(ModelNode*)object,IEC61850_INT32,IEC61850_FC_SP,0,4,0);
    DataAttribute *record=profile((ModelNode*)object,"profile",0),*banks=profile((ModelNode*)object,"banks",3);
    bool projection=!strncmp(mode,"projection-",11);
    if(projection) {
        DataSet *set=DataSet_create("inputs",ln);assert(set);
        assert(DataSetEntry_create(set,"GGIO1$SP$Settings$banks",!strcmp(mode,"projection-whole")?-1:1,NULL));
        assert(ReportControlBlock_create("report01",ln,"projection-report",false,"inputs",1,0,0,0,0));
    }
    DataAttribute *general=NULL,*dir_general=NULL,*phase_c=NULL,*dir_c=NULL,*quality=NULL,*time=NULL;
    if (!strcmp(mode,"protection-signals")) {
        LogicalNode *relay=LogicalNode_create("RAGS1",ld);
        DataObject *start=DataObject_create("Str",(ModelNode*)relay,0);
        general=DataAttribute_create("general",(ModelNode*)start,IEC61850_BOOLEAN,IEC61850_FC_ST,0,0,0);
        dir_general=DataAttribute_create("dirGeneral",(ModelNode*)start,IEC61850_ENUMERATED,IEC61850_FC_ST,0,0,0);
        phase_c=DataAttribute_create("phsC",(ModelNode*)start,IEC61850_BOOLEAN,IEC61850_FC_ST,0,0,0);
        dir_c=DataAttribute_create("dirPhsC",(ModelNode*)start,IEC61850_ENUMERATED,IEC61850_FC_ST,0,0,0);
        quality=DataAttribute_create("q",(ModelNode*)start,IEC61850_QUALITY,IEC61850_FC_ST,0,0,0);
        time=DataAttribute_create("t",(ModelNode*)start,IEC61850_TIMESTAMP,IEC61850_FC_ST,0,0,0);
        assert(general && dir_general && phase_c && dir_c && quality && time);
    }
    IedServer server=IedServer_create(model);assert(server && vector);
    if (general) {
        IedServer_updateBooleanAttributeValue(server,general,true);
        IedServer_updateInt32AttributeValue(server,dir_general,7);
        IedServer_updateBooleanAttributeValue(server,phase_c,false);
        IedServer_updateInt32AttributeValue(server,dir_c,-2);
        IedServer_updateQuality(server,quality,QUALITY_DETAIL_OVERFLOW | QUALITY_TEST | QUALITY_OPERATOR_BLOCKED);
        Timestamp stamp = {0};
        Timestamp_setTimeInSeconds(&stamp,1);
        Timestamp_setFractionOfSecondPart(&stamp,0x800000);
        Timestamp_clearFlags(&stamp);
        IedServer_updateTimestampAttributeValue(server,time,&stamp);
    }
    if(projection)IedServer_setRCBEventHandler(server,report_event,NULL);
    MmsValue *v=MmsValue_clone(IedServer_getAttributeValue(server,vector));assert(v);
    for(int i=0;i<4;i++)MmsValue_setInt32(MmsValue_getElement(v,i),10*(i+1));
    IedServer_updateAttributeValue(server,vector,v);MmsValue_delete(v);
    v=MmsValue_clone(IedServer_getAttributeValue(server,record));assert(v);set_profile(v,7,true);
    IedServer_updateAttributeValue(server,record,v);MmsValue_delete(v);
    v=MmsValue_clone(IedServer_getAttributeValue(server,banks));assert(v);
    for(int i=0;i<3;i++)set_profile(MmsValue_getElement(v,i),100*(i+1),i!=1);
    IedServer_updateAttributeValue(server,banks,v);MmsValue_delete(v);
    IedServer_setWriteAccessPolicy(server,IEC61850_FC_SP,ACCESS_POLICY_ALLOW);
    IedServer_setLocalIpAddress(server,"127.0.0.1");IedServer_start(server,port);assert(IedServer_isRunning(server));
    printf("LISTENING %d\n",port);fflush(stdout);(void)getchar();IedServer_stop(server);
    int expected[4]={10,20,30,40},gain=7,bank=200;bool enabled=true;
    if(!strcmp(mode,"write-index"))expected[1]=222;
    if(!strcmp(mode,"write-range")){expected[1]=222;expected[2]=333;}
    if(!strcmp(mode,"write-component"))gain=111;
    if(!strcmp(mode,"write-path"))bank=222;
    if(!strcmp(mode,"write-mixed")){expected[0]=111;expected[2]=333;}
    if(strstr(mode,"named-whole")){for(int i=0;i<4;i++)expected[i]=11*(i+1);gain=111;enabled=false;}
    if(!strcmp(mode,"write-branches-scalar") || !strcmp(mode,"public-short-range"))expected[1]=222;
    if(strstr(mode,"named-recovery")){expected[1]=222;expected[3]=444;bank=111;}
    if(strstr(mode,"named-hybrid")){gain=111;enabled=false;}
    v=IedServer_getAttributeValue(server,vector);
    for(int i=0;i<4;i++)assert(MmsValue_toInt32(MmsValue_getElement(v,i))==expected[i]);
    v=IedServer_getAttributeValue(server,record);
    assert(MmsValue_toInt32(MmsValue_getElement(v,0))==gain && MmsValue_getBoolean(MmsValue_getElement(v,1))==enabled);
    v=IedServer_getAttributeValue(server,banks);
    for(int i=0;i<3;i++){
        MmsValue *r=MmsValue_getElement(v,i);
        assert(MmsValue_toInt32(MmsValue_getElement(r,0))==(i==1?bank:100*(i+1)));
        assert(MmsValue_getBoolean(MmsValue_getElement(r,1))==(i!=1));
    }
    if(projection) {
        assert(atomic_load(&report_writes)==0);
        puts("PROJECTION PEER PASS writes=0 cache=1");
    }
    printf("SELECTED PEER PASS mode=%s vector=%d,%d,%d,%d gain=%d enabled=%d bank=%d\n",mode,expected[0],expected[1],expected[2],expected[3],gain,enabled,bank);
    IedServer_destroy(server);IedModel_destroy(model);return 0;
}
