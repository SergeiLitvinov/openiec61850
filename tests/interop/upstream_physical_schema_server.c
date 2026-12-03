/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-API model and access observer. No upstream implementation is included. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
static atomic_uint reads, writes;
static MmsDataAccessError data_write(DataAttribute *attribute,MmsValue *value,ClientConnection connection,void *parameter)
{
    (void)attribute; (void)value; (void)connection; (void)parameter;
    atomic_fetch_add(&writes,1); return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;
}
static bool access_control(void *context, ClientConnection connection, ACSIClass kind,
    LogicalDevice *ld, LogicalNode *ln, const char *name, const char *sub,
    IedServer_ControlBlockAccessType access)
{
    (void)context; (void)connection; (void)kind; (void)ld; (void)ln; (void)name; (void)sub;
    if(access==IEC61850_CB_ACCESS_TYPE_WRITE) { atomic_fetch_add(&writes,1); return false; }
    atomic_fetch_add(&reads,1); return true;
}
int main(int argc,char **argv)
{
    if(argc!=2)return 2;
    int port=atoi(argv[1]);assert(port>1023&&port<65536);
    IedModel *model=IedModel_create("TestIED");assert(model);
    LogicalDevice *ld=LogicalDevice_create("LD0",model);assert(ld);
    LogicalNode *ln=LogicalNode_create("LLN0",ld);assert(ln);
    DataObject *root=DataObject_create("Mod",(ModelNode*)ln,0);assert(root);
    DataObject *banks=DataObject_create("bank",(ModelNode*)root,2);assert(banks);
    for(int b=0;b<2;b++) {
        ModelNode *bank=ModelNode_getChildWithIdx((ModelNode*)banks,b);assert(bank);
        DataAttribute *settings=DataAttribute_create("settings",bank,IEC61850_CONSTRUCTED,IEC61850_FC_ST,0,3,0);assert(settings);
        for(int s=0;s<3;s++) {
            ModelNode *setting=ModelNode_getChildWithIdx((ModelNode*)settings,s);assert(setting);
            DataAttribute *values=DataAttribute_create("values",setting,IEC61850_CONSTRUCTED,IEC61850_FC_ST,0,4,0);assert(values);
            for(int v=0;v<4;v++) {
                ModelNode *value=ModelNode_getChildWithIdx((ModelNode*)values,v);assert(value);
                assert(DataAttribute_create("flag",value,IEC61850_INT32,IEC61850_FC_ST,0,0,0));
                assert(DataAttribute_create("q",value,IEC61850_QUALITY,IEC61850_FC_ST,0,0,0));
                assert(DataAttribute_create("t",value,IEC61850_TIMESTAMP,IEC61850_FC_ST,0,0,0));
                assert(DataAttribute_create("spare",value,IEC61850_INT32,IEC61850_FC_ST,0,0,0));
            }
        }
    }
    DataSet *set=DataSet_create("events",ln);assert(set);assert(DataSetEntry_create(set,"LLN0$ST$Mod",-1,NULL));
    GSEControlBlock *go=GSEControlBlock_create("report",ln,"array-goose","events",1,false,4,1000);assert(go);
    SVControlBlock *sv=SVControlBlock_create("sample",ln,"array-sv","events",2,0,4000,0,false);assert(sv);
    uint8_t goose_mac[]={1,12,205,1,0,1},sv_mac[]={1,12,205,4,0,1};
    PhyComAddress *ga=PhyComAddress_create(4,0,0x1000,goose_mac),*sa=PhyComAddress_create(4,0,0x4000,sv_mac);
    assert(ga&&sa);GSEControlBlock_addPhyComAddress(go,ga);SVControlBlock_addPhyComAddress(sv,sa);
    IedServer server=IedServer_create(model); assert(server);
    IedServer_setControlBlockAccessHandler(server,access_control,NULL);
    IedServer_handleWriteAccessGlobally(server,data_write,NULL);
    IedServer_setLocalIpAddress(server,"127.0.0.1");
    IedServer_start(server,port); assert(IedServer_isRunning(server));
    printf("LISTENING %d\n",port); fflush(stdout);
    (void)getchar(); IedServer_stop(server);
    assert(atomic_load(&writes)==0 && atomic_load(&reads)>=4u);
    printf("MULTICAST SCHEMA PEER PASS writes=0 reads=%u\n",atomic_load(&reads));
    IedServer_destroy(server); IedModel_destroy(model); return 0;
}
