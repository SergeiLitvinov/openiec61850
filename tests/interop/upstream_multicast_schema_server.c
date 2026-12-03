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
    if(argc!=2 && argc!=3)return 2;
    bool changed=argc==3;
    if(changed && strcmp(argv[2],"changed"))return 2;
    int port=atoi(argv[1]); assert(port>1023 && port<65536);
    IedModel *model=IedModel_create("Peer"); assert(model);
    LogicalDevice *ld=LogicalDevice_create("LD0",model); assert(ld);
    LogicalNode *ln=LogicalNode_create("LLN0",ld); assert(ln);
    DataObject *status=DataObject_create("Mod",(ModelNode*)ln,0); assert(status);
    assert(DataAttribute_create("stVal",(ModelNode*)status,IEC61850_BOOLEAN,IEC61850_FC_ST,0,0,0));
    DataObject *samples=DataObject_create("Samples",(ModelNode*)ln,0); assert(samples);
    assert(DataAttribute_create("values",(ModelNode*)samples,IEC61850_INT32,IEC61850_FC_MX,0,3,0));
    DataSet *set=DataSet_create("inputs",ln); assert(set);
    assert(DataSetEntry_create(set,"LLN0$ST$Mod$stVal",-1,NULL));
    assert(DataSetEntry_create(set,"LLN0$MX$Samples$values",1,NULL));
    GSEControlBlock *go=GSEControlBlock_create("gcb",ln,"native-goose","inputs",changed?8:7,false,4,1000); assert(go);
    SVControlBlock *sv=SVControlBlock_create("svcb",ln,"native-sv","inputs",changed?12:11,0,4000,0,false); assert(sv);
    GSEControlBlock *go_high=GSEControlBlock_create("gcbHigh",ln,"native-goose","inputs",0x80000001u,false,4,1000); assert(go_high);
    SVControlBlock *sv_high=SVControlBlock_create("svcbHigh",ln,"native-sv","inputs",0x80000001u,0,4000,0,false); assert(sv_high);
    uint8_t goose_mac[]={1,12,205,1,0,1},sv_mac[]={1,12,205,4,0,1};
    PhyComAddress *ga=PhyComAddress_create(4,0,0x1000,goose_mac),*sa=PhyComAddress_create(4,0,0x4000,sv_mac);
    assert(ga && sa); GSEControlBlock_addPhyComAddress(go,ga); SVControlBlock_addPhyComAddress(sv,sa);
    ga=PhyComAddress_create(4,0,0x1001,goose_mac); sa=PhyComAddress_create(4,0,0x4001,sv_mac);
    assert(ga && sa); GSEControlBlock_addPhyComAddress(go_high,ga); SVControlBlock_addPhyComAddress(sv_high,sa);
    IedServer server=IedServer_create(model); assert(server);
    IedServer_setControlBlockAccessHandler(server,access_control,NULL);
    IedServer_handleWriteAccessGlobally(server,data_write,NULL);
    IedServer_setLocalIpAddress(server,"127.0.0.1");
    IedServer_start(server,port); assert(IedServer_isRunning(server));
    printf("LISTENING %d\n",port); fflush(stdout);
    (void)getchar(); IedServer_stop(server);
    assert(atomic_load(&writes)==0 && atomic_load(&reads)>=(changed?2u:4u));
    printf("MULTICAST SCHEMA PEER PASS writes=0 reads=%u\n",atomic_load(&reads));
    IedServer_destroy(server); IedModel_destroy(model); return 0;
}
