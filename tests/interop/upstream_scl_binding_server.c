/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original public-API model. Linked only into the separate external GPL comparison peer. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include "mms_value.h"
#include "hal_thread.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint reads, writes, denied, delayed, revision_reads, dataset_reads, report_reads;
static atomic_uint observer_writes, directories, directory_denied, definitions;
static ClientConnection observer;
static int mode;
static bool dataset_access(void *p,ClientConnection connection,IedServer_DataSetOperation operation,const char *reference)
{
    (void)p;(void)connection;(void)reference;
    if(operation==DATASET_CREATE||operation==DATASET_DELETE) {
        atomic_fetch_add(&definitions,1);
        if(connection==observer) atomic_fetch_add(&observer_writes,1);
    }
    if(operation==DATASET_GET_DIRECTORY) {
        unsigned index=atomic_fetch_add(&directories,1)+1;
        if((mode==22&&index==1)||(mode==23&&index==2)) {
            atomic_fetch_add(&directory_denied,1);return false;
        }
    }
    return true;
}
static bool access_control(void *p, ClientConnection connection, ACSIClass acsi,
    LogicalDevice *ld, LogicalNode *ln, const char *object, const char *attribute,
    IedServer_ControlBlockAccessType type)
{
    (void)p; (void)connection; (void)acsi; (void)ld; (void)ln; (void)object;
    if(type==IEC61850_CB_ACCESS_TYPE_WRITE) {
        atomic_fetch_add(&writes,1);
        if(connection==observer) atomic_fetch_add(&observer_writes,1);
    } else {
        if(!observer) observer=connection;
        atomic_fetch_add(&reads,1);
    }
    if(type==IEC61850_CB_ACCESS_TYPE_READ && attribute) {
        unsigned revision=0,dataset=0,report=0;
        if(!strcmp(attribute,"ConfRev")) revision=atomic_fetch_add(&revision_reads,1)+1;
        if(!strcmp(attribute,"DatSet")) dataset=atomic_fetch_add(&dataset_reads,1)+1;
        if(!strcmp(attribute,"RptID")) report=atomic_fetch_add(&report_reads,1)+1;
        bool refuse=(mode==9&&report==1)||(mode==10&&dataset==1)
            ||(mode==11&&revision==2)||(mode==12&&revision==3)||(mode==13&&revision==4)
            ||(mode==14&&dataset==2)||(mode==15&&report==2)||(mode==21&&revision==1);
        if(refuse) {atomic_fetch_add(&denied,1);return false;}
        if(mode==16&&(report==1||dataset==2)) {
            atomic_fetch_add(&delayed,1);Thread_sleep(1200);
        } else if(mode==17&&report==1) {
            atomic_fetch_add(&delayed,1);Thread_sleep(3000);
        }
    }
    return true;
}
static void populate(DataSet *set, int shape)
{
    const char *names[]={"LLN0$ST$Mod$stVal","LLN0$ST$Mod$details","LLN0$ST$Mod$samples"};
    for(int slot=0;slot<(shape==5?2:3);slot++) {
        int member=shape==4 && slot<2?1-slot:slot;
        if(!DataSetEntry_create(set,names[member],member==2?1:-1,NULL)) abort();
    }
}
int main(int argc,char **argv)
{
    if(argc!=4) return 2;
    char *end=NULL;long port=strtol(argv[1],&end,10);
    if(*end || port<1024 || port>65535) return 2;
    int buffered=atoi(argv[2]); mode=atoi(argv[3]);
    if((buffered!=0 && buffered!=1) || mode<0 || mode>29) return 2;
    IedModel *model=IedModel_create("TestIED");
    LogicalDevice *ld=model?LogicalDevice_create("LD0",model):NULL;
    LogicalNode *ln=ld?LogicalNode_create("LLN0",ld):NULL;
    DataObject *object=ln?DataObject_create("Mod",(ModelNode*)ln,0):NULL;
    if(!object) return 3;
    DataAttribute *first=DataAttribute_create("stVal",(ModelNode*)object,mode==6?IEC61850_INT32:IEC61850_BOOLEAN,IEC61850_FC_ST,0,0,0);
    DataAttribute *details=DataAttribute_create("details",(ModelNode*)object,IEC61850_CONSTRUCTED,IEC61850_FC_ST,0,0,0);
    DataAttribute *value=details?DataAttribute_create(mode==7?"different":"value",(ModelNode*)details,IEC61850_BOOLEAN,IEC61850_FC_ST,0,0,0):NULL;
    DataAttribute *count=details?DataAttribute_create("count",(ModelNode*)details,IEC61850_INT16,IEC61850_FC_ST,0,3,0):NULL;
    DataAttribute *samples=DataAttribute_create("samples",(ModelNode*)object,IEC61850_BOOLEAN,IEC61850_FC_ST,0,mode==8?3:2,0);
    DataSet *events=mode>=28?NULL:DataSet_create("events",ln), *alternate=DataSet_create("alternate",ln);
    if(!first || !value || !count || !samples || (mode<28&&!events) || !alternate) return 3;
    if(events) populate(events,mode);
    populate(alternate,0);
    if(!ReportControlBlock_create("report01",ln,mode==3?"other":"binding-peer",buffered!=0,
            mode==2?"alternate":"events",mode==1?2:1,0,0,0,0)) return 3;
    IedServer server=IedServer_create(model);
    if(!server) return 3;
    if(mode==6) IedServer_updateInt32AttributeValue(server,first,1);
    else IedServer_updateBooleanAttributeValue(server,first,true);
    for(int i=0;i<3;i++) {
        DataAttribute *entry=(DataAttribute*)ModelNode_getChildWithIdx((ModelNode*)count,i);
        if(!entry || !IedServer_getAttributeValue(server,entry)) return 3;
        IedServer_updateInt32AttributeValue(server,entry,7+i);
    }
    /* Address the scalar array element through public model lookup/update APIs. */
    DataAttribute *sample=(DataAttribute*)ModelNode_getChildWithIdx((ModelNode*)samples,1);
    if(!sample || !IedServer_getAttributeValue(server,sample)) return 3;
    IedServer_updateBooleanAttributeValue(server,sample,true);
    IedServer_setControlBlockAccessHandler(server,access_control,NULL);
    IedServer_setDataSetAccessHandler(server,dataset_access,NULL);
    IedServer_setLocalIpAddress(server,"127.0.0.1"); IedServer_start(server,(int)port);
    if(!IedServer_isRunning(server)) return 4;
    printf("LISTENING %ld\n",port);fflush(stdout);
    int stop = getchar();
    IedServer_stop(server); IedServer_destroy(server); IedModel_destroy(model);
    if (stop != '\n') return 6;
    printf("PEER PASS reads=%u writes=%u observer_writes=%u denied=%u delayed=%u directories=%u directory_denied=%u definitions=%u\n",
        atomic_load(&reads),atomic_load(&writes),atomic_load(&observer_writes),atomic_load(&denied),atomic_load(&delayed),atomic_load(&directories),atomic_load(&directory_denied),atomic_load(&definitions));
    if (fflush(stdout) != 0 || ferror(stdout)) return 7;
    unsigned expected=(mode>=24&&mode<=26)?(buffered?1u:2u):0u;
    return atomic_load(&observer_writes)||atomic_load(&writes)!=expected?5:0;
}
