/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored fixture using external public APIs only. */
#include "iec61850_server.h"
#include "iec61850_client.h"
#include "iec61850_dynamic_model.h"
#include "iec61850_cdc.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fixture {
    IedServer server;DataAttribute *status;const char *mode;
    atomic_uint operates,selected,cancelled,errors,reads,writes,denied,rcb_reads[2],rcb_writes[2];
};
static ControlHandlerResult operate(ControlAction action,void *parameter,MmsValue *value,bool test)
{
    struct fixture *s=parameter;atomic_fetch_add(&s->operates,1);
    int length=0;uint8_t *origin=ControlAction_getOrIdent(action,&length);
    if(MmsValue_getType(value)!=MMS_BOOLEAN || !MmsValue_getBoolean(value) || test ||
        ControlAction_getCtlNum(action)!=42 || ControlAction_getOrCat(action)!=3 || length!=8 ||
        !origin || memcmp(origin,"operator",8) || !ControlAction_getSynchroCheck(action) ||
        ControlAction_getInterlockCheck(action)) atomic_fetch_add(&s->errors,1);
    if(!strncmp(s->mode,"fail-",5)) {
        ControlAction_setError(action,CONTROL_ERROR_UNKNOWN);
        ControlAction_setAddCause(action,ADD_CAUSE_BLOCKED_BY_MODE);return CONTROL_RESULT_FAILED;
    }
    IedServer_updateBooleanAttributeValue(s->server,s->status,true);
    return CONTROL_RESULT_OK;
}
static void selected(ControlAction action,void *parameter,bool active,SelectStateChangedReason reason)
{
    (void)action;struct fixture *s=parameter;
    if(active) atomic_fetch_add(&s->selected,1);
    if(reason==SELECT_STATE_REASON_CANCELED) atomic_fetch_add(&s->cancelled,1);
}
static bool access_rcb(void *parameter,ClientConnection connection,ACSIClass acsi,
    LogicalDevice *device,LogicalNode *node,const char *object,const char *field,IedServer_ControlBlockAccessType access)
{
    (void)connection;(void)device;(void)node;(void)object;struct fixture *s=parameter;
    if(acsi!=ACSI_CLASS_URCB && acsi!=ACSI_CLASS_BRCB) return true;
    if(access==IEC61850_CB_ACCESS_TYPE_WRITE) atomic_fetch_add(&s->writes,1);else atomic_fetch_add(&s->reads,1);
    if((!strncmp(s->mode,"pool-",5)||!strncmp(s->mode,"group-",6))) {
        int index=object && strstr(object,"report01")?0:object && strstr(object,"report02")?1:-1;
        if(index<0)atomic_fetch_add(&s->errors,1);
        else if(access==IEC61850_CB_ACCESS_TYPE_WRITE)atomic_fetch_add(&s->rcb_writes[index],1);
        else atomic_fetch_add(&s->rcb_reads[index],1);
    }
    bool refuse=field && ((!strncmp(s->mode,"deny-rcb-",9) && access==IEC61850_CB_ACCESS_TYPE_WRITE && !strcmp(field,"IntgPd")) ||
        (!strncmp(s->mode,"deny-meta-",10) && access==IEC61850_CB_ACCESS_TYPE_READ && !strcmp(field,"ConfRev")));
    if(refuse) atomic_fetch_add(&s->denied,1);
    return !refuse;
}
int main(int argc,char **argv)
{
    if(argc!=3 && argc!=4) return 2;
    char *end=NULL;long port=strtol(argv[1],&end,10);
    if(*end || port<1024 || port>65535) return 2;
    struct fixture s={0};s.mode=argv[2];
    const char *suffix=strrchr(s.mode,'-');if(!suffix) return 2;int kind=atoi(suffix+1);
    bool control=!strncmp(s.mode,"control-",8)||!strncmp(s.mode,"cancel-",7)||!strncmp(s.mode,"fail-",5);
    if(kind<1 || kind>(control?4:2)) return 2;
    IedModel *model=IedModel_create("Peer");
    LogicalDevice *ld=model?LogicalDevice_create("LD0",model):NULL;
    LogicalNode *ln=ld?LogicalNode_create("LLN0",ld):NULL;
    LogicalNode *cswi=ld?LogicalNode_create("CSWI1",ld):NULL;
    DataObject *position=cswi?CDC_SPC_create("Pos",(ModelNode*)cswi,0,(uint32_t)(control?kind:1)|
        CDC_CTL_MODEL_HAS_CANCEL|CDC_CTL_OPTION_ORIGIN|CDC_CTL_OPTION_CTL_NUM):NULL;
    s.status=position?(DataAttribute*)ModelNode_getChild((ModelNode*)position,"stVal"):NULL;
    DataObject *mod=ln?DataObject_create("Mod",(ModelNode*)ln,0):NULL;
    DataAttribute *sample=mod?DataAttribute_create("stVal",(ModelNode*)mod,IEC61850_BOOLEAN,IEC61850_FC_ST,1,0,0):NULL;
    DataSet *events=ln?DataSet_create("events",ln):NULL;
    if(!s.status || !sample || !events || !DataSetEntry_create(events,"LLN0$ST$Mod$stVal",-1,NULL) ||
        !ReportControlBlock_create("report01",ln,"initial-peer",!control && kind==2,"events",1,0,0,0,2000)) return 3;
    if((!strncmp(s.mode,"pool-",5)||!strncmp(s.mode,"group-",6)) && !ReportControlBlock_create("report02",ln,"initial-backup",kind!=2,"events",1,0,0,0,2000))return 3;
    IedServerConfig config=IedServerConfig_create();IedServerConfig_setEdition(config,IEC_61850_EDITION_2_1);
    s.server=IedServer_createWithConfig(model,NULL,config);IedServerConfig_destroy(config);if(!s.server) return 3;
    IedServer_updateBooleanAttributeValue(s.server,s.status,false);IedServer_updateBooleanAttributeValue(s.server,sample,true);
    IedServer_setControlHandler(s.server,position,operate,&s);
    IedServer_setSelectStateChangedHandler(s.server,position,selected,&s);
    IedServer_setControlBlockAccessHandler(s.server,access_rcb,&s);
    IedServer_setLocalIpAddress(s.server,"127.0.0.1");IedServer_start(s.server,(int)port);
    if(!IedServer_isRunning(s.server)) return 4;
    printf("LISTENING 127.0.0.1:%ld\n",port);fflush(stdout);
    if(argc==4) {
        if(strcmp(argv[3],"--probe-token") || !control || kind!=2)return 2;
        IedConnection connection=IedConnection_create();IedClientError error;
        IedConnection_connect(connection,&error,"127.0.0.1",(int)port);if(error!=IED_ERROR_OK)return 5;
        MmsValue *token=IedConnection_readObject(connection,&error,"PeerLD0/CSWI1.Pos.SBO",IEC61850_FC_CO);
        if(error!=IED_ERROR_OK || !token || MmsValue_getType(token)!=MMS_VISIBLE_STRING)return 5;
        printf("PUBLIC SBO TOKEN %s\n",MmsValue_toString(token));fflush(stdout);MmsValue_delete(token);
        IedConnection_close(connection);IedConnection_destroy(connection);
    }
    (void)getchar();
    IedServer_stop(s.server);IedServer_destroy(s.server);IedModel_destroy(model);
    printf("MANAGED PEER mode=%s operates=%u selected=%u cancelled=%u errors=%u reads=%u writes=%u denied=%u\n",s.mode,
        atomic_load(&s.operates),atomic_load(&s.selected),atomic_load(&s.cancelled),atomic_load(&s.errors),
        atomic_load(&s.reads),atomic_load(&s.writes),atomic_load(&s.denied));
    if((!strncmp(s.mode,"pool-",5)||!strncmp(s.mode,"group-",6)))printf("POOL PEER first_reads=%u first_writes=%u second_reads=%u second_writes=%u\n",
        atomic_load(&s.rcb_reads[0]),atomic_load(&s.rcb_writes[0]),atomic_load(&s.rcb_reads[1]),atomic_load(&s.rcb_writes[1]));
    return 0;
}
