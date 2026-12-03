/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original public-API fixture; peer implementation and headers remain external. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include "logging_api.h"
#include "lcb_store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Empty default backend; optional authored record for public-API wire observation. */
static bool populated;
static const char *mode;
static unsigned reads, writes, denied;
struct live_input {IedServer server;DataAttribute *value;unsigned writes;};
static MmsDataAccessError update_input(DataAttribute *attribute,MmsValue *value,ClientConnection connection,void *parameter)
{
    (void)attribute;(void)connection;struct live_input *input=parameter;
    if(MmsValue_getType(value)!=MMS_BOOLEAN) return DATA_ACCESS_ERROR_TYPE_INCONSISTENT;
    IedServer_updateBooleanAttributeValue(input->server,input->value,MmsValue_getBoolean(value));input->writes++;
    return DATA_ACCESS_ERROR_SUCCESS;
}
static bool access_control(void *parameter, ClientConnection connection, ACSIClass acsi,
    LogicalDevice *ld, LogicalNode *ln, const char *object, const char *field,
    IedServer_ControlBlockAccessType access)
{
    (void)parameter; (void)connection; (void)ld; (void)ln; (void)object;
    if (acsi != ACSI_CLASS_LCB) return true;
    if (access == IEC61850_CB_ACCESS_TYPE_WRITE) writes++; else reads++;
    bool refuse = field && mode && (
        (!strcmp(mode,"typed-deny-period") && access==IEC61850_CB_ACCESS_TYPE_WRITE && !strcmp(field,"IntgPd")) ||
        (!strcmp(mode,"typed-deny-core") && access==IEC61850_CB_ACCESS_TYPE_READ && !strcmp(field,"DatSet")) ||
        (!strcmp(mode,"typed-deny-optional") && access==IEC61850_CB_ACCESS_TYPE_READ && !strcmp(field,"OldEntrTm")));
    if (refuse) denied++;
    return !refuse;
}
static uint64_t add_entry(LogStorage self, uint64_t time) { (void)self; (void)time; return 1; }
static bool add_data(LogStorage s, uint64_t id, const char *ref, uint8_t *data, int size, uint8_t reason)
{ (void)s; (void)id; (void)ref; (void)data; (void)size; (void)reason; return true; }
static bool entries(LogStorage s, uint64_t start, uint64_t end, LogEntryCallback entry,
                    LogEntryDataCallback data, void *p)
{
    (void)s; (void)start; (void)end;
    if(populated){
        uint8_t value[]={0x83,1,0xff}; /* Authored MMS Boolean fixture. */
        if(!entry(p,UINT64_C(441763201000),1,true)
            || !data(p,"Ind",value,sizeof(value),1,true)
            || !data(p,NULL,NULL,0,0,false))return false;
    }
    return entry(p, 0, 0, false);
}
static bool bounds(LogStorage s, uint64_t *new_id, uint64_t *new_time, uint64_t *old_id, uint64_t *old_time)
{ (void)s; *new_id = *old_id = populated?1:0;
  *new_time = *old_time = populated?UINT64_C(441763201000):0; return true; }
static void destroy(LogStorage s) { (void)s; }
int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) return 2;
    mode=argc==3?argv[2]:NULL;
    populated=mode && strcmp(mode,"typed-empty");
    bool live=mode && !strcmp(mode,"typed-live-journal");
    char *end = NULL; long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    IedModel *model = IedModel_create("Peer");
    LogicalDevice *device = model ? LogicalDevice_create("LD0", model) : NULL;
    LogicalNode *node = device ? LogicalNode_create("LLN0", device) : NULL;
    DataObject *object = node ? DataObject_create("Status", (ModelNode*)node, 0) : NULL;
    DataAttribute *value = object ? DataAttribute_create("stVal", (ModelNode*)object, IEC61850_BOOLEAN, IEC61850_FC_ST, 1, 0, 0) : NULL;
    DataObject *command=node?DataObject_create("Input",(ModelNode*)node,0):NULL;
    DataAttribute *input=command?DataAttribute_create("setVal",(ModelNode*)command,IEC61850_BOOLEAN,IEC61850_FC_SP,0,0,0):NULL;
    if(!input) return 3;
    DataSet *first = node ? DataSet_create("set", node) : NULL;
    DataSet *second = node ? DataSet_create("alternate", node) : NULL;
    if (!value || !first || !second || !DataSetEntry_create(first, "LLN0$ST$Status$stVal", -1, NULL)
        || !DataSetEntry_create(second, "LLN0$ST$Status$stVal", -1, NULL)
        || !Log_create("firstlog", node) || !Log_create("secondlog", node)
        || !LogControlBlock_create("first", node, "set", "LD0/LLN0$firstlog", 1, 0,
            mode && !strcmp(mode,"typed-enabled"), true)
        || !LogControlBlock_create("second", node, "set", "LD0/LLN0$secondlog", 1, 0, false, true)) return 3;
    struct sLogStorage storage = { .addEntry = add_entry, .addEntryData = add_data,
        .getEntries = entries, .getEntriesAfter = entries, .getOldestAndNewestEntries = bounds, .destroy = destroy };
    IedServerConfig config = IedServerConfig_create();
    IedServerConfig_enableLogService(config, true);
    uint8_t edition=mode && !strcmp(mode,"typed-edition-one")?IEC_61850_EDITION_1:
        mode && !strcmp(mode,"typed-edition-two")?IEC_61850_EDITION_2:IEC_61850_EDITION_2_1;
    IedServerConfig_setEdition(config,edition);
    IedServer server = IedServer_createWithConfig(model, NULL, config);
    IedServerConfig_destroy(config);
    if (!server) return 3;
    struct live_store stores[2];struct sLogStorage live_api[2];
    struct live_input input_state={server,value,0};
    IedServer_handleWriteAccess(server,input,update_input,&input_state);
    if(live) {
        if(!live_init(&stores[0],&live_api[0]) || !live_init(&stores[1],&live_api[1])) return 3;
        IedServer_setLogStorage(server,"LD0/LLN0$firstlog",&live_api[0]);
        IedServer_setLogStorage(server,"LD0/LLN0$secondlog",&live_api[1]);
    } else {
        IedServer_setLogStorage(server, "LD0/LLN0$firstlog", &storage);
        IedServer_setLogStorage(server, "LD0/LLN0$secondlog", &storage);
    }
    if (mode && !strncmp(mode,"typed-",6)) IedServer_setControlBlockAccessHandler(server,access_control,NULL);
    IedServer_setLocalIpAddress(server, "127.0.0.1"); IedServer_start(server, (int)port);
    if (!IedServer_isRunning(server)) return 4;
    printf("LISTENING 127.0.0.1:%ld\n", port); fflush(stdout);
    (void)getchar();
    IedServer_stop(server); IedServer_destroy(server); IedModel_destroy(model);
    if(live) {
        printf("PEER LIVE LCB inputs=%u added=%u rows=%u evicted=%u retained=%u errors=%u other=%u\n",input_state.writes,
            stores[1].added,stores[1].rows,stores[1].evicted,stores[1].count,stores[1].errors,stores[0].added);
        Semaphore_destroy(stores[0].lock);Semaphore_destroy(stores[1].lock);
    }
    if (mode && !strncmp(mode,"typed-",6))
        printf("PEER TYPED LCB mode=%s reads=%u writes=%u denied=%u\n",mode,reads,writes,denied);
    printf("PEER LCB EDITION mode=%s edition=%u\n",mode?mode:"normal",(unsigned)edition);
    return 0;
}
