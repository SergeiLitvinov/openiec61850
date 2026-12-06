/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original public-API test, separately linked to the external pinned peer. */
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include "hal_thread.h"
#include "hal_time.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct outcome { atomic_int count, error, cause; };
static void terminated(void *parameter, ControlObjectClient control)
{
    struct outcome *result = parameter;
    LastApplError error = ControlObjectClient_getLastApplError(control);
    atomic_store(&result->error, error.error);
    atomic_store(&result->cause, error.addCause);
    atomic_fetch_add(&result->count, 1);
}
static int wait_termination(struct outcome *result, int failure)
{
    for (int i=0; i<200 && atomic_load(&result->count)==0; i++) Thread_sleep(10);
    int count=atomic_load(&result->count), error=atomic_load(&result->error), cause=atomic_load(&result->cause);
    int ok=count==1 && (failure ? error==CONTROL_ERROR_UNKNOWN && cause==ADD_CAUSE_BLOCKED_BY_MODE
                               : error==CONTROL_ERROR_NO_ERROR && cause==ADD_CAUSE_UNKNOWN);
    if (!ok) fprintf(stderr,"TERMINATION count=%d error=%d cause=%d negative=%d\n",count,error,cause,failure);
    return ok;
}
static MmsValue *command(void)
{
    MmsValue *value=MmsValue_createEmptyStructure(7);
    MmsValue *origin=MmsValue_createEmptyStructure(2);
    MmsValue_setElement(origin,0,MmsValue_newIntegerFromInt32(3));
    MmsValue *id=MmsValue_newOctetString(4,64);
    MmsValue_setOctetString(id,(const uint8_t*)"peer",4);
    MmsValue_setElement(origin,1,id);
    MmsValue_setElement(value,0,MmsValue_newBoolean(true));
    MmsValue_setElement(value,1,MmsValue_newUtcTimeByMsTime(0));
    MmsValue_setElement(value,2,origin);
    MmsValue_setElement(value,3,MmsValue_newUnsignedFromUint32(40));
    MmsValue_setElement(value,4,MmsValue_newUtcTimeByMsTime(1000));
    MmsValue_setElement(value,5,MmsValue_newBoolean(false));
    MmsValue_setElement(value,6,MmsValue_newBitString(2));
    return value;
}
static int mixed(MmsConnection connection, const char *mode)
{
    int named=strcmp(mode,"mixed")!=0;
    int deny=strstr(mode,"-denied")!=NULL;
    const char *domain=strstr(mode,"-domain")?"LD0":NULL;
    int aa=!domain && !strstr(mode,"-vmd");
    static char *names[]={"GGIO1$SP$Set$setVal","CSWI1$CO$Pos$Oper","GGIO1$ST$Ind$stVal"};
    LinkedList items=LinkedList_create(), values=LinkedList_create(), results=NULL;
    for (int i=0;i<3;i++) LinkedList_add(items,names[i]);
    LinkedList_add(values,MmsValue_newIntegerFromInt32(9));
    LinkedList_add(values,command());
    LinkedList_add(values,MmsValue_newBoolean(true));
    MmsError error=MMS_ERROR_NONE;
    if (named) MmsConnection_writeNamedVariableList(connection,&error,aa,domain,"mix",values,&results);
    else MmsConnection_writeMultipleVariables(connection,&error,"LD0",items,values,&results);
    int ok=error==MMS_ERROR_NONE && results && LinkedList_size(results)==3;
    LinkedList node=results ? LinkedList_getNext(results):NULL;
    for (int i=0;ok && i<3;i++,node=LinkedList_getNext(node)) {
        MmsValue *result=LinkedList_getData(node);
        MmsDataAccessError access=MmsValue_getDataAccessError(result);
        MmsDataAccessError expected=(i==2 || (deny && i==1)) ? DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED:DATA_ACCESS_ERROR_SUCCESS;
        if (access!=expected) { fprintf(stderr,"WRITE member=%d access=%d expected=%d\n",i,access,expected);ok=0; }
    }
    if (error!=MMS_ERROR_NONE) fprintf(stderr,"WRITE error=%d named=%d\n",error,named);
    if (results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
    if (ok) {
        MmsValue *read=named ? (aa ? MmsConnection_readNamedVariableListValuesAssociationSpecific(connection,&error,"mix",true) : MmsConnection_readNamedVariableListValues(connection,&error,domain,"mix",true))
                             : MmsConnection_readMultipleVariables(connection,&error,"LD0",items);
        ok=error==MMS_ERROR_NONE && read && MmsValue_getArraySize(read)==3;
        if (ok) ok=MmsValue_toInt32(MmsValue_getElement(read,0))==9
            && MmsValue_getBoolean(MmsValue_getElement(MmsValue_getElement(read,1),0))==!deny
            && !MmsValue_getBoolean(MmsValue_getElement(read,2));
        if (!ok) fprintf(stderr,"READ mixed error=%d named=%d\n",error,named);
        if (read) MmsValue_delete(read);
    }
    LinkedList_destroyStatic(items);
    return ok;
}
static int multiple_controls(IedConnection connection, int negative)
{
    ControlObjectClient controls[2]={ControlObjectClient_create("LD0/CSWI1.Pos",connection),
                                    ControlObjectClient_create("LD0/CSWI2.Pos",connection)};
    struct outcome results[2]={{0},{0}};
    int ok=controls[0] && controls[1];
    for(int i=0;ok && i<2;i++) {
        ControlObjectClient_setOrigin(controls[i],"peer",3);
        ControlObjectClient_setCommandTerminationHandler(controls[i],terminated,&results[i]);
    }
    MmsValue *first=MmsValue_newBoolean(true), *second=MmsValue_newBoolean(false);
    uint64_t due=Hal_getTimeInMs()+400;
    if(ok) ok=ControlObjectClient_operate(controls[0],first,due);
    if(ok) ok=ControlObjectClient_operate(controls[1],second,0);
    if(ok) ok=wait_termination(&results[1],0) && atomic_load(&results[0].count)==0;
    if(ok) ok=wait_termination(&results[0],negative);
    if(ok) ok=Hal_getTimeInMs()>=due && atomic_load(&results[0].count)==1 && atomic_load(&results[1].count)==1;
    MmsValue_delete(first);MmsValue_delete(second);
    for(int i=0;i<2;i++) if(controls[i]) ControlObjectClient_destroy(controls[i]);
    return ok;
}
/* The pinned public API exposes deliberate ctlNum injection through this legacy setter. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static void set_test_control_number(ControlObjectClient control,uint8_t number)
{
    ControlObjectClient_setCtlNum(control,number);
}
#pragma GCC diagnostic pop

static int cancel_diagnostic(atomic_int *received, unsigned number)
{
    const int expected = (int)(number * 1024 + ADD_CAUSE_INCONSISTENT_PARAMETERS * 4 + 3);
    for (int i = 0; i < 50 && !atomic_load(received); ++i) Thread_sleep(10);
    return atomic_load(received) == expected;
}

static int cancel_without_selection(MmsConnection connection, atomic_int *received)
{
    const unsigned number = 61;
    MmsValue *value = MmsValue_createEmptyStructure(6);
    MmsValue *origin = MmsValue_createEmptyStructure(2);
    MmsValue *identifier = MmsValue_newOctetString(4, 4);
    MmsValue_setOctetString(identifier, (const uint8_t *)"peer", 4);
    MmsValue_setElement(origin, 0, MmsValue_newIntegerFromInt32(3));
    MmsValue_setElement(origin, 1, identifier);
    MmsValue_setElement(value, 0, MmsValue_newBoolean(true));
    MmsValue_setElement(value, 1, MmsValue_newUtcTimeByMsTime(0));
    MmsValue_setElement(value, 2, origin);
    MmsValue_setElement(value, 3, MmsValue_newUnsignedFromUint32(number));
    MmsValue_setElement(value, 4, MmsValue_newUtcTimeByMsTime(0));
    MmsValue_setElement(value, 5, MmsValue_newBoolean(false));
    atomic_store(received, 0);
    MmsError error = MMS_ERROR_NONE;
    MmsDataAccessError access = MmsConnection_writeVariable(
        connection, &error, "LD0", "CSWI1$CO$Pos$Cancel", value);
    MmsValue_delete(value);
    const int expected = (int)(number * 1024 + ADD_CAUSE_OBJECT_NOT_SELECTED * 4 + 3);
    for (int i = 0; i < 50 && !atomic_load(received); ++i) Thread_sleep(10);
    int ok = error == MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED &&
        access == DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED && atomic_load(received) == expected;
    if (!ok)
        fprintf(stderr, "CANCEL without selection error=%d access=%d report=%d expected=%d\n",
                error, access, atomic_load(received), expected);
    return ok;
}

static int cancel_matches_original(ControlObjectClient control, atomic_int *received)
{
    ControlObjectClient_setOrigin(control,"foreign",3);
    int rejected_origin=!ControlObjectClient_cancel(control) && cancel_diagnostic(received,255);
    ControlObjectClient_setOrigin(control,"peer",3);
    set_test_control_number(control,0);
    atomic_store(received,0);
    int rejected_number=!ControlObjectClient_cancel(control) && cancel_diagnostic(received,0);
    set_test_control_number(control,255);
    int accepted_original=ControlObjectClient_cancel(control);
    if(!rejected_origin || !rejected_number || !accepted_original)
        fprintf(stderr,"CANCEL fingerprint origin=%d ctlNum=%d original=%d\n",
                rejected_origin,rejected_number,accepted_original);
    return rejected_origin && rejected_number && accepted_original;
}
static unsigned fixed_operation(const char *item)
{
    if (!strcmp(item, "LLN0$CO$Pos$SBOw")) return 1;
    if (!strcmp(item, "LLN0$CO$Pos$Oper")) return 2;
    if (!strcmp(item, "LD0/CSWI1$CO$Pos$Oper")) return 2;
    if (!strcmp(item, "LLN0$CO$Pos$Cancel")) return 3;
    if (!strcmp(item, "LD0/CSWI1$CO$Pos$Cancel")) return 3;
    return 0;
}

static void fixed_diagnostic(void *parameter, char *domain, char *name,
                             MmsValue *value, bool named)
{
    atomic_int *received = parameter;
    const char *prefix = "LD/";
    if (domain && !named && !strcmp(domain, "LD") && !strcmp(name, "LLN0$CO$Pos$Oper") &&
            MmsValue_getType(value) == MMS_STRUCTURE && MmsValue_getArraySize(value) == 6) {
        MmsValue *time = MmsValue_getElement(value, 5);
        const uint8_t zero[8] = {0};
        int valid = MmsValue_getType(time) == MMS_UTC_TIME &&
            !memcmp(MmsValue_getUtcTimeBuffer(time), zero, sizeof(zero)) &&
            MmsValue_toUint32(MmsValue_getElement(value, 2)) == 1;
        atomic_store(received, valid ? -1 : -2);
    }
    if (!domain && !named && !strcmp(name, "LastApplError") &&
            MmsValue_getType(value) == MMS_STRUCTURE && MmsValue_getArraySize(value) == 5) {
        MmsValue *reference = MmsValue_getElement(value, 0);
        if (MmsValue_getType(reference) == MMS_VISIBLE_STRING) {
            const char *text = MmsValue_toString(reference);
            unsigned operation = fixed_operation(
                !strncmp(text, prefix, strlen(prefix)) ? text + strlen(prefix) : text);
            unsigned number = MmsValue_toUint32(MmsValue_getElement(value, 3));
            unsigned cause = (unsigned)MmsValue_toInt32(MmsValue_getElement(value, 4));
            if (operation) atomic_store(received, (int)(number * 1024 + cause * 4 + operation));
        }
    }
    MmsValue_delete(value);
}

static int fixed_write_at(MmsConnection connection, atomic_int *received,
                          const char *item, unsigned number, unsigned cause, uint64_t at,
                          const char *component)
{
    MmsValue *value = MmsValue_createEmptyStructure(6);
    MmsValue *origin = MmsValue_createEmptyStructure(2);
    MmsValue *identifier = MmsValue_newOctetString(8, 8);
    MmsValue_setOctetString(identifier, (const uint8_t *)"operator", 8);
    MmsValue_setElement(origin, 0, MmsValue_newIntegerFromInt32(1));
    MmsValue_setElement(origin, 1, identifier);
    MmsValue_setElement(value, 0, MmsValue_newBoolean(true));
    MmsValue_setElement(value, 1, origin);
    MmsValue_setElement(value, 2, MmsValue_newUnsignedFromUint32(number));
    MmsValue_setElement(value, 3, MmsValue_newBoolean(false));
    MmsValue_setElement(value, 4, MmsValue_newUtcTimeByMsTime(0));
    MmsValue *operate_time = MmsValue_newUtcTimeByMsTime(at);
    /* Clock quality occupies a separate octet from the activation instant. */
    MmsValue_setUtcTimeQuality(operate_time, 0x80);
    MmsValue_setElement(value, 5, operate_time);
    atomic_store(received, 0);
    MmsError error = MMS_ERROR_NONE;
    MmsDataAccessError access = component
        ? MmsConnection_writeVariableComponent(connection, &error, "LD", "LLN0$CO$Pos", component, value)
        : MmsConnection_writeVariable(connection, &error, "LD", item, value);
    MmsValue_delete(value);
    if (cause) {
        for (int i = 0; i < 100 && !atomic_load(received); ++i) Thread_sleep(10);
    }
    int expected = cause ? (int)(number * 1024 + cause * 4 + fixed_operation(item)) : 0;
    int ok = error == (cause ? MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED : MMS_ERROR_NONE) &&
        access == (cause ? DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED : DATA_ACCESS_ERROR_SUCCESS) &&
        atomic_load(received) == expected;
    if (!ok) fprintf(stderr, "FIXED %s error=%d access=%d report=%d expected=%d\n",
                     item, error, access, atomic_load(received), expected);
    return ok;
}

static int fixed_write(MmsConnection connection, atomic_int *received,
                       const char *item, unsigned number, unsigned cause)
{
    return fixed_write_at(connection, received, item, number, cause, 0, NULL);
}

static int fixed_scheduled_termination(MmsConnection connection)
{
    atomic_int received = 0;
    MmsConnection_setInformationReportHandler(connection, fixed_diagnostic, &received);
    int ok = fixed_write_at(connection, &received, "LLN0$CO$Pos$SBOw", 1, 0, 0, "SBOw") &&
        fixed_write_at(connection, &received, "LLN0$CO$Pos$Oper", 1, 0, 2000, "Oper");
    for (int i = 0; ok && i < 300 && !atomic_load(&received); ++i) Thread_sleep(10);
    if (ok) ok = atomic_load(&received) == -1;
    if (!ok) fprintf(stderr, "FIXED scheduled termination report=%d\n", atomic_load(&received));
    MmsConnection_setInformationReportHandler(connection, NULL, NULL);
    return ok;
}

static int fixed_selected_log(MmsConnection connection, const char *domain)
{
    const char *block = "LLN0$LG$log";
    MmsError error = MMS_ERROR_NONE;
    MmsValue *period = MmsValue_newUnsignedFromUint32(500);
    MmsDataAccessError access = MmsConnection_writeVariableComponent(
        connection, &error, domain, block, "IntgPd", period);
    int ok = error == MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && access == DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;
    if (ok) {
        MmsValue *disabled = MmsValue_newBoolean(false);
        access = MmsConnection_writeVariableComponent(connection, &error, domain, block, "LogEna", disabled);
        MmsValue_delete(disabled);
        ok = error == MMS_ERROR_NONE && access == DATA_ACCESS_ERROR_SUCCESS;
    }
    if (ok) {
        access = MmsConnection_writeVariableComponent(connection, &error, domain, block, "IntgPd", period);
        ok = error == MMS_ERROR_NONE && access == DATA_ACCESS_ERROR_SUCCESS;
    }
    MmsValue_delete(period);
    if (!ok) {
        fprintf(stderr, "LCB component write error=%d access=%d\n", error, access);
        return 0;
    }
    MmsValue *value = MmsConnection_readVariable(connection, &error, domain, "LLN0$LG$log$IntgPd");
    ok = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_UNSIGNED
        && MmsValue_toUint32(value) == 500;
    if (value) MmsValue_delete(value);
    if (ok) puts("CLIENT fixed-selected-log PASS");
    return ok;
}

static int fixed_selected_setting(MmsConnection connection)
{
    const char *domain = "TestIEDLD0";
    MmsError error = MMS_ERROR_NONE;
    MmsValue *value = MmsConnection_readVariable(connection, &error, domain, "LLN0$SG$Setting$setVal");
    int initial_ok = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_INTEGER
        && MmsValue_toInt32(value) == 23;
    if (value) MmsValue_delete(value);
    if (!initial_ok) return 0;
    MmsValue *group = MmsValue_newUnsignedFromUint32(1);
    MmsDataAccessError access = MmsConnection_writeVariableComponent(
        connection, &error, domain, "LLN0$SP$SGCB", "ActSG", group);
    MmsValue_delete(group);
    if (error != MMS_ERROR_NONE || access != DATA_ACCESS_ERROR_SUCCESS) {
        fprintf(stderr, "SGCB component write error=%d access=%d\n", error, access);
        return 0;
    }
    value = MmsConnection_readVariable(connection, &error, domain, "LLN0$SG$Setting$setVal");
    int ok = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_INTEGER
        && MmsValue_toInt32(value) == 11;
    if (value) MmsValue_delete(value);
    return ok && fixed_selected_log(connection, domain);
}

static int read_sbo(MmsConnection connection, bool component, const char *expected)
{
    MmsError error = MMS_ERROR_NONE;
    MmsValue *value = component
        ? MmsConnection_readVariableComponent(connection, &error, "LD", "LLN0$CO$Pos", "SBO")
        : MmsConnection_readVariable(connection, &error, "LD", "LLN0$CO$Pos$SBO");
    int ok = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_VISIBLE_STRING
        && !strcmp(MmsValue_toString(value), expected);
    if (value) MmsValue_delete(value);
    if (!ok) fprintf(stderr, "SBO read component=%d error=%d expected='%s'\n", component, error, expected);
    return ok;
}

static int fixed_sbo_isolation(MmsConnection owner, int port)
{
    IedConnection other = IedConnection_create();
    IedConnection_setConnectTimeout(other, 2000);
    IedConnection_setRequestTimeout(other, 2000);
    IedClientError error = IED_ERROR_OK;
    IedConnection_connect(other, &error, "127.0.0.1", port);
    MmsConnection foreign = IedConnection_getMmsConnection(other);
    atomic_int received = 0;
    const char *token = "LD/LLN0$CO$Pos$SBO";
    int ok = error == IED_ERROR_OK && read_sbo(owner, false, token)
        && read_sbo(foreign, true, "") && read_sbo(foreign, false, "")
        && read_sbo(owner, true, token)
        && fixed_write(owner, &received, "LLN0$CO$Pos$Oper", 1, 0)
        && read_sbo(owner, true, "");
    IedConnection_close(other);
    IedConnection_destroy(other);
    return ok;
}

static int fixed_diagnostics(MmsConnection connection, int port)
{
    atomic_int received = 0;
    atomic_int other_received = 0;
    IedConnection other = IedConnection_create();
    IedConnection_setConnectTimeout(other, 2000);
    IedConnection_setRequestTimeout(other, 2000);
    IedClientError error = IED_ERROR_OK;
    IedConnection_connect(other, &error, "127.0.0.1", port);
    if (error != IED_ERROR_OK) {
        fprintf(stderr, "FIXED second association failed: %d\n", error);
        IedConnection_destroy(other);
        return 0;
    }
    MmsConnection foreign = IedConnection_getMmsConnection(other);
    MmsConnection_setInformationReportHandler(connection, fixed_diagnostic, &received);
    MmsConnection_setInformationReportHandler(foreign, fixed_diagnostic, &other_received);
    int ok =
        fixed_write(connection, &received, "LLN0$CO$Pos$Oper", 1, ADD_CAUSE_OBJECT_NOT_SELECTED) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$SBOw", 1, 0) &&
        fixed_write(foreign, &other_received, "LLN0$CO$Pos$SBOw", 1, ADD_CAUSE_LOCKED_BY_OTHER_CLIENT) &&
        fixed_write(foreign, &other_received, "LLN0$CO$Pos$Oper", 1, ADD_CAUSE_LOCKED_BY_OTHER_CLIENT) &&
        fixed_write(foreign, &other_received, "LLN0$CO$Pos$Cancel", 1, ADD_CAUSE_LOCKED_BY_OTHER_CLIENT) &&
        atomic_load(&received) == 0 &&
        fixed_write(connection, &received, "LLN0$CO$Pos$Cancel", 2, ADD_CAUSE_INCONSISTENT_PARAMETERS) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$Oper", 2, ADD_CAUSE_INCONSISTENT_PARAMETERS) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$Oper", 1, ADD_CAUSE_OBJECT_NOT_SELECTED) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$SBOw", 1, 0) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$Oper", 1, 0) &&
        fixed_write(connection, &received, "LLN0$CO$Pos$Cancel", 3, ADD_CAUSE_COMMAND_ALREADY_IN_EXECUTION);
    MmsConnection_setInformationReportHandler(connection, NULL, NULL);
    MmsConnection_setInformationReportHandler(foreign, NULL, NULL);
    IedConnection_close(other);
    IedConnection_destroy(other);
    return ok;
}

static int fixed_discovery_budget(MmsConnection connection, int refused)
{
    MmsError error = MMS_ERROR_NONE;
    LinkedList names = MmsConnection_getDomainVariableNames(connection, &error, "LD0");
    int ok;
    if (refused) {
        ok = error == MMS_ERROR_RESOURCE_OTHER && (!names || LinkedList_size(names) == 0);
    } else {
        ok = error == MMS_ERROR_NONE && names && LinkedList_size(names) == 2;
        if (ok) {
            LinkedList first = LinkedList_getNext(names);
            LinkedList second = LinkedList_getNext(first);
            ok = !strcmp(LinkedList_getData(first), "LLN0$ST$a")
                && !strcmp(LinkedList_getData(second), "LLN0$ST$b");
        }
    }
    if (!ok) fprintf(stderr, "DISCOVERY refusal=%d error=%d count=%d\n", refused, error,
                     names ? LinkedList_size(names) : 0);
    if (names) LinkedList_destroy(names);
    MmsValue *value = MmsConnection_readVariable(connection, &error, "LD0", "LLN0$ST$a");
    ok = ok && error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_BOOLEAN;
    if (value) MmsValue_delete(value);
    return ok;
}

static int check_control_profile(IedConnection connection,const char *mode)
{
    int fixed=!strncmp(mode,"fixed-",6);
    unsigned char expected[11]={0x4e,0x1c,0,0,0,0,0,0,0,1,0};
    if (fixed) { expected[0]=0xee; expected[8]=0x40; }
    MmsConnectionParameters p=MmsConnection_getMmsConnectionParameters(
        IedConnection_getMmsConnection(connection));
    /* The fixed fixture omits localDetailCalled. Upstream reports its own default. */
    int ok=p.maxPduSize==(fixed?65000:1024) &&
        p.maxServOutstandingCalling==(fixed?2:4) && p.maxServOutstandingCalled==(fixed?1:4) &&
        p.dataStructureNestingLevel==(fixed?8:10) &&
        !memcmp(p.servicesSupported,expected,sizeof expected);
    if (!ok) fprintf(stderr,"CO Initiate %s PDU=%d calls=%d/%d depth=%d services=%02x/%02x\n",
        mode,p.maxPduSize,p.maxServOutstandingCalling,p.maxServOutstandingCalled,
        p.dataStructureNestingLevel,(unsigned)p.servicesSupported[0],(unsigned)p.servicesSupported[9]);
    return ok;
}

int main(int argc,char **argv)
{
    if (argc!=4) return 2;
    int port=atoi(argv[1]), model=atoi(argv[3]);const char *mode=argv[2];
    IedConnection connection=IedConnection_create();
    IedConnection_setConnectTimeout(connection,2000);IedConnection_setRequestTimeout(connection,2000);
    IedClientError error=IED_ERROR_OK;IedConnection_connect(connection,&error,"127.0.0.1",port);
    if (error!=IED_ERROR_OK) {fprintf(stderr,"CONNECT error=%d\n",error);IedConnection_destroy(connection);return 1;}
    if (!check_control_profile(connection,mode)) {
        IedConnection_close(connection);
        IedConnection_destroy(connection);
        return 1;
    }
    int ok=1;
    if (!strcmp(mode,"fixed-diagnostics")) ok=fixed_diagnostics(IedConnection_getMmsConnection(connection),port);
    else if (!strcmp(mode,"fixed-duplicate-number")) {
        atomic_int received = 0;
        MmsConnection mms = IedConnection_getMmsConnection(connection);
        MmsConnection_setInformationReportHandler(mms, fixed_diagnostic, &received);
        ok = fixed_write(mms, &received, "LLN0$CO$Pos$Oper", 255, 0) &&
             fixed_write(mms, &received, "LLN0$CO$Pos$Oper", 255, ADD_CAUSE_INCONSISTENT_PARAMETERS) &&
             fixed_write(mms, &received, "LLN0$CO$Pos$Oper", 0, 0);
        MmsConnection_setInformationReportHandler(mms, NULL, NULL);
    }
    else if (!strcmp(mode,"fixed-sbo-isolation")) ok=fixed_sbo_isolation(IedConnection_getMmsConnection(connection),port);
    else if (!strcmp(mode,"fixed-scheduled-termination")) ok=fixed_scheduled_termination(IedConnection_getMmsConnection(connection));
    else if (!strcmp(mode,"fixed-selected-setting")) ok=fixed_selected_setting(IedConnection_getMmsConnection(connection));
    else if (!strcmp(mode,"fixed-discovery-refusal") || !strcmp(mode,"fixed-discovery-exact"))
        ok=fixed_discovery_budget(IedConnection_getMmsConnection(connection), !strcmp(mode,"fixed-discovery-refusal"));
    else if (!strcmp(mode,"mixed") || (!strncmp(mode,"named",5) && strcmp(mode,"named-read"))) ok=mixed(IedConnection_getMmsConnection(connection),mode);
    else if (!strcmp(mode,"multiple") || !strcmp(mode,"multiple-negative")) ok=multiple_controls(connection,!strcmp(mode,"multiple-negative"));
    else {
        ControlObjectClient control=ControlObjectClient_create("LD0/CSWI1.Pos",connection);
        if (!control) {fprintf(stderr,"CREATE control failed\n");ok=0;}
        if (control) {
            ok=(int)ControlObjectClient_getControlModel(control)==model &&
                ControlObjectClient_getCtlValType(control)==MMS_BOOLEAN;
            ControlObjectClient_setOrigin(control,"peer",3);
            struct outcome result={0};ControlObjectClient_setCommandTerminationHandler(control,terminated,&result);
            MmsValue *value=MmsValue_newBoolean(true);
            int cancel_fingerprint=!strncmp(mode,"scheduled-cancel-fingerprint",28);
            int mismatch=!strcmp(mode,"mismatch");
            int no_selection=!strcmp(mode,"operate-without-selection");
            int invalid_activation=!strcmp(mode,"scheduled-invalid-activation");
            int expect_diagnostic=mismatch || no_selection || invalid_activation;
            atomic_int mismatch_report=0;
            /* The pinned client increments ctlNum at SBOw or direct Oper. */
            if(cancel_fingerprint)set_test_control_number(control,254);
            if(expect_diagnostic) {
                set_test_control_number(control,39);
                MmsConnection_setInformationReportHandler(IedConnection_getMmsConnection(connection),
                                                          fixed_diagnostic,&mismatch_report);
            }
            if (ok && !strcmp(mode,"named-read")) {
                MmsError mms=MMS_ERROR_NONE;MmsValue *read=MmsConnection_readNamedVariableListValuesAssociationSpecific(
                    IedConnection_getMmsConnection(connection),&mms,"select",true);
                ok=mms==MMS_ERROR_NONE && read && MmsValue_getArraySize(read)==2
                    && MmsValue_toInt32(MmsValue_getElement(read,0))==1
                    && MmsValue_getType(MmsValue_getElement(read,1))==MMS_VISIBLE_STRING;
                if (read) MmsValue_delete(read);
            }
            else if (ok && model==2) ok=ControlObjectClient_select(control);
            else if (ok && model==4 && !no_selection) ok=ControlObjectClient_selectWithValue(control,value);
            if (ok && !strcmp(mode,"cancel")) ok=ControlObjectClient_cancel(control) && ControlObjectClient_selectWithValue(control,value);
            if (ok && mismatch) MmsValue_setBoolean(value,false);
            int refused=!strcmp(mode,"reject") || !strcmp(mode,"denied") || expect_diagnostic;
            int scheduled=!strncmp(mode,"scheduled",9) || !strncmp(mode,"disconnect",10);
            uint64_t due=scheduled ? Hal_getTimeInMs()+(invalid_activation?5000:cancel_fingerprint?700:300) : 0;
            if (ok) {
                int accepted=ControlObjectClient_operate(control,value,due);
                ok=accepted==!refused;
                if (!ok) fprintf(stderr,"OPERATE accepted=%d refused=%d last=%d\n",accepted,refused,ControlObjectClient_getLastError(control));
            }
            if (expect_diagnostic) {
                for (int i=0;ok && i<100 && !atomic_load(&mismatch_report);++i) Thread_sleep(10);
                int expected_number=no_selection?39:40;
                int expected_cause=mismatch?ADD_CAUSE_INCONSISTENT_PARAMETERS:
                    no_selection?ADD_CAUSE_OBJECT_NOT_SELECTED:0;
                int expected=expected_number*1024+expected_cause*4+2;
                if (ok && atomic_load(&mismatch_report)!=expected) {
                    fprintf(stderr,"%s LastApplError report=%d expected=%d\n",
                            mode,atomic_load(&mismatch_report),expected);
                    ok=0;
                }
                if (ok && no_selection)
                    ok=cancel_without_selection(IedConnection_getMmsConnection(connection),
                                                &mismatch_report);
                MmsConnection_setInformationReportHandler(IedConnection_getMmsConnection(connection),NULL,NULL);
            }
            int cancel_scheduled=!strcmp(mode,"scheduled-cancel") || cancel_fingerprint;
            int no_completion=cancel_scheduled || !strncmp(mode,"disconnect",10);
            if(ok && cancel_scheduled) {
                if (cancel_fingerprint) {
                    atomic_int cancel_report=0;
                    MmsConnection mms=IedConnection_getMmsConnection(connection);
                    MmsConnection_setInformationReportHandler(mms,fixed_diagnostic,&cancel_report);
                    ok=cancel_matches_original(control,&cancel_report);
                    MmsConnection_setInformationReportHandler(mms,NULL,NULL);
                } else {
                    ok=ControlObjectClient_cancel(control);
                }
                while(Hal_getTimeInMs()<due+100)Thread_sleep(10);
                if(ok) ok=atomic_load(&result.count)==0;
            }
            if (ok && model>=3 && !refused && !no_completion) {
                ok=wait_termination(&result,!strcmp(mode,"negative") || !strcmp(mode,"scheduled-fail"));
                if(ok && scheduled) ok=Hal_getTimeInMs()>=due;
            }
            if(ok && scheduled && model<3) Thread_sleep(400);
            Thread_sleep(20);
            if (ok && model>=3 && !refused && !no_completion) ok=atomic_load(&result.count)==1;
            MmsValue_delete(value);ControlObjectClient_destroy(control);
        }
    }
    IedConnection_close(connection);IedConnection_destroy(connection);
    printf("CLIENT %s %s\n",mode,ok ? "PASS":"FAIL");return ok ? 0:1;
}
