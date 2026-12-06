/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-API comparison consumer, separately linked to the pinned peer. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "iec61850_client.h"
#include "hal_thread.h"
#include "mms_client_connection.h"
#include "mms_type_spec.h"
#include "stack_config.h"
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint received, base;
static atomic_bool malformed;
static uint64_t *timestamps;
static unsigned history = 8, pending = 8, total = 16;
static bool load, pressure, seen_true;
static atomic_uint overflows;
static uint64_t reads, schemas, read_sum, read_max, schema_sum, schema_max;
static atomic_uint_fast64_t consumer_hold_us;
static bool kernel_pressure;
static uint64_t now_us(void)
{
#ifdef _WIN32
    LARGE_INTEGER ticks, frequency;
    assert(QueryPerformanceFrequency(&frequency) && QueryPerformanceCounter(&ticks));
    return (uint64_t)(ticks.QuadPart / frequency.QuadPart) * 1000000
        + (uint64_t)(ticks.QuadPart % frequency.QuadPart) * 1000000 / (uint64_t)frequency.QuadPart;
#else
    struct timespec time; assert(clock_gettime(CLOCK_MONOTONIC, &time) == 0);
    return (uint64_t)time.tv_sec * 1000000 + (uint64_t)time.tv_nsec / 1000;
#endif
}
static const char *reference = "ILD0/LLN0.BR.b";
static const char *renamed_reference = "ILD0/LLN0.BR.renamed";

static void report(void *context, ClientReport value)
{
    (void)context;
    unsigned count = atomic_load(&received), id = atomic_load(&base) + count;
    MmsValue *data = ClientReport_getDataSetValues(value), *entry = ClientReport_getEntryId(value);
    uint8_t expected[8] = {0};
    for (unsigned byte = 0; byte < 8; byte++) expected[7-byte] = (uint8_t)((uint64_t)id >> (byte*8));
    bool expected_overflow = id <= total && id > 16385;
    if (atomic_load(&base) != 1 && count == 0 && total > 16384) expected_overflow = true;
    bool valid = id >= 1 && id <= total + 1 && data && entry
        && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1
        && MmsValue_getType(entry) == MMS_OCTET_STRING && MmsValue_getOctetStringSize(entry) == 8
        && !memcmp(MmsValue_getOctetStringBuffer(entry), expected, 8)
        && ClientReport_hasSeqNum(value) && ClientReport_getSeqNum(value) == (uint16_t)(id - 1)
        && ClientReport_hasTimestamp(value) && ClientReport_hasBufOvfl(value) && ClientReport_getBufOvfl(value) == expected_overflow
        && ClientReport_hasConfRev(value) && ClientReport_getConfRev(value) == 1
        && ClientReport_hasDataSetName(value) && !strcmp(ClientReport_getDataSetName(value), "ILD0/LLN0$set")
        && !strcmp(ClientReport_getRptId(value), "profile") && ClientReport_hasReasonForInclusion(value);
    if (valid) {
        MmsValue *item = MmsValue_getElement(data, 0);
        valid = item && MmsValue_getType(item) == MMS_BOOLEAN
            && MmsValue_getBoolean(item) == (id <= total ? id % 2 == 1 : pressure)
            && ClientReport_getReasonForInclusion(value, 0) == (id == total + 1 ? IEC61850_REASON_GI : IEC61850_REASON_DATA_CHANGE);
    }
    if (valid && id <= total && timestamps) {
        if (atomic_load(&base) == 1) timestamps[id - 1] = ClientReport_getTimestamp(value);
        else valid = timestamps[id - 1] == ClientReport_getTimestamp(value);
    }
    if (!valid) {
        fprintf(stderr, "OWNED report refused id=%u count=%u seq=%u\n", id, count, ClientReport_getSeqNum(value));
        atomic_store(&malformed, true);
        return;
    }
    if (ClientReport_getBufOvfl(value)) atomic_fetch_add(&overflows, 1);
    if (load && atomic_load(&base) == 1 && count == 0) {
        uint64_t before = now_us(); Thread_sleep(kernel_pressure ? 3000 : 25);
        atomic_store(&consumer_hold_us, now_us() - before);
    }
    atomic_store(&received, count + 1);
}

static void observer_service(IedConnection observer, bool schema)
{
    uint64_t start = now_us();
    if (schema) {
        MmsError error = MMS_ERROR_NONE;
        MmsVariableSpecification *type = MmsConnection_getVariableAccessAttributes(
            IedConnection_getMmsConnection(observer), &error, "ILD0", "LLN0$ST$Mod$stVal");
        assert(error == MMS_ERROR_NONE && type && MmsVariableSpecification_getType(type) == MMS_BOOLEAN);
        MmsVariableSpecification_destroy(type);
        uint64_t elapsed = now_us() - start;
        schemas++; schema_sum += elapsed; if (elapsed > schema_max) schema_max = elapsed;
    } else {
        IedClientError error = IED_ERROR_OK;
        bool value = IedConnection_readBooleanValue(observer, &error, "ILD0/LLN0.Mod.stVal", IEC61850_FC_ST);
        assert(error == IED_ERROR_OK);
        if (pressure) { assert(!seen_true || value); if (value) seen_true = true; }
        else assert(!value);
        uint64_t elapsed = now_us() - start;
        reads++; read_sum += elapsed; if (elapsed > read_max) read_max = elapsed;
    }
}
static void wait_reports(unsigned count, IedConnection observer)
{
    uint64_t deadline = now_us() + 30000000;
    if (observer) { observer_service(observer, false); observer_service(observer, true); }
    while (!atomic_load(&malformed) && atomic_load(&received) < count && now_us() < deadline) {
        if (observer) observer_service(observer, (reads + schemas) % 8 == 0);
        else Thread_sleep(1);
    }
    if (atomic_load(&malformed) || atomic_load(&received) != count)
        fprintf(stderr, "OWNED drain failed expected=%u actual=%u history=%u pending=%u\n", count, atomic_load(&received), history, pending);
    assert(!atomic_load(&malformed) && atomic_load(&received) == count);
}
struct pdu_probe {
    int detail;
    atomic_bool initiate_seen;
    atomic_bool report_seen;
};

static void check_pdu_detail(void *context, uint8_t *message, int length, bool received)
{
    struct pdu_probe *probe = context;
    if (received && length > 0 && message[0] == 0xa3) {
        assert(length <= probe->detail);
        atomic_store(&probe->report_seen, true);
    }
    if (!received && length > 0 && message[0] == 0xa8) {
        /* Both profile details are positive two-octet BER INTEGER contents. */
        assert(length >= 6 && !(message[1] & 0x80));
        assert(message[2] == 0x80 && message[3] == 2);
        assert(((int)message[4] << 8 | message[5]) == probe->detail);
        atomic_store(&probe->initiate_seen, true);
    }
}

static IedConnection connect_peer_with_detail(int port, struct pdu_probe *probe)
{
    IedClientError error = IED_ERROR_OK;
    IedConnection connection = IedConnection_create();
    IedConnection_setConnectTimeout(connection, 3000);
    IedConnection_setRequestTimeout(connection, 3000);
    if (probe) {
        MmsConnection mms = IedConnection_getMmsConnection(connection);
        MmsConnection_setLocalDetail(mms, probe->detail);
        MmsConnection_setRawMessageHandler(mms, check_pdu_detail, probe);
    }
    IedConnection_connect(connection, &error, "127.0.0.1", port); assert(error == IED_ERROR_OK);
    return connection;
}

static IedConnection connect_peer(int port)
{
    return connect_peer_with_detail(port, NULL);
}

/* Both clients share an IP address but hold distinct live MMS associations. */
static void owner_write(IedConnection connection,const char *item,MmsValue *value,bool allowed)
{
    MmsError error=MMS_ERROR_NONE;
    MmsDataAccessError result=MmsConnection_writeVariable(
        IedConnection_getMmsConnection(connection),&error,"ILD0",item,value);
    MmsValue_delete(value);
    if(allowed) assert(error==MMS_ERROR_NONE && result==DATA_ACCESS_ERROR_SUCCESS);
    else assert(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && result==DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED);
}

static void owner_seek(IedConnection connection,uint8_t id,bool allowed)
{
    uint8_t bytes[8]={0};
    bytes[7]=id;
    MmsValue *value=MmsValue_newOctetString(8,8);
    MmsValue_setOctetString(value,bytes,8);
    owner_write(connection,"LLN0$BR$b$EntryID",value,allowed);
}

/* A failed implicit claim must leave the first real reader's replay untouched. */
static void unowned_seek_refusal(IedConnection connection,int length)
{
    uint8_t bytes[8]={0};
    bytes[length-1]=99;
    MmsValue *value=MmsValue_newOctetString(length,length);
    MmsValue_setOctetString(value,bytes,length);
    MmsError error=MMS_ERROR_NONE;
    MmsDataAccessError result=MmsConnection_writeVariable(IedConnection_getMmsConnection(connection),
        &error,"ILD0","LLN0$BR$b$EntryID",value);
    MmsValue_delete(value);
    assert(error==MMS_ERROR_DEFINITION_TYPE_INCONSISTENT && result==DATA_ACCESS_ERROR_TYPE_INCONSISTENT);
}

static unsigned listed(LinkedList names,const char *item)
{
    unsigned count=0;
    for(LinkedList n=LinkedList_getNext(names);n;n=LinkedList_getNext(n))
        if(!strcmp(LinkedList_getData(n),item)) count++;
    return count;
}

static void report_schema(IedConnection connection,const char *domain,const char *base,const char *retired,
                          bool buffered,bool owner,bool reservation)
{
    /* Positions in the hosted profiles, with the type-size convention of the pinned MMS client. */
    static const struct { const char *name; MmsType type; int size; int urcb; int brcb; } fields[] = {
        {"RptID",MMS_VISIBLE_STRING,-129,0,0}, {"RptEna",MMS_BOOLEAN,-1,1,1},
        {"Resv",MMS_BOOLEAN,-1,2,-1}, {"DatSet",MMS_VISIBLE_STRING,-129,3,2},
        {"ConfRev",MMS_UNSIGNED,32,4,3}, {"OptFlds",MMS_BIT_STRING,-10,5,4},
        {"BufTm",MMS_UNSIGNED,32,6,5}, {"TrgOps",MMS_BIT_STRING,-6,8,7},
        {"IntgPd",MMS_UNSIGNED,32,9,8}, {"GI",MMS_BOOLEAN,-1,10,9},
        {"PurgeBuf",MMS_BOOLEAN,-1,-1,10}, {"EntryID",MMS_OCTET_STRING,8,-1,11},
        {"TimeofEntry",MMS_BINARY_TIME,6,-1,12}, {"ResvTms",MMS_INTEGER,16,-1,13},
        {"Owner",MMS_OCTET_STRING,-64,11,14}, {"SqNum",MMS_UNSIGNED,8,7,-1},
        {"SqNum",MMS_UNSIGNED,16,-1,6}
    };
    MmsConnection mms=IedConnection_getMmsConnection(connection);
    MmsError error=MMS_ERROR_NONE;
    LinkedList names=MmsConnection_getDomainVariableNames(mms,&error,domain);
    assert(error==MMS_ERROR_NONE && names && listed(names,base)==1);
    if(retired) {
        size_t length=strlen(retired);
        for(LinkedList n=LinkedList_getNext(names);n;n=LinkedList_getNext(n)) {
            const char *name=LinkedList_getData(n);
            assert(strncmp(name,retired,length) || (name[length] && name[length]!='$'));
        }
    }
    MmsVariableSpecification *schema=MmsConnection_getVariableAccessAttributes(mms,&error,domain,base);
    assert(error==MMS_ERROR_NONE && schema && MmsVariableSpecification_getType(schema)==MMS_STRUCTURE);
    MmsValue *aggregate=MmsConnection_readVariable(mms,&error,domain,base);
    int count=(buffered?13:11)+owner+(buffered && reservation);
    assert(error==MMS_ERROR_NONE && aggregate && MmsValue_getType(aggregate)==MMS_STRUCTURE
        && MmsVariableSpecification_getSize(schema)==count && MmsValue_getArraySize(aggregate)==(uint32_t)count);
    for(size_t row=0;row<sizeof(fields)/sizeof(fields[0]);row++) {
        int i=buffered?fields[row].brcb:fields[row].urcb;
        bool is_owner=!strcmp(fields[row].name,"Owner");
        if((is_owner && !owner) || (!strcmp(fields[row].name,"ResvTms") && !(buffered && reservation))) {
            char missing[128];
            snprintf(missing,sizeof(missing),"%s$%s",base,fields[row].name);
            assert(listed(names,missing)==0);
            MmsVariableSpecification *absent=MmsConnection_getVariableAccessAttributes(mms,&error,domain,missing);
            assert(!absent && error!=MMS_ERROR_NONE);
            continue;
        }
        if(is_owner && buffered && !reservation) i--;
        if(i<0) continue;
        char item[128];
        MmsVariableSpecification *member=MmsVariableSpecification_getChildSpecificationByIndex(schema,i);
        assert(member && MmsVariableSpecification_getName(member));
        assert(!strcmp(MmsVariableSpecification_getName(member),fields[row].name));
        assert(MmsVariableSpecification_getType(member)==fields[row].type);
        assert(MmsVariableSpecification_getSize(member)==fields[row].size);
        int size=snprintf(item,sizeof(item),"%s$%s",base,MmsVariableSpecification_getName(member));
        assert(size>0 && (size_t)size<sizeof(item) && listed(names,item)==1);
        MmsVariableSpecification *scalar=MmsConnection_getVariableAccessAttributes(mms,&error,domain,item);
        assert(error==MMS_ERROR_NONE && scalar && MmsVariableSpecification_getType(scalar)==MmsVariableSpecification_getType(member)
            && MmsVariableSpecification_getSize(scalar)==MmsVariableSpecification_getSize(member));
        MmsVariableSpecification_destroy(scalar);
        MmsValue *value=MmsConnection_readVariable(mms,&error,domain,item);
        assert(error==MMS_ERROR_NONE && value && MmsValue_equals(value,MmsValue_getElement(aggregate,i)));
        MmsValue *selected=MmsConnection_readVariableComponent(mms,&error,domain,base,fields[row].name);
        assert(error==MMS_ERROR_NONE && selected && MmsValue_equals(selected,value));
        MmsValue_delete(selected);
        if(fields[row].type==MMS_BIT_STRING)
            assert(MmsValue_getBitStringSize(value)==-fields[row].size);
        MmsValue_delete(value);
    }
    MmsValue *hidden=MmsConnection_readVariableComponent(mms,&error,domain,base,"BufOvfl");
    assert(error==MMS_ERROR_NONE && hidden && MmsValue_getType(hidden)==MMS_DATA_ACCESS_ERROR &&
           MmsValue_getDataAccessError(hidden)==DATA_ACCESS_ERROR_OBJECT_NONE_EXISTENT);
    MmsValue_delete(hidden);
    MmsValue_delete(aggregate);
    MmsVariableSpecification_destroy(schema);
    LinkedList_destroy(names);
}

static void write_component(MmsConnection mms, const char *base, const char *field,
                            MmsValue *value, MmsDataAccessError expected)
{
    MmsError error = MMS_ERROR_NONE;
    MmsDataAccessError result = MmsConnection_writeVariableComponent(
        mms, &error, "ILD0", base, field, value);
    MmsValue_delete(value);
    assert(result == expected && (error == MMS_ERROR_NONE) == (expected == DATA_ACCESS_ERROR_SUCCESS));
}

static void report_component_writes(IedConnection connection, const char *base, bool buffered)
{
    MmsConnection mms = IedConnection_getMmsConnection(connection);
    if (!buffered)
        write_component(mms, base, "Resv", MmsValue_newBoolean(true), DATA_ACCESS_ERROR_SUCCESS);
    write_component(mms, base, "BufTm", MmsValue_newUnsignedFromUint32(37), DATA_ACCESS_ERROR_SUCCESS);
    write_component(mms, base, "BufTm", MmsValue_newBoolean(true), DATA_ACCESS_ERROR_TYPE_INCONSISTENT);
    write_component(mms, base, "ConfRev", MmsValue_newUnsignedFromUint32(1), DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED);
    write_component(mms, base, "BufOvfl", MmsValue_newBoolean(true), DATA_ACCESS_ERROR_OBJECT_NONE_EXISTENT);
    char item[64];
    int size = snprintf(item, sizeof(item), "%s$BufTm", base);
    assert(size > 0 && (size_t)size < sizeof(item));
    MmsError error = MMS_ERROR_NONE;
    MmsValue *value = MmsConnection_readVariable(mms, &error, "ILD0", item);
    assert(error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_UNSIGNED && MmsValue_toUint32(value) == 37);
    MmsValue_delete(value);
}

static void report_read_group(IedConnection connection,bool owner,bool reservation)
{
    MmsConnection mms=IedConnection_getMmsConnection(connection);
    char *items[]={"LLN0$BR$b$SqNum","LLN0$RP$r$RptID","LLN0$BR$b$Missing",
        "LLN0$RP$r$Owner","LLN0$BR$b$ResvTms","LLN0$RP$r$RptID","LLN0$BR$b$ConfRev"};
    LinkedList names=LinkedList_create();
    assert(names);
    for(size_t i=0;i<sizeof(items)/sizeof(items[0]);++i) LinkedList_add(names,items[i]);
    MmsError error=MMS_ERROR_NONE;
    MmsValue *values=MmsConnection_readMultipleVariables(mms,&error,"ILD0",names);
    LinkedList_destroyStatic(names);
    assert(error==MMS_ERROR_NONE && values && MmsValue_getType(values)==MMS_ARRAY);
    assert(MmsValue_getArraySize(values)==sizeof(items)/sizeof(items[0]));
    for(size_t i=0;i<sizeof(items)/sizeof(items[0]);++i) {
        MmsValue *member=MmsValue_getElement(values,(int)i);
        assert(member);
        if(i==2 || (i==3 && !owner) || (i==4 && !reservation)) {
            assert(MmsValue_getType(member)==MMS_DATA_ACCESS_ERROR);
            assert(MmsValue_getDataAccessError(member)==DATA_ACCESS_ERROR_OBJECT_NONE_EXISTENT);
        } else {
            MmsValue *single=MmsConnection_readVariable(mms,&error,"ILD0",items[i]);
            assert(error==MMS_ERROR_NONE && single && MmsValue_equals(single,member));
            MmsValue_delete(single);
        }
    }
    MmsValue_delete(values);
}

static void report_directory(IedConnection connection,const char *domain,const char *base,const char *retired,bool buffered)
{
    report_schema(connection,domain,base,retired,buffered,buffered,buffered);
}

static int report_identifier_limit(int port)
{
    IedConnection client=connect_peer(port);
    report_directory(client,"ILD0","LLN0$BR$ABCDEFGHIJKL","LLN0$BR$abcdefghijkl",true);
    report_directory(client,"ILD0","LLN0$RP$ABCDEFGHIJKLMNO","LLN0$RP$abcdefghijklmno",false);
    MmsError error;
    LinkedList names=MmsConnection_getDomainVariableNames(IedConnection_getMmsConnection(client),&error,"ILD0");
    assert(error==MMS_ERROR_NONE && names);
    for(LinkedList n=LinkedList_getNext(names);n;n=LinkedList_getNext(n)) {
        const char *item=LinkedList_getData(n);
        assert(strlen(item)<=32);
        if(strstr(item,"$BR$")) assert(!strncmp(item,"LLN0$BR$ABCDEFGHIJKL",20));
        if(strstr(item,"$RP$")) assert(!strncmp(item,"LLN0$RP$ABCDEFGHIJKLMNO",23));
    }
    assert(listed(names,"LLN0$BR$ABCDEFGHIJKL$TimeofEntry")==1);
    assert(listed(names,"LLN0$RP$ABCDEFGHIJKLMNO$PurgeBuf")==1);
    LinkedList_destroy(names);
    MmsConnection mms=IedConnection_getMmsConnection(client);
    names=MmsConnection_getDomainVariableNames(mms,&error,"ILD1");
    assert(error==MMS_ERROR_NONE && names);
    const char *independent[]={"LLN0$BR$ABCDEFGHIJKL","LLN0$BR$ABCDEFGHIJKL$ConfRev",
        "LLN0$RP$ABCDEFGHIJKLMNO","LLN0$RP$ABCDEFGHIJKLMNO$ConfRev"};
    for(size_t i=0;i<sizeof(independent)/sizeof(independent[0]);i++) {
        assert(listed(names,independent[i])==1);
        MmsValue *value=MmsConnection_readVariable(mms,&error,"ILD1",independent[i]);
        assert(error==MMS_ERROR_NONE && value && MmsValue_getType(value)==MMS_BOOLEAN && MmsValue_getBoolean(value));
        MmsValue_delete(value);
    }
    LinkedList_destroy(names);
    IedClientError release;
    IedConnection_release(client,&release);
    assert(release==IED_ERROR_OK);
    IedConnection_destroy(client);
    puts("UPSTREAM REPORT IDENTIFIER LIMIT PASS");
    return 0;
}

static int report_collision(int port)
{
    IedConnection client=connect_peer(port);
    report_directory(client,"ILD0","LLN0$BR$b","LLN0$BR$temporary",true);
    report_directory(client,"ILD0","LLN0$BR$neighbor",NULL,true);
    MmsConnection mms=IedConnection_getMmsConnection(client);
    MmsError error;
    MmsVariableSpecification *schema=MmsConnection_getVariableAccessAttributes(mms,&error,"ILD0","LLN0$BR$occupied");
    assert(error==MMS_ERROR_NONE && schema && MmsVariableSpecification_getType(schema)==MMS_BOOLEAN);
    MmsVariableSpecification_destroy(schema);
    MmsValue *value=MmsConnection_readVariable(mms,&error,"ILD0","LLN0$BR$occupied");
    assert(error==MMS_ERROR_NONE && value && MmsValue_getType(value)==MMS_BOOLEAN && MmsValue_getBoolean(value));
    MmsValue_delete(value);
    IedClientError release;
    IedConnection_release(client,&release);
    assert(release==IED_ERROR_OK);
    IedConnection_destroy(client);
    puts("UPSTREAM REPORT COLLISION PASS");
    return 0;
}

static void readonly_report_field(IedConnection connection,const char *domain,const char *item,MmsValue *attempt)
{
    MmsConnection mms=IedConnection_getMmsConnection(connection);
    MmsError error=MMS_ERROR_NONE;
    MmsValue *before=MmsConnection_readVariable(mms,&error,domain,item);
    assert(error==MMS_ERROR_NONE && before && MmsValue_getType(before)==MmsValue_getType(attempt));
    MmsDataAccessError result=MmsConnection_writeVariable(mms,&error,domain,item,attempt);
    MmsValue_delete(attempt);
    assert(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && result==DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED);
    MmsValue *after=MmsConnection_readVariable(mms,&error,domain,item);
    assert(error==MMS_ERROR_NONE && after && MmsValue_equals(before,after));
    MmsValue_delete(after);
    MmsValue_delete(before);
}

static void readonly_brcb_fields(IedConnection connection)
{
    readonly_report_field(connection,"ILD0","LLN0$BR$b$ConfRev",MmsValue_newUnsignedFromUint32(99));
    readonly_report_field(connection,"ILD0","LLN0$BR$b$SqNum",MmsValue_newUnsignedFromUint32(42));
    readonly_report_field(connection,"ILD0","LLN0$BR$b$BufOvfl",MmsValue_newBoolean(true));
    MmsValue *time=MmsValue_newBinaryTime(false);
    MmsValue_setBinaryTime(time,441763201234ULL);
    readonly_report_field(connection,"ILD0","LLN0$BR$b$TimeofEntry",time);
    uint8_t bytes[]={127,0,0,2};
    MmsValue *address=MmsValue_newOctetString(4,4);
    MmsValue_setOctetString(address,bytes,4);
    readonly_report_field(connection,"ILD0","LLN0$BR$b$Owner",address);
}

static void refused_contender(IedConnection connection)
{
    owner_seek(connection,1,false);
    owner_write(connection,"LLN0$BR$b$PurgeBuf",MmsValue_newBoolean(true),false);
    owner_write(connection,"LLN0$BR$b$RptEna",MmsValue_newBoolean(false),false);
    owner_write(connection,"LLN0$BR$b$ResvTms",MmsValue_newIntegerFromInt32(0),false);
}

struct segment_probe {
    bool narrow;
    uint8_t entry[8];
    uint64_t timestamp;
    uint16_t sequence;
    atomic_uint callbacks;
    bool cut, resume;
    uint64_t checkpoint, interrupted;
};

static void check_resegmented(void *context, ClientReport report)
{
    struct segment_probe *probe = context;
    unsigned count = atomic_load(&probe->callbacks);
    unsigned part = probe->cut ? count % 2 : count;
    assert(part < (probe->narrow ? 2u : 1u));
    /* The pinned client populates the fields but leaves hasSubSeqNum false. */
    assert(ClientReport_getSubSeqNum(report) == part);
    assert(ClientReport_getMoreSeqmentsFollow(report) == (probe->narrow && part == 0));
    MmsValue *entry = ClientReport_getEntryId(report);
    assert(entry && MmsValue_getOctetStringSize(entry) == 8);
    if (probe->cut || probe->resume) {
        uint64_t id = 0;
        for (int i=0; i<8; i++) id = (id << 8) | MmsValue_getOctetStringBuffer(entry)[i];
        assert(id != 0);
        if (probe->cut && part == 0) {
            if (count == 2) assert(probe->checkpoint && id != probe->checkpoint);
            probe->interrupted = id;
            probe->timestamp = ClientReport_getTimestamp(report);
            probe->sequence = ClientReport_getSeqNum(report);
        }
        assert(id == probe->interrupted);
        assert(ClientReport_getTimestamp(report) == probe->timestamp);
        assert(ClientReport_getSeqNum(report) == probe->sequence);
        if (probe->cut && part == 1) probe->checkpoint = id;
    } else if (!probe->narrow) {
        memcpy(probe->entry, MmsValue_getOctetStringBuffer(entry), 8);
        probe->timestamp = ClientReport_getTimestamp(report);
        probe->sequence = ClientReport_getSeqNum(report);
    } else {
        assert(!memcmp(probe->entry, MmsValue_getOctetStringBuffer(entry), 8));
        assert(ClientReport_getTimestamp(report) == probe->timestamp);
        assert(ClientReport_getSeqNum(report) == probe->sequence);
    }
    MmsValue *values = ClientReport_getDataSetValues(report);
    assert(values && MmsValue_getArraySize(values) == 4);
    for (unsigned index = 0; index < 4; index++) {
        bool included = !probe->narrow || index / 2 == part;
        assert(ClientReport_getReasonForInclusion(report, index) ==
            (included ? IEC61850_REASON_DATA_CHANGE : IEC61850_REASON_NOT_INCLUDED));
        if (included) {
            MmsValue *value = MmsValue_getElement(values, index);
            assert(value && MmsValue_getType(value) == MMS_OCTET_STRING);
            assert(MmsValue_getOctetStringSize(value) == 200);
            for (unsigned i = 0; i < 200; i++) assert(MmsValue_getOctetStringBuffer(value)[i] == index);
        }
    }
    if (probe->cut && count == 2) {
        /* Process exit closes TCP before a second callback can consume the tail. */
        printf("CHECKPOINT %llu,%llu,%llu,%u\n", (unsigned long long)probe->checkpoint,
            (unsigned long long)probe->interrupted, (unsigned long long)probe->timestamp,
            (unsigned)probe->sequence);
        fflush(stdout);
        _Exit(0);
    }
    atomic_fetch_add(&probe->callbacks, 1);
}

static int run_interrupted(int port, const char *resume)
{
    struct segment_probe probe = {.narrow=true, .cut=resume==NULL, .resume=resume!=NULL};
    struct pdu_probe wire = {.detail=512};
    IedConnection connection = connect_peer_with_detail(port, &wire);
    IedClientError error;
    ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, reference, NULL);
    assert(error == IED_ERROR_OK && rcb && !ClientReportControlBlock_getRptEna(rcb));
    IedConnection_installReportHandler(connection, reference, "resegment", check_resegmented, &probe);
    if (resume) {
        unsigned long long completed, interrupted, timestamp;
        unsigned sequence;
        assert(sscanf(resume,"%llu,%llu,%llu,%u",&completed,&interrupted,&timestamp,&sequence)==4);
        assert(completed && interrupted != completed && sequence <= UINT16_MAX);
        probe.interrupted=interrupted; probe.timestamp=timestamp; probe.sequence=(uint16_t)sequence;
        uint8_t bytes[8];
        for (unsigned i=0;i<8;i++) bytes[7-i]=(uint8_t)(completed >> (8*i));
        MmsValue *cursor=MmsValue_newOctetString(8,8);
        MmsValue_setOctetString(cursor,bytes,8);
        ClientReportControlBlock_setEntryId(rcb,cursor); MmsValue_delete(cursor);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
        assert(error==IED_ERROR_OK);
    }
    ClientReportControlBlock_setRptEna(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
    assert(error==IED_ERROR_OK);
    uint64_t deadline=now_us()+3000000;
    while (now_us()<deadline && (probe.cut || atomic_load(&probe.callbacks)<2)) Thread_sleep(1);
    assert(probe.resume && atomic_load(&probe.callbacks)==2);
    IedConnection_release(connection,&error);
    assert(error==IED_ERROR_OK && atomic_load(&wire.report_seen));
    ClientReportControlBlock_destroy(rcb);
    IedConnection_destroy(connection);
    puts("UPSTREAM INTERRUPTED REPLAY PASS");
    return 0;
}

static int run_resegmented(int port)
{
    struct segment_probe observed = {0};
    for (unsigned phase = 0; phase < 2; phase++) {
        observed.narrow = phase != 0;
        atomic_store(&observed.callbacks, 0);
        struct pdu_probe wire = {.detail = phase ? 512 : 2048};
        IedConnection connection = connect_peer_with_detail(port, &wire);
        IedClientError error = IED_ERROR_OK;
        ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, reference, NULL);
        assert(error == IED_ERROR_OK && rcb);
        IedConnection_installReportHandler(connection, reference, "resegment", check_resegmented, &observed);
        ClientReportControlBlock_setRptEna(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
        assert(error == IED_ERROR_OK);
        uint64_t deadline = now_us() + 3000000;
        while (atomic_load(&observed.callbacks) < phase + 1 && now_us() < deadline) Thread_sleep(1);
        assert(atomic_load(&observed.callbacks) == phase + 1);
        IedConnection_release(connection, &error);
        assert(error == IED_ERROR_OK);
        ClientReportControlBlock_destroy(rcb);
        IedConnection_destroy(connection);
        assert(atomic_load(&wire.initiate_seen) && atomic_load(&wire.report_seen));
    }
    puts("UPSTREAM BRCB RESEGMENT PASS");
    return 0;
}

static void branch_report(void *context, ClientReport report)
{
    (void)context;
    unsigned index = atomic_load(&received);
    assert(index < 3);
    MmsValue *data = ClientReport_getDataSetValues(report);
    assert(data && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1);
    MmsValue *item = MmsValue_getElement(data, 0);
    assert(item && MmsValue_getType(item) == MMS_STRUCTURE && MmsValue_getArraySize(item) == 2);
    MmsValue *first = MmsValue_getElement(item, 0), *second = MmsValue_getElement(item, 1);
    assert(first && MmsValue_getType(first) == MMS_UNSIGNED && MmsValue_toUint32(first) == (index ? 30u : 3u));
    assert(second && MmsValue_getType(second) == MMS_UNSIGNED && MmsValue_toUint32(second) == 1);
    assert(ClientReport_hasConfRev(report) && ClientReport_getConfRev(report) == 8);
    assert(ClientReport_hasDataSetName(report) && !strcmp(ClientReport_getDataSetName(report), "LD0/LLN0$branches"));
    assert(ClientReport_hasReasonForInclusion(report) && ClientReport_getReasonForInclusion(report, 0)
        == (index == 1 ? IEC61850_REASON_DATA_CHANGE : IEC61850_REASON_GI));
    atomic_fetch_add(&received, 1);
}

static void write_branch_element(IedConnection connection, int index, uint32_t number)
{
    MmsValue *value = MmsValue_newUnsignedFromUint32(number);
    assert(value);
    MmsError error = MMS_ERROR_NONE;
    MmsDataAccessError result = MmsConnection_writeArrayElements(IedConnection_getMmsConnection(connection),
        &error, "LD0", "MMXU1$ST$Obj$Nested$Public", index, 0, value);
    MmsValue_delete(value);
    assert(error == MMS_ERROR_NONE && result == DATA_ACCESS_ERROR_SUCCESS);
}

static uint8_t branch_cursor[8], branch_change_entry[8];
static uint64_t branch_change_time;
static uint16_t branch_change_sequence;

static void buffered_branch_report(void *context, ClientReport report)
{
    bool replay = context != NULL;
    unsigned index = atomic_load(&received);
    assert(index < (replay ? 1u : 2u));
    bool gi = !replay && index == 0;
    MmsValue *data = ClientReport_getDataSetValues(report);
    assert(data && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1);
    MmsValue *item = MmsValue_getElement(data, 0);
    assert(item && MmsValue_getType(item) == MMS_STRUCTURE && MmsValue_getArraySize(item) == 2);
    MmsValue *first = MmsValue_getElement(item, 0), *second = MmsValue_getElement(item, 1);
    assert(first && MmsValue_getType(first) == MMS_UNSIGNED && MmsValue_toUint32(first) == (gi ? 30u : 40u));
    assert(second && MmsValue_getType(second) == MMS_UNSIGNED && MmsValue_toUint32(second) == 1);
    assert(ClientReport_hasReasonForInclusion(report) && ClientReport_getReasonForInclusion(report, 0)
        == (gi ? IEC61850_REASON_GI : IEC61850_REASON_DATA_CHANGE));
    MmsValue *entry = ClientReport_getEntryId(report);
    assert(entry && MmsValue_getType(entry) == MMS_OCTET_STRING && MmsValue_getOctetStringSize(entry) == 8);
    const uint8_t *id = MmsValue_getOctetStringBuffer(entry);
    assert(ClientReport_hasSeqNum(report) && ClientReport_hasTimestamp(report));
    if (gi) memcpy(branch_cursor, id, 8);
    else if (replay) {
        assert(!memcmp(branch_change_entry, id, 8));
        assert(branch_change_time == ClientReport_getTimestamp(report));
        assert(branch_change_sequence == ClientReport_getSeqNum(report));
    } else {
        assert(memcmp(branch_cursor, id, 8));
        memcpy(branch_change_entry, id, 8);
        branch_change_time = ClientReport_getTimestamp(report);
        branch_change_sequence = ClientReport_getSeqNum(report);
    }
    atomic_fetch_add(&received, 1);
}

static void run_buffered_branch(int port)
{
    const char *ref = "LD0/LLN0.BR.b";
    for (unsigned phase = 0; phase < 2; phase++) {
        IedConnection connection = connect_peer(port);
        IedClientError error = IED_ERROR_OK;
        ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, ref, NULL);
        assert(error == IED_ERROR_OK && rcb && !ClientReportControlBlock_getRptEna(rcb));
        if (phase) {
            MmsValue *cursor = MmsValue_newOctetString(8, 8);
            assert(cursor);
            MmsValue_setOctetString(cursor, branch_cursor, 8);
            ClientReportControlBlock_setEntryId(rcb, cursor);
            MmsValue_delete(cursor);
            IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_ENTRY_ID, true);
        } else {
            ClientReportControlBlock_setPurgeBuf(rcb, true);
            IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_PURGE_BUF, true);
        }
        assert(error == IED_ERROR_OK);
        atomic_store(&received, 0);
        IedConnection_installReportHandler(connection, ref, "branch-buffer", buffered_branch_report,
            phase ? &branch_cursor : NULL);
        ClientReportControlBlock_setRptEna(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
        assert(error == IED_ERROR_OK);
        if (!phase) {
            ClientReportControlBlock_setGI(rcb, true);
            IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true);
            assert(error == IED_ERROR_OK);
            wait_reports(1, NULL);
            write_branch_element(connection, 2, 40);
        }
        wait_reports(phase ? 1 : 2, NULL);
        IedConnection_release(connection, &error);
        assert(error == IED_ERROR_OK);
        ClientReportControlBlock_destroy(rcb);
        IedConnection_destroy(connection);
    }
}

static int run_branch(int port)
{
    const char *ref = "LD0/LLN0.RP.r";
    IedConnection connection = connect_peer(port);
    IedClientError error = IED_ERROR_OK;
    ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, ref, NULL);
    assert(error == IED_ERROR_OK && rcb && ClientReportControlBlock_getConfRev(rcb) == 7);
    report_directory(connection,"LD0","LLN0$RP$r",NULL,false);
    readonly_report_field(connection,"LD0","LLN0$RP$r$ConfRev",MmsValue_newUnsignedFromUint32(99));
    readonly_report_field(connection,"LD0","LLN0$RP$r$SqNum",MmsValue_newUnsignedFromUint32(42));
    ClientReportControlBlock_setResv(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RESV, true);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_setDataSetReference(rcb, "LD0/LLN0$branches");
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_DATSET, true);
    assert(error == IED_ERROR_OK);
    IedConnection_installReportHandler(connection, ref, "LD0/LLN0$RP$r", branch_report, NULL);
    ClientReportControlBlock_setRptEna(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_setGI(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true);
    assert(error == IED_ERROR_OK);
    wait_reports(1, NULL);
    write_branch_element(connection, 2, 30);
    wait_reports(2, NULL);
    write_branch_element(connection, 1, 20);
    /* GI fences the preceding write. The next report must be GI, with no change report
       for the unselected middle element. */
    ClientReportControlBlock_setGI(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true);
    assert(error == IED_ERROR_OK);
    wait_reports(3, NULL);
    IedConnection_release(connection, &error);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_destroy(rcb);
    IedConnection_destroy(connection);
    run_buffered_branch(port);
    puts("UPSTREAM BRANCH REPORT PASS confrev=8 gi=2 dchg=1 unselected=0 replay=1");
    return 0;
}

static void expect_scalar_set(MmsValue *data, uint32_t expected)
{
    assert(data && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1);
    MmsValue *item = MmsValue_getElement(data, 0);
    assert(item && MmsValue_getType(item) == MMS_UNSIGNED && MmsValue_toUint32(item) == expected);
}

static void migrated_report(void *context, ClientReport report)
{
    (void)context;
    expect_scalar_set(ClientReport_getDataSetValues(report), 3);
    assert(ClientReport_hasConfRev(report) && ClientReport_getConfRev(report) == 9);
    assert(ClientReport_hasDataSetName(report) && !strcmp(ClientReport_getDataSetName(report), "LD0/LLN0$moved"));
    assert(ClientReport_hasReasonForInclusion(report)
        && ClientReport_getReasonForInclusion(report, 0) == IEC61850_REASON_GI);
    atomic_fetch_add(&received, 1);
}

static int run_set_move(int port, bool migrated, const char *marker)
{
    const char *ref = "LD0/LLN0.RP.r";
    const char *set = migrated ? "LD0/LLN0$moved" : "LD0/LLN0$scalar";
    IedConnection connection = connect_peer(port);
    IedClientError error = IED_ERROR_OK;
    ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, ref, NULL);
    assert(error == IED_ERROR_OK && rcb && ClientReportControlBlock_getConfRev(rcb) == (migrated ? 9u : 7u));
    assert(!strcmp(ClientReportControlBlock_getDataSetReference(rcb), set));
    MmsConnection mms = IedConnection_getMmsConnection(connection);
    MmsError mms_error = MMS_ERROR_NONE;
    MmsValue *value = MmsConnection_readVariable(mms, &mms_error, "LD0", "LLN0$LG$shared$DatSet");
    assert(mms_error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_VISIBLE_STRING);
    assert(!strcmp(MmsValue_toString(value), set));
    MmsValue_delete(value);
    value = MmsConnection_readVariable(mms, &mms_error, "LD0", "LLN0$LG$shared$LogRef");
    assert(mms_error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_VISIBLE_STRING);
    assert(!strcmp(MmsValue_toString(value), "LD0/LLN0$journal"));
    MmsValue_delete(value);
    value = MmsConnection_readNamedVariableListValues(mms, &mms_error, "LD0", set + 4, false);
    assert(mms_error == MMS_ERROR_NONE);
    expect_scalar_set(value, migrated ? 3u : 2u);
    MmsValue_delete(value);
    if (migrated) {
        value = MmsConnection_readNamedVariableListValues(mms, &mms_error, "LD0", "LLN0$scalar", false);
        assert(mms_error != MMS_ERROR_NONE && !value);
        ClientReportControlBlock_setResv(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RESV, true);
        assert(error == IED_ERROR_OK);
        IedConnection_installReportHandler(connection, ref, "LD0/LLN0$RP$r", migrated_report, NULL);
        ClientReportControlBlock_setRptEna(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
        assert(error == IED_ERROR_OK);
        ClientReportControlBlock_setGI(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true);
        assert(error == IED_ERROR_OK);
        wait_reports(1, NULL);
        ClientReportControlBlock_setRptEna(rcb, false);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
        assert(error == IED_ERROR_OK);
        ClientReportControlBlock_setResv(rcb, false);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RESV, true);
        assert(error == IED_ERROR_OK);
    }
    IedConnection_release(connection, &error);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_destroy(rcb);
    IedConnection_destroy(connection);
    puts(marker);
    return 0;
}

static void moved_buffered_report(void *context, ClientReport report)
{
    (void)context;
    MmsValue *data = ClientReport_getDataSetValues(report);
    assert(data && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1);
    MmsValue *item = MmsValue_getElement(data, 0);
    assert(item && MmsValue_getType(item) == MMS_BOOLEAN && !MmsValue_getBoolean(item));
    assert(ClientReport_hasConfRev(report) && ClientReport_getConfRev(report) == 2);
    assert(ClientReport_hasDataSetName(report) && !strcmp(ClientReport_getDataSetName(report), "ILD0/LLN0$moved"));
    assert(ClientReport_hasReasonForInclusion(report)
        && ClientReport_getReasonForInclusion(report, 0) == IEC61850_REASON_GI);
    atomic_fetch_add(&received, 1);
}

static int run_buffered_move(int port)
{
    reference = renamed_reference;
    IedConnection connection = connect_peer(port);
    IedClientError error = IED_ERROR_OK;
    ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, reference, NULL);
    assert(error == IED_ERROR_OK && rcb && !ClientReportControlBlock_getRptEna(rcb));
    assert(ClientReportControlBlock_getConfRev(rcb) == 2);
    assert(!strcmp(ClientReportControlBlock_getDataSetReference(rcb), "ILD0/LLN0$moved"));
    IedConnection_installReportHandler(connection, reference, "profile", moved_buffered_report, NULL);
    ClientReportControlBlock_setRptEna(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_setGI(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true);
    assert(error == IED_ERROR_OK);
    wait_reports(1, NULL);
    IedConnection_release(connection, &error);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_destroy(rcb);
    IedConnection_destroy(connection);
    puts("UPSTREAM BRCB MOVE PASS");
    return 0;
}

static int run_buffered_rename(int port)
{
    IedConnection connection = connect_peer(port);
    IedClientError error = IED_ERROR_OK;
    ClientReportControlBlock old = IedConnection_getRCBValues(connection, &error, reference, NULL);
    assert(error != IED_ERROR_OK && !old);
    report_directory(connection,"ILD0","LLN0$BR$renamed","LLN0$BR$b",true);
    reference = renamed_reference;
    ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, reference, NULL);
    assert(error == IED_ERROR_OK && rcb && !ClientReportControlBlock_getRptEna(rcb));
    assert(ClientReportControlBlock_getConfRev(rcb) == 1);
    uint8_t previous[8] = {0, 0, 0, 0, 0, 0, 0, 14};
    MmsValue *cursor = MmsValue_newOctetString(8, 8);
    assert(cursor);
    MmsValue_setOctetString(cursor, previous, 8);
    ClientReportControlBlock_setEntryId(rcb, cursor);
    MmsValue_delete(cursor);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_ENTRY_ID, true);
    assert(error == IED_ERROR_OK);
    atomic_store(&base, 15);
    IedConnection_installReportHandler(connection, reference, "profile", report, NULL);
    ClientReportControlBlock_setRptEna(rcb, true);
    IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true);
    assert(error == IED_ERROR_OK);
    wait_reports(3, NULL);
    IedConnection_release(connection, &error);
    assert(error == IED_ERROR_OK);
    ClientReportControlBlock_destroy(rcb);
    IedConnection_destroy(connection);
    puts("UPSTREAM BRCB RENAME PASS");
    return 0;
}

static unsigned size(const char *text)
{
    char *end = NULL; unsigned long value = strtoul(text, &end, 10);
    assert(!*end && (value == 8 || value == 1024 || value == 16384));
    return (unsigned)value;
}

static void indexed_scl_reports(IedConnection client, bool edition_one)
{
    const char *refs[] = {"ILD0/LLN0.RP.r01", "ILD0/LLN0.RP.r02",
                          "ILD0/LLN0.BR.b01", "ILD0/LLN0.BR.b02"};
    for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
        IedClientError error;
        ClientReportControlBlock rcb = IedConnection_getRCBValues(client, &error, refs[i], NULL);
        bool buffered = i >= 2;
        assert(error == IED_ERROR_OK && rcb);
        assert(ClientReportControlBlock_getConfRev(rcb) == (buffered ? 9u : 5u));
        assert(!strcmp(ClientReportControlBlock_getDataSetReference(rcb), "ILD0/LLN0$set"));
        assert(ClientReportControlBlock_getTrgOps(rcb) == (TRG_OPT_DATA_CHANGED | (edition_one ? 0 : TRG_OPT_GI)));
        assert(ClientReportControlBlock_getOptFlds(rcb) == (buffered && !edition_one ? RPT_OPT_BUFFER_OVERFLOW : 0));
        ClientReportControlBlock_destroy(rcb);
    }
    report_schema(client, "ILD0", "LLN0$RP$r01", "LLN0$RP$r", false, !edition_one, !edition_one);
    report_schema(client, "ILD0", "LLN0$BR$b01", "LLN0$BR$b", true, !edition_one, !edition_one);
}

static atomic_uint live_count;

static void live_report(void *ctx, ClientReport r)
{
    (void)ctx;
    MmsValue *values=ClientReport_getDataSetValues(r);
    assert(!strcmp(ClientReport_getRptId(r),"live") && values && MmsValue_getArraySize(values)==1);
    MmsValue *v=MmsValue_getElement(values,0);
    assert(v && MmsValue_getType(v)==MMS_BOOLEAN && !MmsValue_getBoolean(v));
    assert(ClientReport_getReasonForInclusion(r,0)==IEC61850_REASON_GI);
    atomic_fetch_add(&live_count,1);
}

static int delivery(int port)
{
    uint64_t saved[16]={0};
    timestamps=saved;
    for(unsigned phase=0;phase<2;++phase) {
        IedConnection c=connect_peer(port);
        atomic_store(&received,0);
        atomic_store(&base,phase?13:1);
        IedConnection_installReportHandler(c,reference,"profile",report,NULL);
        IedConnection_installReportHandler(c,"ILD0/LLN0.RP.r","live",live_report,NULL);
        owner_write(c,"LLN0$RP$r$Resv",MmsValue_newBoolean(true),true);
        owner_write(c,"LLN0$RP$r$RptEna",MmsValue_newBoolean(true),true);
        owner_write(c,"LLN0$RP$r$GI",MmsValue_newBoolean(true),true);
        for(unsigned i=0;i<3000 && atomic_load(&live_count)==phase;++i) Thread_sleep(1);
        assert(atomic_load(&live_count)==phase+1);
        if(phase) owner_seek(c,12,true);
        owner_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(true),true);
        wait_reports(phase?4:16,NULL);
        if(phase) {
            owner_write(c,"LLN0$BR$b$GI",MmsValue_newBoolean(true),true);
            wait_reports(5,NULL);
        }
        IedConnection_close(c);
        IedConnection_destroy(c);
        assert(atomic_load(&received)==(phase?5u:16u) && atomic_load(&live_count)==phase+1);
    }
    timestamps=NULL;
    puts("REPORT DELIVERY PASS");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3 && argc != 5) return 2;
    char *end = NULL; long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    if (argc == 3) {
        if (!strcmp(argv[2],"--delivery")) return delivery((int)port);
        if (!strcmp(argv[2], "--indexed-1") || !strcmp(argv[2], "--indexed-2")) {
            IedConnection client = connect_peer((int)port);
            indexed_scl_reports(client, !strcmp(argv[2], "--indexed-1"));
            IedConnection_destroy(client);
            puts("UPSTREAM REPORT EDITION PASS");
            return 0;
        }
        if (!strcmp(argv[2], "--default-schema")) {
            IedConnection client = connect_peer((int)port);
            report_directory(client,"ILD0","LLN0$RP$r",NULL,false);
            report_directory(client,"ILD0","LLN0$BR$b",NULL,true);
            IedConnection_destroy(client);
            puts("UPSTREAM REPORT EDITION PASS");
            return 0;
        }
        if (!strncmp(argv[2], "--edition-",10) && strlen(argv[2])==12) {
            IedConnection client=connect_peer((int)port);
            bool owner=argv[2][10]=='1', reservation=argv[2][11]=='1';
            report_schema(client,"ILD0","LLN0$RP$r",NULL,false,owner,reservation);
            report_schema(client,"ILD0","LLN0$BR$b",NULL,true,owner,reservation);
            report_read_group(client,owner,reservation);
            report_component_writes(client,"LLN0$RP$r",false);
            report_component_writes(client,"LLN0$BR$b",true);
            IedConnection_destroy(client);
            puts("UPSTREAM REPORT EDITION PASS");
            return 0;
        }
        if (!strcmp(argv[2], "--identifier-limit")) return report_identifier_limit((int)port);
        if (!strcmp(argv[2], "--collision")) return report_collision((int)port);
        if (!strcmp(argv[2], "--branch")) return run_branch((int)port);
        if (!strcmp(argv[2], "--resegment")) return run_resegmented((int)port);
        if (!strcmp(argv[2], "--cut-segment")) return run_interrupted((int)port, NULL);
        if (!strncmp(argv[2], "--resume-segment=", 17)) return run_interrupted((int)port, argv[2]+17);
        if (!strcmp(argv[2], "--before-move")) return run_set_move((int)port, false, "UPSTREAM SET MOVE BEFORE PASS");
        if (!strcmp(argv[2], "--after-move")) return run_set_move((int)port, true, "UPSTREAM SET MOVE AFTER PASS");
        if (!strcmp(argv[2], "--after-reinstall")) return run_set_move((int)port, true, "UPSTREAM SET REINSTALL PASS");
        if (!strcmp(argv[2], "--buffered-move")) return run_buffered_move((int)port);
        if (!strcmp(argv[2], "--buffered-rename")) return run_buffered_rename((int)port);
        return 2;
    }
    bool soak = argc == 5 && !strcmp(argv[2], "--budget");
    if (argc == 5) {
        pressure = soak || !strcmp(argv[2], "--pressure");
        kernel_pressure = !strcmp(argv[2], "--kernel");
        if (strcmp(argv[2], "--load") && !pressure && !kernel_pressure) return 2;
        load = true; history = size(argv[3]); pending = size(argv[4]); total = history + pending + (pressure ? 1 : 0);
    }
    timestamps = calloc(total, sizeof(*timestamps)); assert(timestamps);
    IedConnection observer = load ? connect_peer((int)port) : NULL;
    uint64_t initial_us = 0, resume_us = 0, gi_us = 0;
    for (unsigned phase = 0; phase < 2; phase++) {
        IedClientError error = IED_ERROR_OK;
        struct pdu_probe probe = {.detail = phase ? 512 : 2048};
        IedConnection connection = connect_peer_with_detail((int)port, load ? NULL : &probe);
        ClientReportControlBlock rcb = IedConnection_getRCBValues(connection, &error, reference, NULL);
        assert(error == IED_ERROR_OK && rcb && !ClientReportControlBlock_getRptEna(rcb));
        atomic_store(&received, 0); atomic_store(&base, phase ? total - 3 : 1);
        IedConnection_installReportHandler(connection, reference, "profile", report, NULL);
        if (phase) {
            uint8_t bytes[8] = {0};
            for (unsigned i = 0; i < 8; i++) bytes[7-i] = (uint8_t)((uint64_t)(total-4) >> (i*8));
            MmsValue *cursor = MmsValue_newOctetString(8, 8); assert(cursor);
            MmsValue_setOctetString(cursor, bytes, 8);
            ClientReportControlBlock_setEntryId(rcb, cursor); MmsValue_delete(cursor);
            IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_ENTRY_ID, true); assert(error == IED_ERROR_OK);
        }
        IedConnection contender=NULL;
        if(!load && phase==0) {
            contender=connect_peer((int)port);
            readonly_brcb_fields(contender);
            unowned_seek_refusal(contender,7);
            unowned_seek_refusal(contender,8);
            owner_write(connection,"LLN0$BR$b$DatSet",MmsValue_newVisibleString("ILD0/LLN0$set"),true);
            refused_contender(contender);
        }
        uint64_t begin = now_us();
        ClientReportControlBlock_setRptEna(rcb, true);
        IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_RPT_ENA, true); assert(error == IED_ERROR_OK);
        wait_reports(phase ? 4 : total, observer);
        if (phase) resume_us = now_us() - begin; else initial_us = now_us() - begin;
        if (phase) {
            begin = now_us();
            ClientReportControlBlock_setGI(rcb, true);
            IedConnection_setRCBValues(connection, &error, rcb, RCB_ELEMENT_GI, true); assert(error == IED_ERROR_OK);
            wait_reports(5, observer);
            gi_us = now_us() - begin;
        }
        if(contender) {
            refused_contender(contender);
            owner_write(connection,"LLN0$BR$b$RptEna",MmsValue_newBoolean(false),true);
            owner_write(connection,"LLN0$BR$b$ResvTms",MmsValue_newIntegerFromInt32(0),true);
            owner_seek(contender,12,true);
            readonly_brcb_fields(contender);
            MmsError checkpoint_error;
            MmsValue *checkpoint=MmsConnection_readVariable(IedConnection_getMmsConnection(contender),
                &checkpoint_error,"ILD0","LLN0$BR$b$EntryID");
            const uint8_t expected[8]={0,0,0,0,0,0,0,12};
            assert(checkpoint_error==MMS_ERROR_NONE && checkpoint && MmsValue_getType(checkpoint)==MMS_OCTET_STRING
                && MmsValue_getOctetStringSize(checkpoint)==8 && !memcmp(MmsValue_getOctetStringBuffer(checkpoint),expected,8));
            MmsValue_delete(checkpoint);
            refused_contender(connection);
            owner_write(contender,"LLN0$BR$b$ResvTms",MmsValue_newIntegerFromInt32(0),true);
            IedConnection_release(contender,&error); assert(error==IED_ERROR_OK);
            IedConnection_destroy(contender);
            puts("UPSTREAM BRCB ASSOCIATION HANDOVER PASS");
        }
        IedConnection_release(connection, &error); assert(error == IED_ERROR_OK);
        ClientReportControlBlock_destroy(rcb); IedConnection_destroy(connection);
        if (!load && CONFIG_MMS_RAW_MESSAGE_LOGGING) {
            assert(atomic_load(&probe.initiate_seen) && atomic_load(&probe.report_seen));
            printf("UPSTREAM REPORT PDU PASS phase=%u detail=%d\n", phase, probe.detail);
        }
    }
    if (soak) {
        uint64_t longest = 0;
        uint64_t start = now_us();
        for (unsigned cycle = 0; cycle < 12; ++cycle) {
            IedClientError error = IED_ERROR_OK;
            IedConnection_release(observer, &error);
            assert(error == IED_ERROR_OK);
            IedConnection_destroy(observer);
            uint64_t reconnect = now_us();
            observer = connect_peer((int)port);
            observer_service(observer, false);
            uint64_t elapsed = now_us() - reconnect;
            if (elapsed > longest) longest = elapsed;
            uint64_t until = now_us() + 5000000;
            do {
                observer_service(observer, false);
                observer_service(observer, true);
            } while (now_us() < until);
        }
        assert(read_max <= 250000 && schema_max <= 250000 && longest <= 1000000);
        assert(resume_us <= 500000 && initial_us <= 30000000);
        printf("BUDGET CLIENT cycles=12 elapsed_us=%llu connect_read_max_us=%llu\n",
               (unsigned long long)(now_us() - start), (unsigned long long)longest);
    }
    if (observer) {
        IedClientError error = IED_ERROR_OK;
        IedConnection_release(observer, &error); assert(error == IED_ERROR_OK);
        IedConnection_destroy(observer);
    }
    free(timestamps);
    if (pressure) assert(seen_true);
    if (load) {
        printf("UPSTREAM_OWNED_LOAD_RESULT history=%u pending=%u initial=%u resumed=4 gi=1 release=3 initial_us=%llu resume_us=%llu gi_us=%llu reads=%llu read_sum_us=%llu read_max_us=%llu schemas=%llu schema_sum_us=%llu schema_max_us=%llu consumer_hold_us=%llu overflows=%u\n",
            history, pending, total, (unsigned long long)initial_us, (unsigned long long)resume_us, (unsigned long long)gi_us,
            (unsigned long long)reads, (unsigned long long)read_sum, (unsigned long long)read_max,
            (unsigned long long)schemas, (unsigned long long)schema_sum, (unsigned long long)schema_max,
            (unsigned long long)atomic_load(&consumer_hold_us), atomic_load(&overflows));
        puts("UPSTREAM OWNED LOAD PASS");
    } else puts("UPSTREAM OWNED REPORT PASS initial=16 resumed=4 gi=1 entryid=1 sequence=1 timestamp=1 release=2");
    return 0;
}
