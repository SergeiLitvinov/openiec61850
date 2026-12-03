/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-API consumer; no upstream implementation code is included. */
#include "goose_receiver.h"
#include "goose_publisher.h"
#include "goose_subscriber.h"
#include "sv_subscriber.h"
#include "sv_publisher.h"
#include "hal_ethernet.h"
#include "mms_value.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef PUBLISH_ONLY
static unsigned goose_count, sv_count, curve_count, manual_count;
static unsigned batch_index, batch_asdu, total_asdus, filtered, smpmod_refused, mode8_asdus;
static char batch_frame;
static unsigned changed_asdus;
/* Controlled wall time for the offline publisher; transport deadlines use monotonic time. */
static uint64_t wall_time_ms;
uint64_t __wrap_Hal_getTimeInMs(void)
{
    return wall_time_ms;
}
#endif
static const unsigned batch_sizes[]={1,2,6,8};
static const unsigned batch_rates[]={4000,4800,14400,12800};

/* Capture the real publisher's output at the Ethernet HAL boundary. */
static uint8_t capture_socket;

void __wrap_Ethernet_getInterfaceMACAddress(const char *interface_id, uint8_t *address)
{
    const uint8_t source[]={2,0,0,0,0,1};
    assert(!strcmp(interface_id,"offline"));
    memcpy(address,source,sizeof source);
}

EthernetSocket __wrap_Ethernet_createSocket(const char *interface_id, uint8_t *destination)
{
    assert(!strcmp(interface_id,"offline") && destination);
    return (EthernetSocket)&capture_socket;
}

void __wrap_Ethernet_destroySocket(EthernetSocket socket)
{
    assert(socket==(EthernetSocket)&capture_socket);
}

void __wrap_Ethernet_sendPacket(EthernetSocket socket, uint8_t *buffer, int size)
{
    assert(socket==(EthernetSocket)&capture_socket && size>0 && size<=1518);
    for(int i=0;i<size;i++) printf("%02x",(unsigned)buffer[i]);
    puts("");
}

static void publish_goose_frames(unsigned vid, unsigned priority, int first_tag, unsigned flags, char *identifier)
{
    CommParameters parameters = {.appId=1, .vlanId=vid, .vlanPriority=priority,
                                 .dstAddress={1,12,205,1,0,1}};
    LinkedList values=LinkedList_create();
    MmsValue *value=MmsValue_newBoolean(true);
    assert(values && value);
    LinkedList_add(values,value);
    for (int tagged=first_tag; tagged<=1; tagged++) {
        GoosePublisher publisher=GoosePublisher_createEx(&parameters,"offline",tagged!=0);
        assert(publisher);
        GoosePublisher_setGoCbRef(publisher,"LD/LLN0$GO$tx");
        GoosePublisher_setDataSetRef(publisher,"LD/LLN0$set");
        if(identifier) GoosePublisher_setGoID(publisher,identifier);
        GoosePublisher_setConfRev(publisher,1);
        GoosePublisher_setSimulation(publisher,(flags&1)!=0);
        GoosePublisher_setNeedsCommission(publisher,(flags&2)!=0);
        GoosePublisher_setStNum(publisher,1+flags);
        GoosePublisher_setTimeAllowedToLive(publisher,250);
        assert(GoosePublisher_publish(publisher,values)==0);
        GoosePublisher_destroy(publisher);
    }
    LinkedList_destroyStatic(values);
    MmsValue_delete(value);
}

static void publish_sv_batch(unsigned batch, bool tagged, uint32_t revision, bool mode, unsigned vid, unsigned priority)
{
    CommParameters parameters={
        .appId=0x4001, .vlanId=vid, .vlanPriority=priority,
        .dstAddress={1,12,205,4,0,1}
    };
    SVPublisher publisher=SVPublisher_createEx(&parameters,"offline",tagged);
    assert(publisher);
    unsigned rate=batch_rates[batch];
    SVPublisher_ASDU asdus[8];
    int values[8], qualities[8];
    for(unsigned index=0;index<batch_sizes[batch];index++){
        SVPublisher_ASDU asdu=SVPublisher_addASDU(publisher,"txn-batch",NULL,revision);
        assert(asdu);
        asdus[index]=asdu;
        values[index]=SVPublisher_ASDU_addINT32(asdu);
        qualities[index]=SVPublisher_ASDU_addQuality(asdu);
        SVPublisher_ASDU_setSmpCnt(asdu,(rate-1+index)%rate);
        SVPublisher_ASDU_setSmpRate(asdu,rate);
        if(mode) SVPublisher_ASDU_setSmpMod(asdu,1);
    }
    SVPublisher_setupComplete(publisher);
    for(unsigned index=0;index<batch_sizes[batch];index++){
        SVPublisher_ASDU_setINT32(asdus[index],values[index],-50-(int)index);
        SVPublisher_ASDU_setQuality(asdus[index],qualities[index],0x800);
        SVPublisher_ASDU_setSmpSynch(asdus[index],0);
    }
    SVPublisher_publish(publisher);
    SVPublisher_destroy(publisher);
}
#ifndef PUBLISH_ONLY
static void publish_sv_scalars(void)
{
    CommParameters params={.appId=0x4001,.dstAddress={1,12,205,4,0,1}};
    SVPublisher pub=SVPublisher_createEx(&params,"offline",false);
    assert(pub);
    SVPublisher_ASDU a=SVPublisher_addASDU(pub,"scalars",NULL,1);
    assert(a);
    int tiny=SVPublisher_ASDU_addINT8(a);
    int current=SVPublisher_ASDU_addINT32(a);
    int wide=SVPublisher_ASDU_addINT64(a);
    int single=SVPublisher_ASDU_addFLOAT(a);
    int dbl=SVPublisher_ASDU_addFLOAT64(a);
    int utc=SVPublisher_ASDU_addTimestamp(a);
    int quality=SVPublisher_ASDU_addQuality(a);
    /* Byte fixtures for fields without a dedicated pinned publisher constructor. */
    const uint8_t packed[]={
        0x80,0x01, 0xab, 0xfe,0xdc, 0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,
        0x80,0,1, 0xff,0xff,0xff
    };
    int byte_offsets[sizeof packed];
    for(size_t i=0;i<sizeof packed;i++) byte_offsets[i]=SVPublisher_ASDU_addINT8(a);
    SVPublisher_setupComplete(pub);
    SVPublisher_ASDU_setINT8(a,tiny,-128);
    SVPublisher_ASDU_setINT32(a,current,-10);
    SVPublisher_ASDU_setINT64(a,wide,INT64_MIN+123);
    SVPublisher_ASDU_setFLOAT(a,single,-0.0f);
    uint64_t bits=UINT64_C(0x7ff8123456789abc);
    double nan_value;
    memcpy(&nan_value,&bits,sizeof bits);
    SVPublisher_ASDU_setFLOAT64(a,dbl,nan_value);
    Timestamp time={.val={1,2,3,4,5,6,7,0x93}};
    SVPublisher_ASDU_setTimestamp(a,utc,time);
    SVPublisher_ASDU_setQuality(a,quality,0x1801);
    for(size_t i=0;i<sizeof packed;i++) {
        int8_t octet;
        memcpy(&octet,&packed[i],sizeof octet);
        SVPublisher_ASDU_setINT8(a,byte_offsets[i],octet);
    }
    SVPublisher_publish(pub);
    SVPublisher_destroy(pub);
}

static void sv_scalars(SVSubscriber subscriber,void *context,SVSubscriber_ASDU a)
{
    (void)subscriber;
    assert(!strcmp(SVSubscriber_ASDU_getSvId(a),"scalars") && SVSubscriber_ASDU_getDataSize(a)==60);
    assert(SVSubscriber_ASDU_getINT8(a,0)==127 && SVSubscriber_ASDU_getINT32(a,1)==-14);
    assert(SVSubscriber_ASDU_getINT64(a,5)==INT64_MAX-321);
    float single=SVSubscriber_ASDU_getFLOAT32(a,13);
    double dbl=SVSubscriber_ASDU_getFLOAT64(a,17);
    uint32_t fbits; uint64_t dbits;
    memcpy(&fbits,&single,sizeof fbits);
    memcpy(&dbits,&dbl,sizeof dbits);
    assert(fbits==UINT32_C(0x7fc04321) && dbits==UINT64_C(0x8000000000000000));
    Timestamp time=SVSubscriber_ASDU_getTimestamp(a,25);
    const uint8_t expected[]={8,7,6,5,4,3,2,0x51};
    assert(!memcmp(time.val,expected,8) && SVSubscriber_ASDU_getQuality(a,33)==0x801);
    assert(SVSubscriber_ASDU_getINT16(a,37)==INT16_MIN);
    assert(SVSubscriber_ASDU_getINT8U(a,39)==UINT8_MAX);
    assert(SVSubscriber_ASDU_getINT16U(a,40)==UINT16_C(0x8123));
    assert(SVSubscriber_ASDU_getINT32U(a,42)==UINT32_C(0xfedcba98));
    assert(SVSubscriber_ASDU_getINT64U(a,46)==UINT64_C(0x89abcdef01234567));
    /* The subscriber has no 24-bit getter. Read the six octets independently. */
    const uint8_t packed24[]={0x7f,0xff,0xff, 0x81,0x23,0x45};
    for(int i=0;i<6;i++) assert(SVSubscriber_ASDU_getINT8U(a,54+i)==packed24[i]);
    (*(unsigned *)context)++;
}

static void publish_sv_metadata(void)
{
    CommParameters params={.appId=0x4001,.dstAddress={1,12,205,4,0,1}};
    for(unsigned sync=0;sync<256;sync++) {
        SVPublisher pub=SVPublisher_createEx(&params,"offline",false);
        assert(pub);
        SVPublisher_ASDU rows[4];
        int offsets[4];
        for(unsigned i=0;i<4;i++) {
            rows[i]=SVPublisher_addASDU(pub,"meta",i&1?"LD/LLN0$set":NULL,1);
            assert(rows[i]);
            offsets[i]=SVPublisher_ASDU_addINT32(rows[i]);
            if(i&2) SVPublisher_ASDU_enableRefrTm(rows[i]);
            if(i&1) {
                uint8_t identity[8]={0};
                if(i==3) {
                    identity[0]=0x80;
                    identity[6]=(uint8_t)sync;
                    identity[7]=0xff;
                }
                SVPublisher_ASDU_setGmIdentity(rows[i],identity);
            }
        }
        SVPublisher_setupComplete(pub);
        for(unsigned i=0;i<4;i++) {
            SVPublisher_ASDU_setSmpCnt(rows[i],i);
            SVPublisher_ASDU_setSmpSynch(rows[i],sync);
            SVPublisher_ASDU_setINT32(rows[i],offsets[i],100+i);
            Timestamp time={.val={0,0,0,1,0x80,0,0,(uint8_t)(0x10+i)}};
            if(i&2) SVPublisher_ASDU_setRefrTmByTimestamp(rows[i],&time);
        }
        SVPublisher_publish(pub);
        SVPublisher_destroy(pub);
    }
}

static void publish_mixed_sv(void)
{
    CommParameters params={.appId=0x4001,.dstAddress={1,12,205,4,0,1}};
    SVPublisher pub=SVPublisher_createEx(&params,"offline",false);
    SVPublisher_ASDU rows[4];
    int offsets[4];
    const uint16_t counts[]={3999,100,0,101};
    assert(pub);
    for(unsigned i=0;i<4;i++) {
        rows[i]=SVPublisher_addASDU(pub,i%2?"stream-B":"stream-A","LD/LLN0$set",1);
        assert(rows[i]);
        offsets[i]=SVPublisher_ASDU_addINT32(rows[i]);
    }
    SVPublisher_setupComplete(pub);
    for(unsigned i=0;i<4;i++) {
        SVPublisher_ASDU_setSmpCnt(rows[i],counts[i]);
        SVPublisher_ASDU_setINT32(rows[i],offsets[i],20+i);
    }
    SVPublisher_publish(pub);
    SVPublisher_destroy(pub);
}

static void mixed_sv(SVSubscriber subscriber, void *context, SVSubscriber_ASDU asdu)
{
    (void)subscriber;
    unsigned *count=context;
    const unsigned counts[]={100,3999,101,0};
    assert(*count<4);
    assert(!strcmp(SVSubscriber_ASDU_getSvId(asdu),*count%2?"stream-A":"stream-B"));
    assert(SVSubscriber_ASDU_hasDatSet(asdu) && !strcmp(SVSubscriber_ASDU_getDatSet(asdu),"LD/LLN0$set"));
    assert(SVSubscriber_ASDU_getSmpCnt(asdu)==counts[*count]);
    assert(SVSubscriber_ASDU_getDataSize(asdu)==4 && SVSubscriber_ASDU_getINT32(asdu,0)==(int)(20+(*count^1)));
    (*count)++;
}

static void sv_metadata(SVSubscriber subscriber,void *context,SVSubscriber_ASDU asdu)
{
    (void)subscriber;
    unsigned *count=context;
    unsigned i=3-*count%4;
    assert(!strcmp(SVSubscriber_ASDU_getSvId(asdu),"meta"));
    unsigned code=*count/4;
    if(code>=3) code+=2; /* Rust omits reserved 3, 4 and 255. */
    assert(SVSubscriber_ASDU_getSmpSynch(asdu)==code);
    assert(SVSubscriber_ASDU_getSmpCnt(asdu)==i && SVSubscriber_ASDU_getINT32(asdu,0)==(int)(100+i));
    assert(SVSubscriber_ASDU_hasDatSet(asdu)==((i&1)!=0));
    if(i&1) assert(!strcmp(SVSubscriber_ASDU_getDatSet(asdu),"LD/LLN0$set"));
    assert(SVSubscriber_ASDU_hasRefrTm(asdu)==((i&2)!=0));
    assert(SVSubscriber_ASDU_getRefrTmAsNs(asdu)==((i&2)?1500000000u:0u));
    assert(SVSubscriber_ASDU_getRefrTmAsMs(asdu)==((i&2)?1500u:0u));
    (*count)++;
}

static void publish_load(void)
{
    CommParameters gp={.appId=1,.dstAddress={1,12,205,1,0,1}};
    CommParameters sp={.appId=0x4001,.dstAddress={1,12,205,4,0,1}};
    LinkedList values=LinkedList_create();
    MmsValue *value=MmsValue_newBoolean(true);
    assert(values && value);
    LinkedList_add(values,value);
    for(unsigned revision=1;revision<=2;revision++){
        wall_time_ms=UINT64_C(1700000000000)+10000*revision+500;
        GoosePublisher g=GoosePublisher_createEx(&gp,"offline",false);
        SVPublisher s=SVPublisher_createEx(&sp,"offline",false);
        assert(g && s);
        GoosePublisher_setGoCbRef(g,"LD/LLN0$GO$tx");
        GoosePublisher_setDataSetRef(g,"LD/LLN0$set");
        GoosePublisher_setConfRev(g,revision);
        GoosePublisher_setTimeAllowedToLive(g,4);
        GoosePublisher_setStNum(g,UINT32_MAX);
        GoosePublisher_setSqNum(g,UINT32_MAX-2);
        SVPublisher_ASDU a=SVPublisher_addASDU(s,"load",NULL,revision);
        assert(a);
        int index=SVPublisher_ASDU_addINT32(a);
        SVPublisher_ASDU_setSmpCntWrap(a,4000);
        SVPublisher_ASDU_setSmpCnt(a,3998);
        SVPublisher_setupComplete(s);
        for(unsigned tick=0;tick<512;tick++){
            wall_time_ms++;
            if(tick==100) GoosePublisher_increaseStNum(g);
            assert(GoosePublisher_publish(g,values)==0);
            SVPublisher_ASDU_setINT32(a,index,(int)tick);
            SVPublisher_publish(s);
            SVPublisher_ASDU_increaseSmpCnt(a);
        }
        GoosePublisher_destroy(g);
        SVPublisher_destroy(s);
    }
    LinkedList_destroyStatic(values);
    MmsValue_delete(value);
}

static void publish_sv_sequence(void)
{
    CommParameters params={.appId=0x4001,.dstAddress={1,12,205,4,0,1}};
    SVPublisher pub=SVPublisher_createEx(&params,"offline",false);
    assert(pub);
    SVPublisher_ASDU row=SVPublisher_addASDU(pub,"sequence",NULL,1);
    assert(row);
    int field=SVPublisher_ASDU_addINT32(row);
    SVPublisher_setupComplete(pub);
    SVPublisher_ASDU_setSmpSynch(row,2);
    SVPublisher_ASDU_setSmpCntWrap(row,4000);
    SVPublisher_ASDU_setSmpCnt(row,3997);
    for(unsigned tick=0;tick<10;++tick) {
        SVPublisher_ASDU_setINT32(row,field,(int)tick);
        SVPublisher_publish(pub);
        SVPublisher_ASDU_increaseSmpCnt(row);
    }
    SVPublisher_destroy(pub);
}

static void historical_goose(GooseSubscriber subscriber, void *parameter)
{
    (void)parameter;
    assert(GooseSubscriber_getConfRev(subscriber)==1);
    assert(GooseSubscriber_getTimeAllowedToLive(subscriber)==250);
    goose_count++;
}

static void publish_nested_goose(bool revisions)
{
    CommParameters params={.appId=1,.dstAddress={1,12,205,1,0,1}};
    GoosePublisher pub=GoosePublisher_createEx(&params,"offline",false);
    LinkedList values=LinkedList_create();
    MmsValue *record=MmsValue_createEmptyStructure(2), *array=MmsValue_createEmptyArray(2);
    MmsValue *bits=MmsValue_newBitString(13);
    assert(pub && values && record && array && bits);
    MmsValue_setElement(array,0,MmsValue_newIntegerFromInt32(-129));
    MmsValue_setElement(array,1,MmsValue_newIntegerFromInt32(128));
    MmsValue_setElement(record,0,array);
    MmsValue_setElement(record,1,MmsValue_newBoolean(true));
    MmsValue_setBitStringBit(bits,12,true);
    LinkedList_add(values,record);
    LinkedList_add(values,bits);
    GoosePublisher_setGoCbRef(pub,"LD/LLN0$GO$tx");
    GoosePublisher_setDataSetRef(pub,"LD/LLN0$set");
    GoosePublisher_setConfRev(pub,1);
    GoosePublisher_setTimeAllowedToLive(pub,250);
    assert(GoosePublisher_publish(pub,values)==0);
    if(revisions) {
        LinkedList replacement=LinkedList_create();
        MmsValue *number=MmsValue_newUnsignedFromUint32(70000);
        assert(replacement && number);
        LinkedList_add(replacement,number);
        GoosePublisher_setConfRev(pub,2);
        GoosePublisher_increaseStNum(pub);
        assert(GoosePublisher_publish(pub,replacement)==0);
        assert(GoosePublisher_publish(pub,replacement)==0);
        GoosePublisher_setConfRev(pub,3);
        GoosePublisher_increaseStNum(pub);
        assert(GoosePublisher_publish(pub,values)==0);
        LinkedList_destroyStatic(replacement);
        MmsValue_delete(number);
    }
    GoosePublisher_destroy(pub);
    LinkedList_destroyStatic(values);
    MmsValue_delete(record);
    MmsValue_delete(bits);
}

static void nested_goose(GooseSubscriber subscriber, void *parameter)
{
    (void)parameter;
    MmsValue *values=GooseSubscriber_getDataSetValues(subscriber);
    assert(GooseSubscriber_getParseError(subscriber)==GOOSE_PARSE_ERROR_NO_ERROR);
    assert(values && MmsValue_getArraySize(values)==2);
    MmsValue *record=MmsValue_getElement(values,0), *bits=MmsValue_getElement(values,1);
    assert(MmsValue_getType(record)==MMS_STRUCTURE && MmsValue_getArraySize(record)==2);
    MmsValue *array=MmsValue_getElement(record,0);
    assert(MmsValue_getType(array)==MMS_ARRAY && MmsValue_getArraySize(array)==2);
    assert(MmsValue_toInt32(MmsValue_getElement(array,0))==-300-(int)goose_count);
    assert(MmsValue_toInt32(MmsValue_getElement(array,1))==400+(int)goose_count);
    assert(MmsValue_getBoolean(MmsValue_getElement(record,1))==(goose_count!=0));
    assert(MmsValue_getType(bits)==MMS_BIT_STRING && MmsValue_getBitStringSize(bits)==13);
    for(int i=0;i<13;i++) assert(MmsValue_getBitStringBit(bits,i)==(i==(int)goose_count));
    goose_count++;
}

static MmsValue *revision_schema(bool scalar)
{
    MmsValue *values=MmsValue_createEmptyArray(scalar?1:2);
    assert(values);
    if(scalar) {
        MmsValue_setElement(values,0,MmsValue_newUnsignedFromUint32(42));
    } else {
        MmsValue *record=MmsValue_createEmptyStructure(2);
        MmsValue *array=MmsValue_createEmptyArray(2);
        assert(record && array);
        MmsValue_setElement(array,0,MmsValue_newInteger(32));
        MmsValue_setElement(array,1,MmsValue_newInteger(32));
        MmsValue_setElement(record,0,array);
        MmsValue_setElement(record,1,MmsValue_newBoolean(false));
        MmsValue_setElement(values,0,record);
        MmsValue_setElement(values,1,MmsValue_newBitString(13));
    }
    return values;
}

static void revision_goose(GooseSubscriber subscriber, void *parameter)
{
    const unsigned revisions[]={1,2,2,3};
    assert(goose_count<4 && GooseSubscriber_getConfRev(subscriber)==revisions[goose_count]);
    bool wire_scalar=revisions[goose_count]==2;
    MmsValue *values=GooseSubscriber_getDataSetValues(subscriber);
    assert(values && (!parameter || values==parameter));
    bool scalar=MmsValue_getArraySize(values)==1;
    if(parameter && scalar!=wire_scalar) {
        assert(GooseSubscriber_getParseError(subscriber)==GOOSE_PARSE_ERROR_TYPE_MISMATCH);
        assert(!GooseSubscriber_isValid(subscriber));
    } else {
        assert(scalar==wire_scalar && GooseSubscriber_getParseError(subscriber)==GOOSE_PARSE_ERROR_NO_ERROR);
        assert(GooseSubscriber_isValid(subscriber));
    }
    if(scalar) {
        MmsValue *number=MmsValue_getElement(values,0);
        unsigned expected=goose_count==0?42:70000;
        assert(MmsValue_getType(number)==MMS_UNSIGNED && MmsValue_toUint32(number)==expected);
    } else {
        assert(MmsValue_getArraySize(values)==2);
        MmsValue *record=MmsValue_getElement(values,0);
        assert(MmsValue_getType(record)==MMS_STRUCTURE && MmsValue_getArraySize(record)==2);
        MmsValue *array=MmsValue_getElement(record,0);
        assert(MmsValue_getType(array)==MMS_ARRAY && MmsValue_getArraySize(array)==2);
        assert(MmsValue_toInt32(MmsValue_getElement(array,0))==-129);
        assert(MmsValue_toInt32(MmsValue_getElement(array,1))==128);
        assert(MmsValue_getBoolean(MmsValue_getElement(record,1)));
        assert(MmsValue_getBitStringBit(MmsValue_getElement(values,1),12));
    }
    goose_count++;
}

static void goose(GooseSubscriber subscriber, void *parameter)
{
    (void)parameter;
    unsigned index=goose_count;
    assert(index<4);
    assert(GooseSubscriber_getStNum(subscriber)==1+index/2);
    assert(GooseSubscriber_getSqNum(subscriber)==index%2);
    assert(GooseSubscriber_getConfRev(subscriber)==1);
    assert(GooseSubscriber_getTimeAllowedToLive(subscriber)==(index%2?32:16));
    assert(GooseSubscriber_getTimestamp(subscriber)==(index<2?2000:2500));
    assert(!strcmp(GooseSubscriber_getDataSet(subscriber),"LD/LLN0$set"));
    assert(!strcmp(GooseSubscriber_getGoId(subscriber),"txn"));
    MmsValue *values=GooseSubscriber_getDataSetValues(subscriber);
    assert(values && MmsValue_getArraySize(values)==1);
    MmsValue *value=MmsValue_getElement(values,0);
    assert(value && MmsValue_getType(value)==MMS_BOOLEAN && MmsValue_getBoolean(value)==(index>=2));
    goose_count++;
}
static void explicit_policy(GooseSubscriber subscriber, void *parameter)
{
    const unsigned curve_ttl[]={6,22,4,100,100,6};
    const unsigned manual_ttl[]={7,19,1};
    const int curve=parameter!=NULL;
    unsigned *count=curve?&curve_count:&manual_count;
    unsigned index=*count;
    assert(index<(curve?6u:3u));
    assert(GooseSubscriber_getStNum(subscriber)==(curve?(index==5?2u:1u):(index==2?2u:1u)));
    assert(GooseSubscriber_getSqNum(subscriber)==(curve?(index==5?0u:index):(index==2?0u:index)));
    assert(GooseSubscriber_getConfRev(subscriber)==1);
    assert(GooseSubscriber_getTimeAllowedToLive(subscriber)==(curve?curve_ttl[index]:manual_ttl[index]));
    MmsValue *values=GooseSubscriber_getDataSetValues(subscriber);
    assert(values && MmsValue_getArraySize(values)==1);
    MmsValue *value=MmsValue_getElement(values,0);
    assert(value && MmsValue_getType(value)==MMS_BOOLEAN && MmsValue_getBoolean(value));
    (*count)++;
}
static void sv(SVSubscriber subscriber,void *parameter,SVSubscriber_ASDU value)
{
    (void)subscriber; (void)parameter;
    if(batch_frame){
        assert(batch_index<4 && batch_asdu<batch_sizes[batch_index]);
        unsigned rate=batch_rates[batch_index];
        assert(!strcmp(SVSubscriber_ASDU_getSvId(value),"txn-batch"));
        assert(SVSubscriber_ASDU_getSmpCnt(value)==(rate-1+batch_asdu)%rate);
        assert(SVSubscriber_ASDU_getConfRev(value)==(batch_frame=='R'?UINT32_C(0x80000002):UINT32_C(0x80000001)));
        assert(SVSubscriber_ASDU_getSmpSynch(value)==0);
        assert(SVSubscriber_ASDU_getSmpRate(value)==rate);
        if(batch_frame=='W'){
            assert(SVSubscriber_ASDU_hasSmpMod(value));
            assert(SVSubscriber_ASDU_getSmpMod(value)==1);
            mode8_asdus++;
        } else {
            assert(!SVSubscriber_ASDU_hasSmpMod(value));
            if(batch_frame=='R') changed_asdus++; else total_asdus++;
        }
        assert(SVSubscriber_ASDU_getDataSize(value)==8);
        assert(SVSubscriber_ASDU_getINT32(value,0)==-50-(int)batch_asdu);
        assert(SVSubscriber_ASDU_getINT32(value,4)==0x800);
        batch_asdu++;
        return;
    }
    assert(sv_count<6);
    assert(SVSubscriber_ASDU_getSmpCnt(value)==sv_count%3);
    assert(SVSubscriber_ASDU_getConfRev(value)==1);
    assert(SVSubscriber_ASDU_getSmpSynch(value)==0);
    assert(SVSubscriber_ASDU_getINT32(value,0)==(int)(100+sv_count%3));
    sv_count++;
}
#endif
#ifndef PUBLISH_ONLY
static void publish_pair(void)
{
    CommParameters params={.appId=1,.dstAddress={1,12,205,1,0,1}};
    char *refs[]={"LD/LLN0$GO$tx","LD/LLN0$GO$curve"};
    GoosePublisher pubs[2];
    LinkedList members[2];
    for(unsigned i=0;i<2;i++) {
        pubs[i]=GoosePublisher_createEx(&params,"offline",false);
        members[i]=LinkedList_create();
        assert(pubs[i] && members[i]);
        LinkedList_add(members[i],MmsValue_newBoolean(i==0));
        GoosePublisher_setGoCbRef(pubs[i],refs[i]);
        GoosePublisher_setDataSetRef(pubs[i],"LD/LLN0$set");
        GoosePublisher_setConfRev(pubs[i],1);
        GoosePublisher_setTimeAllowedToLive(pubs[i],250);
    }
    for(unsigned n=0;n<6;n++) {
        unsigned i=n%2;
        if(n==2 || n==5) {
            GoosePublisher_increaseStNum(pubs[i]);
            MmsValue_setBoolean(LinkedList_getData(LinkedList_getNext(members[i])),i!=0);
        }
        assert(GoosePublisher_publish(pubs[i],members[i])==0);
    }
    for(unsigned i=0;i<2;i++) {
        MmsValue_delete(LinkedList_getData(LinkedList_getNext(members[i])));
        LinkedList_destroyStatic(members[i]);
        GoosePublisher_destroy(pubs[i]);
    }
}

static void count_delivery(GooseSubscriber subscriber, void *count)
{
    assert(GooseSubscriber_isValid(subscriber));
    (*(unsigned *)count)++;
}
#endif

int main(int argc,char **argv)
{
#ifndef PUBLISH_ONLY
    if(argc==2 && !strcmp(argv[1],"--publish-identifiers")) {
        char long_id[129];
        memset(long_id,'z',128); long_id[128]=0;
        publish_goose_frames(37,4,0,0,NULL);
        publish_goose_frames(37,4,0,0,"short");
        publish_goose_frames(37,4,0,0,long_id);
        long_id[127]=0;
        publish_goose_frames(37,4,0,0,long_id);
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-pair")) {
        publish_pair();
        return 0;
    }
    if(argc==2 && (!strcmp(argv[1],"--publish-nested") || !strcmp(argv[1],"--publish-revisions"))) {
        publish_nested_goose(!strcmp(argv[1],"--publish-revisions"));
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-flags")) {
        for(unsigned flags=0;flags<4;flags++) publish_goose_frames(37,4,0,flags,"txn");
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-sv-metadata")) {
        publish_sv_metadata();
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-mixed-sv")) {
        publish_mixed_sv();
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-sv-scalars")) {
        publish_sv_scalars();
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-vlan")) {
        for(unsigned vid_index=0;vid_index<2;vid_index++) {
            unsigned vid=vid_index?4094:0;
            for(unsigned priority=0;priority<8;priority++) {
                publish_goose_frames(vid,priority,1,0,"txn");
                publish_sv_batch(0,true,UINT32_C(0x80000001),false,vid,priority);
            }
        }
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-load")) {
        publish_load();
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--publish-sv-sequence")) {
        publish_sv_sequence();
        return 0;
    }
#endif
    if(argc==2 && !strcmp(argv[1],"--publish-goose")) {
        publish_goose_frames(37,4,0,0,"txn");
        return 0;
    }
    if(argc==2 && (!strcmp(argv[1],"--publish-sv") || !strcmp(argv[1],"--publish-sv-basic"))){
        for (unsigned batch=0; batch<4; batch++) {
            for (int tagged=0; tagged<=1; tagged++) {
                publish_sv_batch(batch, tagged!=0, UINT32_C(0x80000001), !strcmp(argv[1],"--publish-sv"),37,4);
                publish_sv_batch(batch, tagged!=0, UINT32_C(0x80000002), !strcmp(argv[1],"--publish-sv"),37,4);
            }
        }
        return 0;
    }
#ifdef PUBLISH_ONLY
    return 2;
#else
    int historical=argc==2&&!strcmp(argv[1],"--historical");
    int caller=argc==2&&!strcmp(argv[1],"--caller-goose");
    int vlan=argc==2&&!strcmp(argv[1],"--receive-vlan");
    int flags=argc==2&&!strcmp(argv[1],"--receive-flags");
    int metadata=argc==2&&!strcmp(argv[1],"--receive-sv-metadata");
    int scalars=argc==2&&!strcmp(argv[1],"--receive-sv-scalars");
    int identifiers=argc==2&&!strcmp(argv[1],"--receive-identifiers");
    int nested=argc==2&&!strcmp(argv[1],"--receive-nested");
    bool fixed_scalar=argc==2&&!strcmp(argv[1],"--revision-scalar");
    bool fixed_nested=argc==2&&!strcmp(argv[1],"--revision-nested");
    bool revisions=fixed_scalar || fixed_nested || (argc==2&&!strcmp(argv[1],"--receive-revisions"));
    MmsValue *schema=(fixed_scalar || fixed_nested)?revision_schema(fixed_scalar):NULL;
    bool pair=argc==2&&!strcmp(argv[1],"--receive-pair");
    unsigned deliveries[2]={0};
    bool mixed=argc==2&&!strcmp(argv[1],"--receive-mixed-sv");
    assert(argc==1||caller||historical||vlan||flags||metadata||scalars||identifiers||nested||revisions||pair||mixed);
    GooseReceiver gr=GooseReceiver_create(); assert(gr);
    GooseSubscriber gs=GooseSubscriber_create("LD/LLN0$GO$tx",schema); assert(gs);
    if(vlan) GooseSubscriber_setObserver(gs);
    GooseSubscriber_setAppId(gs,1); GooseSubscriber_setListener(gs,(historical||vlan||flags||identifiers)?historical_goose:goose,NULL);
    GooseReceiver_addSubscriber(gr,gs);
    if(nested) GooseSubscriber_setListener(gs,nested_goose,NULL);
    if(revisions) GooseSubscriber_setListener(gs,revision_goose,schema);
    GooseSubscriber gc=GooseSubscriber_create("LD/LLN0$GO$curve",NULL); assert(gc);
    GooseSubscriber_setAppId(gc,1); GooseSubscriber_setListener(gc,explicit_policy,&curve_count);
    GooseReceiver_addSubscriber(gr,gc);
    if(pair) {
        GooseSubscriber_setListener(gs,count_delivery,&deliveries[0]);
        GooseSubscriber_setListener(gc,count_delivery,&deliveries[1]);
    }
    GooseSubscriber gm=GooseSubscriber_create("LD/LLN0$GO$manual",NULL); assert(gm);
    GooseSubscriber_setAppId(gm,1); GooseSubscriber_setListener(gm,explicit_policy,NULL);
    GooseReceiver_addSubscriber(gr,gm);
    SVReceiver sr=SVReceiver_create(); assert(sr);
    SVSubscriber ss=SVSubscriber_create(NULL,0x4001); assert(ss);
    unsigned metadata_count=0;
    SVSubscriber_setListener(ss,metadata?sv_metadata:sv,&metadata_count); SVReceiver_addSubscriber(sr,ss);
    if(scalars) SVSubscriber_setListener(ss,sv_scalars,&metadata_count);
    if(mixed) SVSubscriber_setListener(ss,mixed_sv,&metadata_count);
    char line[8192]; unsigned frames=0, batches=0;
    while(fgets(line,sizeof line,stdin)) {
        char kind=line[0]; size_t length=strcspn(line+2,"\r\n");
        assert(line[1]==' ' && length%2==0 && length/2<=2048);
        uint8_t bytes[2048];
        for(size_t i=0;i<length/2;i++) { unsigned value; assert(sscanf(line+2+i*2,"%2x",&value)==1); bytes[i]=(uint8_t)value; }
        if(pair) {
            const unsigned states[]={1,1,2,1,2,2}, sequences[]={0,0,0,1,1,0};
            assert(kind=='G' && frames<6);
            GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
            GooseSubscriber sub=frames%2?gc:gs;
            assert(deliveries[0]==frames/2+1 && deliveries[1]==(frames+1)/2);
            assert(GooseSubscriber_getStNum(sub)==states[frames] && GooseSubscriber_getSqNum(sub)==sequences[frames]);
            MmsValue *value=MmsValue_getElement(GooseSubscriber_getDataSetValues(sub),0);
            assert(value && MmsValue_getType(value)==MMS_BOOLEAN && MmsValue_getBoolean(value)==(frames!=0 && frames!=5));
            frames++;
            continue;
        }
        if(scalars || mixed) {
            assert(kind=='S' && frames==0);
            SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
            frames++;
            continue;
        }
        if(metadata) {
            assert(kind=='S' && frames<253);
            SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
            frames++;
            assert(metadata_count==frames*4);
            continue;
        }
        if(nested || revisions) {
            assert(kind=='G' && frames<(revisions?4u:2u));
            GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
            assert(goose_count==++frames);
            continue;
        }
        if(identifiers) {
            assert(kind=='G' && frames<8);
            GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
            assert(goose_count==frames+1);
            const char *id=GooseSubscriber_getGoId(gs);
            assert(id && !strcmp(GooseSubscriber_getGoCbRef(gs),"LD/LLN0$GO$tx"));
            switch(frames) {
            case 0: assert(!strcmp(id,"")); break;
            case 1: case 2: assert(!strcmp(id,"explicit")); break;
            case 3: case 4: assert(strlen(id)==128 && strspn(id,"z")==128); break;
            case 5: case 6: assert(strlen(id)==127 && strspn(id,"z")==127); break;
            case 7: assert(!strcmp(id,"LD/LLN0$GO$tx")); break;
            }
            frames++;
            continue;
        }
        if(flags) {
            assert(kind=='G' && frames<8);
            unsigned expected=3-frames/2;
            GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
            assert(goose_count==frames+1);
            assert(GooseSubscriber_isTest(gs)==((expected&1)!=0));
            assert(GooseSubscriber_needsCommission(gs)==((expected&2)!=0));
            frames++;
            continue;
        }
        if(vlan) {
            unsigned vid=frames/32?4094:0, priority=(frames/4)%8, dei=frames%2;
            assert(length/2>=18 && bytes[12]==0x81 && bytes[13]==0);
            assert((((unsigned)bytes[14]<<8)|bytes[15])==((priority<<13)|(dei<<12)|vid));
            if(frames%4<2) {
                assert(kind=='G');
                unsigned before=goose_count;
                GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
                assert(goose_count==before+1 && GooseSubscriber_isVlanSet(gs));
                /* The pinned GOOSE receiver truncates VID and reads priority from VID bits. */
                assert(GooseSubscriber_getVlanId(gs)==(vid&0x7ff));
                assert(GooseSubscriber_getVlanPrio(gs)==((vid>>8)&7));
            } else {
                assert(kind=='B');
                batch_asdu=0; batch_frame=kind;
                SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
                assert(batch_asdu==1);
            }
            frames++;
            continue;
        }
        if(historical) {
            if(kind=='G' || kind=='F') {
                unsigned before=goose_count;
                GooseReceiver_handleMessage(gr,bytes,(int)(length/2));
                assert(goose_count==before+(kind=='G'));
            } else {
                assert(kind=='B' || kind=='R' || kind=='Y');
                batch_index=(frames-4)/8;
                assert(batch_index<4);
                batch_asdu=0;
                batch_frame=kind;
                SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
                assert(batch_asdu==(kind=='Y'?0:batch_sizes[batch_index]));
            }
            frames++;
            continue;
        }
        if(kind=='G') { unsigned before=goose_count; GooseReceiver_handleMessage(gr,bytes,(int)(length/2)); assert(goose_count==before+1); }
        else if(kind=='C' || kind=='M') { unsigned *count=kind=='C'?&curve_count:&manual_count; unsigned before=*count; GooseReceiver_handleMessage(gr,bytes,(int)(length/2)); assert(*count==before+1); }
        else if(kind=='B' || kind=='R' || kind=='W'){
            if(batches%2) assert(bytes[12]==0x81 && bytes[13]==0 && bytes[14]==0x80 && bytes[15]==37);
            else assert(bytes[12]==0x88 && bytes[13]==0xba);
            assert(batch_index<4); batch_asdu=0; batch_frame=kind;
            SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
            batch_frame=0; assert(batch_asdu==batch_sizes[batch_index]);
            if(kind=='W') batch_index=++batches/2;
        } else if(kind=='X' || kind=='Y'){
            unsigned before=total_asdus+sv_count;
            SVReceiver_handleL2Message(sr,bytes,(int)(length/2));
            assert(total_asdus+sv_count==before);
            if(kind=='X')filtered++; else smpmod_refused++;
        } else { assert(kind=='S'); unsigned before=sv_count; SVReceiver_handleL2Message(sr,bytes,(int)(length/2)); assert(sv_count==before+1); }
        frames++;
    }
    if(scalars) {
        assert(frames==1 && metadata_count==1);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM SV SCALARS PASS fields=14");
        return 0;
    }
    if(mixed) {
        assert(frames==1 && metadata_count==4);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM MIXED SV PASS");
        return 0;
    }
    if(pair) {
        assert(frames==6);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM INTERLEAVED GOOSE PASS");
        return 0;
    }
    if(metadata) {
        assert(frames==253 && metadata_count==1012);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM SV METADATA PASS frames=253 asdus=1012");
        return 0;
    }
    if(nested || revisions) {
        assert(frames==(revisions?4u:2u));
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        if(schema) MmsValue_delete(schema);
        puts(fixed_scalar?"UPSTREAM FIXED SCALAR PASS":fixed_nested?"UPSTREAM FIXED NESTED PASS":
            revisions?"UPSTREAM GOOSE REVISIONS PASS":"UPSTREAM NESTED GOOSE PASS");
        return 0;
    }
    if(identifiers) {
        assert(frames==8);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM GOOSE IDENTIFIERS PASS frames=8");
        return 0;
    }
    if(flags) {
        assert(frames==8);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM GOOSE FLAGS PASS frames=8");
        return 0;
    }
    if(vlan) {
        assert(frames==64 && goose_count==32 && total_asdus==32);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("UPSTREAM VLAN PASS goose=32 sv=32");
        return 0;
    }
    if(historical) {
        assert(frames==36 && goose_count==2 && total_asdus==34 && changed_asdus==34);
        GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
        puts("HISTORICAL PUBLISHER PASS");
        return 0;
    }
    assert(frames==(caller?9u:59u) && goose_count==(caller?0u:4u) && sv_count==(caller?0u:6u) && curve_count==6 && manual_count==3);
    GooseReceiver_destroy(gr); SVReceiver_destroy(sr);
    if(caller) puts("UPSTREAM CALLER GOOSE PASS curve=6 manual=3");
    else {
        assert(batch_index==4 && total_asdus==34 && changed_asdus==34 && filtered==8 && smpmod_refused==8 && mode8_asdus==34);
        puts("UPSTREAM SV BATCH PASS frames=8 asdus=34 changed=34 filtered=8 smpmod_refused=8 mode8_asdus=34");
        puts("UPSTREAM PUBLISHER TRANSACTIONS PASS goose=4 sv=6 curve=6 manual=3");
    }
    return 0;
#endif
}
