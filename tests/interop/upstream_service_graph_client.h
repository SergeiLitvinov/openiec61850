/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored public MMS-API checks for the original jointly published service graph. */
#include "hal_thread.h"
#include "hal_time.h"
#include <stdatomic.h>
static atomic_uint graph_reports, graph_control;
static atomic_bool graph_malformed;
static unsigned graph_journals;
static int graph_live;
static atomic_uint graph_live_reports;
/* OptFlds and inclusion/reason bit positions use the public MMS bit order. */
static int graph_bits(const MmsValue *value,int width,unsigned mask)
{
    if(!value || MmsValue_getType(value)!=MMS_BIT_STRING || MmsValue_getBitStringSize(value)!=width)
        return 0;
    for(int bit=0;bit<width;bit++)
        if(MmsValue_getBitStringBit(value,bit)!=((mask & (1u<<bit))!=0)) return 0;
    return 1;
}
static int graph_string(MmsValue *value,const char *expected)
{
    return value && MmsValue_getType(value)==MMS_VISIBLE_STRING && !strcmp(MmsValue_toString(value),expected);
}
/* Distinct patterns cover both Quality octets and all three UTC components. */
static const unsigned process_quality[]={0x1052u,0xa85u};
static const uint8_t process_time[][8]={
    {0x61,0x31,0x42,0x01,0x18,0x9a,0x72,0x8a},
    {0x61,0x31,0x42,0x02,0xc3,0x55,0x07,0x25}
};
static int graph_live_report(MmsValue *values,unsigned index)
{
    static const char *const refs[]={"GRID/LLN0$ST$Mod$stVal","GRID/LLN0$ST$Mod$q","GRID/LLN0$ST$Mod$fresh","GRID/LLN0$ST$Mod$t"};
    int extended=index==1;
    if(index>1 || MmsValue_getArraySize(values)!=(extended?19u:12u)) return 0;
    if(!graph_bits(MmsValue_getElement(values,1),10,extended?0x13eu:0xau)
        || MmsValue_getType(MmsValue_getElement(values,2))!=MMS_UNSIGNED) return 0;
    int pos=3;
    if(extended) {
        MmsValue *time=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(time)!=MMS_BINARY_TIME || MmsValue_getBinaryTimeAsUtcMs(time)!=441849601234ULL
            || !graph_string(MmsValue_getElement(values,pos++),"GRID/LLN0$next")) return 0;
        MmsValue *revision=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(revision)!=MMS_UNSIGNED || MmsValue_toUint32(revision)!=42) return 0;
    }
    if(!graph_bits(MmsValue_getElement(values,pos++),4,15)) return 0;
    if(extended) for(int i=0;i<4;i++)
        if(!graph_string(MmsValue_getElement(values,pos++),refs[i])) return 0;
    MmsValue *state=MmsValue_getElement(values,pos++),*quality=MmsValue_getElement(values,pos++);
    MmsValue *fresh=MmsValue_getElement(values,pos++);
    if(MmsValue_getType(state)!=MMS_BOOLEAN || !MmsValue_getBoolean(state) || !graph_bits(quality,13,process_quality[index])
        || MmsValue_getType(fresh)!=MMS_INTEGER || MmsValue_toInt32(fresh)!=(extended?88:77)) return 0;
    MmsValue *time=MmsValue_getElement(values,pos++);
    if(MmsValue_getType(time)!=MMS_UTC_TIME || memcmp(MmsValue_getUtcTimeBuffer(time),process_time[index],8)) return 0;
    for(int i=0;i<4;i++) if(!graph_bits(MmsValue_getElement(values,pos++),6,1u<<5)) return 0;
    return 1;
}
static int graph_buffered_report(MmsValue *values,unsigned record)
{
    static const char *const refs[]={"GRID/LLN0$ST$Mod$stVal","GRID/LLN0$ST$Mod$q","GRID/LLN0$ST$Mod$fresh","GRID/LLN0$ST$Mod$t"};
    int members=record?(graph_live?4:3):1;
    unsigned fields=graph_live?9+3*members:6+2*members;
    if(record>1 || !values || MmsValue_getType(values)!=MMS_ARRAY || MmsValue_getArraySize(values)!=fields)
        return 0;
    if(!graph_string(MmsValue_getElement(values,0),record?"published":"buffered")
        || !graph_bits(MmsValue_getElement(values,1),10,graph_live?0x1feu:0xcau)
        || MmsValue_getType(MmsValue_getElement(values,2))!=MMS_UNSIGNED) return 0;
    int pos=3;
    if(graph_live) {
        MmsValue *time=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(time)!=MMS_BINARY_TIME || MmsValue_getBinaryTimeAsUtcMs(time)!=441763200001ULL+2*record
            || !graph_string(MmsValue_getElement(values,pos++),record?"GRID/LLN0$next":"GRID/LLN0$values")) return 0;
    }
    MmsValue *overflow=MmsValue_getElement(values,pos++),*entry=MmsValue_getElement(values,pos++);
    uint8_t expected_entry[8]={0};
    expected_entry[7]=(uint8_t)(11+record);
    if(MmsValue_getType(overflow)!=MMS_BOOLEAN || MmsValue_getBoolean(overflow)
        || MmsValue_getType(entry)!=MMS_OCTET_STRING || MmsValue_getOctetStringSize(entry)!=8
        || memcmp(MmsValue_getOctetStringBuffer(entry),expected_entry,8)) return 0;
    if(graph_live) {
        MmsValue *revision=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(revision)!=MMS_UNSIGNED || MmsValue_toUint32(revision)!=(record?42u:12u)) return 0;
    }
    if(!graph_bits(MmsValue_getElement(values,pos++),members,(1u<<members)-1)) return 0;
    if(graph_live) for(int i=0;i<members;i++)
        if(!graph_string(MmsValue_getElement(values,pos++),refs[i])) return 0;
    MmsValue *state=MmsValue_getElement(values,pos++);
    if(MmsValue_getType(state)!=MMS_BOOLEAN || MmsValue_getBoolean(state)!=(record!=0)) return 0;
    if(record) {
        if(!graph_bits(MmsValue_getElement(values,pos++),13,0)) return 0;
        MmsValue *fresh=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(fresh)!=MMS_INTEGER || MmsValue_toInt32(fresh)!=3) return 0;
    }
    if(record && graph_live) {
        static const uint8_t captured_time[8]={0};
        MmsValue *time=MmsValue_getElement(values,pos++);
        if(MmsValue_getType(time)!=MMS_UTC_TIME || memcmp(MmsValue_getUtcTimeBuffer(time),captured_time,8)) return 0;
    }
    for(int i=0;i<members;i++) if(!graph_bits(MmsValue_getElement(values,pos++),6,1u<<5)) return 0;
    return 1;
}
static void graph_information(void *parameter,char *domain,char *name,MmsValue *values,bool named)
{
    (void)parameter;
    int ok=1;
    if(!named && domain && !strcmp(domain,"GRID") && !strcmp(name,"PCSWI2$CO$Pos$Oper")) {
        ok=values && MmsValue_getType(values)==MMS_STRUCTURE && MmsValue_getArraySize(values)==7;
        if(ok) ok=MmsValue_getBoolean(MmsValue_getElement(values,0))
            && MmsValue_toUint32(MmsValue_getElement(values,3))==40;
        if(ok) atomic_fetch_add(&graph_control,1);
    }
    else if(named && !domain && !strcmp(name,"RPT") && values && MmsValue_getType(values)==MMS_ARRAY
        && MmsValue_getArraySize(values)>0 && MmsValue_getType(MmsValue_getElement(values,0))==MMS_VISIBLE_STRING
        && !strcmp(MmsValue_toString(MmsValue_getElement(values,0)),"live")) {
        unsigned index=atomic_load(&graph_live_reports);
        ok=graph_live && graph_live_report(values,index);
        if(ok) atomic_fetch_add(&graph_live_reports,1);
    }
    else if(named && !domain && !strcmp(name,"RPT")) {
        ok=graph_buffered_report(values,atomic_load(&graph_reports));
        if(ok) atomic_fetch_add(&graph_reports,1);
    }
    else ok=0;
    if(!ok) {
        char detail[1024] = "(missing)";
        if(values) MmsValue_printToBuffer(values,detail,sizeof(detail));
        fprintf(stderr,"GRAPH INFORMATION malformed named=%d domain=%s name=%s reports=%u\n",named,
            domain?domain:"<vmd>",name?name:"<null>",atomic_load(&graph_reports));
        fprintf(stderr,"received: %s\n",detail);
        atomic_store(&graph_malformed,1);
    }
    if(values) MmsValue_delete(values);
}
static void graph_wait(atomic_uint *counter,unsigned expected)
{
    uint64_t until=Hal_getTimeInMs()+5000;
    while(Hal_getTimeInMs()<until && atomic_load(counter)<expected && !atomic_load(&graph_malformed)) Thread_sleep(1);
    require(!atomic_load(&graph_malformed) && atomic_load(counter)==expected,"graph information count");
}
static MmsValue *graph_read(MmsConnection c,const char *item)
{
    MmsError error=MMS_ERROR_NONE; MmsValue *v=MmsConnection_readVariable(c,&error,"GRID",item);
    require(error==MMS_ERROR_NONE && v && MmsValue_getType(v)!=MMS_DATA_ACCESS_ERROR,item); return v;
}
static void graph_write(MmsConnection c,const char *item,MmsValue *v,int accepted)
{
    MmsError error=MMS_ERROR_NONE; MmsDataAccessError access=MmsConnection_writeVariable(c,&error,"GRID",item,v);
    MmsValue_delete(v); require((error==MMS_ERROR_NONE && access==DATA_ACCESS_ERROR_SUCCESS)==accepted,item);
}
static void graph_cursor_write(MmsConnection c,uint8_t number,int size,int accepted)
{
    uint8_t bytes[8]={0};
    bytes[size-1]=number;
    MmsValue *entry=MmsValue_newOctetString(size,size);
    MmsValue_setOctetString(entry,bytes,size);
    graph_write(c,"LLN0$BR$b$EntryID",entry,accepted);
}
static void graph_checkpoint(MmsConnection c,uint8_t number,unsigned milliseconds)
{
    uint8_t expected[8]={0};
    expected[7]=number;
    MmsValue *entry=graph_read(c,"LLN0$BR$b$EntryID");
    require(MmsValue_getType(entry)==MMS_OCTET_STRING && MmsValue_getOctetStringSize(entry)==8
        && !memcmp(MmsValue_getOctetStringBuffer(entry),expected,8),"buffered checkpoint EntryID");
    MmsValue_delete(entry);
    MmsValue *time=graph_read(c,"LLN0$BR$b$TimeofEntry");
    require(MmsValue_getType(time)==MMS_BINARY_TIME && MmsValue_getBinaryTimeAsUtcMs(time)==441763200000ULL+milliseconds,
        "buffered checkpoint time");
    MmsValue_delete(time);
}
/* EntryID 11 exists before the batch, but cannot select a record in the staged empty history. */
static void graph_purge_batch(MmsConnection c,uint8_t number)
{
    LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    uint8_t bytes[8]={0};
    bytes[7]=number;
    MmsValue *entry=MmsValue_newOctetString(8,8);
    MmsValue_setOctetString(entry,bytes,8);
    LinkedList_add(names,(void*)"LLN0$BR$b$ResvTms");
    LinkedList_add(values,MmsValue_newIntegerFromInt32(90));
    LinkedList_add(names,(void*)"LLN0$BR$b$PurgeBuf");
    LinkedList_add(values,MmsValue_newBoolean(true));
    LinkedList_add(names,(void*)"LLN0$BR$b$EntryID");
    LinkedList_add(values,entry);
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_writeMultipleVariables(c,&error,"GRID",names,values,&results);
    if(error==MMS_ERROR_NONE) {
        require(results && LinkedList_size(results)==3,"three buffered write results");
        for(LinkedList n=LinkedList_getNext(results);n;n=LinkedList_getNext(n)) {
            MmsDataAccessError status=MmsValue_getDataAccessError(LinkedList_getData(n));
            require(number?status!=DATA_ACCESS_ERROR_SUCCESS:status==DATA_ACCESS_ERROR_SUCCESS,
                "uniform buffered write outcome");
        }
    } else {
        require(number && error>=MMS_ERROR_ACCESS_OTHER && error<=MMS_ERROR_ACCESS_TEMPORARILY_UNAVAILABLE,
            "buffered write access refusal");
    }
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyStatic(names);
    MmsValue *reservation=graph_read(c,"LLN0$BR$b$ResvTms");
    require(MmsValue_getType(reservation)==MMS_INTEGER && MmsValue_toInt32(reservation)==(number?60:90),
        "reservation follows whole buffered batch");
    MmsValue_delete(reservation);
}
static void check_process_metadata(MmsConnection c,int index)
{
    MmsValue *q=graph_read(c,"LLN0$ST$Mod$q");
    require(graph_bits(q,13,process_quality[index]),"13-bit process Quality readback");
    MmsValue_delete(q);
    MmsValue *t=graph_read(c,"LLN0$ST$Mod$t");
    require(MmsValue_getType(t)==MMS_UTC_TIME
        && !memcmp(MmsValue_getUtcTimeBuffer(t),process_time[index],8),"process UTC octets and time quality");
    MmsValue_delete(t);
}
static void live_process_metadata(MmsConnection c,int cycle)
{
    if(cycle) check_process_metadata(c,cycle-1);
    if(cycle==2) return;
    MmsValue *q=MmsValue_newBitString(13),*t=MmsValue_newUtcTimeByMsTime(0);
    MmsValue_setBitStringFromInteger(q,process_quality[cycle]);
    MmsValue_setUtcTimeByBuffer(t,process_time[cycle]);
    graph_write(c,"LLN0$ST$Mod$q",q,1);
    graph_write(c,"LLN0$ST$Mod$t",t,1);
    graph_write(c,"LLN0$ST$Mod$q",MmsValue_newBitString(14),0);
    graph_write(c,"LLN0$ST$Mod$t",MmsValue_newBinaryTime(false),0);
    check_process_metadata(c,cycle);
}
static MmsValue *graph_command(void)
{
    MmsValue *v=MmsValue_createEmptyStructure(7),*origin=MmsValue_createEmptyStructure(2);
    MmsValue_setElement(origin,0,MmsValue_newIntegerFromInt32(3));
    MmsValue *id=MmsValue_newOctetString(4,64); MmsValue_setOctetString(id,(const uint8_t*)"peer",4);
    MmsValue_setElement(origin,1,id); MmsValue_setElement(v,0,MmsValue_newBoolean(1));
    MmsValue_setElement(v,1,MmsValue_newUtcTimeByMsTime(0)); MmsValue_setElement(v,2,origin);
    MmsValue_setElement(v,3,MmsValue_newUnsignedFromUint32(40));
    MmsValue_setElement(v,4,MmsValue_newUtcTimeByMsTime(1000));
    MmsValue_setElement(v,5,MmsValue_newBoolean(0)); MmsValue_setElement(v,6,MmsValue_newBitString(2)); return v;
}
static void graph_named(MmsConnection c,int cycle)
{
    const char *domains[]={"GRID","GRID","GRID","renamed_A","renamed_B","GRID"};
    const char *items[]={"PCSWI2$CF$Pos$ctlModel","LLN0$BR$b$ConfRev","LLN0$LG$logger$IntgPd",
        "LLN0$SP$SGCB$NumOfSG","LLN0$SP$SGCB$NumOfSG","LLN0$ST$Mod$fresh"};
    LinkedList variables=LinkedList_create();
    for(int i=0;i<6;i++) LinkedList_add(variables,MmsVariableAccessSpecification_create((char*)domains[i],(char*)items[i]));
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_defineNamedVariableListAssociationSpecific(c,&error,"graph",variables);
    /* create borrows these static strings; only the specification objects are owned here. */
    LinkedList_destroyDeep(variables,free);
    require(error==MMS_ERROR_NONE,"define mixed graph list");
    MmsValue *v=MmsConnection_readNamedVariableListValuesAssociationSpecific(c,&error,"graph",true);
    require(error==MMS_ERROR_NONE && v && MmsValue_getType(v)==MMS_ARRAY && MmsValue_getArraySize(v)==6,"read mixed graph list");
    int expected[]={4,42,250,2,3,3};
    if(graph_live && cycle) expected[5]=cycle==1?77:88;
    for(int i=0;i<6;i++) {
        MmsValue *m=MmsValue_getElement(v,i); MmsType kind=MmsValue_getType(m);
        require((i==0||i==5)?(kind==MMS_INTEGER && MmsValue_toInt32(m)==expected[i]):
            (kind==MMS_UNSIGNED && MmsValue_toUint32(m)==(uint32_t)expected[i]),"mixed graph member");
    }
    MmsValue_delete(v);
}
static void live_journal(LinkedList entries,unsigned expected,unsigned first)
{
    if(!entries || (unsigned)LinkedList_size(entries)!=expected)
        fprintf(stderr,"LIVE JOURNAL count=%d expected=%u first=%u\n",entries?LinkedList_size(entries):-1,expected,first);
    require(entries && (unsigned)LinkedList_size(entries)==expected,"journal entry count");
    unsigned index=first;
    for(LinkedList n=LinkedList_getNext(entries);n;n=LinkedList_getNext(n),index++) {
        MmsJournalEntry entry=LinkedList_getData(n); MmsValue *id=MmsJournalEntry_getEntryID(entry);
        MmsValue *time=MmsJournalEntry_getOccurenceTime(entry);
        require(id && MmsValue_getType(id)==MMS_OCTET_STRING && MmsValue_getOctetStringSize(id)==8
            && MmsValue_getOctetStringBuffer(id)[7]==index,"journal identity");
        require(time && MmsValue_getType(time)==MMS_BINARY_TIME
            && MmsValue_getBinaryTimeAsUtcMs(time)==441763200000ULL+999+index,"journal time");
        LinkedList fields=MmsJournalEntry_getJournalVariables(entry);
        require(fields && LinkedList_size(fields)==1,"journal variables");
        MmsJournalVariable field=LinkedList_getData(LinkedList_getNext(fields));
        MmsValue *value=MmsJournalVariable_getValue(field);
        require(!strcmp(MmsJournalVariable_getTag(field),"fresh") && value && MmsValue_getType(value)==MMS_INTEGER
            && MmsValue_toInt32(value)==(index==1?77:88),"journal original value");
    }
}
static void live_atomic_refusal(MmsConnection c)
{
    LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    LinkedList_add(names,(void*)"LLN0$ST$Mod$stVal");
    LinkedList_add(names,(void*)"LLN0$ST$Mod$fresh");
    LinkedList_add(values,MmsValue_newBoolean(0));
    LinkedList_add(values,MmsValue_newIntegerFromInt32(99));
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_writeMultipleVariables(c,&error,"GRID",names,values,&results);
    int refused=error!=MMS_ERROR_NONE || (results && LinkedList_size(results)==2);
    for(LinkedList n=results?LinkedList_getNext(results):NULL;n;n=LinkedList_getNext(n))
        refused=refused && MmsValue_getDataAccessError(LinkedList_getData(n))!=DATA_ACCESS_ERROR_SUCCESS;
    require(refused,"atomic process batch refused without journal metadata");
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyStatic(names);
    MmsValue *v=graph_read(c,"LLN0$ST$Mod$stVal");
    require(MmsValue_getType(v)==MMS_BOOLEAN && MmsValue_getBoolean(v),"atomic refusal preserves earlier parent");
    MmsValue_delete(v);
}
static void live_mixed_write(MmsConnection c)
{
    LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    LinkedList_add(names,(void*)"LLN0$ST$Mod$fresh");
    LinkedList_add(names,(void*)"LLN0$LG$logger$IntgPd");
    LinkedList_add(values,MmsValue_newIntegerFromInt32(77));
    LinkedList_add(values,MmsValue_newUnsignedFromUint32(275));
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_writeMultipleVariables(c,&error,"GRID",names,values,&results);
    require(error==MMS_ERROR_NONE && results && LinkedList_size(results)==2,"mixed process/LCB results");
    LinkedList n=LinkedList_getNext(results);
    require(MmsValue_getDataAccessError(LinkedList_getData(n))==DATA_ACCESS_ERROR_SUCCESS
        && MmsValue_getDataAccessError(LinkedList_getData(LinkedList_getNext(n)))!=DATA_ACCESS_ERROR_SUCCESS,
        "mixed process commits before active LCB configuration refusal");
    LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyStatic(names);
}
static void graph_file_chunk(void *context,int32_t handle,uint8_t *data,uint32_t size)
{
    require(handle==7 && size==3 && !memcmp(data,"IED",3),"file payload");
    ++*(int *)context;
}
static void graph_device_services(MmsConnection c)
{
    MmsError error;
    int logical=-1,physical=-1,chunks=0;
    MmsServerIdentity *identity=MmsConnection_identify(c,&error);
    require(error==MMS_ERROR_NONE && identity && !strcmp(identity->modelName,"caller"),"IED identity");
    MmsServerIdentity_destroy(identity);
    uint32_t size=0;
    int32_t handle=MmsConnection_fileOpen(c,&error,"graph.bin",0,&size,NULL);
    require(error==MMS_ERROR_NONE && handle==7 && size==3,"file open");
    MmsConnection_getServerStatus(c,&error,&logical,&physical,true);
    require(error==MMS_ERROR_NONE && logical==0 && physical==0,"status while file open");
    MmsConnection_fileRead(c,&error,handle,graph_file_chunk,&chunks);
    require(error==MMS_ERROR_NONE && chunks==1,"file read");
    MmsConnection_fileClose(c,&error,handle);
    require(error==MMS_ERROR_NONE,"file close");
    MmsConnection_fileOpen(c,&error,"absent",0,&size,NULL);
    require(error==MMS_ERROR_FILE_FILE_NON_EXISTENT,"missing file");
}
static void graph_cycle(MmsConnection c,int cycle)
{
    MmsConnection_setInformationReportHandler(c,graph_information,NULL);
    graph_device_services(c);
    graph_named(c,cycle);
    if(graph_live) live_process_metadata(c,cycle);
    MmsValue *v=graph_read(c,"LLN0$BR$b$RptID");
    require(MmsValue_getType(v)==MMS_VISIBLE_STRING && !strcmp(MmsValue_toString(v),"published"),"new RptID"); MmsValue_delete(v);
    v=graph_read(c,"LLN0$LG$logger$LogRef");
    require(MmsValue_getType(v)==MMS_VISIBLE_STRING && !strcmp(MmsValue_toString(v),"GRID/LLN0$other"),"selected new LogRef"); MmsValue_delete(v);
    graph_write(c,"LLN0$LG$logger$IntgPd",MmsValue_newUnsignedFromUint32(275),1);
    v=graph_read(c,"LLN0$LG$logger$IntgPd"); require(MmsValue_toUint32(v)==275,"LCB configuration"); MmsValue_delete(v);
    graph_write(c,"LLN0$LG$logger$IntgPd",MmsValue_newUnsignedFromUint32(250),1);
    if(graph_live && cycle<2) {
        graph_write(c,"LLN0$LG$logger$IntgPd",MmsValue_newUnsignedFromUint32(0),1);
        graph_write(c,"LLN0$LG$logger$LogEna",MmsValue_newBoolean(1),1);
        if(cycle==0) live_mixed_write(c);
        graph_write(c,"LLN0$ST$Mod$fresh",MmsValue_newIntegerFromInt32(cycle?88:77),1);
        graph_write(c,"LLN0$LG$logger$LogEna",MmsValue_newBoolean(0),1);
        graph_write(c,"LLN0$LG$logger$IntgPd",MmsValue_newUnsignedFromUint32(250),1);
    }
    if(graph_live && cycle==2) {
        graph_write(c,"LLN0$LG$logger$LogEna",MmsValue_newBoolean(1),1);
        graph_write(c,"LLN0$ST$Mod$fresh",MmsValue_newIntegerFromInt32(88),1);
        graph_write(c,"LLN0$ST$Mod$fresh",MmsValue_newIntegerFromInt32(99),0);
        live_atomic_refusal(c);
        v=graph_read(c,"LLN0$ST$Mod$fresh");
        require(MmsValue_getType(v)==MMS_INTEGER && MmsValue_toInt32(v)==88,"journal refusal preserves process value");
        MmsValue_delete(v);
        graph_write(c,"LLN0$LG$logger$LogEna",MmsValue_newBoolean(0),1);
    }
    MmsValue *start=MmsValue_newBinaryTime(false),*end=MmsValue_newBinaryTime(false);
    MmsValue_setBinaryTime(start,441763200000ULL); MmsValue_setBinaryTime(end,441763200000ULL+65535ULL*86400000ULL+86399999ULL);
    MmsError error=MMS_ERROR_NONE; bool more=true;
    LinkedList entries=MmsConnection_readJournalTimeRange(c,&error,"GRID","LLN0$other",start,end,&more);
    if(error!=MMS_ERROR_NONE || !entries || (!graph_live && LinkedList_size(entries)!=0) || more)
        fprintf(stderr,"GRAPH JOURNAL error=%d entries=%p count=%d more=%d\n",error,(void*)entries,entries?LinkedList_size(entries):-1,more);
    require(error==MMS_ERROR_NONE && entries && !more && (graph_live || LinkedList_size(entries)==0),"selected journal response");
    if(graph_live) live_journal(entries,cycle==0?1:2,1);
    LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
    MmsValue_delete(start); MmsValue_delete(end); ++graph_journals;
    if(graph_live && cycle) {
        MmsValue *time=MmsValue_newBinaryTime(false),*entry=MmsValue_newOctetString(8,8); uint8_t id[8]={0};id[7]=1;
        MmsValue_setBinaryTime(time,441763201000ULL); MmsValue_setOctetString(entry,id,8); more=true;
        entries=MmsConnection_readJournalStartAfter(c,&error,"GRID","LLN0$other",time,entry,&more);
        require(error==MMS_ERROR_NONE && !more,"journal cursor response"); live_journal(entries,1,2);
        LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
        MmsValue_delete(time); MmsValue_delete(entry);
    }
    if(graph_live && cycle<2) {
        graph_write(c,"LLN0$RP$r$Resv",MmsValue_newBoolean(1),1);
        graph_write(c,"LLN0$RP$r$IntgPd",MmsValue_newUnsignedFromUint32(0),1);
        if(cycle==1) {
            MmsValue *fields=MmsValue_newBitString(10);
            MmsValue_setBitStringFromInteger(fields,0x13eu);
            graph_write(c,"LLN0$RP$r$OptFlds",fields,1);
        }
        graph_write(c,"LLN0$RP$r$RptEna",MmsValue_newBoolean(1),1);
        graph_write(c,"LLN0$RP$r$GI",MmsValue_newBoolean(1),1); graph_wait(&graph_live_reports,(unsigned)cycle+1);
        graph_write(c,"LLN0$RP$r$RptEna",MmsValue_newBoolean(0),1);
        graph_write(c,"LLN0$RP$r$Resv",MmsValue_newBoolean(0),1);
    }
    if(cycle==0) {
        MmsVariableSpecification *spec=MmsConnection_getVariableAccessAttributes(c,&error,"GRID","PCSWI2$CO$Pos");
        require(error==MMS_ERROR_NONE && spec && MmsVariableSpecification_getType(spec)==MMS_STRUCTURE,"renamed CO schema");
        MmsVariableSpecification_destroy(spec);
        spec=MmsConnection_getVariableAccessAttributes(c,&error,"GRID","PCSWI1$CO$Pos");
        require(error!=MMS_ERROR_NONE && !spec,"retired CO schema");
        graph_write(c,"PCSWI2$CO$Pos$SBOw",graph_command(),1);
        graph_write(c,"PCSWI2$CO$Pos$Oper",graph_command(),1); graph_wait(&graph_control,1);
    }
    graph_write(c,"LLN0$BR$b$ResvTms",MmsValue_newIntegerFromInt32(60),1);
    if(cycle<2) {
        graph_cursor_write(c,cycle?11:0,8,1);
        if(cycle) {
            graph_purge_batch(c,11);
            graph_checkpoint(c,11,1);
            graph_cursor_write(c,13,8,0);
            graph_cursor_write(c,12,7,0);
            graph_checkpoint(c,11,1);
        }
        graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(1),1);
        graph_wait(&graph_reports,(unsigned)cycle+1);
        if(cycle) graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(0),1);
    } else {
        graph_cursor_write(c,12,8,1);
        graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(1),1);
        graph_cursor_write(c,11,8,0);
        graph_write(c,"LLN0$BR$b$PurgeBuf",MmsValue_newBoolean(1),0);
        graph_checkpoint(c,12,3);
        graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(0),1);
        graph_purge_batch(c,0);
        graph_cursor_write(c,11,8,0);
        graph_cursor_write(c,12,8,0);
        graph_checkpoint(c,0,0);
        graph_cursor_write(c,0,8,1);
        graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(1),1);
        graph_checkpoint(c,0,0);
        graph_write(c,"LLN0$BR$b$RptEna",MmsValue_newBoolean(0),1);
    }
}
static void graph_finish(const char *profile)
{
    require(!atomic_load(&graph_malformed) && atomic_load(&graph_reports)==2 && atomic_load(&graph_control)==1 && graph_journals==3,"complete graph");
    printf("UPSTREAM SERVICE GRAPH PASS profile=%s controls=1 reports=2 journal_queries=3\n",profile);
    if(graph_live) {
        require(atomic_load(&graph_live_reports)==2,"URCB report count");
        printf("UPSTREAM LIVE GRAPH PASS profile=%s urcb=2 records=2\n",profile);
    }
}
