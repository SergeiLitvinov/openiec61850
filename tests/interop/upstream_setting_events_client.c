/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored checks, linked solely to the separately built upstream client. */
#include "mms_client_connection.h"
#include "mms_value.h"
#include "hal_thread.h"
#include "hal_time.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
static atomic_uint reports[2];
static atomic_bool malformed;
static int persistent;
static int reengineered;
static void require(int ok,const char *what)
{
    checks++;
    if(!ok) { fprintf(stderr,"SETTING EVENTS FAILED %s checks=%u\n",what,checks); exit(1); }
}
static void information(void *context,char *domain,char *name,MmsValue *values,bool named)
{
    (void)context;
    int ok=named && !domain && name && !strcmp(name,"RPT") && values && MmsValue_getType(values)==MMS_ARRAY;
    if(ok) {
        MmsValue *id=MmsValue_getElement(values,0);
        ok=id && MmsValue_getType(id)==MMS_VISIBLE_STRING;
        if(ok) {
            int index=!strcmp(MmsValue_toString(id),"buffered");
            unsigned ordinal=atomic_load(&reports[index]);
            int included=index?5:3;
            ok=(index || !strcmp(MmsValue_toString(id),"unbuffered")) && ordinal<(unsigned)(persistent && index?4:2)
                && MmsValue_getArraySize(values)==(uint32_t)(included+3);
            if(ok) {
                MmsValue *options=MmsValue_getElement(values,1),*sequence=MmsValue_getElement(values,2);
                MmsValue *bits=MmsValue_getElement(values,included),*value=MmsValue_getElement(values,included+1);
                MmsValue *reason=MmsValue_getElement(values,included+2);
                ok=MmsValue_getType(options)==MMS_BIT_STRING && MmsValue_getBitStringBit(options,1)
                    && MmsValue_getBitStringBit(options,6)==(bool)index
                    && MmsValue_getBitStringBit(options,3) && MmsValue_getBitStringBit(options,7)==(bool)index
                    && MmsValue_getType(sequence)==MMS_UNSIGNED
                    && MmsValue_toUint32(sequence)==ordinal-(persistent && index && ordinal>0?1:0)
                    && MmsValue_getType(bits)==MMS_BIT_STRING && MmsValue_getBitStringSize(bits)==2
                    && MmsValue_getBitStringBit(bits,reengineered && index && ordinal>=2?1-ordinal%2:ordinal%2)
                    && !MmsValue_getBitStringBit(bits,reengineered && index && ordinal>=2?ordinal%2:1-ordinal%2)
                    && MmsValue_getType(value)==MMS_INTEGER && MmsValue_toInt32(value)==(ordinal==0?22:ordinal==1?230:ordinal==2?11:210)
                    && MmsValue_getType(reason)==MMS_BIT_STRING && MmsValue_getBitStringBit(reason,index?3:1);
                if(ok && index) {
                    MmsValue *overflow=MmsValue_getElement(values,3);
                    MmsValue *entry=MmsValue_getElement(values,4);
                    ok=MmsValue_getType(overflow)==MMS_BOOLEAN && !MmsValue_getBoolean(overflow)
                        && MmsValue_getType(entry)==MMS_OCTET_STRING && MmsValue_getOctetStringSize(entry)==8
                        && MmsValue_getOctetStringBuffer(entry)[7]==ordinal+1;
                }
            }
            if(ok) atomic_fetch_add(&reports[index],1);
        }
    }
    if(!ok) {
        char description[1024];
        if(values) { MmsValue_printToBuffer(values,description,sizeof(description)); fprintf(stderr,"SETTING EVENTS malformed report: %s\n",description); }
        atomic_store(&malformed,true);
    }
}
static MmsValue *read_value(MmsConnection c,const char *domain,const char *item)
{
    MmsError error=MMS_ERROR_NONE;
    MmsValue *v=MmsConnection_readVariable(c,&error,domain,item);
    require(error==MMS_ERROR_NONE && v && MmsValue_getType(v)!=MMS_DATA_ACCESS_ERROR,item);
    return v;
}
static void read_integer(MmsConnection c,const char *domain,const char *item,int expected)
{
    MmsValue *v=read_value(c,domain,item);
    require(MmsValue_getType(v)==MMS_INTEGER && MmsValue_toInt32(v)==expected,item); MmsValue_delete(v);
}
static void write_value(MmsConnection c,const char *domain,const char *item,MmsValue *v,int accepted)
{
    MmsError error=MMS_ERROR_NONE;
    MmsDataAccessError access=MmsConnection_writeVariable(c,&error,domain,item,v);
    MmsValue_delete(v);
    require((error==MMS_ERROR_NONE && access==DATA_ACCESS_ERROR_SUCCESS)==accepted,item);
}
static void wait_reports(unsigned count,unsigned buffered)
{
    uint64_t deadline=Hal_getTimeInMs()+8000;
    while((atomic_load(&reports[0])<count || atomic_load(&reports[1])<buffered) && !atomic_load(&malformed) && Hal_getTimeInMs()<deadline) Thread_sleep(1);
    require(!atomic_load(&malformed) && atomic_load(&reports[0])==count && atomic_load(&reports[1])==buffered,"original SGCB event reports");
}
static void read_journal(MmsConnection c,const char *item,int second)
{
    MmsValue *start=MmsValue_newBinaryTime(true),*end=MmsValue_newBinaryTime(true);
    MmsValue_setBinaryTime(start,441763200000ULL); MmsValue_setBinaryTime(end,441763201000ULL);
    MmsError error=MMS_ERROR_NONE; bool more=true;
    LinkedList entries=MmsConnection_readJournalTimeRange(c,&error,"LD",item,start,end,&more);
    if(second==2) {
        require(error==MMS_ERROR_NONE && entries && more && LinkedList_size(entries)==2,"shared journal first page");
        MmsJournalEntry last=LinkedList_getData(LinkedList_getNext(LinkedList_getNext(entries)));
        LinkedList tail=MmsConnection_readJournalStartAfter(c,&error,"LD",item,
            MmsJournalEntry_getOccurenceTime(last),MmsJournalEntry_getEntryID(last),&more);
        require(error==MMS_ERROR_NONE && tail && !more && LinkedList_size(tail)==2,"shared journal second page");
        for(LinkedList n=LinkedList_getNext(tail);n;n=LinkedList_getNext(n))
            LinkedList_add(entries,LinkedList_getData(n));
        LinkedList_destroyStatic(tail);
    }
    require(error==MMS_ERROR_NONE && entries && !more && LinkedList_size(entries)==(second==1?2:4),"shared journal size");
    unsigned ordinal=0;
    for(LinkedList n=LinkedList_getNext(entries);n;n=LinkedList_getNext(n),ordinal++) {
        int source=second==1?0:ordinal/2;
        MmsJournalEntry entry=LinkedList_getData(n);
        MmsValue *id=MmsJournalEntry_getEntryID(entry),*time=MmsJournalEntry_getOccurenceTime(entry);
        require(id && MmsValue_getType(id)==MMS_OCTET_STRING && MmsValue_getOctetStringSize(id)==2
            && MmsValue_getOctetStringBuffer(id)[0]==(source?'B':'A')
            && MmsValue_getOctetStringBuffer(id)[1]=='0'+(ordinal%2),"source/producer journal identity");
        require(time && MmsValue_getType(time)==MMS_BINARY_TIME
            && MmsValue_getBinaryTimeAsUtcMs(time)%86400000ULL==(unsigned)source,"source journal time");
        LinkedList fields=MmsJournalEntry_getJournalVariables(entry);
        require(fields && LinkedList_size(fields)==(source?4:3),"activation assignment count");
        const char *tags_a[]={"value","active","utc"},*tags_b[]={"value","other","active","utc"};
        unsigned field_index=0;
        for(LinkedList f=LinkedList_getNext(fields);f;f=LinkedList_getNext(f),field_index++) {
            MmsJournalVariable field=LinkedList_getData(f); MmsValue *value=MmsJournalVariable_getValue(field);
            const char *tag=MmsJournalVariable_getTag(field);
            if(!tag) fprintf(stderr,"SETTING EVENTS missing tag entry=%u field=%u\n",ordinal,field_index);
            require(tag && !strcmp(tag,source?tags_b[field_index]:tags_a[field_index]),"activation assignment tag");
            if(field_index==(unsigned)(source?3:2)) {
                const uint8_t expected[]={1,2,3,4,5,6,7,0x60};
                require(value && MmsValue_getType(value)==MMS_UTC_TIME && !memcmp(MmsValue_getUtcTimeBuffer(value),expected,8),"supplied activation UTC");
            } else if(field_index==(unsigned)(source?2:1))
                require(value && MmsValue_getType(value)==MMS_UNSIGNED && MmsValue_toUint32(value)==(unsigned)(second?1:source?3:2),"activated group");
            else {
                require(value && MmsValue_getType(value)==MMS_INTEGER && MmsValue_toInt32(value)==(second?(source?(field_index?210:110):11):source?(field_index?230:130):22),"original setting assignment");
            }
        }
    }
    LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
    MmsValue_delete(start); MmsValue_delete(end);
}
static void check_journal_ids(LinkedList entries, MmsError error, bool more, bool expected_more, const char *expected)
{
    require(error==MMS_ERROR_NONE && entries && more==expected_more &&
        LinkedList_size(entries)==(int)(strlen(expected)/2),"bounded journal selection");
    for(LinkedList node=LinkedList_getNext(entries);node;node=LinkedList_getNext(node),expected+=2) {
        MmsValue *id=MmsJournalEntry_getEntryID(LinkedList_getData(node));
        require(id && MmsValue_getType(id)==MMS_OCTET_STRING &&
            MmsValue_getOctetStringSize(id)==2 &&
            !memcmp(MmsValue_getOctetStringBuffer(id),expected,2),"bounded journal EntryID");
    }
    LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
}
typedef struct {
    atomic_bool ready;
    uint32_t invoke;
    MmsError error;
    LinkedList rows;
    bool more;
} JournalReply;
static void journal_reply(uint32_t invoke,void *context,MmsError error,LinkedList rows,bool more)
{
    JournalReply *reply=context;
    reply->invoke=invoke;
    reply->error=error;
    reply->rows=rows;
    reply->more=more;
    atomic_store(&reply->ready,true);
}
static void check_shared_journal_selection(MmsConnection c)
{
    MmsValue *time=MmsValue_newBinaryTime(true);
    MmsValue *entry=MmsValue_newOctetString(0,2);
    require(time && entry,"journal selector values");
    MmsValue_setBinaryTime(time,441763200001ULL);
    MmsError error=MMS_ERROR_NONE;
    bool more=true;
    LinkedList rows=MmsConnection_readJournalTimeRange(c,&error,"LD","secondlog",time,time,&more);
    check_journal_ids(rows,error,more,false,"B0B1");
    const uint8_t id[]={'A','0'};
    MmsValue_setOctetString(entry,id,sizeof id);
    rows=MmsConnection_readJournalStartAfter(c,&error,"LD","secondlog",time,entry,&more);
    require(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && !rows,"journal cursor timestamp mismatch");
    MmsValue_setBinaryTime(time,441763200000ULL);
    const uint8_t missing[]={'Z','9'};
    MmsValue_setOctetString(entry,missing,sizeof missing);
    rows=MmsConnection_readJournalStartAfter(c,&error,"LD","secondlog",time,entry,&more);
    require(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && !rows,"unknown journal EntryID");
    MmsValue_setOctetString(entry,id,sizeof id);
    more=true;
    rows=MmsConnection_readJournalStartAfter(c,&error,"LD","secondlog",time,entry,&more);
    check_journal_ids(rows,error,more,true,"A1B0");
    const uint8_t next[]={'B','0'};
    MmsValue_setBinaryTime(time,441763200001ULL);
    MmsValue_setOctetString(entry,next,sizeof next);
    JournalReply replies[2]={0};
    uint32_t invokes[2]={0};
    MmsConnection_readJournalStartAfterAsync(c,&invokes[0],&error,"LD","secondlog",time,entry,journal_reply,&replies[0]);
    require(error==MMS_ERROR_NONE,"queue second journal cursor");
    MmsConnection_readJournalStartAfterAsync(c,&invokes[1],&error,"LD","firstlog",time,entry,journal_reply,&replies[1]);
    require(error==MMS_ERROR_NONE,"queue first journal cursor");
    require(invokes[0] && invokes[1] && invokes[0]!=invokes[1],"distinct journal invokes");
    uint64_t deadline=Hal_getTimeInMs()+5000;
    while((!atomic_load(&replies[0].ready) || !atomic_load(&replies[1].ready)) && Hal_getTimeInMs()<deadline)
        Thread_sleep(1);
    require(atomic_load(&replies[0].ready) && atomic_load(&replies[1].ready) &&
        replies[0].invoke==invokes[0] && replies[1].invoke==invokes[1],"correlated journal replies");
    check_journal_ids(replies[0].rows,replies[0].error,replies[0].more,false,"B1");
    rows=replies[1].rows;
    error=replies[1].error;
    more=replies[1].more;
    require(error==MMS_ERROR_NONE && rows && LinkedList_size(rows)==1,"first journal cursor reply");
    MmsJournalEntry first_log_entry=LinkedList_getData(LinkedList_getNext(rows));
    LinkedList fields=MmsJournalEntry_getJournalVariables(first_log_entry);
    require(fields && LinkedList_size(fields)==4,"first journal cursor fields");
    MmsJournalVariable active=LinkedList_getData(LinkedList_getNext(LinkedList_getNext(LinkedList_getNext(fields))));
    MmsValue *group=MmsJournalVariable_getValue(active);
    require(group && MmsValue_getType(group)==MMS_UNSIGNED && MmsValue_toUint32(group)==3,
        "same cursor selects first journal's own activation");
    check_journal_ids(rows,error,more,false,"B1");
    MmsValue_setBinaryTime(time,441763200000ULL);
    MmsValue_setOctetString(entry,id,sizeof id);
    rows=MmsConnection_readJournalStartAfter(c,&error,"LD","firstlog",time,entry,&more);
    check_journal_ids(rows,error,more,false,"A1B0B1");
    MmsValue_delete(entry);
    MmsValue_delete(time);
}
static void configure_report(MmsConnection c,int buffered)
{
    const char *prefix=buffered?"LLN0$BR$b$":"LLN0$RP$r$";
    char item[80];
    if(!buffered) {
        snprintf(item,sizeof(item),"%sResv",prefix);
        write_value(c,"GRID",item,MmsValue_newBoolean(1),1);
    } else if(!persistent) {
        /* The base BRCB claims its owner through RptEna; timed leases require a
         * separately installed persistent-history service, tested by the graph profile. */
        snprintf(item,sizeof(item),"%sRptEna",prefix);
        write_value(c,"GRID",item,MmsValue_newBoolean(1),1);
        write_value(c,"GRID",item,MmsValue_newBoolean(0),1);
    } else {
        snprintf(item,sizeof(item),"%sResvTms",prefix);
        write_value(c,"GRID",item,MmsValue_newIntegerFromInt32(60),1);
    }
    snprintf(item,sizeof(item),"%sIntgPd",prefix); write_value(c,"GRID",item,MmsValue_newUnsignedFromUint32(0),1);
    snprintf(item,sizeof(item),"%sBufTm",prefix); write_value(c,"GRID",item,MmsValue_newUnsignedFromUint32(0),1);
    snprintf(item,sizeof(item),"%sRptEna",prefix); write_value(c,"GRID",item,MmsValue_newBoolean(1),1);
}
int main(int argc,char **argv)
{
    require(argc==3 || (argc==4 && (!strcmp(argv[3],"--history") || !strcmp(argv[3],"--reengineer"))),"arguments");
    persistent=argc==4;
    reengineered=persistent && !strcmp(argv[3],"--reengineer");
    for(int cycle=0;cycle<2;cycle++) {
        MmsConnection c=MmsConnection_create(); MmsError error=MMS_ERROR_NONE;
        MmsConnection_setRequestTimeout(c,8000);
        MmsConnection_setInformationReportHandler(c,information,NULL);
        MmsConnection_connect(c,&error,"127.0.0.1",atoi(argv[1])); require(error==MMS_ERROR_NONE,"connect");
        const unsigned char services[11]={0x0c,0,0,0,0,0,0,0,0x40,1,0};
        MmsConnectionParameters params=MmsConnection_getMmsConnectionParameters(c);
        require(params.maxPduSize==1024 && params.dataStructureNestingLevel==4 &&
            params.maxServOutstandingCalling==4 && params.maxServOutstandingCalled==4 &&
            !memcmp(params.servicesSupported,services,sizeof services),"journal Initiate profile");
        if(!cycle) {
            configure_report(c,0); configure_report(c,1);
            write_value(c,"LD","LLN0$LG$first$LogEna",MmsValue_newBoolean(1),1);
            write_value(c,"LD","LLN0$LG$second$LogEna",MmsValue_newBoolean(1),1);
            write_value(c,"A","LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(2),1); wait_reports(1,1);
            write_value(c,"B","LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(3),1); wait_reports(2,persistent?1:2);
            read_integer(c,"A","LLN0$SG$Setting$setVal",22); read_integer(c,"B","LLN0$SG$Other$setVal",230);
            read_journal(c,"firstlog",0);
            write_value(c,"GRID","LLN0$RP$r$RptEna",MmsValue_newBoolean(0),1);
            if(!persistent) write_value(c,"GRID","LLN0$BR$b$RptEna",MmsValue_newBoolean(0),1);
        } else {
            if(reengineered) {
                MmsValue *revision=read_value(c,"GRID","LLN0$BR$b$ConfRev");
                require(MmsValue_getType(revision)==MMS_UNSIGNED && MmsValue_toUint32(revision)==22,"published ConfRev");
                MmsValue_delete(revision);
                MmsValue *members=MmsConnection_readNamedVariableListValues(c,&error,"GRID","LLN0$values",true);
                require(error==MMS_ERROR_NONE && members && MmsValue_getType(members)==MMS_ARRAY,"published DataSet read");
                require(MmsValue_getArraySize(members)==2,"published DataSet size");
                MmsValue *first=MmsValue_getElement(members,0), *second=MmsValue_getElement(members,1);
                require(MmsValue_getType(first)==MMS_INTEGER && MmsValue_toInt32(first)==230,"published first member B");
                require(MmsValue_getType(second)==MMS_INTEGER && MmsValue_toInt32(second)==22,"published second member A");
                MmsValue_delete(members);
            }
            read_integer(c,"A","LLN0$SG$Setting$setVal",22); read_integer(c,"B","LLN0$SG$Other$setVal",230);
            write_value(c,"A","LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(1),0);
            read_integer(c,"A","LLN0$SG$Setting$setVal",22); read_journal(c,"firstlog",0);
            for(int i=0;i<2;i++) {
                char item[80]; const char *name=i?"second":"first";
                snprintf(item,sizeof(item),"LLN0$LG$%s$LogEna",name); write_value(c,"LD",item,MmsValue_newBoolean(0),1);
                snprintf(item,sizeof(item),"LLN0$LG$%s$LogRef",name); write_value(c,"LD",item,MmsValue_newVisibleString("LD/secondlog"),1);
                snprintf(item,sizeof(item),"LLN0$LG$%s$LogEna",name); write_value(c,"LD",item,MmsValue_newBoolean(1),1);
            }
            write_value(c,"A","LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(1),1);
            if(persistent) write_value(c,"B","LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(1),1);
            read_integer(c,"A","LLN0$SG$Setting$setVal",11); read_integer(c,"B","LLN0$SG$Other$setVal",persistent?210:230);
            read_journal(c,"firstlog",0); read_journal(c,"secondlog",persistent?2:1);
            if(persistent) check_shared_journal_selection(c);
            if(persistent) {
                write_value(c,"GRID","LLN0$BR$b$ResvTms",MmsValue_newIntegerFromInt32(60),1);
                MmsValue *entry=MmsValue_newOctetString(8,8); uint8_t id[8]={0}; id[7]=1;
                MmsValue_setOctetString(entry,id,8);
                write_value(c,"GRID","LLN0$BR$b$EntryID",entry,1);
                write_value(c,"GRID","LLN0$BR$b$RptEna",MmsValue_newBoolean(1),1);
                wait_reports(2,4);
            }
        }
        MmsConnection_close(c); MmsConnection_destroy(c);
    }
    require(!atomic_load(&malformed) && atomic_load(&reports[0])==2 && atomic_load(&reports[1])==(unsigned)(persistent?4:2),"final report counts");
    if(persistent) printf("UPSTREAM SETTING HISTORY PASS profile=%s connections=2 checks=%u reports=6 records=8 replayed=3\n",argv[2],checks);
    else printf("UPSTREAM SETTING EVENTS PASS profile=%s connections=2 checks=%u reports=4 records=6\n",argv[2],checks);
    return 0;
}
