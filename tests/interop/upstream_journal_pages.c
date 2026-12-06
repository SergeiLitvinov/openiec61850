/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "mms_client_connection.h"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define BASE 1700000000000ULL
typedef struct { uint64_t time; uint8_t id[8]; } Cursor;

static Cursor query(MmsConnection c, const char *log, Cursor *after, int lo, int hi,
                   int first, int count, bool remaining)
{
    bool other=!strcmp(log,"LLN0$other");
    MmsValue *start=MmsValue_newBinaryTime(false);
    MmsValue *stop=after?MmsValue_newOctetString(8,8):MmsValue_newBinaryTime(false);
    MmsValue_setBinaryTime(start,after?after->time:BASE+lo);
    if(after) MmsValue_setOctetString(stop,after->id,8);
    else MmsValue_setBinaryTime(stop,BASE+hi);
    MmsError error=MMS_ERROR_NONE;
    bool more=false;
    LinkedList rows=after?MmsConnection_readJournalStartAfter(c,&error,"ILD0",log,start,stop,&more)
                        :MmsConnection_readJournalTimeRange(c,&error,"ILD0",log,start,stop,&more);
    MmsValue_delete(start);
    MmsValue_delete(stop);

    Cursor last={0};
    if(count<0) {
        assert(error==(count==-2?MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED:MMS_ERROR_ACCESS_OBJECT_NON_EXISTENT) && !rows);
        return last;
    }
    assert(error==MMS_ERROR_NONE && more==remaining && (rows?LinkedList_size(rows):0)==count);
    for(LinkedList n=rows?LinkedList_getNext(rows):NULL;n;n=LinkedList_getNext(n),++first) {
        MmsJournalEntry row=LinkedList_getData(n);
        MmsValue *id=MmsJournalEntry_getEntryID(row);
        assert(id && MmsValue_getOctetStringSize(id)==8);
        memcpy(last.id,MmsValue_getOctetStringBuffer(id),8);
        uint8_t expected[8]={0};
        expected[7]=(uint8_t)first;
        assert(!memcmp(last.id,expected,8));
        last.time=MmsValue_getBinaryTimeAsUtcMs(MmsJournalEntry_getOccurenceTime(row));
        assert(last.time==BASE+(first==1?0:first==5?2:1));
        LinkedList fields=MmsJournalEntry_getJournalVariables(row);
        assert(fields && LinkedList_size(fields)==1);
        MmsJournalVariable field=LinkedList_getData(LinkedList_getNext(fields));
        MmsValue *v=MmsJournalVariable_getValue(field);
        assert(v && MmsJournalVariable_getTag(field));
        assert(!strcmp(MmsJournalVariable_getTag(field),other?"otherSample":"sample") && MmsValue_getType(v)==MMS_UNSIGNED
               && MmsValue_toUint32(v)==(unsigned)(first+(other?100:0)));
    }
    if(rows) LinkedList_destroyDeep(rows,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
    return last;
}

static Cursor page(MmsConnection c, Cursor *after, int lo, int hi,
                   int first, int count, bool remaining)
{
    return query(c,"LLN0$log",after,lo,hi,first,count,remaining);
}

int main(int argc,char **argv)
{
    assert(argc==3);
    MmsConnection c=MmsConnection_create();
    MmsError e;
    MmsConnection_connect(c,&e,"127.0.0.1",atoi(argv[1]));
    assert(e==MMS_ERROR_NONE);
    Cursor last=page(c,NULL,0,2,1,2,true),bad=last;
    Cursor shared=query(c,"LLN0$other",NULL,0,2,1,2,true);
    assert(shared.time==last.time && !memcmp(shared.id,last.id,8));
    const char *blocked[]={"LLN0$private","LLN0$restricted","LLN0$missing"};
    for(int i=0;i<3;i++) {
        query(c,blocked[i],NULL,0,2,0,i==2?-1:-2,false);
        query(c,blocked[i],&last,0,0,0,i==2?-1:-2,false);
    }
    Cursor end=query(c,"LLN0$other",&last,0,0,3,2,false);
    query(c,"LLN0$other",&end,0,0,0,0,false);
    ++bad.time;
    page(c,&bad,0,0,0,-1,false);
    bad=last;
    bad.id[7]=99;
    page(c,&bad,0,0,0,-1,false);
    last=page(c,&shared,0,0,3,2,true);
    last=page(c,&last,0,0,5,1,false);
    query(c,"LLN0$other",&last,0,0,0,-1,false);
    page(c,&last,0,0,0,0,false);
    page(c,NULL,0,0,1,1,false);
    page(c,NULL,1,1,2,2,true);
    page(c,NULL,2,2,5,1,false);
    page(c,NULL,3,4,0,0,false);
    MmsConnection_close(c);
    MmsConnection_destroy(c);
    puts("JOURNAL PAGES PASS");
    return 0;
}
