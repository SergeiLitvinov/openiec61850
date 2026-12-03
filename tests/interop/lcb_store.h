/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored bounded test storage using only the external public logging SPI. */
#ifndef OPENIEC_TEST_LCB_STORE_H
#define OPENIEC_TEST_LCB_STORE_H
#include "logging_api.h"
#include "hal_thread.h"
#include <stdint.h>
#include <string.h>
#define LIVE_CAPACITY 3
struct live_record {
    uint64_t id,time;
    char reference[129];uint8_t value[32],reason;int length;
};
struct live_store {
    Semaphore lock;struct live_record records[LIVE_CAPACITY];
    unsigned front,count,added,evicted,rows,errors;uint64_t next;
};
static uint64_t live_add(LogStorage storage,uint64_t time)
{
    struct live_store *s=storage->instanceData;Semaphore_wait(s->lock);
    if(s->count==LIVE_CAPACITY) {s->front=(s->front+1)%LIVE_CAPACITY;s->count--;s->evicted++;}
    unsigned at=(s->front+s->count)%LIVE_CAPACITY;struct live_record *r=&s->records[at];memset(r,0,sizeof *r);
    r->id=++s->next;r->time=time;s->count++;s->added++;uint64_t id=r->id;
    Semaphore_post(s->lock);return id;
}
static bool live_data(LogStorage storage,uint64_t id,const char *reference,uint8_t *value,int size,uint8_t reason)
{
    struct live_store *s=storage->instanceData;Semaphore_wait(s->lock);bool ok=false;
    if(reference && value && size>0 && size<=(int)sizeof s->records[0].value && strlen(reference)<sizeof s->records[0].reference) {
        for(unsigned i=0;i<s->count;i++) {
            struct live_record *r=&s->records[(s->front+i)%LIVE_CAPACITY];
            if(r->id==id && r->length==0) {
                strcpy(r->reference,reference);memcpy(r->value,value,(size_t)size);r->length=size;r->reason=reason;s->rows++;ok=true;break;
            }
        }
    }
    if(!ok) s->errors++;
    Semaphore_post(s->lock);return ok;
}
static bool live_query(LogStorage storage,uint64_t begin,uint64_t end,uint64_t after,bool continuation,
    LogEntryCallback entry,LogEntryDataCallback data,void *parameter)
{
    struct live_store *s=storage->instanceData;Semaphore_wait(s->lock);bool ok=true,found=!continuation;
    for(unsigned i=0;i<s->count && ok;i++) {
        struct live_record *r=&s->records[(s->front+i)%LIVE_CAPACITY];
        if(!r->length) continue;
        if(!found) {if(r->id==after && r->time==begin) found=true;continue;}
        if(!continuation && (r->time<begin || r->time>end)) continue;
        ok=entry(parameter,r->time,r->id,true) && data(parameter,r->reference,r->value,r->length,r->reason,true)
            && data(parameter,NULL,NULL,0,0,false);
    }
    if(ok && found) ok=entry(parameter,0,0,false);else ok=false;
    Semaphore_post(s->lock);return ok;
}
static bool live_range(LogStorage s,uint64_t begin,uint64_t end,LogEntryCallback e,LogEntryDataCallback d,void *p)
{return live_query(s,begin,end,0,false,e,d,p);}
static bool live_after(LogStorage s,uint64_t time,uint64_t id,LogEntryCallback e,LogEntryDataCallback d,void *p)
{return live_query(s,time,0,id,true,e,d,p);}
static bool live_bounds(LogStorage storage,uint64_t *new_id,uint64_t *new_time,uint64_t *old_id,uint64_t *old_time)
{
    struct live_store *s=storage->instanceData;Semaphore_wait(s->lock);*new_id=*old_id=*new_time=*old_time=0;
    for(unsigned i=0;i<s->count;i++) {
        struct live_record *r=&s->records[(s->front+i)%LIVE_CAPACITY];if(!r->length) continue;
        if(!*old_id) {*old_id=r->id;*old_time=r->time;}*new_id=r->id;*new_time=r->time;
    }
    Semaphore_post(s->lock);return true;
}
static void live_destroy(LogStorage storage) {(void)storage;}
static bool live_init(struct live_store *s,struct sLogStorage *api)
{
    memset(s,0,sizeof *s);s->lock=Semaphore_create(1);if(!s->lock) return false;
    *api=(struct sLogStorage){.instanceData=s,.maxLogEntries=LIVE_CAPACITY,.addEntry=live_add,.addEntryData=live_data,
        .getEntries=live_range,.getEntriesAfter=live_after,.getOldestAndNewestEntries=live_bounds,.destroy=live_destroy};return true;
}
#endif
