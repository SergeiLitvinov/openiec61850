/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored independent comparison consumer; upstream is separately linked by public API. */
#include "upstream_publication_profile.h"
#include "iec61850_client.h"
#include "hal_thread.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define RECOVERY_RECORDS 24
#define RECOVERY_TOTAL (RECOVERY_RECORDS+2)
static bool recovery;
static atomic_uint received[2];
static atomic_bool malformed;
static uint64_t first_time[2], retained_time[2][2];
static uint8_t entries[2][2][8];
static const char *references[2]={"LD/LLN0.BR.first","LD/LLN0.BR.second"};
static const char *reports[2]={"group-first","group-second"};
static void phase(char mode)
{
    printf("CLIENT MODE %c\n",mode); fflush(stdout); assert(getchar()=='\n');
}
static void report(void *context,ClientReport report)
{
    unsigned stream=(unsigned)(uintptr_t)context;
    unsigned count=atomic_load(&received[stream]);
    MmsValue *data=ClientReport_getDataSetValues(report), *entry=ClientReport_getEntryId(report);
    unsigned sequence=recovery?count:stream==0&&count==1?1:0;
    const char *dataset=stream?"LD/LLN0$second":"LD/LLN0$first";
    bool valid=count<(recovery?RECOVERY_TOTAL:stream?2u:3u)&&data&&entry&&MmsValue_getType(data)==MMS_ARRAY&&MmsValue_getArraySize(data)==2
        &&MmsValue_getType(entry)==MMS_OCTET_STRING&&MmsValue_getOctetStringSize(entry)==8
        &&ClientReport_hasSeqNum(report)&&ClientReport_getSeqNum(report)==sequence
        &&ClientReport_hasTimestamp(report)&&ClientReport_hasBufOvfl(report)&&!ClientReport_getBufOvfl(report)&&ClientReport_hasConfRev(report)&&ClientReport_getConfRev(report)==(stream?9u:3u)
        &&ClientReport_hasDataSetName(report)&&!strcmp(ClientReport_getDataSetName(report),dataset)
        &&!strcmp(ClientReport_getRptId(report),reports[stream])&&ClientReport_hasReasonForInclusion(report);
    for(unsigned i=0;i<2&&valid;i++){
        ReasonForInclusion reason=ClientReport_getReasonForInclusion(report,(int)i);
        if(recovery&&count>=RECOVERY_RECORDS){
            MmsValue *value=MmsValue_getElement(data,(int)i);
            valid=reason==IEC61850_REASON_INTEGRITY&&value&&MmsValue_getType(value)==MMS_BOOLEAN&&!MmsValue_getBoolean(value);
        }else if(i==stream){
            MmsValue *value=MmsValue_getElement(data,(int)i);
            valid=reason==IEC61850_REASON_DATA_CHANGE&&value&&MmsValue_getType(value)==MMS_BOOLEAN&&MmsValue_getBoolean(value)==(!recovery||count%2==0);
        }else valid=reason==IEC61850_REASON_NOT_INCLUDED;
    }
    unsigned record=recovery?count:count<2?count:1;
    uint8_t expected[8]={0}; expected[7]=(uint8_t)((stream?101:11)+record);
    if(valid)valid=!memcmp(MmsValue_getOctetStringBuffer(entry),expected,8);
    if(valid&&count==0)first_time[stream]=ClientReport_getTimestamp(report);
    if(valid&&count>0)valid=ClientReport_getTimestamp(report)>first_time[stream];
    if(valid&&recovery)valid=ClientReport_getTimestamp(report)==first_time[stream]+count;
    if(valid&&!recovery&&count==2)valid=ClientReport_getTimestamp(report)==retained_time[stream][1];
    if(!valid){
        fprintf(stderr,"GROUP report refused stream=%u count=%u seq=%u expected=%u dataset=%s\n",stream,count,ClientReport_getSeqNum(report),sequence,ClientReport_getDataSetName(report));
        atomic_store(&malformed,true); return;
    }
    if(count<2){ memcpy(entries[stream][count],MmsValue_getOctetStringBuffer(entry),8); retained_time[stream][count]=ClientReport_getTimestamp(report); }
    atomic_store(&received[stream],count+1);
}
static void wait_reports(unsigned first,unsigned second)
{
    for(unsigned n=0;n<5000&&!atomic_load(&malformed)&&(atomic_load(&received[0])<first||atomic_load(&received[1])<second);n++)Thread_sleep(1);
    assert(!atomic_load(&malformed)&&atomic_load(&received[0])==first&&atomic_load(&received[1])==second);
}
static void define(IedConnection connection,unsigned stream)
{
    IedClientError error=IED_ERROR_OK;
    LinkedList members=LinkedList_create(); assert(members);
    LinkedList_add(members,(void*)(stream?"LD/GGIO1.b[ST]":"LD/GGIO1.a[ST]"));
    LinkedList_add(members,(void*)(stream?"LD/GGIO1.a[ST]":"LD/GGIO1.b[ST]"));
    IedConnection_createDataSet(connection,&error,stream?"LD/LLN0.second":"LD/LLN0.first",members);
    LinkedList_destroyStatic(members); assert(error==IED_ERROR_OK);
}
static void configure(IedConnection connection,ClientReportControlBlock rcb,bool reserve)
{
    IedClientError error=IED_ERROR_OK;
    if(reserve){
        ClientReportControlBlock_setResvTms(rcb,60);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV_TMS,true); assert(error==IED_ERROR_OK);
    }else{
        ClientReportControlBlock_setRptEna(rcb,false);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    }
    ClientReportControlBlock_setPurgeBuf(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_PURGE_BUF,true); assert(error==IED_ERROR_OK);
    ClientReportControlBlock_setRptEna(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
}
static void write_value(IedConnection connection,bool value,bool succeeds)
{
    IedClientError error=IED_ERROR_OK;
    IedConnection_writeBooleanValue(connection,&error,"LD/GGIO1.a",IEC61850_FC_ST,value);
    assert((error==IED_ERROR_OK)==succeeds);
}
static void read_value(IedConnection connection,bool expected)
{
    IedClientError error=IED_ERROR_OK;
    bool value=IedConnection_readBooleanValue(connection,&error,"LD/GGIO1.a",IEC61850_FC_ST);
    assert(error==IED_ERROR_OK&&value==expected);
}
static void entry_id(IedConnection connection,ClientReportControlBlock rcb,const uint8_t id[8],bool succeeds)
{
    IedClientError error=IED_ERROR_OK;
    MmsValue *value=MmsValue_newOctetString(8,8); assert(value);
    MmsValue_setOctetString(value,id,8); ClientReportControlBlock_setEntryId(rcb,value); MmsValue_delete(value);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
    assert((error==IED_ERROR_OK)==succeeds);
}
static void run_recovery(IedConnection connection,ClientReportControlBlock rcbs[2],int port)
{
    phase('p'); phase('h');
    for(unsigned i=0;i<RECOVERY_RECORDS;i++)write_value(connection,i%2==0,true);
    phase('d'); phase('q');
    assert(atomic_load(&received[0])==0&&atomic_load(&received[1])==0);
    IedConnection_close(connection);
    for(unsigned i=0;i<2;i++)ClientReportControlBlock_destroy(rcbs[i]);
    IedConnection_destroy(connection);
    phase('n');
    connection=IedConnection_create(); IedClientError error=IED_ERROR_OK;
    IedConnection_setConnectTimeout(connection,3000); IedConnection_setRequestTimeout(connection,3000);
    IedConnection_connect(connection,&error,"127.0.0.1",port); assert(error==IED_ERROR_OK);
    check_publication_profile(connection,1);
    phase('m'); read_value(connection,false);
    for(unsigned i=0;i<2;i++){
        phase(i?'b':'a');
        rcbs[i]=IedConnection_getRCBValues(connection,&error,references[i],NULL);
        assert(error==IED_ERROR_OK&&rcbs[i]&&!ClientReportControlBlock_getRptEna(rcbs[i]));
        IedConnection_installReportHandler(connection,references[i],reports[i],report,(void*)(uintptr_t)i);
        uint8_t zero[8]={0}; entry_id(connection,rcbs[i],zero,true);
        ClientReportControlBlock_setRptEna(rcbs[i],true);
        IedConnection_setRCBValues(connection,&error,rcbs[i],RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    }
    phase('t'); phase('c'); wait_reports(RECOVERY_TOTAL,RECOVERY_TOTAL);
    Thread_sleep(100); wait_reports(RECOVERY_TOTAL,RECOVERY_TOTAL);
    puts("UPSTREAM RECOVERY PASS first=26 second=26 pressure=1 reconnect=1 frozen=1 order=1 stale=1 offline=1"); fflush(stdout);
    for(unsigned i=0;i<2;i++)ClientReportControlBlock_destroy(rcbs[i]);
    IedConnection_destroy(connection);
}
int main(int argc,char **argv)
{
    if(argc!=2&&argc!=3)return 2;
    recovery=argc==3&&!strcmp(argv[2],"--recovery");
    if(argc==3&&!recovery)return 2;
    char *end=NULL; long port=strtol(argv[1],&end,10); if(*end||port<1024||port>65535)return 2;
    IedConnection connection=IedConnection_create(); IedClientError error=IED_ERROR_OK;
    IedConnection_setConnectTimeout(connection,3000); IedConnection_setRequestTimeout(connection,3000);
    IedConnection_connect(connection,&error,"127.0.0.1",(int)port); assert(error==IED_ERROR_OK);
    check_publication_profile(connection,1);
    phase('m'); define(connection,0); define(connection,1);
    ClientReportControlBlock rcbs[2];
    for(unsigned i=0;i<2;i++){
        phase(i?'b':'a'); rcbs[i]=IedConnection_getRCBValues(connection,&error,references[i],NULL);
        assert(error==IED_ERROR_OK&&rcbs[i]&&!ClientReportControlBlock_getRptEna(rcbs[i]));
        IedConnection_installReportHandler(connection,references[i],reports[i],report,(void*)(uintptr_t)i);
        configure(connection,rcbs[i],true);
    }
    if(recovery){ run_recovery(connection,rcbs,(int)port); return 0; }
    phase('p'); write_value(connection,true,true);
    phase('m'); write_value(connection,false,true); read_value(connection,false);
    phase('c'); wait_reports(1,1); /* frozen true values survive the ordinary false update */
    phase('m'); IedConnection_deleteDataSet(connection,&error,"LD/LLN0.second"); assert(error==IED_ERROR_OK); define(connection,1);
    phase('g'); write_value(connection,true,false);
    phase('m'); read_value(connection,false); wait_reports(1,1);
    phase('b'); configure(connection,rcbs[1],false); /* explicit discard of old-generation history */
    phase('r'); write_value(connection,true,true);
    phase('c'); wait_reports(2,2);
    phase('a'); ClientReportControlBlock_setRptEna(rcbs[0],false);
    IedConnection_setRCBValues(connection,&error,rcbs[0],RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    entry_id(connection,rcbs[0],entries[0][0],true);
    ClientReportControlBlock_setRptEna(rcbs[0],true);
    IedConnection_setRCBValues(connection,&error,rcbs[0],RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    phase('b'); ClientReportControlBlock_setRptEna(rcbs[1],false);
    IedConnection_setRCBValues(connection,&error,rcbs[1],RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    entry_id(connection,rcbs[1],entries[0][0],false); /* first destination's ID is not valid here */
    entry_id(connection,rcbs[1],entries[1][1],true);
    ClientReportControlBlock_setRptEna(rcbs[1],true);
    IedConnection_setRCBValues(connection,&error,rcbs[1],RCB_ELEMENT_RPT_ENA,true); assert(error==IED_ERROR_OK);
    phase('c'); wait_reports(3,2); Thread_sleep(100); wait_reports(3,2);
    printf("UPSTREAM GROUP PASS first=3 second=2 frozen=1 stale=1 purge=1 resume=1 isolation=1\n"); fflush(stdout);
    for(unsigned i=0;i<2;i++)ClientReportControlBlock_destroy(rcbs[i]);
    IedConnection_destroy(connection); return 0;
}
