/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Authored public-API consumer; upstream is separately linked, never imported. */
#include "iec61850_client.h"
#include "hal_thread.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static atomic_uint received;
static atomic_bool malformed;
static uint8_t first_id[8];
static bool device_mode;
static bool segmented_mode;
static bool interrupted_mode;
static bool overflow_mode;
static atomic_bool partial_received;
static atomic_bool overflow_received;
static unsigned subsequence;
static unsigned coverage;
static uint8_t segment_id[8];
static uint64_t segment_time;
static unsigned segment_callbacks;
static unsigned segment_presence;
static uint64_t first_time;
static atomic_uint session_received;
static atomic_bool offline_received;
static void report(void* unused,ClientReport value)
{
    (void)unused;
    unsigned index=atomic_load(&received);
    unsigned sequence=atomic_load(&session_received);
    MmsValue* values=ClientReport_getDataSetValues(value);
    MmsValue* entry=ClientReport_getEntryId(value);
    if(segmented_mode){
        int valid=values && entry && MmsValue_getType(values)==MMS_ARRAY
            && MmsValue_getArraySize(values)==3 && MmsValue_getOctetStringSize(entry)==8
            && ClientReport_hasSeqNum(value) && ClientReport_getSeqNum(value)==sequence
            && ClientReport_hasTimestamp(value)
            && ClientReport_getSubSeqNum(value)==subsequence;
        segment_callbacks++;
        if(ClientReport_hasSubSeqNum(value))segment_presence++;
        if(valid && subsequence==0){
            memcpy(segment_id,MmsValue_getOctetStringBuffer(entry),8);
            segment_time=ClientReport_getTimestamp(value);coverage=0;
        }
        if(valid && (memcmp(segment_id,MmsValue_getOctetStringBuffer(entry),8)!=0
            || segment_time!=ClientReport_getTimestamp(value)))valid=0;
        for(int i=0;valid && i<3;i++){
            if(ClientReport_getReasonForInclusion(value,i)==IEC61850_REASON_NOT_INCLUDED)continue;
            MmsValue* element=MmsValue_getElement(values,i);
            if((coverage&(1u<<i)) || !element || MmsValue_getType(element)!=MMS_OCTET_STRING
                || MmsValue_getOctetStringSize(element)!=50){valid=0;break;}
            const uint8_t* bytes=MmsValue_getOctetStringBuffer(element);
            for(int j=0;j<50;j++)if(bytes[j]!=(uint8_t)(index+1+(unsigned)i))valid=0;
            coverage|=1u<<i;
        }
        if(!valid){
            fprintf(stderr,"SEGMENT refused logical=%u expected_seq=%u expected_sub=%u got_seq=%u got_sub=%u has_sub=%d more=%d array=%d coverage=%u\n",
                index,sequence,subsequence,ClientReport_getSeqNum(value),ClientReport_getSubSeqNum(value),
                ClientReport_hasSubSeqNum(value),ClientReport_getMoreSeqmentsFollow(value),
                values && MmsValue_getType(values)==MMS_ARRAY?(int)MmsValue_getArraySize(values):-1,coverage);
            atomic_store(&malformed,true);return;
        }
        if(ClientReport_getMoreSeqmentsFollow(value)){
            subsequence++;
            if(interrupted_mode && index==1)atomic_store(&partial_received,true);
            return;
        }
        if(coverage!=7 || subsequence!=2){atomic_store(&malformed,true);return;}
        if(index==0){memcpy(first_id,segment_id,8);first_time=segment_time;}
        subsequence=0;
        atomic_store(&received,index+1);atomic_store(&session_received,sequence+1);
        return;
    }
    int valid=values && entry && MmsValue_getType(values)==MMS_ARRAY && MmsValue_getArraySize(values)==1
        && MmsValue_getType(MmsValue_getElement(values,0))==MMS_BOOLEAN
        && (device_mode || MmsValue_getBoolean(MmsValue_getElement(values,0))==(index%2==0))
        && ClientReport_hasSeqNum(value) && ClientReport_getSeqNum(value)==sequence
        && ClientReport_hasTimestamp(value) && MmsValue_getOctetStringSize(entry)==8;
    if(index==0 && valid){memcpy(first_id,MmsValue_getOctetStringBuffer(entry),8);first_time=ClientReport_getTimestamp(value);}
    if(device_mode && index>0 && valid && ClientReport_getTimestamp(value)>first_time
        && memcmp(MmsValue_getOctetStringBuffer(entry),first_id,8)>0
        && (ClientReport_getReasonForInclusion(value,0)&IEC61850_REASON_INTEGRITY))atomic_store(&offline_received,true);
    if(overflow_mode && sequence==0 && index>0 && ClientReport_hasBufOvfl(value) && ClientReport_getBufOvfl(value))atomic_store(&overflow_received,true);
    if(!valid)atomic_store(&malformed,true);
    atomic_store(&received,index+1);
    atomic_store(&session_received,sequence+1);
}
static int wait_reports(unsigned count)
{
    for(int i=0;i<5000 && atomic_load(&received)<count && !atomic_load(&malformed);i++)Thread_sleep(1);
    return (device_mode?atomic_load(&received)>=count:atomic_load(&received)==count) && !atomic_load(&malformed);
}
int main(int argc,char** argv)
{
    if(argc!=3 && argc!=4)return 2;
    bool phy_outage=argc==4 && strcmp(argv[3],"--device-phy-outage")==0;
    overflow_mode=phy_outage || (argc==4 && strcmp(argv[3],"--device-overflow")==0);
    interrupted_mode=argc==4 && strcmp(argv[3],"--interrupted")==0;
    device_mode=overflow_mode || (argc==4 && strcmp(argv[3],"--device")==0);
    segmented_mode=interrupted_mode || (argc==4 && strcmp(argv[3],"--segmented")==0);
    if(argc==4 && !device_mode && !segmented_mode)return 2;
    const char* reference=device_mode?"F746LD/LLN0.BR.buffered":"LD/LLN0.BR.events";
    const char* report_id=device_mode?"F746-buffered":"buffered";
    for(int cycle=0;cycle<2;cycle++){
        IedClientError error=IED_ERROR_OK;
        atomic_store(&session_received,0);
        subsequence=0;
        IedConnection connection=IedConnection_create();
        IedConnection_setConnectTimeout(connection,3000);IedConnection_setRequestTimeout(connection,3000);
        IedConnection_connect(connection,&error,argv[1],atoi(argv[2]));
        if(error!=IED_ERROR_OK)return 1;
        ClientReportControlBlock rcb=IedConnection_getRCBValues(connection,&error,reference,NULL);
        if(error!=IED_ERROR_OK || !rcb){fprintf(stderr,"BRCB parent error=%d\n",error);return 1;}
        if(ClientReportControlBlock_getRptEna(rcb))return 1;
        IedConnection_installReportHandler(connection,reference,report_id,report,NULL);
        if(cycle==0){
            ClientReportControlBlock_setResvTms(rcb,60);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV_TMS,true);
            if(error!=IED_ERROR_OK)return 1;
            ClientReportControlBlock_setPurgeBuf(rcb,true);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_PURGE_BUF,true);
        }else{
            MmsValue* entry=MmsValue_newOctetString(8,8);
            uint8_t unknown[8];memset(unknown,0xff,sizeof(unknown));
            MmsValue_setOctetString(entry,unknown,8);
            ClientReportControlBlock_setEntryId(rcb,entry);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
            if(error==IED_ERROR_OK){fprintf(stderr,"Unknown EntryID accepted\n");return 1;}
            error=IED_ERROR_OK;
            MmsValue_setOctetString(entry,first_id,8);
            ClientReportControlBlock_setEntryId(rcb,entry);MmsValue_delete(entry);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
            if(overflow_mode){
                if(error==IED_ERROR_OK){fprintf(stderr,"Evicted EntryID accepted\n");return 1;}
                uint8_t oldest[8]={0};MmsValue* zero=MmsValue_newOctetString(8,8);
                MmsValue_setOctetString(zero,oldest,8);ClientReportControlBlock_setEntryId(rcb,zero);MmsValue_delete(zero);
                error=IED_ERROR_OK;
                IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
            }
        }
        if(error!=IED_ERROR_OK){fprintf(stderr,"BRCB resume/purge error=%d\n",error);return 1;}
        ClientReportControlBlock_setRptEna(rcb,true);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
        if(device_mode && error==IED_ERROR_OK){
            ClientReportControlBlock_setGI(rcb,true);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_GI,true);
        }
        if(error!=IED_ERROR_OK || !wait_reports(cycle==0?1:(device_mode?3:4))){
            fprintf(stderr,"BRCB reports cycle=%d count=%u malformed=%d error=%d\n",cycle,atomic_load(&received),atomic_load(&malformed),error);return 1;
        }
        if(cycle==1){
            if(overflow_mode && !atomic_load(&overflow_received)){fprintf(stderr,"Missing overflow after eviction\n");return 1;}
            if(device_mode && !atomic_load(&offline_received)){fprintf(stderr,"Missing retained offline integrity\n");return 1;}
            ClientReportControlBlock_setRptEna(rcb,false);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
            if(error!=IED_ERROR_OK)return 1;
            ClientReportControlBlock_setPurgeBuf(rcb,true);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_PURGE_BUF,true);
            if(error!=IED_ERROR_OK)return 1;
            ClientReportControlBlock_setResvTms(rcb,0);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV_TMS,true);
            if(error!=IED_ERROR_OK)return 1;
            IedConnection_release(connection,&error);
            if(error!=IED_ERROR_OK)return 1;
        }else{
            if(interrupted_mode){
                for(unsigned i=0;i<5000 && !atomic_load(&partial_received);i++)Thread_sleep(1);
                if(!atomic_load(&partial_received))return 1;
            }
            /* Deliberate transport loss with retained history and a timed reservation. */
            if(phy_outage){
                puts("STM32-BRCB PHY-OUTAGE READY");fflush(stdout);
                if(getchar()!='R'){fprintf(stderr,"Missing PHY recovery signal\n");return 1;}
                ClientReportControlBlock old=IedConnection_getRCBValues(connection,&error,reference,NULL);
                if(old)ClientReportControlBlock_destroy(old);
                if(error==IED_ERROR_OK){fprintf(stderr,"Old MMS association survived forced expiry\n");return 1;}
                puts("STM32-BRCB old association refused after PHY outage");fflush(stdout);
            }
            IedConnection_close(connection);
        }
        ClientReportControlBlock_destroy(rcb);IedConnection_destroy(connection);
        if(device_mode && cycle==0 && !phy_outage)Thread_sleep(overflow_mode?11000:1300);
    }
    if(segmented_mode){
        unsigned expected=interrupted_mode?13:12;
        if(segment_callbacks!=expected || (segment_presence!=0 && segment_presence!=expected))return 1;
        printf("BRCB-SEGMENTED callbacks=%u public_hasSubSeqNum_true=%u; actual subsequence/more/EntryID/time/values checked\n",
            segment_callbacks,segment_presence);
    }
    printf("%s parent/reservation/purge/loss/offline-capture/EntryID/reconnect/replay/release PASS\n",
        overflow_mode?"STM32-BRCB-OVERFLOW":device_mode?"STM32-BRCB":(interrupted_mode?"BRCB-INTERRUPTED":segmented_mode?"BRCB-SEGMENTED":"BRCB-HISTORY"));
    return 0;
}
