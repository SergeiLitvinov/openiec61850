/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored public-API consumer; independent upstream implementation is separately linked.
 */
#include "iec61850_client.h"
#include "hal_thread.h"
#include "hal_time.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

static atomic_uint reports;
static unsigned urcb_first_sequence;
static atomic_uint reasons;
static atomic_uint gi_reports;
static atomic_bool malformed;
static bool hardware;
static bool button_test;
static atomic_bool button_armed;
static atomic_uint urcb_button_values;
static atomic_uint brcb_button_values;
static atomic_uint buffered_changes;
static atomic_uint buffered_integrity;
static atomic_bool observe_offline_replay;
static uint8_t last_entry[8];
static void buffered_received(void* unused,ClientReport report)
{
    (void)unused;
    MmsValue* entry=ClientReport_getEntryId(report);
    MmsValue* values=ClientReport_getDataSetValues(report);
    if(!entry || MmsValue_getType(entry)!=MMS_OCTET_STRING || MmsValue_getOctetStringSize(entry)!=8
        || !values || MmsValue_getType(values)!=MMS_ARRAY || MmsValue_getArraySize(values)!=1
        || !MmsValue_getElement(values,0) || MmsValue_getType(MmsValue_getElement(values,0))!=MMS_BOOLEAN
        || !ClientReport_hasReasonForInclusion(report)
        || memcmp(last_entry,MmsValue_getOctetStringBuffer(entry),sizeof(last_entry))>=0){
        atomic_store(&malformed,true);
        return;
    }
    memcpy(last_entry,MmsValue_getOctetStringBuffer(entry),sizeof(last_entry));
    if(atomic_load(&observe_offline_replay)){
        uint64_t id=0;
        for(size_t i=0;i<sizeof(last_entry);i++)id=(id<<8)|last_entry[i];
        printf("BRCB-RESUMED-ID %016" PRIx64 "\n",id);
    }
    unsigned reason=(unsigned)ClientReport_getReasonForInclusion(report,0);
    if(reason==IEC61850_REASON_DATA_CHANGE){
        atomic_fetch_add(&buffered_changes,1);
        if(atomic_load(&button_armed))
            atomic_fetch_or(&brcb_button_values,MmsValue_getBoolean(MmsValue_getElement(values,0))?2u:1u);
    }
    if(reason==IEC61850_REASON_INTEGRITY) atomic_fetch_add(&buffered_integrity,1);
}
static int check_buffered(IedConnection connection,bool resume,bool release_reservation)
{
    const char* reference="F746LD/LLN0.BR.buffered";
    IedClientError error=IED_ERROR_OK;
    ClientReportControlBlock rcb=IedConnection_getRCBValues(connection,&error,reference,NULL);
    if(error!=IED_ERROR_OK || !rcb || ClientReportControlBlock_getRptEna(rcb)){
        fprintf(stderr,"BRCB initial state error=%d enabled=%d\n",error,
            rcb && ClientReportControlBlock_getRptEna(rcb));
        ClientReportControlBlock_destroy(rcb);
        return 0;
    }
    IedConnection_installReportHandler(connection,reference,"F746-buffered",buffered_received,NULL);
    if(resume){
        MmsValue* entry=MmsValue_newOctetString(8,8);
        uint8_t unknown[8];
        memset(unknown,0xff,sizeof(unknown));
        MmsValue_setOctetString(entry,unknown,8);
        ClientReportControlBlock_setEntryId(rcb,entry);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
        if(error==IED_ERROR_OK){
            fprintf(stderr,"BRCB accepted unknown EntryID\n");
            MmsValue_delete(entry);
            IedConnection_uninstallReportHandler(connection,reference);
            ClientReportControlBlock_destroy(rcb);
            return 0;
        }
        MmsValue_setOctetString(entry,last_entry,8);
        ClientReportControlBlock_setEntryId(rcb,entry);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_ENTRY_ID,true);
        MmsValue_delete(entry);
    }else{
        ClientReportControlBlock_setResvTms(rcb,60);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV_TMS,true);
    }
    if(error==IED_ERROR_OK && button_test){
        ClientReportControlBlock_setPurgeBuf(rcb,true);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_PURGE_BUF,true);
    }
    if(error==IED_ERROR_OK){
        ClientReportControlBlock_setRptEna(rcb,true);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
    }
    if(error==IED_ERROR_OK){
        for(int i=0;i<400 && !atomic_load(&malformed)
            && (!atomic_load(&buffered_integrity) || (!hardware && !atomic_load(&buffered_changes)));i++)
            Thread_sleep(10);
        if(button_test && atomic_load(&buffered_integrity) && !atomic_load(&malformed)){
            atomic_store(&button_armed,true);
            puts("STM32 BUTTON READY: press and release the user button");
            fflush(stdout);
            uint64_t deadline=Hal_getMonotonicTimeInMs()+15000;
            while(Hal_getMonotonicTimeInMs()<deadline && !atomic_load(&malformed)
                && (atomic_load(&urcb_button_values)!=3 || atomic_load(&brcb_button_values)!=3))
                Thread_sleep(10);
            atomic_store(&button_armed,false);
        }
        if(release_reservation){
            ClientReportControlBlock_setRptEna(rcb,false);
            IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
        }
    }
    if(error==IED_ERROR_OK && release_reservation){
        ClientReportControlBlock_setResvTms(rcb,0);
        IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV_TMS,true);
    }
    IedConnection_uninstallReportHandler(connection,reference);
    ClientReportControlBlock_destroy(rcb);
    if(error!=IED_ERROR_OK || atomic_load(&malformed) || !atomic_load(&buffered_integrity)
        || (!hardware && !atomic_load(&buffered_changes))
        || (button_test && (atomic_load(&urcb_button_values)!=3 || atomic_load(&brcb_button_values)!=3))){
        fprintf(stderr,"BRCB error=%d changes=%u integrity=%u malformed=%d\n",error,
            atomic_load(&buffered_changes),atomic_load(&buffered_integrity),atomic_load(&malformed));
        if(button_test)fprintf(stderr,"BUTTON URCB mask=%u BRCB mask=%u\n",
            atomic_load(&urcb_button_values),atomic_load(&brcb_button_values));
        return 0;
    }
    puts(resume?"DEVICE-BRCB EntryID resume PASS":"DEVICE-BRCB history delivery PASS");
    if(button_test)puts("DEVICE-BUTTON URCB/BRCB press/release PASS");
    return 1;
}
static void report_received(void* unused,ClientReport report)
{
    (void)unused;
    unsigned count=atomic_fetch_add(&reports,1);
    MmsValue* values=ClientReport_getDataSetValues(report);
    if(count==0 && hardware)urcb_first_sequence=ClientReport_getSeqNum(report);
    if(!ClientReport_hasSeqNum(report) || ClientReport_getSeqNum(report)!=((urcb_first_sequence+count)&255)
        || !ClientReport_hasReasonForInclusion(report)
        || !values || MmsValue_getType(values)!=MMS_ARRAY || MmsValue_getArraySize(values)!=1
        || !MmsValue_getElement(values,0) || MmsValue_getType(MmsValue_getElement(values,0))!=MMS_BOOLEAN){
        atomic_store(&malformed,true);
        return;
    }
    unsigned reason=(unsigned)ClientReport_getReasonForInclusion(report,0);
    if(reason & IEC61850_REASON_GI) {
        if(reason!=IEC61850_REASON_GI) atomic_store(&malformed,true);
        atomic_fetch_add(&gi_reports,1);
    }
    atomic_fetch_or(&reasons,reason);
    if(reason==IEC61850_REASON_DATA_CHANGE && atomic_load(&button_armed))
        atomic_fetch_or(&urcb_button_values,MmsValue_getBoolean(MmsValue_getElement(values,0))?2u:1u);
}
static int check_settings(IedConnection connection)
{
    IedClientError error=IED_ERROR_OK;
    IedConnection_writeUnsigned32Value(connection,&error,"F746LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,2);
    if(error!=IED_ERROR_OK)return 0;
    IedConnection_writeInt32Value(connection,&error,"F746LD/LLN0.Setting.setVal",IEC61850_FC_SE,33);
    if(error!=IED_ERROR_OK)return 0;
    IedConnection_writeBooleanValue(connection,&error,"F746LD/LLN0.SGCB.CnfEdit",IEC61850_FC_SP,true);
    if(error!=IED_ERROR_OK)return 0;
    IedConnection_writeUnsigned32Value(connection,&error,"F746LD/LLN0.SGCB.ActSG",IEC61850_FC_SP,2);
    if(error!=IED_ERROR_OK)return 0;
    int32_t value=IedConnection_readInt32Value(connection,&error,"F746LD/LLN0.Setting.setVal",IEC61850_FC_SG);
    if(error!=IED_ERROR_OK || value!=33)return 0;
    printf("DEVICE-SGCB edit/confirm/activate/read PASS\n");fflush(stdout);
    return 1;
}
static int read_log(IedConnection connection,const char* reference,int variable_count)
{
    IedClientError error=IED_ERROR_OK;
    bool more=false;
    /* Declared device lab epoch is day zero of MMS binary time (1984-01-01). */
    LinkedList entries=IedConnection_queryLogByTime(connection,&error,reference,
        UINT64_C(441763200000),UINT64_C(441849600000),&more);
    int count=entries?LinkedList_size(entries):0;
    int valid=error==IED_ERROR_OK && count>0 && !more;
    if(valid)for(LinkedList item=LinkedList_getNext(entries);item;item=LinkedList_getNext(item)){
        MmsJournalEntry entry=LinkedList_getData(item);
        uint64_t timestamp=MmsValue_getBinaryTimeAsUtcMs(entry->occurenceTime);
        valid=valid && timestamp>=UINT64_C(441763200000) && timestamp<=UINT64_C(441849600000);
        LinkedList variables=MmsJournalEntry_getJournalVariables(entry);
        valid=valid && variables && LinkedList_size(variables)==variable_count;
        if(valid){
            MmsJournalVariable variable=LinkedList_getData(LinkedList_getNext(variables));
            const char* tag=variable?MmsJournalVariable_getTag(variable):NULL;
            MmsValue* value=variable?MmsJournalVariable_getValue(variable):NULL;
            valid=tag && strcmp(tag,"Ind")==0 && value && MmsValue_getType(value)==MMS_STRUCTURE
                && MmsValue_getArraySize(value)==2;
            if(valid){
                MmsValue* state=MmsValue_getElement(value,0);
                MmsValue* reason=MmsValue_getElement(value,1);
                valid=state && MmsValue_getType(state)==MMS_BOOLEAN
                    && (hardware || MmsValue_getBoolean(state)==((timestamp-UINT64_C(441763200000))%2000>=1000))
                    && reason && MmsValue_getType(reason)==MMS_BIT_STRING && MmsValue_getBitStringSize(reason)==6
                    && (MmsValue_getBitStringAsInteger(reason)==2 || MmsValue_getBitStringAsInteger(reason)==16);
            }
        }
    }
    if(entries)LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
    if(!valid)fprintf(stderr,"READ-JOURNAL error=%d more=%d entries=%d\n",error,more,count);
    return valid?count:0;
}

static int check_log(IedConnection connection)
{
    const char* control="F746LD/LLN0.logger.LogEna";
    IedClientError write_error=IED_ERROR_OK,read_error=IED_ERROR_OK;
    IedConnection_writeBooleanValue(connection,&write_error,control,IEC61850_FC_LG,true);
    bool enabled=IedConnection_readBooleanValue(connection,&read_error,control,IEC61850_FC_LG);
    if(read_error!=IED_ERROR_OK){
        fprintf(stderr,"LCB LogEna read error=%d\n",read_error);
        return 0;
    }
    if(enabled && write_error==IED_ERROR_OK){
        int count=0;
        uint64_t deadline=Hal_getMonotonicTimeInMs()+2000;
        do{
            Thread_sleep(100);
            count=read_log(connection,"F746LD/LLN0$history",1);
        }while(!count && Hal_getMonotonicTimeInMs()<deadline);
        IedConnection_writeBooleanValue(connection,&write_error,control,IEC61850_FC_LG,false);
        if(!count || write_error!=IED_ERROR_OK)return 0;
        puts("DEVICE-LCB enable/query/value PASS");
        return 1;
    }
    if(hardware && !enabled && read_log(connection,"F746LD/LLN0$history",1)==8){
        puts("DEVICE-LCB full/stopped/retained values PASS");
        return 1;
    }
    fprintf(stderr,"LCB enable write error=%d enabled=%d\n",write_error,enabled);
    return 0;
}

int main(int argc,char** argv)
{
    if(argc!=3 && argc!=4)return 2;
    IedClientError error=IED_ERROR_OK;
    IedConnection connection=IedConnection_create();
    IedConnection_setConnectTimeout(connection,3000);
    IedConnection_setRequestTimeout(connection,3000);
    IedConnection_connect(connection,&error,argv[1],atoi(argv[2]));
    if(error!=IED_ERROR_OK){fprintf(stderr,"CONNECT error=%d\n",error);return 1;}
    button_test=argc==4 && strcmp(argv[3],"--hardware-button")==0;
    hardware=button_test || (argc==4 && strcmp(argv[3],"--hardware")==0);
    if(argc==4 && !hardware){
        int valid=read_log(connection,argv[3],2);
        IedConnection_close(connection);IedConnection_destroy(connection);
        return valid?0:1;
    }
    ClientReportControlBlock rcb=IedConnection_getRCBValues(connection,&error,"F746LD/LLN0.RP.events",NULL);
    if(error!=IED_ERROR_OK || !rcb){fprintf(stderr,"RCB-PARENT error=%d\n",error);IedConnection_close(connection);IedConnection_destroy(connection);return 1;}
    if(strcmp(ClientReportControlBlock_getRptId(rcb),"F746-signals")
        || ClientReportControlBlock_getRptEna(rcb) || ClientReportControlBlock_getResv(rcb))return 1;
    printf("DEVICE-RCB parent read PASS\n");fflush(stdout);
    ControlObjectClient control=ControlObjectClient_create("F746LD/CSWI1.Pos",connection);
    if(!control){fprintf(stderr,"CONTROL create failed\n");return 1;}
    MmsValue* value=MmsValue_newBoolean(true);
    if(!ControlObjectClient_select(control) || !ControlObjectClient_operate(control,value,0)){
        fprintf(stderr,"CONTROL select/operate failed\n");return 1;
    }
    bool feedback=IedConnection_readBooleanValue(connection,&error,"F746LD/CSWI1.Pos.stVal",IEC61850_FC_ST);
    if(error!=IED_ERROR_OK || !feedback)return 1;
    printf("DEVICE-CO select/operate/feedback PASS\n");fflush(stdout);
    MmsValue_delete(value);ControlObjectClient_destroy(control);
    if(!button_test && !check_settings(connection)){fprintf(stderr,"SETTINGS failed\n");return 1;}
    IedConnection_installReportHandler(connection,"F746LD/LLN0.RP.events","F746-signals",report_received,NULL);
    ClientReportControlBlock_setResv(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV,true);
    if(error!=IED_ERROR_OK)return 1;
    ClientReportControlBlock_setRptEna(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
    if(error!=IED_ERROR_OK)return 1;
    ClientReportControlBlock_setGI(rcb,true);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_GI,true);
    if(error!=IED_ERROR_OK)return 1;
    const unsigned expected=IEC61850_REASON_GI|IEC61850_REASON_INTEGRITY|(hardware?0:IEC61850_REASON_DATA_CHANGE);
    for(int i=0;i<400 && (atomic_load(&reasons)&expected)!=expected;i++)Thread_sleep(10);
    if(atomic_load(&malformed) || atomic_load(&gi_reports)!=1 || (atomic_load(&reasons)&expected)!=expected){
        fprintf(stderr,"REPORT count=%u GI=%u reasons=%u malformed=%d\n",atomic_load(&reports),atomic_load(&gi_reports),atomic_load(&reasons),atomic_load(&malformed));return 1;
    }
    printf("DEVICE-URCB reserve/enable/GI/%sintegrity/sequence PASS\n",hardware?"":"change/");fflush(stdout);
    if(!button_test && !check_log(connection))return 1;
    bool button_passed=!button_test || check_buffered(connection,false,true);
    ClientReportControlBlock_setRptEna(rcb,false);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RPT_ENA,true);
    if(error!=IED_ERROR_OK)return 1;
    ClientReportControlBlock_setResv(rcb,false);
    IedConnection_setRCBValues(connection,&error,rcb,RCB_ELEMENT_RESV,true);
    if(error!=IED_ERROR_OK)return 1;
    IedConnection_uninstallReportHandler(connection,"F746LD/LLN0.RP.events");
    ClientReportControlBlock_destroy(rcb);
    if(!button_test && !check_buffered(connection,false,hardware))return 1;
    IedConnection_release(connection,&error);
    if(error!=IED_ERROR_OK){fprintf(stderr,"CONCLUDE error=%d\n",error);return 1;}
    IedConnection_destroy(connection);
    if(!button_passed || atomic_load(&malformed) || atomic_load(&gi_reports)!=1)return 1;
    puts("DEVICE-URCB exact GI count PASS");
    for(int generation=2;!hardware && generation<=3;generation++){
        atomic_store(&observe_offline_replay,generation==3);
        atomic_store(&buffered_changes,0);
        atomic_store(&buffered_integrity,0);
        connection=IedConnection_create();
        IedConnection_setConnectTimeout(connection,3000);
        IedConnection_setRequestTimeout(connection,3000);
        IedConnection_connect(connection,&error,argv[1],atoi(argv[2]));
        if(error!=IED_ERROR_OK || !check_buffered(connection,true,generation==3))return 1;
        if(generation==2)IedConnection_close(connection);
        else IedConnection_release(connection,&error);
        IedConnection_destroy(connection);
        if(error!=IED_ERROR_OK)return 1;
        if(generation==2)Thread_sleep(1250);
        else puts("DEVICE-BRCB TCP disconnect resume PASS");
    }
    return 0;
}
