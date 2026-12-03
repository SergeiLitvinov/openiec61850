/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Authored physical-lab consumer of the independently linked public upstream API.
 */
#include "mms_client_connection.h"
#include "mms_value.h"
#include "linked_list.h"
#include "hal_time.h"
#include "hal_thread.h"
#include <inttypes.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif
static uint64_t benchmark_time_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER ticks,frequency;
    if(!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&ticks))return 0;
    uint64_t count=(uint64_t)ticks.QuadPart,rate=(uint64_t)frequency.QuadPart;
    return count/rate*UINT64_C(1000000000)+(count%rate)*UINT64_C(1000000000)/rate;
#else
    return Hal_getMonotonicTimeInNs();
#endif
}

static int read_boolean(MmsConnection connection, const char* item, int* result)
{
    MmsError error;
    MmsValue* value=MmsConnection_readVariable(connection,&error,"F746LD",item);
    int valid=error==MMS_ERROR_NONE && value && MmsValue_getType(value)==MMS_BOOLEAN;
    if(valid)*result=MmsValue_getBoolean(value);
    if(value)MmsValue_delete(value);
    if(!valid)fprintf(stderr,"READ failed %s error=%d\n",item,(int)error);
    return valid;
}
static int compare_time(const void* a,const void* b)
{
    uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;
    return (x>y)-(x<y);
}
static int benchmark(MmsConnection connection)
{
    uint64_t samples[128],total=0;
    int value;
    for(int i=0;i<128;i++){
        uint64_t start=benchmark_time_ns();
        if(!read_boolean(connection,"GGIO1$ST$Ind$stVal",&value))return 0;
        samples[i]=benchmark_time_ns()-start;
        total+=samples[i];
    }
    if(!total)return 0;
    qsort(samples,128,sizeof(samples[0]),compare_time);
    printf("MMS-METRICS reads=128 latency_ns_min=%" PRIu64 " p50=%" PRIu64 " p95=%" PRIu64 " max=%" PRIu64 " mean=%" PRIu64 " serial_reads_per_second=%.2f\n",
        samples[0],samples[63],samples[121],samples[127],total/128,128.0e9/(double)total);
    fflush(stdout);return 1;
}
static int write_boolean(MmsConnection connection,const char* item,int value)
{
    MmsError error;
    MmsValue* candidate=MmsValue_newBoolean(value!=0);
    MmsDataAccessError access=MmsConnection_writeVariable(connection,&error,"F746LD",item,candidate);
    MmsValue_delete(candidate);
    if(error!=MMS_ERROR_NONE || access!=DATA_ACCESS_ERROR_SUCCESS){
        fprintf(stderr,"WRITE failed %s error=%d access=%d\n",item,(int)error,(int)access);return 0;
    }
    return 1;
}
static int setpoint(MmsConnection connection,int value)
{
    return write_boolean(connection,"GGIO1$SP$Set$setVal",value);
}
static int readonly_denied(MmsConnection connection)
{
    MmsError error;
    MmsValue* value=MmsValue_newBoolean(true);
    MmsDataAccessError access=MmsConnection_writeVariable(connection,&error,"F746LD","GGIO1$ST$Ind$stVal",value);
    MmsValue_delete(value);
    if(error!=MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED || access!=DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED)
        fprintf(stderr,"READONLY failed error=%d access=%d\n",(int)error,(int)access);
    return error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && access==DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;
}
static int has_variable(LinkedList variables, const char* name)
{
    for(LinkedList entry=LinkedList_getNext(variables);entry;entry=LinkedList_getNext(entry))
        if(strcmp(LinkedList_getData(entry),name)==0)return 1;
    return 0;
}
static const char* schema_names[]={"GGIO1$ST$Ind$stVal","CSWI1$CO$Pos$Oper","CSWI1$CO$Pos",
    "LLN0$SP$SGCB","LLN0$LG$logger","LLN0$LG","CSWI1$CF$Pos$ctlModel"};
static int read_schema(MmsConnection connection,unsigned profile)
{
    MmsError error;
    MmsVariableSpecification* schema=MmsConnection_getVariableAccessAttributes(connection,&error,"F746LD",schema_names[profile]);
    MmsType expected=profile==0?MMS_BOOLEAN:profile==6?MMS_INTEGER:MMS_STRUCTURE;
    int valid=error==MMS_ERROR_NONE && schema && MmsVariableSpecification_getType(schema)==expected;
    const char* child=profile==1?"ctlVal":profile==2?"Oper":profile==3?"ActSG":profile==4?"LogEna":profile==5?"logger":NULL;
    if(valid && child){
        MmsVariableSpecification* field=MmsVariableSpecification_getChildSpecificationByName(schema,child,NULL);
        MmsType field_type=(profile==2 || profile==5)?MMS_STRUCTURE:profile==3?MMS_UNSIGNED:MMS_BOOLEAN;
        valid=field && MmsVariableSpecification_getType(field)==field_type;
    }
    if(schema)MmsVariableSpecification_destroy(schema);
    if(!valid)fprintf(stderr,"SCHEMA failed %s error=%d\n",schema_names[profile],(int)error);
    return valid;
}
static int benchmark_schemas(MmsConnection connection)
{
    for(unsigned profile=0;profile<sizeof(schema_names)/sizeof(schema_names[0]);profile++){
        uint64_t samples[16],total=0;
        for(unsigned i=0;i<16;i++){
            uint64_t start=benchmark_time_ns();
            if(!read_schema(connection,profile))return 0;
            samples[i]=benchmark_time_ns()-start;total+=samples[i];
        }
        qsort(samples,16,sizeof(samples[0]),compare_time);
        printf("MMS-SCHEMA item=%s requests=16 p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " max_ns=%" PRIu64 " mean_ns=%" PRIu64 " PASS\n",
            schema_names[profile],samples[7],samples[14],samples[15],total/16);
    }
    fflush(stdout);return 1;
}
static int load_test(MmsConnection connection,unsigned seconds,int original,bool mixed)
{
    const unsigned capacity=1000000;
    uint64_t* samples=calloc(capacity,sizeof(*samples));
    if(!samples)return 0;
    const char* log_enable="LLN0$LG$logger$LogEna";
    int log_was_enabled=0;
    if(mixed){
        if(!read_boolean(connection,log_enable,&log_was_enabled) ||
           (!log_was_enabled && !write_boolean(connection,log_enable,1))){
            free(samples);return 0;
        }
        /* A fresh IED has an empty journal and a one-second integrity period. */
        Thread_sleep(1200);
    }
    uint64_t total=0,start=benchmark_time_ns(),end=start+(uint64_t)seconds*UINT64_C(1000000000);
    unsigned count=0,writes=0,settings=0,directories=0,parents=0,journals=0,schemas=0;
    int value,valid=1;
    printf("MMS-LOAD START seconds=%u\n",seconds);fflush(stdout);
    while(valid && benchmark_time_ns()<end && count<capacity){
        uint64_t before=benchmark_time_ns();
        if(!mixed){
            if(count%32==31){
                MmsError error;
                LinkedList names=MmsConnection_getDomainVariableNames(connection,&error,"F746LD");
                valid=error==MMS_ERROR_NONE && names && has_variable(names,"GGIO1$ST$Ind$stVal");
                if(names)LinkedList_destroy(names);
                directories++;
            }else valid=read_boolean(connection,"GGIO1$ST$Ind$stVal",&value);
        }else if(count%128==127){
            MmsError error;bool more=false;
            MmsValue* first=MmsValue_newBinaryTime(false);
            MmsValue* last=MmsValue_newBinaryTime(false);
            MmsValue_setBinaryTime(first,UINT64_C(441763200000));
            MmsValue_setBinaryTime(last,UINT64_C(441849600000));
            LinkedList entries=MmsConnection_readJournalTimeRange(connection,&error,"F746LD","LLN0$history",first,last,&more);
            valid=error==MMS_ERROR_NONE && entries && LinkedList_size(entries)>0 && LinkedList_size(entries)<=8 && !more;
            if(entries)LinkedList_destroyDeep(entries,(LinkedListValueDeleteFunction)MmsJournalEntry_destroy);
            MmsValue_delete(first);MmsValue_delete(last);journals++;
            if(!valid)fprintf(stderr,"MMS-LOAD populated journal refused error=%d\n",(int)error);
        }else if(count%128==63){
            MmsError error;
            MmsValue* parent=MmsConnection_readVariable(connection,&error,"F746LD","LLN0$BR$buffered");
            valid=error==MMS_ERROR_NONE && parent && MmsValue_getType(parent)==MMS_STRUCTURE && MmsValue_getArraySize(parent)==15;
            if(parent)MmsValue_delete(parent);
            parents++;
        }else if(count%64==31){
            MmsError error;
            LinkedList names=MmsConnection_getDomainVariableNames(connection,&error,"F746LD");
            valid=error==MMS_ERROR_NONE && names && has_variable(names,"CSWI1$CO$Pos$Oper")
                && has_variable(names,"GGIO1$ST$Ind$stVal");
            if(names)LinkedList_destroy(names);
            directories++;
        }else if(count%32==15){valid=setpoint(connection,original);writes++;}
        else if(count%16==7){
            MmsError error;
            MmsValue* setting=MmsConnection_readVariable(connection,&error,"F746LD","LLN0$SP$SGCB$ActSG");
            valid=error==MMS_ERROR_NONE && setting && MmsValue_getType(setting)==MMS_UNSIGNED;
            if(setting)MmsValue_delete(setting);
            settings++;
        }else if(count%16==3){
            valid=read_schema(connection,schemas%(sizeof(schema_names)/sizeof(schema_names[0])));schemas++;
        }else valid=read_boolean(connection,"GGIO1$ST$Ind$stVal",&value);
        samples[count]=benchmark_time_ns()-before;total+=samples[count];count++;
    }
    uint64_t elapsed=benchmark_time_ns()-start;
    if(mixed){
        int log_enabled=0;
        int restored=setpoint(connection,original);
        int log_restored=read_boolean(connection,log_enable,&log_enabled) &&
            (log_enabled==log_was_enabled || write_boolean(connection,log_enable,log_was_enabled));
        valid=valid && restored && log_restored;
    }
    valid=valid && count>0 && count<capacity && elapsed>0;
    if(valid){
        qsort(samples,count,sizeof(*samples),compare_time);
        printf("MMS-LOAD requests=%u writes=%u setting_reads=%u directories=%u brcb_reads=%u journal_reads=%u schema_reads=%u elapsed_ns=%" PRIu64
            " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " max_ns=%" PRIu64 " mean_ns=%" PRIu64
            " requests_per_second=%.2f PASS\n",count,writes,settings,directories,parents,journals,schemas,elapsed,
            samples[(count-1)/2],samples[(count-1)*95/100],samples[count-1],total/count,(double)count*1.0e9/(double)elapsed);
        fflush(stdout);
    }
    free(samples);return valid;
}
int main(int argc,char** argv)
{
    unsigned load_seconds=0,idle_seconds=0;
    bool mixed=true;
    if(argc==4 && (strcmp(argv[2],"--load-seconds")==0 || strcmp(argv[2],"--idle-seconds")==0 ||
                   strcmp(argv[2],"--read-load-seconds")==0)){
        char* tail;unsigned long parsed=strtoul(argv[3],&tail,10);
        if(*tail || parsed<2 || parsed>900)return 2;
        if(strcmp(argv[2],"--idle-seconds")==0)idle_seconds=(unsigned)parsed;
        else {load_seconds=(unsigned)parsed;mixed=strcmp(argv[2],"--read-load-seconds")!=0;}
    }else if(argc!=2 && argc!=3){fprintf(stderr,"usage: upstream_stm32_ied_client explicit-board-IPv4 [--bench | --load-seconds 2..60]\n");return 2;}
    if(argc==3 && strcmp(argv[2],"--bench") && strcmp(argv[2],"--schema-bench"))return 2;
    for(int cycle=0;cycle<2;cycle++){
        MmsConnection connection=MmsConnection_create();
        MmsConnection_setConnectTimeout(connection,3000);
        MmsConnection_setRequestTimeout(connection,3000);
        MmsError error;
        MmsConnection_connect(connection,&error,argv[1],102);
        int valid=error==MMS_ERROR_NONE;
        if(!valid)fprintf(stderr,"CONNECT failed error=%d\n",(int)error);
        if(load_seconds && !mixed){
            valid=valid && load_test(connection,load_seconds,0,false);
            if(valid)MmsConnection_close(connection);
            MmsConnection_destroy(connection);
            return valid?0:1;
        }
        LinkedList domains=valid?MmsConnection_getDomainNames(connection,&error):NULL;
        valid=valid && error==MMS_ERROR_NONE && domains && LinkedList_size(domains)==1
            && strcmp(LinkedList_getData(LinkedList_getNext(domains)),"F746LD")==0;
        if(domains)LinkedList_destroy(domains);
        LinkedList variables=valid?MmsConnection_getDomainVariableNames(connection,&error,"F746LD"):NULL;
        valid=valid && error==MMS_ERROR_NONE && variables
            && has_variable(variables,"LLN0$ST$Mod$stVal")
            && has_variable(variables,"GGIO1$ST$Ind$stVal")
            && has_variable(variables,"GGIO1$SP$Set$setVal")
            && has_variable(variables,"CSWI1$CO$Pos$Oper")
            && has_variable(variables,"LLN0$SG$Setting$setVal");
        if(variables)LinkedList_destroy(variables);
        int before=0,after=0,button=0,restored=0;
        valid=valid && read_boolean(connection,"GGIO1$ST$Ind$stVal",&button)
            && read_boolean(connection,"GGIO1$SP$Set$setVal",&before)
            && setpoint(connection,!before)
            && read_boolean(connection,"GGIO1$SP$Set$setVal",&after) && after!=before
            && readonly_denied(connection)
            && setpoint(connection,before)
            && read_boolean(connection,"GGIO1$SP$Set$setVal",&restored) && restored==before;
        if(valid && argc==3 && cycle==0)valid=strcmp(argv[2],"--schema-bench")==0?benchmark_schemas(connection):benchmark(connection);
        if(valid && load_seconds && cycle==0)valid=load_test(connection,load_seconds,before,true);
        if(valid && idle_seconds && cycle==0){
            printf("MMS-IDLE START seconds=%u\n",idle_seconds);fflush(stdout);
            Thread_sleep((int)(idle_seconds*1000));
            valid=read_boolean(connection,"GGIO1$ST$Ind$stVal",&button);
            if(valid){printf("MMS-IDLE same-association seconds=%u PASS\n",idle_seconds);fflush(stdout);}
        }
        if(valid){MmsConnection_conclude(connection,&error);valid=error==MMS_ERROR_NONE;}
        MmsConnection_close(connection);
        MmsConnection_destroy(connection);
        if(!valid){fprintf(stderr,"STM32 IED cycle=%d FAILED error=%d\n",cycle,(int)error);return 1;}
        printf("STM32-IED cycle=%d discovery/button/read/write/readonly-denial/restore/conclude PASS\n",cycle);fflush(stdout);
    }
    return 0;
}
