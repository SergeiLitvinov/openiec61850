/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original public-API comparison fixture, separately linked to pinned upstream. */
#include "upstream_control_block_profile.h"
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char *items[6]={"LLN0$RP$r1$Resv","LLN0$RP$r1$BufTm","LLN0$BR$r2$RptEna","LLN0$RP$r1$RptEna","LLN0$RP$r1$GI","LLN0$BR$r2$GI"};
static int status(MmsConnection c,const char *profile,int enabled)
{
    MmsError error=MMS_ERROR_NONE;MmsValue *value=NULL;
    int order[5]={0,1,2,3,4};
    if(!strncmp(profile,"named-",6)) {
        if(!strcmp(profile,"named-domain")) for(int i=0;i<5;i++) order[i]=(i+1)%5;
        if(!strcmp(profile,"named-vmd")) for(int i=0;i<5;i++) order[i]=(i+2)%5;
        value=!strcmp(profile,"named-aa")?MmsConnection_readNamedVariableListValuesAssociationSpecific(c,&error,"status",true)
            :MmsConnection_readNamedVariableListValues(c,&error,!strcmp(profile,"named-domain")?"LD":NULL,"status",true);
    }
    else {
        LinkedList names=LinkedList_create();
        const char *read[5]={items[3],items[2],items[1],"LLN0$RP$r1$SqNum","LLN0$BR$r2$SqNum"};
        for(int i=0;i<5;i++) LinkedList_add(names,(void*)read[i]);
        value=MmsConnection_readMultipleVariables(c,&error,"LD",names);LinkedList_destroyStatic(names);
    }
    int ok=error==MMS_ERROR_NONE&&value&&MmsValue_getArraySize(value)==5;
    if(ok) for(int i=0;i<5;i++) {
        MmsValue *member=MmsValue_getElement(value,i);int role=order[i];
        if(role<2) ok=ok&&MmsValue_getType(member)==MMS_BOOLEAN&&MmsValue_getBoolean(member)==(bool)enabled;
        else ok=ok&&MmsValue_getType(member)==MMS_UNSIGNED&&MmsValue_toUint32(member)==(uint32_t)(role==2?(enabled?17:3):role==3?255:65535);
    }
    if(value) MmsValue_delete(value);
    if(!ok) fprintf(stderr,"RCB status %s error=%d\n",profile,error);
    return ok;
}
static int commands(MmsConnection c,const char *profile)
{
    MmsError error=MMS_ERROR_NONE;LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    int order[6]={0,1,2,3,4,5};
    if(!strcmp(profile,"named-domain")) {order[0]=2;order[1]=0;order[2]=1;}
    if(!strcmp(profile,"named-vmd")) {order[0]=2;order[1]=5;order[2]=0;order[3]=1;order[4]=3;order[5]=4;}
    for(int i=0;i<6;i++) {
        int role=order[i];LinkedList_add(names,(void*)items[role]);
        LinkedList_add(values,role==1?MmsValue_newUnsignedFromUint32(17):MmsValue_newBoolean(1));
    }
    if(!strncmp(profile,"named-",6)) MmsConnection_writeNamedVariableList(c,&error,!strcmp(profile,"named-aa"),!strcmp(profile,"named-domain")?"LD":NULL,"commands",values,&results);
    else MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
    int ok=error==MMS_ERROR_NONE&&results&&LinkedList_size(results)==6;
    for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node)) ok=MmsValue_getDataAccessError(LinkedList_getData(node))==DATA_ACCESS_ERROR_SUCCESS;
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(names);
    if(!ok) fprintf(stderr,"RCB commands %s error=%d\n",profile,error);
    return ok;
}
static int bit_fields(MmsConnection c)
{
    static const char *const names[]={
        "LLN0$RP$r1$OptFlds","LLN0$BR$r2$OptFlds",
        "LLN0$RP$r1$TrgOps","LLN0$BR$r2$TrgOps"
    };
    LinkedList items=LinkedList_create();
    for(unsigned i=0;i<4;i++) LinkedList_add(items,(void*)names[i]);
    MmsError error=MMS_ERROR_NONE;
    MmsValue *values=MmsConnection_readMultipleVariables(c,&error,"LD",items);
    LinkedList_destroyStatic(items);
    int ok=error==MMS_ERROR_NONE && values && MmsValue_getArraySize(values)==4;
    for(int i=0;ok && i<4;i++) {
        MmsValue *value=MmsValue_getElement(values,i);
        int width=i<2?10:6;
        unsigned mask=i<2?0x5400u:0x7c00u;
        ok=value && MmsValue_getType(value)==MMS_BIT_STRING && MmsValue_getBitStringSize(value)==width;
        for(int bit=0;ok && bit<width;bit++)
            ok=MmsValue_getBitStringBit(value,bit)==((mask & (0x8000u >> bit))!=0);
    }
    if(values) MmsValue_delete(values);
    if(!ok) fprintf(stderr,"RCB OptFlds/TrgOps width or bits mismatch error=%d\n",error);
    return ok;
}
/* Every rejected batch starts with a valid reservation. It must remain uncommitted. */
static int attribute_refusals(MmsConnection c)
{
    const char *classes[]={"RP$r1","BR$r2"};
    const char *fields[]={"SqNum","ConfRev","OptFlds","OptFlds","TrgOps","TrgOps"};
    for(unsigned cls=0;cls<2;cls++) for(unsigned test=0;test<6;test++) {
        char field[64];
        snprintf(field,sizeof(field),"LLN0$%s$%s",classes[cls],fields[test]);
        MmsValue *value;
        if(test<2) value=MmsValue_newUnsignedFromUint32(1);
        else {
            int width=test<4?10:6;
            value=MmsValue_newBitString(test%2 ? width : width-1);
            if(test%2) MmsValue_setBitStringBit(value,0,true);
        }
        LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
        LinkedList_add(names,(void*)items[0]); LinkedList_add(names,field);
        LinkedList_add(values,MmsValue_newBoolean(true)); LinkedList_add(values,value);
        MmsError error=MMS_ERROR_NONE;
        MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
        int refused=error!=MMS_ERROR_NONE;
        if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
        LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
        LinkedList_destroyStatic(names);
        if(!refused) return 0;
        MmsValue *reserved=MmsConnection_readVariable(c,&error,"LD",items[0]);
        int clean=error==MMS_ERROR_NONE && reserved && MmsValue_getType(reserved)==MMS_BOOLEAN
            && !MmsValue_getBoolean(reserved);
        if(reserved) MmsValue_delete(reserved);
        if(!clean) return 0;
    }
    return bit_fields(c) && status(c,"cycle",0);
}
static int rollback(MmsConnection c)
{
    MmsError error=MMS_ERROR_NONE;LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    LinkedList_add(names,(void*)items[0]);LinkedList_add(values,MmsValue_newBoolean(1));
    LinkedList_add(names,(void*)items[3]);LinkedList_add(values,MmsValue_newBoolean(1));
    LinkedList_add(names,(void*)"LLN0$BR$r2$BufTm");LinkedList_add(values,MmsValue_newUnsignedFromUint32(23));
    MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
    int ok=error!=MMS_ERROR_NONE;
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(names);
    if(ok) {
        MmsValue *reserved=MmsConnection_readVariable(c,&error,"LD",items[0]);
        ok=error==MMS_ERROR_NONE&&reserved&&MmsValue_getType(reserved)==MMS_BOOLEAN&&!MmsValue_getBoolean(reserved);
        if(reserved) MmsValue_delete(reserved);
    }
    return ok&&status(c,"cycle",0)&&commands(c,"cycle")&&status(c,"cycle",1);
}

static int mixed_read(MmsConnection c,int expected,int br_enabled)
{
    MmsError error=MMS_ERROR_NONE;LinkedList names=LinkedList_create();
    const char *read[3]={"LLN0$ST$input","LLN0$RP$r1$RptEna","LLN0$BR$r2$RptEna"};
    for(int i=0;i<3;i++) LinkedList_add(names,(void*)read[i]);
    MmsValue *value=MmsConnection_readMultipleVariables(c,&error,"LD",names);
    LinkedList_destroyStatic(names);
    int ok=error==MMS_ERROR_NONE&&value&&MmsValue_getArraySize(value)==3;
    if(ok) {
        MmsValue *a=MmsValue_getElement(value,0),*u=MmsValue_getElement(value,1),*b=MmsValue_getElement(value,2);
        ok=MmsValue_getType(a)==MMS_INTEGER&&MmsValue_toInt32(a)==expected
            &&MmsValue_getType(u)==MMS_BOOLEAN&&MmsValue_getBoolean(u)
            &&MmsValue_getType(b)==MMS_BOOLEAN&&MmsValue_getBoolean(b)==(bool)br_enabled;
    }
    if(value) MmsValue_delete(value);
    return ok;
}
static int mixed(MmsConnection c,int partial)
{
    MmsError error=MMS_ERROR_NONE;
    if(partial) {
        const char *items[4]={"LLN0$ST$input","LLN0$RP$r1$Resv","LLN0$RP$r1$RptEna","LLN0$BR$r2$BufTm"};
        LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
        for(int i=0;i<4;i++) {
            LinkedList_add(names,(void*)items[i]);
            LinkedList_add(values,i==0?MmsValue_newIntegerFromInt32(9):i==3?MmsValue_newUnsignedFromUint32(23):MmsValue_newBoolean(1));
        }
        MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
        int ok=error==MMS_ERROR_NONE&&results&&LinkedList_size(results)==4,index=0;
        for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node),index++) {
            int expected=index==3?5:DATA_ACCESS_ERROR_SUCCESS; /* Explicit test application's mapping. */
            ok=(int)MmsValue_getDataAccessError(LinkedList_getData(node))==expected;
        }
        if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
        LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(names);
        if(!ok||!mixed_read(c,9,0)) return 0;
    }
    const char *items[6]={"LLN0$ST$input","LLN0$RP$r1$Resv","LLN0$RP$r1$RptEna","LLN0$RP$r1$BufTm","LLN0$RP$r1$RptEna","LLN0$BR$r2$RptEna"};
    LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
    for(int i=0;i<6;i++) {
        LinkedList_add(names,(void*)items[i]);
        LinkedList_add(values,i==0?MmsValue_newIntegerFromInt32(10):i==3?MmsValue_newUnsignedFromUint32(17):MmsValue_newBoolean(i!=2));
    }
    MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
    int ok=error==MMS_ERROR_NONE&&results&&LinkedList_size(results)==6;
    for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node)) ok=MmsValue_getDataAccessError(LinkedList_getData(node))==DATA_ACCESS_ERROR_SUCCESS;
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(names);
    return ok&&mixed_read(c,10,1)&&status(c,"cycle",1);
}

static int joint_read(MmsConnection c,int point,int period)
{
    const char *items[6]={"LLN0$ST$input","LLN0$RP$r1$RptEna","LLN0$BR$r2$RptEna","LLN0$LG$log1$LogEna","LLN0$LG$log1$IntgPd","LLN0$LG"};
    MmsError error=MMS_ERROR_NONE;LinkedList names=LinkedList_create();
    for(int i=0;i<6;i++) LinkedList_add(names,(void*)items[i]);
    MmsValue *value=MmsConnection_readMultipleVariables(c,&error,"LD",names);LinkedList_destroyStatic(names);
    int ok=error==MMS_ERROR_NONE&&value&&MmsValue_getArraySize(value)==6;
    if(ok) {
        MmsValue *a=MmsValue_getElement(value,0),*p=MmsValue_getElement(value,4),*g=MmsValue_getElement(value,5);
        ok=MmsValue_getType(a)==MMS_INTEGER&&MmsValue_toInt32(a)==point&&MmsValue_getType(p)==MMS_UNSIGNED&&MmsValue_toUint32(p)==(uint32_t)period;
        for(int i=1;i<4;i++) {MmsValue *b=MmsValue_getElement(value,i);ok=ok&&MmsValue_getType(b)==MMS_BOOLEAN&&MmsValue_getBoolean(b);}
        ok=ok&&MmsValue_getType(g)==MMS_STRUCTURE&&MmsValue_getArraySize(g)==1;
        if(ok) {MmsValue *l=MmsValue_getElement(g,0);ok=MmsValue_getType(l)==MMS_STRUCTURE&&MmsValue_getArraySize(l)==9;}
    }
    if(value) MmsValue_delete(value);
    return ok;
}
static int joint_producers(MmsConnection c)
{
    const char *items[7]={"LLN0$ST$input","LLN0$RP$r1$Resv","LLN0$RP$r1$BufTm","LLN0$LG$log1$IntgPd","LLN0$LG$log1$LogEna","LLN0$RP$r1$RptEna","LLN0$BR$r2$RptEna"};
    for(int turn=0;turn<2;turn++) {
        const char *partial[5]={items[0],items[4],items[3],items[4],items[3]};
        MmsError error=MMS_ERROR_NONE;LinkedList names=LinkedList_create(),values=LinkedList_create(),results=NULL;
        int count=turn?5:7;
        for(int i=0;i<count;i++) {
            LinkedList_add(names,(void*)(turn?partial[i]:items[i]));
            MmsValue *v;
            if(i==0) v=MmsValue_newIntegerFromInt32(turn?10:9);
            else if(turn&&(i==2||i==4)) v=MmsValue_newUnsignedFromUint32(i==2?500:1000);
            else if(!turn&&(i==2||i==3)) v=MmsValue_newUnsignedFromUint32(i==2?17:250);
            else v=MmsValue_newBoolean(!turn||i!=1);
            LinkedList_add(values,v);
        }
        MmsConnection_writeMultipleVariables(c,&error,"LD",names,values,&results);
        int ok=error==MMS_ERROR_NONE&&results&&LinkedList_size(results)==count,index=0;
        for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node),index++) ok=(int)MmsValue_getDataAccessError(LinkedList_getData(node))==(turn&&index==4?5:DATA_ACCESS_ERROR_SUCCESS);
        if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
        LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(names);
        if(!ok||!joint_read(c,turn?10:9,turn?500:250)) return 0;
    }
    return status(c,"cycle",1);
}
int main(int argc,char **argv)
{
    if(argc!=3) return 2;
    IedConnection connection=IedConnection_create();IedClientError error=IED_ERROR_OK;
    IedConnection_connect(connection,&error,"127.0.0.1",atoi(argv[1]));
    int ok=error==IED_ERROR_OK;MmsConnection c=IedConnection_getMmsConnection(connection);
    if(ok) ok=check_control_block_profile(c,argv[2],0,4);
    if(ok && !strcmp(argv[2],"cycle")) ok=bit_fields(c);
    if(ok && !strcmp(argv[2],"attributes")) ok=attribute_refusals(c);
    if(ok) ok=!strcmp(argv[2],"joint-producers")?joint_producers(c):!strncmp(argv[2],"mixed-",6)?mixed(c,!strcmp(argv[2],"mixed-partial")):!strcmp(argv[2],"rollback")?rollback(c):commands(c,argv[2])&&status(c,argv[2],1);
    if(ok && !strcmp(argv[2],"cycle")) ok=bit_fields(c);
    IedConnection_close(connection);IedConnection_destroy(connection);
    if(ok) printf("CALLER-RCB %s PASS\n",argv[2]);
    return ok?0:1;
}
