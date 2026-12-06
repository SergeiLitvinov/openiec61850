/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original public-API test, separately linked to the pinned upstream comparison client. */
#include "upstream_control_block_profile.h"
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include "hal_thread.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int write_value(IedConnection c,const char *ref,FunctionalConstraint fc,MmsValue *v,int succeeds)
{
    IedClientError error=IED_ERROR_OK;
    IedConnection_writeObject(c,&error,ref,fc,v);
    MmsValue_delete(v);
    if ((error==IED_ERROR_OK)!=succeeds) {
        fprintf(stderr,"WRITE %s error=%d expected_success=%d\n",ref,error,succeeds);return 0;
    }
    return 1;
}
static int scalar(IedConnection c,const char *ref,int expected)
{
    IedClientError error=IED_ERROR_OK;
    MmsValue *v=IedConnection_readObject(c,&error,ref,IEC61850_FC_SP);
    int ok=error==IED_ERROR_OK && v && MmsValue_getType(v)==MMS_UNSIGNED && MmsValue_toUint32(v)==(uint32_t)expected;
    if(!ok) fprintf(stderr,"SCALAR %s error=%d expected=%d\n",ref,error,expected);
    if(v) MmsValue_delete(v);
    return ok;
}
static int samples(MmsValue *value,int first)
{
    if(!value || MmsValue_getType(value)!=MMS_ARRAY || MmsValue_getArraySize(value)!=3) return 0;
    for(int i=0;i<3;i++) {
        MmsValue *element=MmsValue_getElement(value,i);
        if(MmsValue_getType(element)!=MMS_UNSIGNED || MmsValue_toUint32(element)!=(uint32_t)(first+i)) return 0;
    }
    return 1;
}
static int setting(IedConnection c,FunctionalConstraint fc,int expected)
{
    IedClientError error=IED_ERROR_OK;
    MmsValue *v=IedConnection_readObject(c,&error,"LD/LLN0.S.v",fc);
    int ok=error==IED_ERROR_OK && v && MmsValue_getType(v)==MMS_STRUCTURE && MmsValue_getArraySize(v)==2;
    if(ok) ok=MmsValue_getType(MmsValue_getElement(v,0))==MMS_INTEGER && MmsValue_toInt32(MmsValue_getElement(v,0))==expected
        && samples(MmsValue_getElement(v,1),expected==10?1:expected==20?4:7);
    if(!ok) fprintf(stderr,"SETTING fc=%d error=%d expected=%d\n",fc,error,expected);
    if(v) MmsValue_delete(v);
    return ok;
}
static MmsValue *edited(void)
{
    MmsValue *v=MmsValue_createEmptyStructure(2),*a=MmsValue_createEmptyArray(3);
    MmsValue_setElement(v,0,MmsValue_newIntegerFromInt32(33));
    for(int i=0;i<3;i++) MmsValue_setElement(a,i,MmsValue_newUnsignedFromUint32((uint32_t)(7+i)));
    MmsValue_setElement(v,1,a);return v;
}
static int component(MmsConnection c,const char *item,const char *field,int expected)
{
    MmsError error=MMS_ERROR_NONE;
    MmsValue *value=MmsConnection_readVariableComponent(c,&error,"LD",item,field);
    int ok=error==MMS_ERROR_NONE && value;
    if(ok && !strcmp(field,"v")) ok=MmsValue_getType(value)==MMS_INTEGER && MmsValue_toInt32(value)==expected;
    else if(ok) ok=samples(value,expected);
    if(!ok) fprintf(stderr,"COMPONENT %s.%s error=%d\n",item,field,error);
    if(value) MmsValue_delete(value);
    return ok;
}
static int selected(IedConnection connection)
{
    MmsConnection c=IedConnection_getMmsConnection(connection);
    MmsError error=MMS_ERROR_NONE;
    MmsValue *v=MmsValue_newIntegerFromInt32(33);
    MmsDataAccessError result=MmsConnection_writeVariableComponent(c,&error,"LD","LLN0$SE$S$v","v",v);
    MmsValue_delete(v);
    int ok=error==MMS_ERROR_NONE && result==DATA_ACCESS_ERROR_SUCCESS
        && component(c,"LLN0$SE$S$v","v",33) && component(c,"LLN0$SE$S$v","a",4);
    MmsValue *array=MmsValue_createEmptyArray(3);
    for(int i=0;i<3;i++) MmsValue_setElement(array,i,MmsValue_newUnsignedFromUint32((uint32_t)(7+i)));
    if(ok) {
        result=MmsConnection_writeVariableComponent(c,&error,"LD","LLN0$SE$S$v","a",array);
        ok=error==MMS_ERROR_NONE && result==DATA_ACCESS_ERROR_SUCCESS
            && component(c,"LLN0$SE$S$v","a",7) && component(c,"LLN0$SG$S$v","v",10);
    }
    MmsValue_delete(array);
    if(!ok) fprintf(stderr,"SELECTED error=%d access=%d\n",error,result);
    return ok;
}
static MmsValue *named_read(MmsConnection c,const char *scope,const char *name,MmsError *error)
{
    return !strcmp(scope,"named-aa") ? MmsConnection_readNamedVariableListValuesAssociationSpecific(c,error,name,true)
        : MmsConnection_readNamedVariableListValues(c,error,!strcmp(scope,"named-domain")?"LD":NULL,name,true);
}
static int named(IedConnection connection,const char *scope)
{
    MmsConnection c=IedConnection_getMmsConnection(connection);MmsError error=MMS_ERROR_NONE;
    int ok=write_value(connection,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2),1);
    MmsValue *value=ok ? named_read(c,scope,"editing",&error):NULL;
    if(ok) {
        ok=error==MMS_ERROR_NONE && value;
        if(ok && !strcmp(scope,"named-vmd")) {
            ok=MmsValue_getArraySize(value)==1;
            MmsValue *whole=ok?MmsValue_getElement(value,0):NULL;
            ok=ok && MmsValue_getType(whole)==MMS_STRUCTURE && MmsValue_getArraySize(whole)==2
                && MmsValue_getType(MmsValue_getElement(whole,0))==MMS_INTEGER
                && MmsValue_toInt32(MmsValue_getElement(whole,0))==20 && samples(MmsValue_getElement(whole,1),4);
        }
        else if(ok) {
            int integer=!strcmp(scope,"named-domain")?1:0;
            ok=MmsValue_getArraySize(value)==2 && samples(MmsValue_getElement(value,1-integer),4)
                && MmsValue_getType(MmsValue_getElement(value,integer))==MMS_INTEGER
                && MmsValue_toInt32(MmsValue_getElement(value,integer))==20;
        }
    }
    if(value) MmsValue_delete(value);
    LinkedList values=LinkedList_create(),results=NULL;
    LinkedList_add(values,MmsValue_newUnsignedFromUint32(2));
    if(!strcmp(scope,"named-domain")) {
        MmsValue *array=MmsValue_createEmptyArray(3);
        for(int i=0;i<3;i++) MmsValue_setElement(array,i,MmsValue_newUnsignedFromUint32((uint32_t)(7+i)));
        LinkedList_add(values,array);
    }
    else LinkedList_add(values,!strcmp(scope,"named-vmd")?edited():MmsValue_newIntegerFromInt32(33));
    LinkedList_add(values,MmsValue_newBoolean(1));LinkedList_add(values,MmsValue_newUnsignedFromUint32(2));
    if(ok) {
        MmsConnection_writeNamedVariableList(c,&error,!strcmp(scope,"named-aa"),!strcmp(scope,"named-domain")?"LD":NULL,"commands",values,&results);
        ok=error==MMS_ERROR_NONE && results && LinkedList_size(results)==4;
        for(LinkedList node=results?LinkedList_getNext(results):NULL;ok && node;node=LinkedList_getNext(node))
            ok=MmsValue_getDataAccessError(LinkedList_getData(node))==DATA_ACCESS_ERROR_SUCCESS;
    }
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
    value=ok ? named_read(c,scope,"status",&error):NULL;
    if(ok) {
        ok=error==MMS_ERROR_NONE && value && MmsValue_getArraySize(value)==4;
        if(ok) {
            int aa=!strcmp(scope,"named-aa"),domain=!strcmp(scope,"named-domain");
            MmsValue *active=MmsValue_getElement(value,aa?0:domain?2:1);
            MmsValue *integer=MmsValue_getElement(value,aa?1:domain?3:0);
            MmsValue *array=MmsValue_getElement(value,aa?2:domain?0:3);
            MmsValue *edit=MmsValue_getElement(value,aa?3:domain?1:2);
            ok=MmsValue_getType(active)==MMS_UNSIGNED && MmsValue_getType(edit)==MMS_UNSIGNED
                && MmsValue_getType(integer)==MMS_INTEGER && samples(array,aa?4:7)
                && MmsValue_toUint32(active)==2 && MmsValue_toUint32(edit)==0
                && MmsValue_toInt32(integer)==(domain?20:33);
        }
    }
    if(value) MmsValue_delete(value);
    if(!ok) fprintf(stderr,"NAMED %s error=%d\n",scope,error);
    return ok;
}
static int parent_read(IedConnection connection,int count,int active,int editing,int activated)
{
    IedClientError error=IED_ERROR_OK;
    MmsValue *value=IedConnection_readObject(connection,&error,"LD/LLN0.SGCB",IEC61850_FC_SP);
    int ok=error==IED_ERROR_OK && value && MmsValue_getType(value)==MMS_STRUCTURE && MmsValue_getArraySize(value)==(uint32_t)count;
    if(ok) {
        ok=MmsValue_getType(MmsValue_getElement(value,0))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(value,0))==2
            && MmsValue_getType(MmsValue_getElement(value,1))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(value,1))==(uint32_t)active
            && MmsValue_getType(MmsValue_getElement(value,2))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(value,2))==(uint32_t)editing
            && MmsValue_getType(MmsValue_getElement(value,3))==MMS_BOOLEAN && !MmsValue_getBoolean(MmsValue_getElement(value,3))
            && MmsValue_getType(MmsValue_getElement(value,4))==MMS_UTC_TIME;
        if(ok) {
            static const uint8_t initial[8]={0,0,0,0,0,0,0,0x60},changed[8]={1,1,1,1,1,1,1,1};
            ok=!memcmp(MmsValue_getUtcTimeBuffer(MmsValue_getElement(value,4)),activated?changed:initial,8);
        }
        if(ok && count==6) {
            MmsValue *reservation=MmsValue_getElement(value,5);
            ok=MmsValue_getType(reservation)==MMS_UNSIGNED && (editing ? MmsValue_toUint32(reservation)>0:MmsValue_toUint32(reservation)==0);
        }
    }
    if(!ok) fprintf(stderr,"PARENT count=%d active=%d edit=%d error=%d\n",count,active,editing,error);
    if(value) MmsValue_delete(value);
    return ok;
}
static int parent_schema(MmsConnection c,int count)
{
    static const char *names[]={"NumOfSG","ActSG","EditSG","CnfEdit","LActTm","ResvTms"};
    static const MmsType types[]={MMS_UNSIGNED,MMS_UNSIGNED,MMS_UNSIGNED,MMS_BOOLEAN,MMS_UTC_TIME,MMS_UNSIGNED};
    MmsError error=MMS_ERROR_NONE;
    MmsVariableSpecification *schema=MmsConnection_getVariableAccessAttributes(c,&error,"LD","LLN0$SP$SGCB");
    int ok=error==MMS_ERROR_NONE && schema && MmsVariableSpecification_getType(schema)==MMS_STRUCTURE
        && MmsVariableSpecification_getSize(schema)==count;
    for(int i=0;ok && i<count;i++) {
        MmsVariableSpecification *child=MmsVariableSpecification_getChildSpecificationByIndex(schema,i);
        ok=child && !strcmp(MmsVariableSpecification_getName(child),names[i]) && MmsVariableSpecification_getType(child)==types[i];
        if(ok && (i<3||i==5)) ok=MmsVariableSpecification_getSize(child)==(i==5?16:8);
    }
    if(schema) MmsVariableSpecification_destroy(schema);
    if(!ok) fprintf(stderr,"PARENT SCHEMA count=%d error=%d\n",count,error);
    return ok;
}
static int parent_command(MmsConnection c,const char *name,MmsValue *value)
{
    MmsError error=MMS_ERROR_NONE;
    MmsDataAccessError access=MmsConnection_writeVariableComponent(c,&error,"LD","LLN0$SP$SGCB",name,value);
    MmsValue_delete(value);
    if(error!=MMS_ERROR_NONE || access!=DATA_ACCESS_ERROR_SUCCESS) {fprintf(stderr,"PARENT COMMAND %s error=%d access=%d\n",name,error,access);return 0;}
    return 1;
}
static int parent(IedConnection connection,int count)
{
    MmsConnection c=IedConnection_getMmsConnection(connection);
    int ok=parent_schema(c,count) && parent_read(connection,count,1,0,0);
    if(ok) ok=parent_command(c,"EditSG",MmsValue_newUnsignedFromUint32(2)) && parent_read(connection,count,1,2,0);
    if(ok) ok=write_value(connection,"LD/LLN0.S.v",IEC61850_FC_SE,edited(),1);
    if(ok) ok=parent_command(c,"CnfEdit",MmsValue_newBoolean(1)) && parent_read(connection,count,1,0,0) && setting(connection,IEC61850_FC_SG,10);
    if(ok) ok=parent_command(c,"ActSG",MmsValue_newUnsignedFromUint32(2)) && parent_read(connection,count,2,0,1) && setting(connection,IEC61850_FC_SG,33);
    return ok;
}
static int denied_write(IedConnection c,const char *ref,FunctionalConstraint fc,MmsValue *value)
{
    IedClientError error=IED_ERROR_OK;IedConnection_writeObject(c,&error,ref,fc,value);MmsValue_delete(value);
    if(error!=IED_ERROR_ACCESS_DENIED) {fprintf(stderr,"DENIED WRITE %s error=%d\n",ref,error);return 0;}return 1;
}
static int denied_read(IedConnection c)
{
    IedClientError error=IED_ERROR_OK;MmsValue *value=IedConnection_readObject(c,&error,"LD/LLN0.S.v",IEC61850_FC_SE);
    int ok=error==IED_ERROR_ACCESS_DENIED && !value;
    if(value) MmsValue_delete(value);
    if(!ok) fprintf(stderr,"DENIED READ error=%d\n",error);
    return ok;
}
static int private_list_refused(IedConnection c,int missing)
{
    MmsError error=MMS_ERROR_NONE;
    MmsValue *value=MmsConnection_readNamedVariableListValuesAssociationSpecific(IedConnection_getMmsConnection(c),&error,"editing",true);
    int ok=!value && error==(missing?MMS_ERROR_ACCESS_OBJECT_NON_EXISTENT:MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED);
    if(value) MmsValue_delete(value);
    if(!ok) fprintf(stderr,"PRIVATE LIST error=%d missing=%d\n",error,missing);
    return ok;
}
static int select_edit(IedConnection c)
{
    return write_value(c,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2),1);
}
static int finish_edit(IedConnection c)
{
    return write_value(c,"LD/LLN0.S.v",IEC61850_FC_SE,edited(),1)
        && write_value(c,"LD/LLN0.SGCB.CnfEdit",IEC61850_FC_SP,MmsValue_newBoolean(1),1)
        && write_value(c,"LD/LLN0.SGCB.ActSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2),1)
        && setting(c,IEC61850_FC_SG,33);
}
static int mixed(IedConnection connection,const char *profile)
{
    MmsConnection c=IedConnection_getMmsConnection(connection);MmsError error=MMS_ERROR_NONE;
    const char *base[6]={"LLN0$ST$spare","LLN0$SP$SGCB$EditSG","LLN0$SE$S$v","LLN0$SP$SGCB$CnfEdit","LLN0$SP$SGCB$ActSG","LLN0$ST$spare"};
    int order[6]={0,1,2,3,4,5};
    if(!strcmp(profile,"mixed-domain")) {order[0]=1;order[1]=0;}
    if(!strcmp(profile,"mixed-vmd")) {order[0]=1;order[1]=2;order[2]=0;}
    LinkedList items=LinkedList_create(),values=LinkedList_create(),results=NULL;
    for(int i=0;i<6;i++) {
        int role=order[i];LinkedList_add(items,(void*)base[role]);
        MmsValue *value=role==0||role==2?edited():role==1||role==4?MmsValue_newUnsignedFromUint32(2):MmsValue_newBoolean(1);
        LinkedList_add(values,value);
    }
    if(!strcmp(profile,"mixed")) MmsConnection_writeMultipleVariables(c,&error,"LD",items,values,&results);
    else MmsConnection_writeNamedVariableList(c,&error,!strcmp(profile,"mixed-aa"),!strcmp(profile,"mixed-domain")?"LD":NULL,"mixed",values,&results);
    int ok=error==MMS_ERROR_NONE && results && LinkedList_size(results)==6,index=0;
    for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node),index++)
        ok=MmsValue_getDataAccessError(LinkedList_getData(node))==(index==5?DATA_ACCESS_ERROR_TYPE_INCONSISTENT:DATA_ACCESS_ERROR_SUCCESS);
    if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);LinkedList_destroyStatic(items);
    if(ok) ok=setting(connection,IEC61850_FC_SG,33) && scalar(connection,"LD/LLN0.SGCB.EditSG",0)
        && component(c,"LLN0$ST$spare","v",33) && component(c,"LLN0$ST$spare","a",7);
    items=LinkedList_create();LinkedList_add(items,(void*)"LLN0$SG$S$v");LinkedList_add(items,(void*)"LLN0$ST$spare");LinkedList_add(items,(void*)"LLN0$SP$SGCB$ActSG");
    MmsValue *read=ok?MmsConnection_readMultipleVariables(c,&error,"LD",items):NULL;
    if(ok) {
        ok=error==MMS_ERROR_NONE && read && MmsValue_getArraySize(read)==3;
        if(ok) for(int i=0;i<2;i++) {
            MmsValue *value=MmsValue_getElement(read,i);
            ok=ok && MmsValue_getType(value)==MMS_STRUCTURE && MmsValue_getArraySize(value)==2
                && MmsValue_toInt32(MmsValue_getElement(value,0))==33 && samples(MmsValue_getElement(value,1),7);
        }
        if(ok) ok=MmsValue_getType(MmsValue_getElement(read,2))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(read,2))==2;
    }
    if(read) MmsValue_delete(read);
    LinkedList_destroyStatic(items);
    if(!ok) fprintf(stderr,"MIXED %s error=%d index=%d\n",profile,error,index);
    return ok;
}
static int group_cycle(IedConnection connection,const char *profile,int refuse)
{
    MmsConnection c=IedConnection_getMmsConnection(connection);MmsError error=MMS_ERROR_NONE;
    const char *domains[10]={"A","A","B","A","B","B","A","B","A","B"};
    const char *items[10]={"LLN0$ST$input","LLN0$SP$SGCB$EditSG","LLN0$SP$SGCB$EditSG","LLN0$SE$S$v","LLN0$SE$S$v","LLN0$SE$S$flag","LLN0$SP$SGCB$CnfEdit","LLN0$SP$SGCB$CnfEdit","LLN0$SP$SGCB$ActSG","LLN0$SP$SGCB$ActSG"};
    MmsValue *source[10]={MmsValue_newBoolean(1),MmsValue_newUnsignedFromUint32(2),MmsValue_newUnsignedFromUint32(3),MmsValue_newIntegerFromInt32(33),MmsValue_newIntegerFromInt32(44),MmsValue_newBoolean(1),MmsValue_newBoolean(1),MmsValue_newBoolean(1),MmsValue_newUnsignedFromUint32(2),MmsValue_newUnsignedFromUint32(3)};
    int order[10]={0,1,2,3,4,5,6,7,8,9},ok=1;
    if(!strcmp(profile,"group-domain")) {order[0]=1;order[1]=0;}
    if(!strcmp(profile,"group-vmd")) {order[0]=1;order[1]=2;order[2]=0;}
    if(!strcmp(profile,"group-steps")) {
        for(int i=0;i<10&&ok;i++) ok=MmsConnection_writeVariable(c,&error,domains[i],items[i],source[i])==(refuse && i==9 ? DATA_ACCESS_ERROR_OBJECT_ACCESS_UNSUPPORTED : DATA_ACCESS_ERROR_SUCCESS) && ((error==MMS_ERROR_NONE)==!(refuse && i==9));
    }
    else {
        LinkedList values=LinkedList_create(),results=NULL;
        for(int i=0;i<10;i++) LinkedList_add(values,source[order[i]]);
        MmsConnection_writeNamedVariableList(c,&error,!strcmp(profile,"group-aa"),!strcmp(profile,"group-domain")?"A":NULL,"group",values,&results);
        ok=error==MMS_ERROR_NONE && results && LinkedList_size(results)==10;
        for(LinkedList node=results?LinkedList_getNext(results):NULL;ok&&node;node=LinkedList_getNext(node)) ok=MmsValue_getDataAccessError(LinkedList_getData(node))==(refuse && !LinkedList_getNext(node) ? DATA_ACCESS_ERROR_OBJECT_ACCESS_UNSUPPORTED : DATA_ACCESS_ERROR_SUCCESS);
        LinkedList_destroyStatic(values);
        if(results) LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);
    }
    if(ok && refuse) {
        const char *keys[]={"LLN0$SG$S$v","LLN0$SP$SGCB$ActSG","LLN0$SP$SGCB$EditSG","LLN0$SG$S$flag"};
        for(int d=0;d<2 && ok;d++) {
            MmsValue *expected[]={MmsValue_newIntegerFromInt32(d?100:33),
                MmsValue_newUnsignedFromUint32(d?1:2),MmsValue_newUnsignedFromUint32(0),MmsValue_newBoolean(!d)};
            for(int i=0;i<4;i++) {
                MmsValue *v=MmsConnection_readVariable(c,&error,d?"B":"A",!d && i==3?items[0]:keys[i]);
                ok=ok && error==MMS_ERROR_NONE && v && MmsValue_equals(v,expected[i]);
                if(v) MmsValue_delete(v);
                MmsValue_delete(expected[i]);
            }
        }
        if(ok) ok=MmsConnection_writeVariable(c,&error,"B",items[9],source[9])==DATA_ACCESS_ERROR_SUCCESS && error==MMS_ERROR_NONE;
    }
    for(int i=0;i<10;i++) MmsValue_delete(source[i]);
    for(int domain=0;domain<2&&ok;domain++) {
        LinkedList names=LinkedList_create();LinkedList_add(names,(void*)"LLN0$SG$S$v");LinkedList_add(names,(void*)"LLN0$SP$SGCB$ActSG");LinkedList_add(names,(void*)"LLN0$SP$SGCB$EditSG");
        LinkedList_add(names,(void*)(domain?"LLN0$SG$S$flag":"LLN0$ST$input"));
        MmsValue *value=MmsConnection_readMultipleVariables(c,&error,domain?"B":"A",names);
        ok=error==MMS_ERROR_NONE && value && MmsValue_getArraySize(value)==4;
        if(ok) ok=MmsValue_getType(MmsValue_getElement(value,0))==MMS_INTEGER && MmsValue_toInt32(MmsValue_getElement(value,0))==(domain?44:33)
            && MmsValue_getType(MmsValue_getElement(value,1))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(value,1))==(uint32_t)(domain?3:2)
            && MmsValue_getType(MmsValue_getElement(value,2))==MMS_UNSIGNED && MmsValue_toUint32(MmsValue_getElement(value,2))==0
            && MmsValue_getType(MmsValue_getElement(value,3))==MMS_BOOLEAN && MmsValue_getBoolean(MmsValue_getElement(value,3));
        if(value) MmsValue_delete(value);
        LinkedList_destroyStatic(names);
    }
    if(ok && strcmp(profile,"group-steps")) {
        MmsValue *value=!strcmp(profile,"group-aa")?MmsConnection_readNamedVariableListValuesAssociationSpecific(c,&error,"state",true)
            :MmsConnection_readNamedVariableListValues(c,&error,!strcmp(profile,"group-domain")?"A":NULL,"state",true);
        int status_order[6]={0,1,2,3,4,5};
        if(!strcmp(profile,"group-domain")) {status_order[0]=1;status_order[1]=0;}
        if(!strcmp(profile,"group-vmd")) {status_order[0]=1;status_order[1]=2;status_order[2]=0;}
        ok=error==MMS_ERROR_NONE && value && MmsValue_getArraySize(value)==6;
        if(ok) for(int i=0;i<6;i++) {
            MmsValue *member=MmsValue_getElement(value,i);int role=status_order[i];
            if(role<2) ok=ok&&MmsValue_getType(member)==MMS_INTEGER&&MmsValue_toInt32(member)==(role?44:33);
            else if(role<4) ok=ok&&MmsValue_getType(member)==MMS_BOOLEAN&&MmsValue_getBoolean(member);
            else ok=ok&&MmsValue_getType(member)==MMS_UNSIGNED&&MmsValue_toUint32(member)==(uint32_t)(role==4?2:3);
        }
        if(value) MmsValue_delete(value);
    }
    if(!ok) fprintf(stderr,"GROUP %s error=%d\n",profile,error);
    return ok;
}
static int ownership(IedConnection first,int port,const char *profile)
{
    int reconnect=!strcmp(profile,"reconnect"),expiry=!strcmp(profile,"expiry");
    int ok=select_edit(first) && write_value(first,"LD/LLN0.S.v",IEC61850_FC_SE,edited(),1);
    if(reconnect) IedConnection_close(first);
    IedConnection second=IedConnection_create();IedClientError error=IED_ERROR_OK;
    if(ok) IedConnection_connect(second,&error,"127.0.0.1",port);
    ok=ok && error==IED_ERROR_OK;
    if(ok) ok=denied_read(second);
    if(!reconnect && ok) ok=denied_write(second,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2));
    if(reconnect && ok) ok=private_list_refused(second,1);
    if(expiry && ok) {
        Thread_sleep(1200);
        ok=select_edit(second) && setting(second,IEC61850_FC_SE,20);
        if(ok) ok=denied_read(first) && private_list_refused(first,0)
            && denied_write(first,"LD/LLN0.S.v",IEC61850_FC_SE,edited())
            && denied_write(first,"LD/LLN0.SGCB.CnfEdit",IEC61850_FC_SP,MmsValue_newBoolean(1))
            && denied_write(first,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(0));
        IedConnection_close(first);
        if(ok) ok=setting(second,IEC61850_FC_SE,20);
    }
    else if(ok) {
        if(!reconnect) {
            ok=private_list_refused(second,1)
                && denied_write(second,"LD/LLN0.S.v",IEC61850_FC_SE,edited())
                && denied_write(second,"LD/LLN0.SGCB.CnfEdit",IEC61850_FC_SP,MmsValue_newBoolean(1))
                && denied_write(second,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(0))
                && setting(first,IEC61850_FC_SE,33)
                && write_value(first,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(3),0)
                && setting(first,IEC61850_FC_SE,33)
                && select_edit(first)
                && setting(first,IEC61850_FC_SE,20)
                && write_value(first,"LD/LLN0.S.v",IEC61850_FC_SE,edited(),1);
            IedConnection_close(first);
        }
        if(ok) ok=select_edit(second) && setting(second,IEC61850_FC_SE,20);
    }
    if(ok) ok=finish_edit(second) && scalar(second,"LD/LLN0.SGCB.EditSG",0);
    IedConnection_close(second);IedConnection_destroy(second);return ok;
}
int main(int argc,char **argv)
{
    if(argc!=3 && !(argc==4 && !strcmp(argv[3],"--refuse"))) return 2;
    int failed=!strcmp(argv[2],"application-refusal") || !strcmp(argv[2],"history-pressure");
    IedConnection c=IedConnection_create();IedClientError error=IED_ERROR_OK;
    IedConnection_connect(c,&error,"127.0.0.1",atoi(argv[1]));
    int ok=error==IED_ERROR_OK;
    if(ok) ok=check_control_block_profile(IedConnection_getMmsConnection(c),argv[2],
        !strncmp(argv[2],"parent",6),!strncmp(argv[2],"group-",6)?4:10);
    if(!strncmp(argv[2],"group-",6)) {
        if(ok) ok=group_cycle(c,argv[2],argc==4);
        IedConnection_close(c);IedConnection_destroy(c);
        if(ok) printf("CALLER-SGCB %s PASS\n",argv[2]);
        return ok?0:1;
    }
    if(ok) ok=scalar(c,"LD/LLN0.SGCB.NumOfSG",2) && scalar(c,"LD/LLN0.SGCB.ActSG",1);
    if(!strcmp(argv[2],"owners")||!strcmp(argv[2],"expiry")||!strcmp(argv[2],"reconnect")) {if(ok) ok=ownership(c,atoi(argv[1]),argv[2]);}
    else if(!strncmp(argv[2],"mixed",5)) {if(ok) ok=mixed(c,argv[2]);}
    else if(!strncmp(argv[2],"parent",6)) {if(ok) ok=parent(c,!strcmp(argv[2],"parent-basic")?5:6);}
    else if(!strncmp(argv[2],"named-",6)) {
        if(ok) ok=named(c,argv[2]);
    }
    else {
    if(ok) ok=write_value(c,"LD/LLN0.SGCB.EditSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2),1);
    if(ok) ok=scalar(c,"LD/LLN0.SGCB.EditSG",2) && setting(c,IEC61850_FC_SE,20);
    if(ok) ok=write_value(c,"LD/LLN0.S.v",IEC61850_FC_SE,MmsValue_newBoolean(1),0);
    if(ok && !strcmp(argv[2],"selected")) ok=selected(c) && setting(c,IEC61850_FC_SE,33);
    else if(ok) ok=write_value(c,"LD/LLN0.S.v",IEC61850_FC_SE,edited(),1) && setting(c,IEC61850_FC_SE,33);
    if(ok) ok=write_value(c,"LD/LLN0.SGCB.CnfEdit",IEC61850_FC_SP,MmsValue_newBoolean(1),1);
    if(ok) ok=scalar(c,"LD/LLN0.SGCB.EditSG",0) && setting(c,IEC61850_FC_SG,10);
    if(ok) ok=write_value(c,"LD/LLN0.SGCB.ActSG",IEC61850_FC_SP,MmsValue_newUnsignedFromUint32(2),!failed);
    if(ok) ok=scalar(c,"LD/LLN0.SGCB.ActSG",failed?1:2) && setting(c,IEC61850_FC_SG,failed?10:33);
    }
    IedConnection_close(c);IedConnection_destroy(c);
    printf("CALLER-SGCB %s %s\n",argv[2],ok?"PASS":"FAIL");return ok?0:1;
}
