/* Separate pinned upstream client; a single association spans all four policy snapshots. */
#include "mms_client_connection.h"
#include "mms_type_spec.h"
#include <string.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static void check_metadata(MmsConnection c, int allowed)
{
    MmsError error=MMS_ERROR_NONE;
    for (int leaf=0;leaf<2;leaf++) {
        MmsVariableSpecification *spec=MmsConnection_getVariableAccessAttributes(
            c,&error,"LD",leaf?"LLN0$SP$Cfg$setVal":"LLN0$SP$Cfg");
        if (!allowed) {
            assert(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && !spec);
            continue;
        }
        assert(error==MMS_ERROR_NONE && spec);
        MmsVariableSpecification *value=spec;
        if (!leaf) {
            assert(MmsVariableSpecification_getType(spec)==MMS_STRUCTURE);
            assert(MmsVariableSpecification_getSize(spec)==1);
            value=MmsVariableSpecification_getChildSpecificationByIndex(spec,0);
            assert(value && !strcmp(MmsVariableSpecification_getName(value),"setVal"));
        }
        assert(MmsVariableSpecification_getType(value)==MMS_BOOLEAN);
        MmsVariableSpecification_destroy(spec);
    }
    bool deletable=true;
    LinkedList members=MmsConnection_readNamedVariableListDirectory(c,&error,"LD","LLN0$set",&deletable);
    if (!allowed) {
        assert(error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && !members);
        return;
    }
    assert(error==MMS_ERROR_NONE && members && !deletable && LinkedList_size(members)==1);
    MmsVariableAccessSpecification *member=LinkedList_getData(LinkedList_getNext(members));
    assert(member && !strcmp(member->domainId,"LD") && !strcmp(member->itemId,"LLN0$SP$Cfg$setVal"));
    assert(member->arrayIndex==-1 && !member->componentName);
    MmsVariableAccessSpecification_destroy(member);
    LinkedList_destroyStatic(members);
}
static void check_value(MmsValue *v,int allowed,int expected) {
    assert(v);
    if(allowed) {
        assert(MmsValue_getType(v)==MMS_BOOLEAN && MmsValue_getBoolean(v)==expected);
    } else {
        assert(MmsValue_getType(v)==MMS_DATA_ACCESS_ERROR &&
               MmsValue_getDataAccessError(v)==DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED);
    }
}
int main(int argc,char **argv) {
    assert(argc>=2);
    MmsConnection c=MmsConnection_create();
    MmsError e=MMS_ERROR_NONE;
    MmsConnection_setRequestTimeout(c,3000);
    MmsConnection_connect(c,&e,"127.0.0.1",atoi(argv[1]));
    assert(e==MMS_ERROR_NONE);
    for(unsigned phase=0;phase<4;phase++) {
        int allowed=phase==0 || phase==3;
        check_metadata(c,allowed);
        MmsValue *v=MmsConnection_readVariableComponent(c,&e,"LD","LLN0$SP$Cfg","setVal");
        if(v){check_value(v,allowed,phase!=0);MmsValue_delete(v);}
        else assert(!allowed && e==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED);
        v=MmsConnection_readNamedVariableListValues(c,&e,"LD","LLN0$set",false);
        if(phase==2){assert(!v && e==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED);}
        else{assert(e==MMS_ERROR_NONE && v && MmsValue_getArraySize(v)==1);
            check_value(MmsValue_getElement(v,0),allowed,phase!=0);MmsValue_delete(v);}
        v=MmsValue_newBoolean(phase==0);
        MmsDataAccessError a=MmsConnection_writeVariableComponent(c,&e,"LD","LLN0$SP$Cfg","setVal",v);
        assert(a==(allowed?DATA_ACCESS_ERROR_SUCCESS:DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED));
        if (allowed) {
            MmsValue *readback=MmsConnection_readVariableComponent(c,&e,"LD","LLN0$SP$Cfg","setVal");
            check_value(readback,1,phase==0);
            MmsValue_delete(readback);
            MmsValue_setBoolean(v,true);
        }
        LinkedList values=LinkedList_create(),results=NULL;LinkedList_add(values,v);
        MmsConnection_writeNamedVariableList(c,&e,false,"LD","LLN0$set",values,&results);
        if(phase==2){assert(e==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && !results);}
        else{assert(e==MMS_ERROR_NONE && results && LinkedList_size(results)==1);
            assert(MmsValue_getDataAccessError(LinkedList_getData(LinkedList_getNext(results)))==a);
            LinkedList_destroyDeep(results,(LinkedListValueDeleteFunction)MmsValue_delete);}
        LinkedList_destroyDeep(values,(LinkedListValueDeleteFunction)MmsValue_delete);
        if (allowed) {
            v=MmsConnection_readVariableComponent(c,&e,"LD","LLN0$SP$Cfg","setVal");
            check_value(v,1,1);
            MmsValue_delete(v);
        }
        if(phase<3){MmsServerIdentity *id=MmsConnection_identify(c,&e);assert(e==MMS_ERROR_NONE && id);MmsServerIdentity_destroy(id);}
    }
    MmsConnection_close(c);MmsConnection_destroy(c);
    puts("SCL role refresh and revocation PASS");return 0;
}
