/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored deliberately malformed selected-write probe using only external public APIs. */
#include "mms_client_connection.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv)
{
    if(argc!=2)return 2;
    int port=atoi(argv[1]);assert(port>1023 && port<65536);
    MmsConnection client=MmsConnection_create();assert(client);MmsError error;
    MmsConnection_setRequestTimeout(client,3000);
    assert(MmsConnection_connect(client,&error,"127.0.0.1",port) && error==MMS_ERROR_NONE);
    const char *name="GGIO1$SP$Settings$vector";
    MmsValue *before=MmsConnection_readVariable(client,&error,"PeerLD0",name);assert(error==MMS_ERROR_NONE && before);
    for(int i=0;i<4;i++)assert(MmsValue_toInt32(MmsValue_getElement(before,i))==10*(i+1));
    MmsValue_delete(before);
    MmsValue *short_value=MmsValue_createEmptyArray(1);assert(short_value);MmsValue_setElement(short_value,0,MmsValue_newIntegerFromInt32(222));
    MmsDataAccessError result=MmsConnection_writeArrayElements(client,&error,"PeerLD0",name,1,2,short_value);
    assert(error==MMS_ERROR_DEFINITION_TYPE_INCONSISTENT && result==DATA_ACCESS_ERROR_TYPE_INCONSISTENT);MmsValue_delete(short_value);
    MmsValue *after=MmsConnection_readVariable(client,&error,"PeerLD0",name);assert(error==MMS_ERROR_NONE && after);
    for(int i=0;i<4;i++)assert(MmsValue_toInt32(MmsValue_getElement(after,i))==(i==1?222:10*(i+1)));
    MmsValue_delete(after);MmsConnection_close(client);MmsConnection_destroy(client);
    puts("PUBLIC SHORT RANGE PASS mms_error=33 access=7 vector=10,222,30,40 original=1");return 0;
}
