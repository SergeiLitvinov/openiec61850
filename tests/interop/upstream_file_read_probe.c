/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Authored independent public-client probe; linked only to the external peer. */
#include "mms_client_connection.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
struct received {unsigned bytes,calls;};
static void receive_file(void *context,int32_t handle,uint8_t *data,uint32_t count)
{
    (void)handle;struct received *r=context;
    for(uint32_t i=0;i<count;i++)assert(data[i]==(uint8_t)((r->bytes+i)%251));
    r->bytes+=count;r->calls++;
}
int main(int argc,char **argv)
{
    if(argc!=5)return 2;
    int port=atoi(argv[1]),pdu=atoi(argv[2]),expected=atoi(argv[3]),timeout=atoi(argv[4]);
    assert(port>1023 && port<65536 && pdu>20 && pdu<=65000 && expected>0);
    MmsConnection client=MmsConnection_create();assert(client);
    MmsConnection_setLocalDetail(client,pdu);
    MmsConnection_setRequestTimeout(client,2000);
    MmsError error;
    assert(MmsConnection_connect(client,&error,"127.0.0.1",port) && error==MMS_ERROR_NONE);
    assert(MmsConnection_getLocalDetail(client)==pdu);
    uint32_t size=0;uint64_t modified=0;
    int32_t handle=MmsConnection_fileOpen(client,&error,"source",0,&size,&modified);
    assert(error==MMS_ERROR_NONE && size==(uint32_t)expected);
    struct received received={0};bool more;
    do {more=MmsConnection_fileRead(client,&error,handle,receive_file,&received);} while(more && error==MMS_ERROR_NONE);
    if(timeout)assert(error==MMS_ERROR_SERVICE_TIMEOUT && received.bytes==0 && received.calls==0);
    else {
        assert(error==MMS_ERROR_NONE && received.bytes==(unsigned)expected);
        MmsConnection_fileClose(client,&error,handle);assert(error==MMS_ERROR_NONE);
    }
    MmsConnection_close(client);MmsConnection_destroy(client);
    printf("PUBLIC READ PROBE pdu=%d bytes=%u calls=%u timeout=%d\n",pdu,received.bytes,received.calls,timeout);
    return 0;
}
