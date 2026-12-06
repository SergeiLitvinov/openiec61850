/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Expected Initiate response for the caller-owned SGCB and RCB test servers. */
#include "mms_client_connection.h"
#include <stdio.h>
#include <string.h>

static int check_control_block_profile(MmsConnection c,const char *profile,int metadata,int depth)
{
    MmsConnectionParameters p=MmsConnection_getMmsConnectionParameters(c);
    unsigned char expected[11]={0x0c};
    if(metadata) expected[0]=0x0e;
    int ok=p.maxPduSize==1024 && p.maxServOutstandingCalling==4 &&
        p.maxServOutstandingCalled==4 && p.dataStructureNestingLevel==depth &&
        !memcmp(p.servicesSupported,expected,sizeof expected);
    if(!ok) fprintf(stderr,"Initiate %s PDU=%d calls=%d/%d depth=%d services=%02x\n",
        profile,p.maxPduSize,p.maxServOutstandingCalling,p.maxServOutstandingCalled,
        p.dataStructureNestingLevel,(unsigned)p.servicesSupported[0]);
    return ok;
}
