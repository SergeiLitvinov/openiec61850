/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include <assert.h>
#include <string.h>

static void check_publication_profile(IedConnection connection, int reports)
{
    MmsConnectionParameters p=MmsConnection_getMmsConnectionParameters(
        IedConnection_getMmsConnection(connection));
    unsigned char expected[11]={0x4e,0x1c};
    expected[9]=(unsigned char)reports;
    assert(!memcmp(expected,p.servicesSupported,sizeof expected));
    assert(p.maxPduSize==1024 && p.dataStructureNestingLevel==8);
    assert(p.maxServOutstandingCalling==4 && p.maxServOutstandingCalled==4);
}
