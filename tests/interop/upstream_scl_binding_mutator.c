/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public client-API fixture. Separate GPL-linked comparison executable. */
#include "iec61850_client.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc,char **argv)
{
    if(argc!=4&&argc!=5)return 2;
    int port=atoi(argv[1]),buffered=atoi(argv[2]),mode=atoi(argv[3]);
    if(port<1024||port>65535||(buffered!=0&&buffered!=1)||mode<24||mode>29||mode==27)return 2;
    IedClientError error=IED_ERROR_OK;
    IedConnection connection=IedConnection_create();assert(connection);
    IedConnection_connect(connection,&error,"127.0.0.1",port);assert(error==IED_ERROR_OK);
    if(mode>=28) {
        bool initial=argc==5&&!strcmp(argv[4],"initial");
        if(!initial) assert(IedConnection_deleteDataSet(connection,&error,"TestIEDLD0/LLN0.events")&&error==IED_ERROR_OK);
        const char *members[]={"TestIEDLD0/LLN0.Mod.stVal[ST]","TestIEDLD0/LLN0.Mod.details[ST]","TestIEDLD0/LLN0.Mod.samples(1)[ST]"};
        unsigned count=!initial&&mode==29?2u:3u;
        LinkedList list=LinkedList_create();assert(list);
        for(unsigned index=0;index<count;index++) {
            unsigned member=!initial&&mode==28&&index<2?1-index:index;
            LinkedList_add(list,(void*)members[member]);
        }
        IedConnection_createDataSet(connection,&error,"TestIEDLD0/LLN0.events",list);assert(error==IED_ERROR_OK);
        LinkedList_destroyStatic(list);IedConnection_close(connection);IedConnection_destroy(connection);
        printf("%s mode=%d members=%u definitions=%u\n",initial?"INITIALIZED":"REDEFINED",mode,count,initial?1u:2u);return 0;
    }
    ClientReportControlBlock control=ClientReportControlBlock_create(buffered?"TestIEDLD0/LLN0.BR.report01":"TestIEDLD0/LLN0.RP.report01");assert(control);
    if(!buffered) {
        ClientReportControlBlock_setResv(control,true);
        IedConnection_setRCBValues(connection,&error,control,RCB_ELEMENT_RESV,true);assert(error==IED_ERROR_OK);
    }
    if(mode==24) {
        ClientReportControlBlock_setRptId(control,"changed-between-reads");
        IedConnection_setRCBValues(connection,&error,control,RCB_ELEMENT_RPT_ID,true);
    } else {
        ClientReportControlBlock_setDataSetReference(control,"TestIEDLD0/LLN0$alternate");
        IedConnection_setRCBValues(connection,&error,control,RCB_ELEMENT_DATSET,true);
    }
    assert(error==IED_ERROR_OK);
    ClientReportControlBlock_destroy(control);IedConnection_close(connection);IedConnection_destroy(connection);
    printf("MUTATED mode=%d writes=%u\n",mode,buffered?1u:2u);return 0;
}
