/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static OpenIec61850Bytes span(const char *text)
{ OpenIec61850Bytes result={(const uint8_t*)text,strlen(text)}; return result; }
static const char xml[]=
"<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
"<Header id=\"authored-unbound-log\"/><IED name=\"TestIED\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
"<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"><DataSet name=\"events\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>"
"<Log name=\"journal\"/><LogControl name=\"events\" datSet=\"events\" logName=\"journal\" logEna=\"false\"/>"
"</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates>"
"<LNodeType id=\"ln0\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
"<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"><Val>false</Val></DA></DOType>"
"</DataTypeTemplates></SCL>";
int main(void)
{
    OpenIec61850ModelInput input={span(xml),span("cid"),21,span("TestIED"),span("AP1")};
    OpenIec61850Model *model=NULL;
    assert(openiec61850_model_create(input,&model)==0);
    OpenIec61850VmdStatus status={0};
    status.logical=2; status.physical=3;
    assert(openiec61850_model_set_vmd_status(model,status)==0);
    status.logical=4;
    assert(openiec61850_model_set_vmd_status(model,status)!=0);
    OpenIec61850LogControlBinding row={0};
    row.name.domain=span("TestIEDLD0"); row.name.item=span("LLN0$LG$events");
    row.data_set=span("TestIEDLD0/LLN0$events");
    /* Explicit NULL/zero span: must reach optional binding, not argument rejection. */
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    row.journal=span("TestIEDLD0/LLN0$journal");
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    OpenIec61850DataSetRename move={0};
    move.source=row.data_set;
    move.destination=span("TestIEDLD0/LLN0$moved");
    assert(openiec61850_model_rename_data_sets_with_observers(model,&move,1,3,8192)
        == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_model_rename_data_sets_with_observers(model,&move,1,0,sizeof(move))
        == OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_model_rename_data_sets_with_observers(model,&move,1,2,8192)==0);
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)!=0);
    row.data_set=move.destination;
    OpenIec61850DataSetRemoval set={0};
    set.reference=row.data_set;
    assert(openiec61850_model_remove_data_sets(model,&set,1,8192)!=0);
    row.data_set.data=NULL; row.data_set.length=0;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    row.data_set=set.reference;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    row.data_set.data=NULL; row.data_set.length=0;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    assert(openiec61850_model_remove_data_sets(model,&set,1,8192)==0);
    row.data_set=set.reference;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)!=0);
    row.data_set.data=NULL; row.data_set.length=0;
    OpenIec61850Bytes journal=row.journal;
    assert(openiec61850_model_remove_journals(model,&journal,1,0,8192)!=0);
    row.journal.data=NULL; row.journal.length=0;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)==0);
    assert(openiec61850_model_remove_journals(model,&journal,1,0,8192)==0);
    row.journal=journal;
    assert(openiec61850_model_rebind_log_controls(model,&row,1,8192)!=0);
    openiec61850_model_destroy(model);
    puts("C LogControl: dataset migration, detach, late reattach and removal fences passed");
    return 0;
}
