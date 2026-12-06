/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored public API acceptance; separately linked to the comparison library. */
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include "mms_type_spec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *domains[2] = {"renamed_A", "renamed_B"};
static unsigned checks;
static void require(int condition, const char *operation)
{
    if (!condition) { fprintf(stderr,"SGCB DECLARATIONS FAILED %s checks=%u\n",operation,checks); exit(1); }
    ++checks;
}
static MmsValue *read_value(MmsConnection c, int domain, const char *item)
{
    MmsError error=MMS_ERROR_NONE;
    MmsValue *value=MmsConnection_readVariable(c,&error,domains[domain],item);
    require(error==MMS_ERROR_NONE && value && MmsValue_getType(value)!=MMS_DATA_ACCESS_ERROR,item);
    return value;
}
static void integer(MmsConnection c,int domain,const char *item,int expected)
{
    MmsValue *v=read_value(c,domain,item);
    require(MmsValue_getType(v)==MMS_INTEGER && MmsValue_toInt32(v)==expected,item); MmsValue_delete(v);
}
static void scalar(MmsConnection c,int domain,const char *item,unsigned expected)
{
    MmsValue *v=read_value(c,domain,item);
    require(MmsValue_getType(v)==MMS_UNSIGNED && MmsValue_toUint32(v)==expected,item); MmsValue_delete(v);
}
static void write_value(MmsConnection c,int domain,const char *item,MmsValue *value,int accepted)
{
    MmsError error=MMS_ERROR_NONE;
    MmsDataAccessError result=MmsConnection_writeVariable(c,&error,domains[domain],item,value);
    MmsValue_delete(value);
    require((error==MMS_ERROR_NONE && result==DATA_ACCESS_ERROR_SUCCESS)==accepted,item);
}
static void select_group(MmsConnection c,int domain,unsigned group)
{ write_value(c,domain,"LLN0$SP$SGCB$EditSG",MmsValue_newUnsignedFromUint32(group),1); }
static void activate(MmsConnection c,int domain,unsigned group)
{ write_value(c,domain,"LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(group),1); }
static void committed(MmsConnection c,int domain,int changed)
{
    integer(c,domain,"LLN0$SG$Setting$setVal",changed?(domain?44:33):(domain?110:11));
    if(domain) integer(c,domain,"LLN0$SG$Other$setVal",changed?55:210);
}
static IedConnection connect_to(int port,int graph)
{
    IedConnection c=IedConnection_create(); IedClientError error=IED_ERROR_OK;
    IedConnection_setConnectTimeout(c,5000); IedConnection_setRequestTimeout(c,5000);
    IedConnection_connect(c,&error,"127.0.0.1",port); require(error==IED_ERROR_OK,"connect");
    MmsConnectionParameters params=MmsConnection_getMmsConnectionParameters(IedConnection_getMmsConnection(c));
    unsigned char expected[11]={0x0e};
    if(graph) { expected[0]=0xae; expected[1]=0x10; expected[8]=0x40; expected[9]=0xe1; }
    require(!memcmp(params.servicesSupported,expected,sizeof expected),"advertised services");
    require(params.maxPduSize==1024 && params.dataStructureNestingLevel==4 &&
        params.maxServOutstandingCalling==4 && params.maxServOutstandingCalled==4,"association limits");
    return c;
}
static void close_connection(IedConnection c) { IedConnection_close(c); IedConnection_destroy(c); }
static void schema(MmsConnection c,int domain)
{
    MmsError error=MMS_ERROR_NONE;
    MmsVariableSpecification *spec=MmsConnection_getVariableAccessAttributes(c,&error,domains[domain],"LLN0$SP$SGCB");
    require(error==MMS_ERROR_NONE && spec && MmsVariableSpecification_getType(spec)==MMS_STRUCTURE,"parent schema");
    MmsVariableSpecification *active=MmsVariableSpecification_getNamedVariableRecursive(spec,"ActSG");
    require(active && MmsVariableSpecification_getType(active)==MMS_UNSIGNED,"ActSG schema");
    MmsVariableSpecification_destroy(spec);
    spec=MmsConnection_getVariableAccessAttributes(c,&error,domain?"B":"A","LLN0$SP$SGCB");
    require(error!=MMS_ERROR_NONE && !spec,"retired parent absent");
    if(spec) MmsVariableSpecification_destroy(spec);
}
#include "upstream_service_graph_client.h"
int main(int argc,char **argv)
{
    if((argc!=3 && argc!=4) || (strcmp(argv[2],"normal") && strcmp(argv[2],"fragmented"))) return 2;
    int graph=argc==4; if(graph && strcmp(argv[3],"--graph") && strcmp(argv[3],"--live-graph")) return 2;
    graph_live=graph && !strcmp(argv[3],"--live-graph");
    int port=atoi(argv[1]); if(port<1024 || port>65535) return 2;
    IedConnection connection=connect_to(port,graph); MmsConnection c=IedConnection_getMmsConnection(connection);
    if(graph) graph_cycle(c,0);
    for(int d=0;d<2;d++) {
        schema(c,d); scalar(c,d,"LLN0$SP$SGCB$NumOfSG",d?3:2);
        scalar(c,d,"LLN0$SP$SGCB$ActSG",1); scalar(c,d,"LLN0$SP$SGCB$EditSG",0); committed(c,d,0);
        write_value(c,d,"LLN0$SP$SGCB$ActSG",MmsValue_newUnsignedFromUint32(0),0);
        write_value(c,d,"LLN0$SP$SGCB$EditSG",MmsValue_newUnsignedFromUint32(99),0);
        select_group(c,d,2);
        write_value(c,d,"LLN0$SE$Setting$setVal",MmsValue_newIntegerFromInt32(d?44:33),1);
        if(d) write_value(c,d,"LLN0$SE$Other$setVal",MmsValue_newIntegerFromInt32(55),1);
        integer(c,d,"LLN0$SE$Setting$setVal",d?44:33); committed(c,d,0);
        write_value(c,d,"LLN0$SP$SGCB$CnfEdit",MmsValue_newBoolean(1),1);
        scalar(c,d,"LLN0$SP$SGCB$EditSG",0); committed(c,d,0);
        activate(c,d,2); scalar(c,d,"LLN0$SP$SGCB$ActSG",2); committed(c,d,1);
        MmsValue *utc=read_value(c,d,"LLN0$SP$SGCB$LActTm");
        require(MmsValue_getType(utc)==MMS_UTC_TIME && MmsValue_getUtcTimeInMs(utc)==20000,"activation UTC");
        MmsValue_delete(utc);
    }
    close_connection(connection);
    connection=connect_to(port,graph); c=IedConnection_getMmsConnection(connection);
    if(graph) graph_cycle(c,1);
    for(int d=0;d<2;d++) {
        scalar(c,d,"LLN0$SP$SGCB$ActSG",2); committed(c,d,1);
        activate(c,d,1); committed(c,d,0); activate(c,d,2); committed(c,d,1);
        select_group(c,d,1);
        write_value(c,d,"LLN0$SE$Setting$setVal",MmsValue_newIntegerFromInt32(999),1);
    }
    close_connection(connection);
    connection=connect_to(port,graph); c=IedConnection_getMmsConnection(connection);
    if(graph) graph_cycle(c,2);
    for(int d=0;d<2;d++) {
        scalar(c,d,"LLN0$SP$SGCB$EditSG",0); scalar(c,d,"LLN0$SP$SGCB$ActSG",2); committed(c,d,1);
        select_group(c,d,1); integer(c,d,"LLN0$SE$Setting$setVal",d?110:11);
        select_group(c,d,0); scalar(c,d,"LLN0$SP$SGCB$EditSG",0);
        write_value(c,d,"LLN0$SP$SGCB$CnfEdit",MmsValue_newBoolean(1),0);
    }
    close_connection(connection);
    if(graph) graph_finish(argv[2]);
    printf("UPSTREAM SGCB DECLARATIONS PASS profile=%s connections=3 checks=%u\n",argv[2],checks);
    return 0;
}
