/* Hosted C consumer: one explicitly assigned test association, externally synchronized policy. */
#include "openiec61850.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {
    OpenIec61850SclRolePolicy *policy;
    uint64_t association;
    unsigned phase;
    int refresh;
} State;
static OpenIec61850Bytes span(const char *s) {
    return (OpenIec61850Bytes){(const uint8_t *)s,strlen(s)};
}
static uint8_t accept_peer(void *p,const uint8_t *peer,size_t size) {
    (void)p;(void)peer;(void)size;return 1;
}
static uint8_t check(void *ctx,uint64_t association,uint32_t service,const uint8_t *object,size_t length) {
    State *state=ctx;
    if (!state->association) state->association=association;
    if (!association || association!=state->association) return 0;
    if (service==0) return 1;
    /* Enable directory lookup. The list and each member still require SCL grants. */
    if (service==1 && length==sizeof("$MMS/DataSet")-1 && !memcmp(object,"$MMS/DataSet",length))
        return 1;
    if (service==1 && length==sizeof("$MMS/Identify")-1 && !memcmp(object,"$MMS/Identify",length)) {
        state->refresh=1;return 1;
    }
    return openiec61850_scl_role_allows(state->policy,span("operator"),service,(OpenIec61850Bytes){object,length});
}
static int update(State *state) {
    OpenIec61850Bytes paths[]={span("LD/LLN0$set"),span("LD/LLN0$SP$Cfg"),span("LD/LLN0$SP$Cfg$setVal")};
    size_t n=state->phase==1 ? 2 : state->phase==2 ? 0 : 3;
    uint64_t revision=state->phase+1;
    if(openiec61850_scl_role_replace(state->policy,revision,paths,n,paths,n)) return 0;
    OpenIec61850Bytes unknown=span("LD/LLN0$SP$Cfg$missing");
    return openiec61850_scl_role_replace(state->policy,revision+1,&unknown,1,NULL,0)!=0 &&
           openiec61850_scl_role_replace(state->policy,revision,NULL,0,NULL,0)!=0;
}
static const char xml[]=
"<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\"><Header id=\"role\"/>"
"<IED name=\"Publisher\"><AccessPoint name=\"AP\"><Server><LDevice inst=\"L\" ldName=\"LD\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln\">"
"<DataSet name=\"set\"><FCDA ldInst=\"L\" lnClass=\"LLN0\" doName=\"Cfg\" daName=\"setVal\" fc=\"SP\"/></DataSet></LN0>"
"</LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id=\"ln\" lnClass=\"LLN0\"><DO name=\"Cfg\" type=\"sp\"/></LNodeType>"
"<DOType id=\"sp\" cdc=\"SPG\"><DA name=\"setVal\" bType=\"BOOLEAN\" fc=\"SP\"><Val>false</Val></DA></DOType></DataTypeTemplates></SCL>";
int main(int argc,char **argv) {
    if(argc<2)return 2;
    char address[64];snprintf(address,sizeof address,"127.0.0.1:%s",argv[1]);
    State state={0};
    OpenIec61850IedServer *server=NULL;
    OpenIec61850ModelInput input={span(xml),span("cid"),21,span("Publisher"),span("AP")};
    OpenIec61850ServerCallbacks callbacks={&state,accept_peer,check};
    if(openiec61850_ied_server_create_unsecured(input,span(address),1,callbacks,&server))return 3;
    if(openiec61850_scl_role_create(server,span("operator"),&state.policy)||!update(&state))return 4;
    puts("LISTENING role");fflush(stdout);
    uint32_t event=0;
    while(event!=3) {
        if(openiec61850_ied_server_poll(server,&event))return 5;
        if(state.refresh) {
            state.refresh=0;state.phase++;
            if(!update(&state))return 6;
        }
    }
    openiec61850_ied_server_destroy(server);
    openiec61850_scl_role_destroy(state.policy);
    return state.phase==3 ? 0:7;
}
