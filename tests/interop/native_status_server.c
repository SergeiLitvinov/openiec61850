/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original native consumer of our public C API; no upstream linkage or source. */
#include "openiec61850.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

typedef struct { uint64_t owners[21]; unsigned bound; int (*revoked)(void); unsigned calls; int denied; unsigned handler_calls; const char *mode; OpenIec61850IedServer *server; uint8_t detail[257]; } Policy;
static OpenIec61850Bytes span(const char *s)
{ OpenIec61850Bytes result={(const uint8_t*)s,strlen(s)}; return result; }
static uint8_t admit(void *context,const uint8_t *peer,size_t size)
{ (void)context; (void)peer; (void)size; return 1; }
static uint8_t authorize(void *context,uint64_t owner,uint32_t service,const uint8_t *name,size_t length)
{
    Policy *policy=context;
    if (!strcmp(policy->mode,"direct-parallel-files") || !strcmp(policy->mode,"direct-select-files")) {
        for (int i=0;i<21;i++)
            if ((policy->bound & (1u<<i)) && owner==policy->owners[i])
                return i ? !(policy->revoked() & (1u<<i)) : service!=9;
        return 0;
    }
    if (policy->revoked) {
        if ((policy->bound & 1) && owner==policy->owners[0])
            return !policy->revoked();
        return (policy->bound & 2) && owner==policy->owners[1] && service!=9;
    }
    if (!strncmp(policy->mode,"direct-",7) && (service==8 || service==9))
        return service==8 && !strcmp(policy->mode,"direct-client-files");
    if (service==1 && length==strlen("$MMS/Status") && !memcmp(name,"$MMS/Status",length)) {
        policy->calls++;
        if (!strcmp(policy->mode,"invalid-permit")) return 2;
        return policy->denied ? 0:1;
    }
    return 1;
}
static int32_t status_requested(void *context,uint64_t owner,uint8_t extended,const OpenIec61850VmdStatus *current,OpenIec61850VmdStatus *output)
{
    Policy *policy=context;
    int max_callback=!strcmp(policy->mode,"callback-max-detail");
    if (owner==0 || extended!=policy->handler_calls) return -1;
    policy->handler_calls++;
    if (max_callback && extended) {
        return current->logical==2 && current->physical==3 && current->has_local_detail
            && current->unused_bits==4 && current->local_detail.length==256
            && current->local_detail.data!=policy->detail
            && !memcmp(current->local_detail.data,policy->detail,256) ? 0:-1;
    }
    if (current->logical!=0 || current->physical!=0) return -1;
    if (!strcmp(policy->mode,"reject")) return -1;
    if (!strcmp(policy->mode,"keep") || (!extended && !strcmp(policy->mode,"callback"))) return 0;
    output->logical=2; output->physical=3;
    if (max_callback) {
        memset(policy->detail,0xa0,256);
        output->has_local_detail=1; output->unused_bits=4;
        output->local_detail.data=policy->detail; output->local_detail.length=256;
    }
    if (!strcmp(policy->mode,"bad-enum")) output->logical=4;
    if (!strcmp(policy->mode,"bad-padding") || !strcmp(policy->mode,"oversize") || !strcmp(policy->mode,"alias")) {
        output->has_local_detail=1; output->unused_bits=0;
        output->local_detail.data=policy->detail; output->local_detail.length=1;
        if (!strcmp(policy->mode,"bad-padding")) output->unused_bits=8;
        if (!strcmp(policy->mode,"oversize")) output->local_detail.length=sizeof policy->detail;
        if (!strcmp(policy->mode,"alias")) output->local_detail.data=(const uint8_t*)policy->server;
    }
    return 1;
}
/* Two distinct registrations on the same live association. */
typedef struct {
    uint64_t owner;
    unsigned calls;
    uint8_t detail[2];
} Derivation;

static int32_t first_status(void *ctx,uint64_t owner,uint8_t extended,
                            const OpenIec61850VmdStatus *current,OpenIec61850VmdStatus *out)
{
    Derivation *first=ctx;
    if (++first->calls!=1 || !owner || extended || current->logical || current->physical)
        return -1;
    first->owner=owner;
    first->detail[0]=0xa0;
    out->logical=2; out->physical=1;
    out->has_local_detail=1; out->unused_bits=4;
    out->local_detail=(OpenIec61850Bytes){first->detail,1};
    return 1;
}

static int32_t second_status(void *ctx,uint64_t owner,uint8_t extended,
                             const OpenIec61850VmdStatus *current,OpenIec61850VmdStatus *out)
{
    Derivation *second=ctx;
    unsigned call=++second->calls;
    if (owner!=second->owner || current->logical!=2 || current->physical!=1 ||
        !current->has_local_detail || current->unused_bits!=4 ||
        current->local_detail.length!=1 || current->local_detail.data[0]!=0xa0)
        return -1;
    if (call==1 && extended) {
        second->detail[0]=0x39; /* low padding bit set */
        out->logical=1; out->physical=3;
        out->has_local_detail=1; out->unused_bits=3;
        out->local_detail=(OpenIec61850Bytes){second->detail,1};
        return 1;
    }
    if (call==2 && !extended) return 0; /* expose the retained bits on the wire */
    if (call!=3 || !extended) return -1;
    second->detail[0]=0xc3; second->detail[1]=0xa0;
    out->has_local_detail=1; out->unused_bits=5;
    out->local_detail=(OpenIec61850Bytes){second->detail,2};
    out->logical=1; out->physical=3;
    return 1;
}

static const char xml[]=
"<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\">"
"<Header id=\"authored-status\"/><IED name=\"TestIED\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
"<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice></Server></AccessPoint></IED>"
"<DataTypeTemplates><LNodeType id=\"ln0\" lnClass=\"LLN0\"/></DataTypeTemplates></SCL>";
int status_server(int argc,char **argv, OpenIec61850Listener *listener, OpenIec61850Clock *clock, int *role, int (*revoked)(void))
{
    if (argc!=5) return 2;
    char address[64];
    snprintf(address,sizeof address,"127.0.0.1:%s",argv[1]);
    Policy policy={0};
    policy.denied=!strcmp(argv[4],"deny") || (!strcmp(argv[4],"deny-handler") || !strcmp(argv[4],"invalid-permit"));
    policy.mode=argv[4];
    policy.revoked=revoked;
    int selective=!strcmp(policy.mode,"direct-select-files");
    int parallel=selective || !strcmp(policy.mode,"direct-parallel-files");
    int total=selective?5:parallel?21:revoked?2:1;
    OpenIec61850ServerCallbacks callbacks={&policy,admit,authorize};
    OpenIec61850ModelInput input={span(xml),span("cid"),21,span("TestIED"),span("AP1")};
    OpenIec61850IedServer *server=NULL;
    if (listener) {
        if (openiec61850_ied_server_create_transport(input,*listener,*clock,parallel?3:total,callbacks,&server)) return 3;
    } else if (openiec61850_ied_server_create_unsecured(input,span(address),1,callbacks,&server)) return 3;
    if (strstr(argv[4],"files")) {
        OpenIec61850MemoryFiles *files=NULL;
        uint8_t data[1301];
        for (size_t i=0;i<sizeof data;i++) data[i]=(uint8_t)i;
        int failed=openiec61850_memory_files_create(selective?5:revoked?3:2,revoked?18000000:4096,&files) ||
            openiec61850_memory_files_put(files,span("sample"),(OpenIec61850Bytes){data,sizeof data}) ||
            openiec61850_ied_server_attach_files(server,files);
        if (files) openiec61850_memory_files_destroy(files);
        if (failed) { openiec61850_ied_server_destroy(server); return 11; }
    }
    policy.server=server;
    uint8_t detail[256]={0xa0};
    OpenIec61850VmdStatus status={0};
    status.logical=(uint32_t)atoi(argv[2]); status.physical=(uint32_t)atoi(argv[3]);
    if ((status.logical+status.physical)%2 || !strcmp(argv[4],"max-detail")) {
        status.has_local_detail=1; status.unused_bits=4;
        status.local_detail.data=detail;
        status.local_detail.length=!strcmp(argv[4],"max-detail") ? sizeof detail:1;
    }
    if (!strncmp(argv[4],"wire-",5)) {
        unsigned length, unused;
        if (sscanf(argv[4],"wire-%u-%u",&length,&unused)!=2 ||
            !length || length>sizeof detail || unused>7) {
            openiec61850_ied_server_destroy(server);
            return 4;
        }
        for (unsigned i=0;i<length;++i) detail[i]=(uint8_t)(i+1);
        detail[length-1]=(uint8_t)(0xffu << unused);
        status.has_local_detail=1;
        status.unused_bits=(uint8_t)unused;
        status.local_detail=(OpenIec61850Bytes){detail,length};
    }
    if (openiec61850_ied_server_set_vmd_status(server,status)) { openiec61850_ied_server_destroy(server); return 4; }
    int handler=!strcmp(argv[4],"callback") || !strcmp(argv[4],"callback-max-detail")
        || !strcmp(argv[4],"keep") || (!strcmp(argv[4],"deny-handler") || !strcmp(argv[4],"invalid-permit"))
        || !strcmp(argv[4],"reject") || !strcmp(argv[4],"bad-enum") || !strcmp(argv[4],"bad-padding")
        || !strcmp(argv[4],"oversize") || !strcmp(argv[4],"alias");
    if (handler && openiec61850_ied_server_status_request_handler(server,status_requested,&policy)) { openiec61850_ied_server_destroy(server); return 8; }
    int lifecycle=!strcmp(policy.mode,"lifecycle");
    Derivation first={0},second={0};
    if (lifecycle && openiec61850_ied_server_status_request_handler(server,first_status,&first)) {
        openiec61850_ied_server_destroy(server); return 8;
    }
    unsigned handled=0;
    int changed=0,closed=0,result=0;
    printf("LISTENING %s\n",address); fflush(stdout);
    /* Supervisor bounds the process; this loop uses explicit nonblocking polling. */
    while (closed<total) {
        uint32_t event=0;
        if (revoked) {
            OpenIec61850ServerEvent detail={0};
            if (openiec61850_ied_server_poll_event(server,&detail)) { result=5; break; }
            event=detail.kind;
            if (event==1) {
                if (!detail.has_association || *role<0 || *role>=total ||
                    (policy.bound & (1u<<*role))) { result=12; break; }
                for (int i=0;i<total;i++)
                    if ((policy.bound & (1u<<i)) && policy.owners[i]==detail.association) result=13;
                if (result) break;
                policy.owners[*role]=detail.association;
                policy.bound|=1u<<*role;
                *role=-1;

            }
            if (event==3) {
                if (!parallel && !closed && (policy.bound!=3 || !revoked())) { result=14; break; }
                unsigned before=policy.bound;
                for (int i=0;i<total;i++)
                    if (detail.association==policy.owners[i]) policy.bound &= ~(1u<<i);
                if (!detail.has_association || before==policy.bound) { result=15; break; }
            }
        } else if (openiec61850_ied_server_poll(server,&event)) { result=5; break; }
        if (!changed && !strcmp(argv[4],"dynamic") && policy.calls==1) {
            status.logical=2; status.physical=3;
            if (openiec61850_ied_server_set_vmd_status(server,status)) { result=6; break; }
            changed=1;
        }
        if (lifecycle && handled!=policy.calls) {
            handled=policy.calls;
            if (handled==1) {
                first.detail[0]=0;
                second.owner=first.owner;
                result=openiec61850_ied_server_status_request_handler(server,second_status,&second);
            } else if (handled==4) {
                memset(second.detail,0,sizeof second.detail);
                policy.denied=1;
            } else if (handled==5) {
                policy.denied=0;
                result=openiec61850_ied_server_status_request_handler(server,NULL,NULL);
            } else if (handled==6) {
                status.logical=3; status.physical=2;
                result=openiec61850_ied_server_set_vmd_status(server,status);
            }
            if (result) break;
        }
        if (event==3) ++closed;
#ifdef _WIN32
        if (!revoked) Sleep(1);
#endif
    }
    if (!result && !revoked && policy.calls!=(lifecycle?7u:2u)) result=7;
    if (!result && policy.handler_calls!=(handler && !policy.denied ? 2u:0u)) result=9;
    if (lifecycle && (first.calls!=1 || second.calls!=3)) result=10;
    openiec61850_ied_server_destroy(server);
    return result;
}

int main(int argc,char **argv) { return status_server(argc,argv,NULL,NULL,NULL,NULL); }
