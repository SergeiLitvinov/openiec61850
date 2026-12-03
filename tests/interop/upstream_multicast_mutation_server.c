/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original model and stdin administration for the pinned native MMS engine.
 * This test-only fixture uses pinned INTERNAL construction/model declarations. No upstream
 * implementation is copied. It is not an IedServer mapping or normative CDC fixture.
 * All client service decoding/encoding/association handling is performed by upstream. */
#include "mms_server_libinternal.h"
#include "mms_named_variable_list.h"
#include "hal_thread.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint reads,writes,connections;
typedef struct {MmsServer server;Semaphore guard;atomic_bool running;} Worker;
static void *serve(void *context)
{
    Worker *w=context;
    while(atomic_load(&w->running)){
        Semaphore_wait(w->guard);
        MmsServer_handleIncomingMessages(w->server);MmsServer_handleBackgroundTasks(w->server);
        Semaphore_post(w->guard);Thread_sleep(1);
    }
    return NULL;
}
static char *copy(const char *s){size_t n=strlen(s)+1;char *p=malloc(n);assert(p);memcpy(p,s,n);return p;}
static MmsVariableSpecification *leaf(const char *name,MmsType type,int size)
{
    MmsVariableSpecification *p=calloc(1,sizeof *p);assert(p);p->name=copy(name);p->type=type;
    if(type==MMS_VISIBLE_STRING)p->typeSpec.visibleString=size;
    if(type==MMS_UNSIGNED)p->typeSpec.unsignedInteger=size;
    if(type==MMS_INTEGER)p->typeSpec.integer=size;
    return p;
}
static MmsVariableSpecification *structure(const char *name,int n)
{
    MmsVariableSpecification *p=leaf(name,MMS_STRUCTURE,0);
    p->typeSpec.structure.elementCount=n;
    p->typeSpec.structure.elements=calloc((size_t)n,sizeof *p->typeSpec.structure.elements);assert(p->typeSpec.structure.elements);return p;
}
static void child(MmsVariableSpecification *p,int i,MmsVariableSpecification *c){p->typeSpec.structure.elements[i]=c;}
static MmsVariableSpecification *control(const char *name,const char *identity,int sv)
{
    MmsVariableSpecification *c=structure(name,3);
    child(c,0,leaf(identity,MMS_VISIBLE_STRING,-129));
    child(c,1,leaf("DatSet",MMS_VISIBLE_STRING,-129));
    child(c,2,leaf("ConfRev",sv?MMS_INTEGER:MMS_UNSIGNED,32));return c;
}
static MmsVariableSpecification *model_root(void)
{
    MmsVariableSpecification *root=structure("LLN0",6),*go=structure("GO",1),*sv=structure("MS",1);
    child(go,0,control("gcb","GoID",0));child(sv,0,control("svcb","MsvID",1));child(root,0,go);child(root,1,sv);
    MmsVariableSpecification *st=structure("ST",1),*mod=structure("Mod",1);
    child(mod,0,leaf("stVal",MMS_BOOLEAN,0));child(st,0,mod);child(root,2,st);
    MmsVariableSpecification *mx=structure("MX",1),*samples=structure("Samples",1),*a=leaf("values",MMS_ARRAY,0);
    a->typeSpec.array.elementCount=3;a->typeSpec.array.elementTypeSpec=leaf("element",MMS_INTEGER,32);
    child(samples,0,a);child(mx,0,samples);child(root,3,mx);
    MmsVariableSpecification *rp=structure("RP",1),*br=structure("BR",1);
    child(rp,0,control("report","RptID",0));child(br,0,control("report","RptID",0));
    child(root,4,rp);child(root,5,br);return root;
}
static void dataset(MmsDomain *domain,int reverse)
{
    MmsNamedVariableList list=MmsNamedVariableList_create(domain,"LLN0$inputs",false);assert(list);
    MmsAccessSpecifier members[]={{domain,"LLN0$ST$Mod$stVal",-1,NULL},{domain,"LLN0$MX$Samples$values",1,NULL}};
    for(int i=0;i<2;i++){
        MmsNamedVariableListEntry entry=MmsNamedVariableListEntry_create(members[reverse?1-i:i]);assert(entry);
        MmsNamedVariableList_addVariable(list,entry);
    }
    assert(MmsDomain_addNamedVariableList(domain,list));
}
static MmsValue *value(MmsVariableSpecification *root,MmsValue *v,const char *path)
{MmsValue *p=MmsVariableSpecification_getChildValue(root,v,path);assert(p);return p;}
static MmsDataAccessError read_access(void *p,MmsDomain *d,char *name,MmsServerConnection c,bool direct)
{(void)p;(void)d;(void)name;(void)c;(void)direct;atomic_fetch_add(&reads,1);return DATA_ACCESS_ERROR_SUCCESS;}
static MmsDataAccessError deny_write(void *p,MmsDomain *d,const char *name,int idx,const char *component,MmsValue *v,MmsServerConnection c)
{(void)p;(void)d;(void)name;(void)idx;(void)component;(void)v;(void)c;atomic_fetch_add(&writes,1);return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;}
static void connected(void *p,MmsServerConnection c,MmsServerEvent event)
{(void)p;(void)c;if(event==MMS_SERVER_NEW_CONNECTION)atomic_fetch_add(&connections,1);}
static void mutate(MmsDomain *domain,MmsVariableSpecification *root,MmsValue *v,const char *mode,const char *family)
{
    int sv=!strcmp(family,"MS"),report=!strcmp(family,"RP")||!strcmp(family,"BR");
    assert(sv || report || !strcmp(family,"GO"));
    const char *base=report?(!strcmp(family,"BR")?"BR$report$":"RP$report$"):(sv?"MS$svcb$":"GO$gcb$");
    const char *identity=report?"RptID":(sv?"MsvID":"GoID");char path[80];
    if(!strcmp(mode,"revision")){
        snprintf(path,sizeof path,"%sConfRev",base);MmsValue *p=value(root,v,path);
        if(sv)MmsValue_setInt32(p,12);else MmsValue_setUint32(p,8);
    }else if(!strcmp(mode,"identifier")){
        snprintf(path,sizeof path,"%s%s",base,identity);MmsValue_setVisibleString(value(root,v,path),"changed-identity");
    }else if(!strcmp(mode,"dataset")){
        snprintf(path,sizeof path,"%sDatSet",base);MmsValue_setVisibleString(value(root,v,path),"PeerLD0/LLN0$other");
    }else if(!strcmp(mode,"membership")){
        MmsDomain_deleteNamedVariableList(domain,"LLN0$inputs");dataset(domain,1);
    }else if(!strcmp(mode,"missing")){
        MmsVariableSpecification *p=MmsVariableSpecification_getNamedVariableRecursive(root,"ST$Mod$stVal");assert(p);
        free(p->name);p->name=copy("gone");
    }else if(!strcmp(mode,"column")){
        MmsVariableSpecification *p=MmsVariableSpecification_getNamedVariableRecursive(root,"ST$Mod$stVal");assert(p);p->type=MMS_INTEGER;p->typeSpec.integer=8;
    }else if(!strcmp(mode,"array")){
        MmsVariableSpecification *p=MmsVariableSpecification_getNamedVariableRecursive(root,"MX$Samples$values");assert(p && p->type==MMS_ARRAY);p->typeSpec.array.elementCount=4;
    }else if(!strcmp(mode,"controltype")){
        snprintf(path,sizeof path,"%s%s",base,identity);
        MmsVariableSpecification *p=MmsVariableSpecification_getNamedVariableRecursive(root,path);assert(p && p->type==MMS_VISIBLE_STRING);p->typeSpec.visibleString=-128;
    }else assert(!"unsupported mutation command");
}
int main(int argc,char **argv)
{
    assert(argc==2);int port=atoi(argv[1]);assert(port>1023 && port<65536);
    MmsDevice *device=MmsDevice_create("mutation-fixture");assert(device);
    MmsDomain *domain=MmsDomain_create("PeerLD0");assert(domain);
    device->domainCount=1;device->domains=calloc(1,sizeof *device->domains);assert(device->domains);device->domains[0]=domain;
    domain->namedVariablesCount=1;domain->namedVariables=calloc(1,sizeof *domain->namedVariables);assert(domain->namedVariables);
    MmsVariableSpecification *root=model_root();domain->namedVariables[0]=root;dataset(domain,0);
    MmsValue *v=MmsValue_newDefaultValue(root);assert(v);
    MmsValue_setVisibleString(value(root,v,"GO$gcb$GoID"),"native-goose");MmsValue_setVisibleString(value(root,v,"MS$svcb$MsvID"),"native-sv");
    MmsValue_setVisibleString(value(root,v,"GO$gcb$DatSet"),"PeerLD0/LLN0$inputs");MmsValue_setVisibleString(value(root,v,"MS$svcb$DatSet"),"PeerLD0/LLN0$inputs");
    MmsValue_setUint32(value(root,v,"GO$gcb$ConfRev"),7);MmsValue_setInt32(value(root,v,"MS$svcb$ConfRev"),11);
    for(int i=0;i<2;i++){
        const char *base=i?"BR$report$":"RP$report$";char path[80];
        snprintf(path,sizeof path,"%sRptID",base);MmsValue_setVisibleString(value(root,v,path),"native-rpt");
        snprintf(path,sizeof path,"%sDatSet",base);MmsValue_setVisibleString(value(root,v,path),"PeerLD0/LLN0$inputs");
        snprintf(path,sizeof path,"%sConfRev",base);MmsValue_setUint32(value(root,v,path),7);
    }
    MmsServer server=MmsServer_create(device,NULL);assert(server);
    MmsServer_insertIntoCache(server,domain,"LLN0",v);
    MmsServer_installReadAccessHandler(server,read_access,NULL);MmsServer_installWriteHandler(server,deny_write,NULL);MmsServer_installConnectionHandler(server,connected,NULL);
    MmsServer_enableDynamicNamedVariableListService(server,false);MmsServer_setLocalIpAddress(server,"127.0.0.1");
    /* The pinned comparison build is SINGLE_THREADED. Serialize its threadless API and stdin
     * administration explicitly; this fixture does not infer a native model-lock guarantee. */
    Worker worker={server,Semaphore_create(1),ATOMIC_VAR_INIT(true)};assert(worker.guard);
    /* waitReady polls socket activity, not startup; no client is connected yet. The complete
     * native baseline below is the acceptance proof, rather than a readiness notification. */
    MmsServer_startListeningThreadless(server,port);
    Thread thread=Thread_create(serve,&worker,false);assert(thread);Thread_start(thread);
    printf("LISTENING %d\n",port);fflush(stdout);
    unsigned mutations=0,checkpoints=0;char line[128];
    while(fgets(line,sizeof line,stdin)){
        if(!strcmp(line,"QUIT\n"))break;
        if(!strcmp(line,"CHECKPOINT\n")){
            assert(mutations==0 && checkpoints==0);Semaphore_wait(worker.guard);checkpoints++;Semaphore_post(worker.guard);
            puts("CHECKPOINT");fflush(stdout);continue;
        }
        char mode[32],family[8],extra;assert(sscanf(line,"MUTATE %31s %7s %c",mode,family,&extra)==2 && mutations==0 && checkpoints==0);
        Semaphore_wait(worker.guard);mutate(domain,root,v,mode,family);Semaphore_post(worker.guard);mutations++;
        printf("MUTATED %s %s\n",mode,family);fflush(stdout);
    }
    atomic_store(&worker.running,false);Thread_destroy(thread);MmsServer_stopListeningThreadless(server);Semaphore_destroy(worker.guard);
    assert(((mutations==1 && checkpoints==0)||(mutations==0 && checkpoints==1)) && atomic_load(&connections)==1 && atomic_load(&writes)==0 && atomic_load(&reads)>=3);
    if(mutations)printf("MULTICAST MUTATION PEER PASS connections=1 client_writes=0 mutations=1 reads=%u\n",atomic_load(&reads));
    else printf("SCHEMA VERIFY STOP PEER PASS connections=1 client_writes=0 checkpoints=1 reads=%u\n",atomic_load(&reads));
    MmsServer_destroy(server);MmsDevice_destroy(device);return 0;
}
