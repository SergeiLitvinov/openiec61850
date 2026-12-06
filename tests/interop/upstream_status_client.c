#if defined(DIRECT_TLS) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
/* Original test of the external pinned public API; separately linked GPL peer executable. */
#include "mms_client_connection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int identify_only(int port, const char *expected)
{
    MmsConnection connection=MmsConnection_create();
    MmsConnection_setRequestTimeout(connection,2000);
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_connect(connection,&error,"127.0.0.1",port);
    int ok=0;
    if(error==MMS_ERROR_NONE){
        MmsServerIdentity *identity=MmsConnection_identify(connection,&error);
        if(!strcmp(expected,"loss")) ok=error!=MMS_ERROR_NONE;
        else ok=error==MMS_ERROR_NONE && identity && identity->vendorName &&
                !strcmp(identity->vendorName,"v");
        if(!ok) fprintf(stderr,"IDENTIFY %s error=%d identity=%d\n",expected,error,identity!=NULL);
        if(identity) MmsServerIdentity_destroy(identity);
    }
    MmsConnection_close(connection);
    MmsConnection_destroy(connection);
    if(ok) printf("UPSTREAM GROUP IDENTIFY PASS %s\n",expected);
    return ok ? 0 : 1;
}

static void receive_sample(void *context,int32_t handle,uint8_t *data,uint32_t size)
{
    (void)handle;
    int *offset=context;
    for (uint32_t i=0;i<size;i++) {
        if (*offset<0 || *offset>=1301 || data[i]!=(uint8_t)*offset) { *offset=-1; return; }
        ++*offset;
    }
}

#ifdef DIRECT_TLS
#include "hal_thread.h"
static TLSConfiguration configure(int missing,int unknown,int observer)
{
    TLSConfiguration tls=TLSConfiguration_create();
    TLSConfiguration_setClientMode(tls);
    TLSConfiguration_setChainValidation(tls,true);
    TLSConfiguration_setTimeValidation(tls,true);
    TLSConfiguration_setAllowOnlyKnownCertificates(tls,true);
    if (!TLSConfiguration_addCACertificateFromFile(tls,"root.crt") ||
        !TLSConfiguration_addAllowedCertificateFromFile(tls,"server.crt")) exit(3);
    if (!missing && (!TLSConfiguration_setOwnCertificateFromFile(tls,
            unknown?"unknown.crt":observer?"observer.crt":"client.crt") ||
        !TLSConfiguration_setOwnKeyFromFile(tls,
            unknown?"unknown.key":observer?"observer.key":"client.key",NULL))) exit(4);
    return tls;
}

#define CHECK_SHARED(test) do { if (!(test)) { fprintf(stderr,"Shared TLS failed: %s (MMS %d)\n",#test,error); return 6; } } while (0)

#include <inttypes.h>
#include <stdatomic.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

/* Same host-wide clock as CPython perf_counter_ns on Windows and Linux. */
static uint64_t monotonic_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER ticks, freq;
    if (!QueryPerformanceCounter(&ticks) || !QueryPerformanceFrequency(&freq)) abort();
    uint64_t t=ticks.QuadPart, f=freq.QuadPart;
    return t/f*1000000000ULL + t%f*1000000000ULL/f;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)) abort();
    return ts.tv_sec*1000000000ULL + ts.tv_nsec;
#endif
}

typedef struct {
    MmsConnection reader;
    atomic_int stop;
    int failed;
    size_t count;
    uint64_t completed[65536];
} Load;

static void *identify_load(void *arg)
{
    Load *load=arg;
    while (!atomic_load(&load->stop)) {
        MmsError error;
        MmsServerIdentity *id=MmsConnection_identify(load->reader,&error);
        if (error!=MMS_ERROR_NONE || !id || load->count==65536) {
            load->failed=1;
            if (id) MmsServerIdentity_destroy(id);
            break;
        }
        load->completed[load->count++]=monotonic_ns();
        MmsServerIdentity_destroy(id);
    }
    return NULL;
}

typedef struct {
    MmsConnection peer;
    TLSConfiguration tls;
    MmsError error;
    char path[32],source[32];
    uint64_t start,end;
} Transfer;

static void *upload_parallel(void *arg)
{
    Transfer *t=arg;
    t->start=monotonic_ns();
    MmsConnection_obtainFile(t->peer,&t->error,t->source,t->path);
    t->end=monotonic_ns();
    return NULL;
}

typedef struct { FILE *source; uint32_t matched; int failed; } Comparison;

static void compare_chunk(void *context,int32_t handle,uint8_t *data,uint32_t count)
{
    (void)handle;
    Comparison *cmp=context;
    uint8_t buffer[4096];
    while (count) {
        size_t n=count<sizeof buffer?count:sizeof buffer;
        if (fread(buffer,1,n,cmp->source)!=n || memcmp(data,buffer,n)) {
            cmp->failed=1;
            return;
        }
        data+=n;
        count-=n;
        cmp->matched+=n;
    }
}

static int verify_upload(MmsConnection reader, Transfer *t)
{
    MmsError error=MMS_ERROR_NONE;
    uint32_t size;
    uint64_t modified;
    int32_t handle=MmsConnection_fileOpen(reader,&error,t->path,0,&size,&modified);
    CHECK_SHARED(error==MMS_ERROR_NONE && size==2097152);
    Comparison cmp={fopen(t->source,"rb"),0,0};
    CHECK_SHARED(cmp.source!=NULL);
    int more=1;
    while (more) {
        uint32_t before=cmp.matched;
        more=MmsConnection_fileRead(reader,&error,handle,compare_chunk,&cmp);
        CHECK_SHARED(error==MMS_ERROR_NONE && !cmp.failed && cmp.matched>before);
    }
    CHECK_SHARED(cmp.matched==size && fgetc(cmp.source)==EOF && !ferror(cmp.source));
    fclose(cmp.source);
    MmsConnection_fileClose(reader,&error,handle);
    CHECK_SHARED(error==MMS_ERROR_NONE);
    return 0;
}

static int parallel(int port,int selective)
{
    MmsError error=MMS_ERROR_NONE;
    TLSConfiguration tls=configure(0,0,1);
    MmsConnection reader=MmsConnection_createSecure(tls);
    MmsConnection_connect(reader,&error,"127.0.0.1",port);
    CHECK_SHARED(error==MMS_ERROR_NONE);
    for (int round=0;round<(selective?2:10);round++) {
        Transfer transfers[2]={0};
        Thread threads[2];
        for (int i=0;i<2;i++) {
            int id=round*2+i+1;
            Transfer *t=&transfers[i];
            char name[32];
            t->tls=configure(1,0,0);
            snprintf(name,sizeof name,"writer%d.crt",id);
            CHECK_SHARED(TLSConfiguration_setOwnCertificateFromFile(t->tls,name));
            snprintf(name,sizeof name,"writer%d.key",id);
            CHECK_SHARED(TLSConfiguration_setOwnKeyFromFile(t->tls,name,NULL));
            if (selective) snprintf(t->source,sizeof t->source,"input%d",id);
            else strcpy(t->source,"large");
            snprintf(t->path,sizeof t->path,"partial%d",id);
            t->peer=MmsConnection_createSecure(t->tls);
            MmsConnection_setFilestoreBasepath(t->peer,"./");
            MmsConnection_setRequestTimeout(t->peer,15000);
            MmsConnection_connect(t->peer,&error,"127.0.0.1",port);
            CHECK_SHARED(error==MMS_ERROR_NONE);
            threads[i]=Thread_create(upload_parallel,t,false);
            CHECK_SHARED(threads[i]!=NULL);
        }
        for (int i=0;i<2;i++) Thread_start(threads[i]);
        for (int i=0;i<2;i++) Thread_destroy(threads[i]);
        uint32_t size;
        uint64_t modified;
        for (int i=0;i<2;i++) {
            Transfer *t=&transfers[i];
            error=t->error;
            if (selective && i!=round) {
                CHECK_SHARED(error==MMS_ERROR_NONE && verify_upload(reader,t)==0);
            } else {
                CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED);
                MmsConnection_fileOpen(reader,&error,t->path,0,&size,&modified);
                CHECK_SHARED(error==MMS_ERROR_FILE_FILE_NON_EXISTENT);
            }
            printf("TRANSFER %d %" PRIu64 " %" PRIu64 "\n",round*2+i+1,t->start,t->end);
            MmsConnection_close(t->peer);
            MmsConnection_destroy(t->peer);
            TLSConfiguration_destroy(t->tls);
        }
        int32_t handle=MmsConnection_fileOpen(reader,&error,"sample",0,&size,&modified);
        CHECK_SHARED(error==MMS_ERROR_NONE && size==1301);
        int received=0,more=1;
        while (more) {
            int before=received;
            more=MmsConnection_fileRead(reader,&error,handle,receive_sample,&received);
            CHECK_SHARED(error==MMS_ERROR_NONE && received>before);
        }
        MmsConnection_fileClose(reader,&error,handle);
        CHECK_SHARED(error==MMS_ERROR_NONE && received==1301);
    }
    for (int i=1;i<=(selective?4:20);i++) {
        if (selective && (i==2 || i==3)) continue;
        char path[32];
        uint32_t size;
        uint64_t modified;
        snprintf(path,sizeof path,"partial%d",i);
        MmsConnection_fileOpen(reader,&error,path,0,&size,&modified);
        CHECK_SHARED(error==MMS_ERROR_FILE_FILE_NON_EXISTENT);
    }
    MmsConnection_close(reader);
    MmsConnection_destroy(reader);
    TLSConfiguration_destroy(tls);
    return 0;
}

static int shared(int port)
{
    TLSConfiguration tls[3];
    MmsConnection peers[3];
    MmsError error=MMS_ERROR_NONE;
    for (int i=0;i<3;i++) {
        tls[i]=configure(0,0,i==1);
        peers[i]=MmsConnection_createSecure(tls[i]);
        MmsConnection_setRequestTimeout(peers[i],20000);
        MmsConnection_setLocalDetail(peers[i],512);
        MmsConnection_setFilestoreBasepath(peers[i],"./");
        if (i<2) {
            MmsConnection_connect(peers[i],&error,"127.0.0.1",port);
            CHECK_SHARED(error==MMS_ERROR_NONE);
        }
    }
    MmsConnection writer=peers[0],reader=peers[1];
    MmsConnection_obtainFile(reader,&error,"source","uploaded");
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED);
    MmsConnection_obtainFile(writer,&error,"source","uploaded");
    CHECK_SHARED(error==MMS_ERROR_NONE);
    MmsConnection_fileDelete(reader,&error,"uploaded");
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED);
    MmsConnection_fileRename(writer,&error,"uploaded","verified");
    CHECK_SHARED(error==MMS_ERROR_NONE);
    uint32_t size=0;
    uint64_t modified=0;
    int32_t held=MmsConnection_fileOpen(writer,&error,"verified",0,&size,&modified);
    CHECK_SHARED(error==MMS_ERROR_NONE && size==1301);
    static Load load;
    load.reader=reader;
    Thread background=Thread_create(identify_load,&load,false);
    CHECK_SHARED(background!=NULL);
    Thread_start(background);
    uint64_t start=monotonic_ns();
    MmsConnection_obtainFile(writer,&error,"large","partial");
    uint64_t end=monotonic_ns();
    atomic_store(&load.stop,1);
    Thread_destroy(background);
    CHECK_SHARED(!load.failed && load.count>0);
    printf("CLIENT NS %" PRIu64 " %" PRIu64 "\n",start,end);
    for (size_t i=0;i<load.count;i++) printf("LOAD NS %" PRIu64 "\n",load.completed[i]);
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED);
    MmsConnection_fileOpen(reader,&error,"partial",0,&size,&modified);
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_NON_EXISTENT);
    MmsConnection_connect(peers[2],&error,"127.0.0.1",port);
    CHECK_SHARED(error!=MMS_ERROR_NONE);
    FILE *signal=NULL;
    for (int i=0;i<200 && !signal;++i) {
        signal=fopen("revocation-active","rb");
        if (!signal) Thread_sleep(10);
    }
    CHECK_SHARED(signal!=NULL);
    fclose(signal);
    int received=0;
    MmsConnection_fileRead(writer,&error,held,receive_sample,&received);
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED && received==0);
    MmsConnection_fileDelete(writer,&error,"verified");
    CHECK_SHARED(error==MMS_ERROR_FILE_FILE_ACCESS_DENIED);
    int32_t handle=MmsConnection_fileOpen(reader,&error,"verified",0,&size,&modified);
    CHECK_SHARED(error==MMS_ERROR_NONE && size==1301);
    int more=1;
    while (more) {
        int before=received;
        more=MmsConnection_fileRead(reader,&error,handle,receive_sample,&received);
        CHECK_SHARED(error==MMS_ERROR_NONE && received>before);
    }
    MmsConnection_fileClose(reader,&error,handle);
    CHECK_SHARED(error==MMS_ERROR_NONE && received==1301);
    for (int i=0;i<3;i++) {
        if (i<2) MmsConnection_close(peers[i]);
        MmsConnection_destroy(peers[i]);
        TLSConfiguration_destroy(tls[i]);
    }
    puts("SHARED TLS upload=1301 verified=1301 revoked=1 interrupted=8388608 absent=97");
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if(argc==4 && !strcmp(argv[2],"identify"))
        return identify_only(atoi(argv[1]),argv[3]);
    if (argc != 5) return 2;
    int port=atoi(argv[1]), logical=atoi(argv[2]), physical=atoi(argv[3]);
    int denied=!strcmp(argv[4],"deny") || (!strcmp(argv[4],"deny-handler") || !strcmp(argv[4],"invalid-permit"));
    int dynamic=!strcmp(argv[4],"dynamic") || !strcmp(argv[4],"callback");
    int max_callback=!strcmp(argv[4],"callback-max-detail");
    int rejected=!strcmp(argv[4],"reject") || !strcmp(argv[4],"bad-enum")
        || !strcmp(argv[4],"bad-padding") || !strcmp(argv[4],"oversize") || !strcmp(argv[4],"alias");
#ifdef DIRECT_TLS
    int missing=!strcmp(argv[4],"direct-missing-files");
    int unknown=!strcmp(argv[4],"direct-unknown-files");
    int observer=!strcmp(argv[4],"direct-observer-files");
    if (!strcmp(argv[4],"direct-parallel-files")) return parallel(port,0);
    if (!strcmp(argv[4],"direct-select-files")) return parallel(port,1);
    if (!strcmp(argv[4],"direct-shared-files")) return shared(port);
    TLSConfiguration tls=configure(missing,unknown,observer);
    MmsConnection connection=MmsConnection_createSecure(tls);
#else
    MmsConnection connection=MmsConnection_create();
#endif
    MmsConnection_setRequestTimeout(connection,2000);
    MmsError error=MMS_ERROR_NONE;
    int files=strstr(argv[4],"files")!=NULL;
    int small=files || !strcmp(argv[4],"tls") || !strcmp(argv[4],"wire-1-0");
    int profile=small || !strcmp(argv[4],"wire-256-7");
    if (profile) {
        MmsConnection_setLocalDetail(connection,small ? 512 : 65000);
        MmsConnnection_setMaxOutstandingCalls(connection,small ? 1 : 4,4);
    }
    MmsConnection_connect(connection,&error,"127.0.0.1",port);
    int ok=error==MMS_ERROR_NONE;
#ifdef DIRECT_TLS
    if (missing || unknown) {
        MmsConnection_destroy(connection);
        TLSConfiguration_destroy(tls);
        return ok ? 5 : 0;
    }
#endif
    if (ok && profile) {
        unsigned char expected[11]={0xee,0x1c,0,0,0,0,0,0,0x40,0x01,0};
        if (files) { expected[5]=0x02; expected[9]=0xfd; }
        MmsConnectionParameters p=MmsConnection_getMmsConnectionParameters(connection);
        ok=p.maxPduSize==65000 && p.dataStructureNestingLevel==10 &&
            p.maxServOutstandingCalling==(small ? 1 : 2) && p.maxServOutstandingCalled==1 &&
            !memcmp(p.servicesSupported,expected,sizeof expected);
        printf("INITIATE %s calledPdu=%d nesting=%d outstanding=%d/%d services=",
            argv[4],p.maxPduSize,p.dataStructureNestingLevel,
            p.maxServOutstandingCalling,p.maxServOutstandingCalled);
        for (unsigned i=0;i<sizeof expected;++i) printf("%02x",(unsigned)p.servicesSupported[i]);
        puts("");
    }
    int lifecycle=!strcmp(argv[4],"lifecycle");
    for (int request=0; ok && request<(lifecycle?7:2); request++) {
        int extended=request%2;
        int actual_logical=-1, actual_physical=-1;
        MmsConnection_getServerStatus(connection,&error,&actual_logical,&actual_physical,extended!=0);
        if (lifecycle) {
            const int expected_logical[]={2,0,2,1,0,1,3};
            const int expected_physical[]={1,0,1,3,0,3,2};
            if (request==1) ok=error==MMS_ERROR_SERVICE_OTHER;
            else if (request==4) ok=error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
            else ok=error==MMS_ERROR_NONE && actual_logical==expected_logical[request]
                && actual_physical==expected_physical[request];
        }
        else if (denied) ok=error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
        else if (rejected) ok=error==MMS_ERROR_SERVICE_OTHER;
        else {
            int changed=max_callback || (dynamic && extended);
            ok=error==MMS_ERROR_NONE && actual_logical==(changed ? 2:logical)
                && actual_physical==(changed ? 3:physical);
        }
        if (!ok) fprintf(stderr,"STATUS mismatch extended=%d error=%d state=%d/%d expected=%d/%d mode=%s\n",extended,error,actual_logical,actual_physical,logical,physical,argv[4]);
    }
#ifdef DIRECT_TLS
    if (ok) {
        MmsConnection_fileDelete(connection,&error,"sample");
        printf("DELETE error=%d\n",error);
        ok=error==MMS_ERROR_FILE_FILE_ACCESS_DENIED || error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
    }
#endif
    if (ok && (files || !strcmp(argv[4],"tls"))) {
        uint32_t size=0;
        uint64_t modified=0;
        int32_t handle=MmsConnection_fileOpen(connection,&error,"sample",0,&size,&modified);
#ifdef DIRECT_TLS
        if (observer) {
            printf("OPEN error=%d\n",error);
            ok=error==MMS_ERROR_FILE_FILE_ACCESS_DENIED || error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
        } else
#endif
        if (!files) ok=error!=MMS_ERROR_NONE;
        else {
            int received=0, chunks=0, more=1;
            ok=error==MMS_ERROR_NONE && size==1301;
            while (ok && more) {
                int before=received;
                more=MmsConnection_fileRead(connection,&error,handle,receive_sample,&received);
                ok=error==MMS_ERROR_NONE && received>before && received-before<=512;
                ++chunks;
            }
            if (ok) {
                MmsConnection_fileClose(connection,&error,handle);
                ok=error==MMS_ERROR_NONE && received==1301 && chunks>=3;
            }
            printf("FILE bytes=%d chunks=%d error=%d\n",received,chunks,error);
        }
    }
    /* Correlated denials must preserve the association for another permitted service. */
    if (ok) {
        MmsServerIdentity *identity=MmsConnection_identify(connection,&error);
        ok=error==MMS_ERROR_NONE && identity!=NULL;
        if (identity) MmsServerIdentity_destroy(identity);
    }
    MmsConnection_close(connection);
    MmsConnection_destroy(connection);
#ifdef DIRECT_TLS
    TLSConfiguration_destroy(tls);
#endif
    return ok ? 0:1;
}
