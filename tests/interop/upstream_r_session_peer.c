/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Project-authored external peer. The envelope probe uses the pinned internal
 * session entry points because upstream has no public management/tunnel endpoint.
 * The separately linked GPL executable stays in ignored target/ storage.
 */
#include "goose_publisher.h"
#include "goose_receiver.h"
#include "goose_subscriber.h"
#include "sv_publisher.h"
#include "sv_subscriber.h"
#include "hal_thread.h"
#include "hal_time.h"
#include "hal_socket.h"
#include "r_session_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#ifdef TRACE_RSESSION_HAL
#include "mbedtls/md.h"
/* Trace only public HAL calls, without inspecting private peer structures/code. */
bool __real_UdpSocket_bind(UdpSocket,const char*,int);
int __real_UdpSocket_receiveFrom(UdpSocket,char*,int,uint8_t*,int);
int __real_Handleset_waitReady(HandleSet,unsigned int);
void __real_Handleset_addSocket(HandleSet,const Socket);
int __real_mbedtls_md_hmac(const mbedtls_md_info_t*,const unsigned char*,size_t,const unsigned char*,size_t,unsigned char*);
int __real_mbedtls_md_hmac_starts(mbedtls_md_context_t*,const unsigned char*,size_t);
int __real_mbedtls_md_hmac_update(mbedtls_md_context_t*,const unsigned char*,size_t);
int __real_mbedtls_md_hmac_finish(mbedtls_md_context_t*,unsigned char*);
int __real_memcmp(const void*,const void*,size_t);
int __wrap_memcmp(const void* left,const void* right,size_t length){
    int result=__real_memcmp(left,right,length);
    if(length==16 || length==32){fprintf(stderr,"COMPARE tag_bytes=%zu result=%d\n",length,result);}
    return result;
}
int __wrap_mbedtls_md_hmac_starts(mbedtls_md_context_t* context,const unsigned char* key,size_t length){
    int result=__real_mbedtls_md_hmac_starts(context,key,length);fprintf(stderr,"CRYPTO HMAC start key_bytes=%zu result=%d\n",length,result);return result;
}
int __wrap_mbedtls_md_hmac_update(mbedtls_md_context_t* context,const unsigned char* data,size_t length){
    int result=__real_mbedtls_md_hmac_update(context,data,length);fprintf(stderr,"CRYPTO HMAC update input_bytes=%zu result=%d\n",length,result);
    if(length>=43 && data[26]==12){fprintf(stderr,"CRYPTO INPUT ");for(size_t i=0;i<length;i++)fprintf(stderr,"%02x",data[i]);fprintf(stderr,"\n");}
    return result;
}
int __wrap_mbedtls_md_hmac_finish(mbedtls_md_context_t* context,unsigned char* digest){
    int result=__real_mbedtls_md_hmac_finish(context,digest);fprintf(stderr,"CRYPTO HMAC finish result=%d\n",result);return result;
}
int __wrap_mbedtls_md_hmac(const mbedtls_md_info_t* md,const unsigned char* key,size_t key_size,const unsigned char* data,size_t length,unsigned char* digest){
    int result=__real_mbedtls_md_hmac(md,key,key_size,data,length,digest);
    fprintf(stderr,"CRYPTO HMAC key_bytes=%zu input_bytes=%zu result=%d\n",key_size,length,result);return result;
}
bool __wrap_UdpSocket_bind(UdpSocket socket,const char* address,int port){
    bool result=__real_UdpSocket_bind(socket,address,port);
    fprintf(stderr,"HAL bind %s:%d result=%d\n",address?address:"ANY",port,result);return result;
}
int __wrap_UdpSocket_receiveFrom(UdpSocket socket,char* address,int max,uint8_t* data,int capacity){
    int count=__real_UdpSocket_receiveFrom(socket,address,max,data,capacity);
    if(count>0)fprintf(stderr,"HAL UDP received=%d capacity=%d prefix=%02x%02x\n",count,capacity,data[0],count>1?data[1]:0);
    return count;
}
int __wrap_Handleset_waitReady(HandleSet set,unsigned int timeout){
    static _Atomic unsigned calls;
    int result=__real_Handleset_waitReady(set,timeout);
    if(calls++<8){fprintf(stderr,"HAL wait timeout=%u result=%d\n",timeout,result);}
    return result;
}
void __wrap_Handleset_addSocket(HandleSet set,const Socket socket){
    fprintf(stderr,"HAL add socket nonnull=%d\n",socket!=NULL);__real_Handleset_addSocket(set,socket);
}
#endif

static _Atomic unsigned received;
static _Atomic int invalid;
static int probing;
static const char* control = "F746LD/LLN0$GO$lab";

static void goose_received(GooseSubscriber subscriber, void* parameter)
{
    (void)parameter;
    MmsValue* values = GooseSubscriber_getDataSetValues(subscriber);
    if ((!probing && !GooseSubscriber_isValid(subscriber)) || !values || MmsValue_getArraySize(values) != 1
        || GooseSubscriber_getConfRev(subscriber) != 1) invalid = 1;
    else if (MmsValue_getBoolean(MmsValue_getElement(values, 0)) != (received % 2 != 0)) invalid = 1;
    received++;
    if(probing){const char* id=GooseSubscriber_getGoId(subscriber);printf("PROBE %s appid=%d valid=%d\n",id?id:"NULL",(int)GooseSubscriber_getAppId(subscriber),!invalid);fflush(stdout);}
}
static void sv_received(SVSubscriber subscriber, void* parameter, SVSubscriber_ASDU asdu)
{
    (void)subscriber; (void)parameter;
    if (strcmp(SVSubscriber_ASDU_getSvId(asdu), "F746_LAB_SV") != 0
        || SVSubscriber_ASDU_getConfRev(asdu) != 1 || SVSubscriber_ASDU_getDataSize(asdu) != 32
        || SVSubscriber_ASDU_getSmpCnt(asdu) != received) invalid = 1;
    for (int channel = 0; channel < 4; channel++) {
        int32_t expected = ((int32_t)received - 50) * (channel + 1);
        if (SVSubscriber_ASDU_getINT32(asdu, channel * 8) != expected) invalid = 1;
    }
    received++;
}
static int require(int condition, const char* message)
{
    if (!condition) fprintf(stderr, "RSESSION FAIL %s\n", message);
    return condition;
}

static const uint8_t envelope_data[] = {0x52,0,0xff,0x31};
static void envelope_callback(void* param,uint16_t app,uint8_t* bytes,int size)
{
    int* calls=param;
    if(app!=0x4567 || size!=(int)sizeof(envelope_data) || memcmp(bytes,envelope_data,sizeof(envelope_data))) *calls=-100;
    else ++*calls;
}

static int envelope_probe(const char* kind,int local,int remote)
{
    const bool management=!strcmp(kind,"management");
    RSession session=RSession_create();
    uint8_t key[32], body[sizeof(envelope_data)];
    memcpy(body,envelope_data,sizeof(body));
    for(unsigned i=0;i<sizeof(key);i++) key[i]=(uint8_t)i;
    if(!session) return 1;
    const RSignatureAlgorithm signature=R_SESSION_SIG_ALGO_HMAC_SHA256_128;
    int ok=RSession_setLocalAddress(session,"127.0.0.1",local)==R_SESSION_ERROR_OK &&
        RSession_setRemoteAddress(session,"127.0.0.1",remote)==R_SESSION_ERROR_OK &&
        RSession_setSecurity(session,R_SESSION_SEC_ALGO_NONE,signature)==R_SESSION_ERROR_OK &&
        RSession_addKey(session,0x01020304,key,sizeof(key),R_SESSION_SEC_ALGO_NONE,signature)==R_SESSION_ERROR_OK &&
        RSession_setActiveKey(session,0x01020304)==R_SESSION_ERROR_OK && RSession_start(session)==R_SESSION_ERROR_OK;
    if(ok) ok=RSession_sendMessage(session,management?RSESSION_SPDU_ID_MGMT:RSESSION_SPDU_ID_TUNNELED,
                                   false,0x4567,body,sizeof(body))==R_SESSION_ERROR_OK;
    int calls=0;
    for(int i=0;ok && i<2;i++){
        RSessionError result=R_SESSION_ERROR_FAILED_TO_RECEIVE;
        for(int retry=0;retry<3000 && result==R_SESSION_ERROR_FAILED_TO_RECEIVE;retry++){
            result=RSession_receiveMessage(session,envelope_callback,&calls);
            if(result==R_SESSION_ERROR_FAILED_TO_RECEIVE) Thread_sleep(1);
        }
        ok=(result==(i==0 && management?R_SESSION_ERROR_INVALID_MESSAGE:R_SESSION_ERROR_OK) && calls==i);
        if(!ok) fprintf(stderr,"envelope step=%d status=%d callbacks=%d\n",i,(int)result,calls);
    }
    RSession_destroy(session);
    return ok?0:1;
}
int main(int argc, char** argv)
{
    if(argc==5 && !strcmp(argv[1],"envelope"))
        return envelope_probe(argv[2],atoi(argv[3]),atoi(argv[4]));
    if (argc != 5 && argc != 6) return 2;
    /* V1 uses only public receiver policy; the public publisher cannot select V1. */
    if (strcmp(argv[1], "send") && strcmp(argv[1], "receive") &&
        strcmp(argv[1], "receive-v1") && strcmp(argv[1], "probe")) return 2;
    int sending = strcmp(argv[1], "send") == 0;
    probing = strcmp(argv[1],"probe") == 0;
    int sv = strcmp(argv[2], "sv") == 0;
    int profile = atoi(argv[3]);
    int port = atoi(argv[4]);
    int source_port = argc == 6 ? atoi(argv[5]) : 0;
    RSecurityAlgorithm security = R_SESSION_SEC_ALGO_NONE;
    RSignatureAlgorithm signature = R_SESSION_SIG_ALGO_NONE;
    if (profile >= 1 && profile <= 3) signature = (RSignatureAlgorithm)profile;
    else if (profile == 4) security = R_SESSION_SEC_ALGO_AES_128_GCM;
    else if (profile == 5) security = R_SESSION_SEC_ALGO_AES_256_GCM;
    else if (profile >= 6 && profile <= 10) signature = (RSignatureAlgorithm)(profile - 2);
    else if (profile == 11) { security = R_SESSION_SEC_ALGO_AES_128_GCM; signature = R_SESSION_SIG_ALGO_HMAC_SHA256_128; }
    else if (profile != 0) return 2;
    if (!strcmp(argv[1], "receive-v1") && (profile != 0 && profile != 2 && profile != 3)) return 2;
    uint8_t key[32];
    for (unsigned i = 0; i < sizeof key; i++) key[i] = (uint8_t)i;
    int key_length = profile == 4 || profile == 6 || profile == 7 || profile == 11 ? 16 : 32;
    RSession session = RSession_create();
    if (!require(session != NULL, "session creation")) return 1;
    RSession_setBufferSize(session,2048);
    if(!require(RSession_setSecurity(session,security,signature)==R_SESSION_ERROR_OK,"security profile"))return 1;
    if (!require(RSession_setLocalAddress(session,"127.0.0.1",sending ? source_port : port) == R_SESSION_ERROR_OK, "local address")
        || !require(RSession_setRemoteAddress(session,"127.0.0.1",sending ? port : source_port) == R_SESSION_ERROR_OK,"remote address")
        || !require(RSession_addKey(session,0x01020304,key,key_length,security,signature) == R_SESSION_ERROR_OK,"key install")
        || !require(RSession_setActiveKey(session,0x01020304) == R_SESSION_ERROR_OK,"active key")) return 1;
    if (sending && !require(RSession_start(session) == R_SESSION_ERROR_OK,"start session")) return 1;
    if (sending) {
        if (sv) {
            SVPublisher publisher = SVPublisher_createRemote(session,0x4000);
            if (!require(publisher != NULL,"SV publisher")) return 1;
            SVPublisher_ASDU asdu=SVPublisher_addASDU(publisher,"F746_LAB_SV",NULL,1);
            int samples[4], qualities[4];
            for (int channel=0;channel<4;channel++) {
                samples[channel]=SVPublisher_ASDU_addINT32(asdu);
                qualities[channel]=SVPublisher_ASDU_addINT32(asdu);
            }
            SVPublisher_ASDU_setSmpRate(asdu,100);
            SVPublisher_ASDU_setSmpMod(asdu,1);
            SVPublisher_setupComplete(publisher);
            for (int count=0;count<2;count++) {
                SVPublisher_ASDU_setSmpCnt(asdu,(uint16_t)count);
                for(int channel=0;channel<4;channel++) {
                    SVPublisher_ASDU_setINT32(asdu,samples[channel],(count-50)*(channel+1));
                    SVPublisher_ASDU_setINT32(asdu,qualities[channel],0x800);
                }
                SVPublisher_publish(publisher);
                Thread_sleep(20);
            }
            SVPublisher_destroy(publisher);
        } else {
            GoosePublisher publisher=GoosePublisher_createRemote(session,0x1000);
            if(!require(publisher != NULL,"GOOSE publisher"))return 1;
            GoosePublisher_setGoCbRef(publisher,(char*)control);
            GoosePublisher_setDataSetRef(publisher,"F746LD/LLN0$lab");
            GoosePublisher_setGoID(publisher,"F746_LAB");
            GoosePublisher_setConfRev(publisher,1);
            GoosePublisher_setTimeAllowedToLive(publisher,1000);
            LinkedList values=LinkedList_create();
            MmsValue* value=MmsValue_newBoolean(false);
            LinkedList_add(values,value);
            for (int count=0;count<2;count++) {
                MmsValue_setBoolean(value,count != 0);
                GoosePublisher_setStNum(publisher,(uint32_t)count+1);
                GoosePublisher_setSqNum(publisher,0);
                if(!require(GoosePublisher_publish(publisher,values) == 0,"GOOSE send"))return 1;
                Thread_sleep(20);
            }
            LinkedList_destroyStatic(values); MmsValue_delete(value); GoosePublisher_destroy(publisher);
        }
    } else if (sv) {
        SVReceiver receiver=SVReceiver_createRemote(session);
        SVSubscriber subscriber=SVSubscriber_create(NULL,0x4000);
        SVSubscriber_setListener(subscriber,sv_received,NULL);
        SVReceiver_addSubscriber(receiver,subscriber);
        SVReceiver_start(receiver);
        uint64_t start_until=Hal_getMonotonicTimeInMs()+1000;
        while(!SVReceiver_isRunning(receiver) && Hal_getMonotonicTimeInMs()<start_until){Thread_sleep(1);}
        if(!require(SVReceiver_isRunning(receiver),"SV receiver running"))return 1;
        puts("READY"); fflush(stdout);
        uint64_t until=Hal_getMonotonicTimeInMs()+5000;
        while(Hal_getMonotonicTimeInMs()<until && received<(probing?1u:2u)){Thread_sleep(1);}
        SVReceiver_stop(receiver); SVReceiver_destroy(receiver);
    } else {
        GooseReceiver receiver=GooseReceiver_createRemote(session);
        GooseSubscriber subscriber=GooseSubscriber_create((char*)control,NULL);
        GooseSubscriber_setAppId(subscriber,0x1000);
        if(probing){GooseSubscriber_setObserver(subscriber);}
        GooseSubscriber_setListener(subscriber,goose_received,NULL);
        GooseReceiver_addSubscriber(receiver,subscriber);
        GooseReceiver_start(receiver);
        uint64_t start_until=Hal_getMonotonicTimeInMs()+1000;
        while(!GooseReceiver_isRunning(receiver) && Hal_getMonotonicTimeInMs()<start_until){Thread_sleep(1);}
        if(!require(GooseReceiver_isRunning(receiver),"GOOSE receiver running"))return 1;
        puts("READY"); fflush(stdout);
        uint64_t until=Hal_getMonotonicTimeInMs()+5000;
        while(Hal_getMonotonicTimeInMs()<until && received<(probing?1u:2u)){Thread_sleep(1);}
        GooseReceiver_stop(receiver); GooseReceiver_destroy(receiver);
    }
    if (!sending && (received != (probing?1u:2u) || invalid)) {
        fprintf(stderr,"RSESSION received=%u invalid=%d\n",received,invalid);
        return 1;
    }
    RSession_stop(session); RSession_destroy(session);
    printf("RSESSION %s %s %d PASS\n",argv[1],argv[2],profile);
    return 0;
}
