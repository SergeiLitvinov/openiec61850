/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const char dataset[] = "TestIEDLD0/LLN0$events";
static const uint8_t dst[] = {1,12,205,4,0,1}, src[] = {2,0,0,0,0,1};
static const OpenIec61850MulticastLimits limits = {1522,1492,128,64,1400};
static unsigned reads, calls;
static OpenIec61850Bytes span(const char *s)
{
    return (OpenIec61850Bytes){(const uint8_t *)s, strlen(s)};
}
static uint8_t accept_peer(void *ctx, const uint8_t *peer, size_t len)
{
    (void)ctx; (void)peer; (void)len; return 1;
}
static uint8_t authorize(void *ctx, uint64_t association, uint32_t service, const uint8_t *ref, size_t len)
{
    (void)ctx; (void)association; (void)ref; (void)len;
    if (service == 1) ++reads;
    return 1;
}
static ptrdiff_t acquire(void *ctx, uint16_t count, uint64_t timestamp, uint8_t *out, size_t capacity)
{
    (void)ctx; (void)timestamp;
    assert(capacity >= 1 && count < 8);
    out[0] = (uint8_t)count;
    ++calls;
    return 1;
}
typedef struct { unsigned count, deliveries; } Observation;
static uint8_t deliver(void *ctx, uint32_t kind, uint32_t count, const uint8_t *data, size_t size)
{
    Observation *o = ctx;
    assert(kind == 2 && count == o->count && size == 1 && data[0] == count);
    ++o->deliveries;
    return 1;
}
static OpenIec61850L2Subscriber *subscriber(unsigned revision)
{
    char id[] = "MU01", set[sizeof dataset];
    memcpy(set, dataset, sizeof set);
    uint8_t type = 5; /* uint8 */
    OpenIec61850L2Config c = {.protocol=2, .app_id=0x4000, .vlan_id=42, .revision=revision,
        .interface_index=7, .identifier=span(id), .data_set=span(set), .sample_count_wrap=8,
        .sample_types={&type,1}};
    memcpy(c.destination, dst, sizeof dst);
    OpenIec61850L2Subscriber *sub = NULL;
    assert(openiec61850_l2_subscriber_create(c, 0, &sub) == 0);
    return sub; /* No caller-owned configuration storage remains live. */
}
static void frame_check(OpenIec61850IedServer *server, OpenIec61850L2Publisher *pub,
                        OpenIec61850L2Subscriber *subs[2], unsigned step)
{
    unsigned epoch = step / 32, count = step % 8, previous = calls;
    uint64_t now = (uint64_t)step * 1000000;
    uint8_t frame[1522], retry[1522];
    size_t size, again;
    assert(openiec61850_l2_publisher_prepare(pub,server,now,acquire,NULL) == 0);
    assert(openiec61850_l2_publisher_frame(pub,frame,sizeof frame,&size) == 0 && size);
    assert(openiec61850_l2_publisher_prepare(pub,server,now,acquire,NULL) == 0 && calls == previous+1);
    assert(openiec61850_l2_publisher_frame(pub,retry,sizeof retry,&again) == 0);
    assert(size == again && !memcmp(frame,retry,size));
    if (count == 7) {
        assert(openiec61850_l2_publisher_commit(pub,0) == 0);
        assert(openiec61850_l2_publisher_prepare(pub,server,now,acquire,NULL) == 0 && calls == previous+2);
        assert(openiec61850_l2_publisher_frame(pub,retry,sizeof retry,&again) == 0);
        assert(size == again && !memcmp(frame,retry,size));
    }
    OpenIec61850SvDecodedAsdu asdu;
    OpenIec61850SvDecodedFrame decoded;
    assert(openiec61850_sv_decode_frame(limits,OPENIEC61850_SV_NUMERIC_BER,frame,size,&asdu,1,&decoded) == 0);
    assert(decoded.asdu_count == 1 && decoded.header.app_id == 0x4000 && decoded.header.has_vlan == 1);
    assert(decoded.header.vlan_id == 42 && decoded.header.vlan_priority == 4);
    assert(!memcmp(decoded.header.source,src,6) && !memcmp(decoded.header.destination,dst,6));
    assert(asdu.fields[0].length == 4 && !memcmp(frame+asdu.fields[0].offset,"MU01",4));
    assert(asdu.fields[1].length == sizeof dataset-1 && !memcmp(frame+asdu.fields[1].offset,dataset,sizeof dataset-1));
    assert(asdu.sample_count == count && asdu.configuration_revision == 11+epoch);
    for (unsigned i=0; i<2; ++i) {
        Observation o = {count,0};
        /* A wrong identity at the expected count must not consume it. */
        for (unsigned field = 0; field < 2; ++field) {
            size_t offset = asdu.fields[field].offset;
            frame[offset] ^= 1;
            assert(openiec61850_l2_subscriber_feed(subs[i],(OpenIec61850Bytes){frame,size},7,step,deliver,&o) == 0);
            assert(o.deliveries == 0);
            frame[offset] ^= 1;
        }
        assert(openiec61850_l2_subscriber_feed(subs[i],(OpenIec61850Bytes){frame,size},7,step,deliver,&o) == 0);
        assert(openiec61850_l2_subscriber_feed(subs[i],(OpenIec61850Bytes){frame,size},7,step,deliver,&o) == 0);
        assert(o.deliveries == (i == epoch ? 1u : 0u));
    }
    assert(openiec61850_l2_publisher_commit(pub,1) == 0);
}
int main(int argc, char **argv)
{
    assert(argc == 3);
    FILE *f = fopen(argv[2],"rb");
    assert(f);
    uint8_t xml[16384];
    size_t n = fread(xml,1,sizeof xml,f);
    assert(n && n < sizeof xml && !ferror(f));
    fclose(f);
    OpenIec61850ModelInput model = {{xml,n},span("cid"),21,span("TestIED"),span("AP1")};
    OpenIec61850ServerCallbacks cb = {NULL,accept_peer,authorize};
    OpenIec61850IedServer *server = NULL;
    assert(openiec61850_ied_server_create_unsecured(model,span(argv[1]),4,cb,&server) == 0);
    OpenIec61850L2Publisher *pub[2];
    OpenIec61850L2Subscriber *sub[2];
    for (unsigned i=0; i<2; ++i) {
        OpenIec61850PublisherConfig config = {.protocol=2, .control_index=i, .sample_period_ns=1000000,
            .sample_count_wrap=8, .synchronization=2};
        memcpy(config.source,src,sizeof src);
        assert(openiec61850_l2_publisher_create(server,model,config,0,&pub[i]) == 0);
        sub[i] = subscriber(11+i);
    }
    memset(xml,0,sizeof xml);
    assert(openiec61850_l2_publisher_set_enabled(pub[0],server,1) == 0);
    f = fopen("ready","w"); assert(f); fclose(f);
    unsigned steps = 0;
    for (;;) {
        uint32_t event;
        assert(openiec61850_ied_server_poll(server,&event) == 0);
        while (steps < reads / 4 && steps < 64) {
            if (steps == 32) {
                assert(openiec61850_l2_publisher_set_enabled(pub[0],server,0) == 0);
                assert(openiec61850_l2_publisher_set_enabled(pub[1],server,1) == 0);
            }
            frame_check(server,pub[steps/32],sub,steps);
            ++steps;
        }
        if (steps == 64 && (f=fopen("done","r")) != NULL) { fclose(f); break; }
    }
    assert(calls == 72 && reads == 256);
    for (unsigned i=0;i<2;++i) {
        openiec61850_l2_subscriber_destroy(sub[i]);
        openiec61850_l2_publisher_destroy(pub[i]);
    }
    openiec61850_ied_server_destroy(server);
    printf("PASS %u SV frames, %u MMS reads, %u acquisitions\n",steps,reads,calls);
    return 0;
}
