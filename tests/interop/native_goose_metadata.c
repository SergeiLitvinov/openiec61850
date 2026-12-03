/* Verify filtered callback metadata against complete independent publisher frames. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "native_l2_source.h"

struct check {
    const uint8_t *frame;
    size_t length;
    unsigned index, calls, expired;
};

static uint8_t delivery(void *context, uint32_t kind, uint32_t count,
                        const uint8_t *data, size_t length, const OpenIec61850GooseEncodeInput *p)
{
    struct check *c = context;
    if (kind == 3) {
        assert(!p && !length && !count);
        ++c->expired;
        return 1;
    }
    const unsigned states[] = {1,1,2,1,2,2}, seq[] = {0,0,0,1,1,0};
    assert(kind == 1 && p && count == states[c->index]);
    assert(p->state_number == count && p->sequence_number == seq[c->index]);
    assert(p->time_allowed_to_live_ms == 250 && p->configuration_revision == 1);
    assert(p->all_data.data == data && p->all_data.length == length && p->data_entry_count == 1);
    assert(!p->simulation && !p->needs_commissioning && !p->has_security);
    const OpenIec61850MulticastLimits limits = {1522,1492,129,64,1400};
    const OpenIec61850MulticastHeader header = {
        .destination={1,12,205,1,0,1}, .source={2,0,0,0,0,1}, .app_id=1
    };
    uint8_t encoded[1522];
    size_t size=0;
    assert(openiec61850_goose_encode_frame(limits,header,*p,encoded,sizeof(encoded),&size)==0);
    assert(size==c->length && memcmp(encoded,c->frame,size)==0);
    return ++c->calls > 1;
}

static void check_state(OpenIec61850L2Subscriber *sub, unsigned st, unsigned sq,
                        uint64_t deadline, unsigned expired)
{
    OpenIec61850GooseState state;
    assert(openiec61850_l2_subscriber_goose_state(sub,&state)==0);
    assert(state.has_state==(st!=0) && state.state_number==st && state.sequence_number==sq);
    assert(state.valid_until_ms==deadline && state.expired==expired);
}

static uint8_t lifecycle(void *context,uint32_t kind,uint32_t count,const uint8_t *data,size_t length)
{
    (void)count; (void)data; (void)length;
    unsigned *expiries=context;
    if(kind==3) return ++*expiries>1;
    assert(kind==1);
    return 1;
}

static void check_expiry(OpenIec61850L2Config cfg, OpenIec61850Bytes first, OpenIec61850Bytes fresh)
{
    OpenIec61850L2Subscriber *sub=NULL;
    unsigned expiries=0;
    assert(openiec61850_l2_subscriber_create(cfg,0,&sub)==0);
    check_state(sub,0,0,0,0);
    assert(openiec61850_l2_subscriber_feed(sub,first,7,10,lifecycle,&expiries)==0);
    check_state(sub,1,0,260,0);
    assert(openiec61850_l2_subscriber_feed(sub,first,7,259,lifecycle,&expiries)==0);
    check_state(sub,1,0,260,0);
    assert(expiries==0);
    const OpenIec61850Bytes empty={NULL,0};
    assert(openiec61850_l2_subscriber_feed(sub,empty,7,260,lifecycle,&expiries)==0);
    assert(expiries==1);
    check_state(sub,1,0,260,0);
    assert(openiec61850_l2_subscriber_feed(sub,empty,7,260,lifecycle,&expiries)==0);
    assert(expiries==2);
    check_state(sub,1,0,260,1);
    assert(openiec61850_l2_subscriber_feed(sub,first,7,261,lifecycle,&expiries)==0);
    check_state(sub,1,0,260,1);
    assert(openiec61850_l2_subscriber_feed(sub,fresh,7,262,lifecycle,&expiries)==0);
    check_state(sub,2,0,512,0);
    assert(expiries==2);
    openiec61850_l2_subscriber_destroy(sub);
}

static void check_flags(OpenIec61850L2Config cfg, OpenIec61850Bytes frame, unsigned flags)
{
    for(unsigned mask=0;mask<4;++mask) {
        OpenIec61850L2Policy policy={.source={2,0,0,0,0,1},.has_source=1,
            .accept_simulation=mask&1,.accept_needs_commissioning=(mask>>1)&1};
        OpenIec61850L2Subscriber *sub=NULL;
        assert(openiec61850_l2_subscriber_create_with_policy(cfg,policy,0,&sub)==0);
        unsigned calls=0;
        assert(openiec61850_l2_subscriber_feed(sub,frame,7,0,count_source_delivery,&calls)==0);
        assert(calls==((flags & ~mask)==0));
        OpenIec61850L2Subscriber *saved=sub;
        policy.accept_unsynchronized=1;
        assert(openiec61850_l2_subscriber_create_with_policy(cfg,policy,0,&sub)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(sub==saved);
        openiec61850_l2_subscriber_destroy(sub);
    }
}

int main(int argc,char **argv)
{
    int flags_mode=argc==2 && !strcmp(argv[1],"--flags");
    assert(argc==1 || flags_mode);
    const char *refs[]={"LD/LLN0$GO$tx","LD/LLN0$GO$curve"};
    OpenIec61850L2Subscriber *subs[2]={NULL,NULL};
    struct check checks[2]={{0}};
    OpenIec61850L2Config first_config={0};
    uint8_t first_frame[1522];
    size_t first_size=0;
    for(unsigned i=0;i<2;++i) {
        OpenIec61850L2Config cfg={.protocol=1,.destination={1,12,205,1,0,1},.app_id=1,
            .vlan_id=UINT16_MAX,.revision=1,.interface_index=7,.entries=1,.maximum_ttl_ms=250,
            .identifier={(const uint8_t *)refs[i],strlen(refs[i])},
            .data_set={(const uint8_t *)"LD/LLN0$set",11}};
        assert(openiec61850_l2_subscriber_create(cfg,0,&subs[i])==0);
        if(i==0) first_config=cfg;
        OpenIec61850L2Statistics stats = {.received=99};
        assert(openiec61850_l2_subscriber_statistics(NULL,&stats)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(stats.received==99);
        OpenIec61850SvSequence seq={.accepted=99};
        assert(openiec61850_l2_subscriber_sv_sequence(subs[i],&seq)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(seq.accepted==99);
        assert(openiec61850_l2_subscriber_statistics(subs[i],&stats)==0 && stats.received==0);
    }
    char line[3050];
    unsigned n=0;
    while(fgets(line,sizeof(line),stdin)) {
        uint8_t frame[1522];
        size_t digits=strcspn(line,"\r\n");
        assert(n<(flags_mode?8u:6u) && digits%2==0 && digits/2<=sizeof(frame));
        for(size_t j=0;j<digits/2;++j) {
            unsigned octet;
            assert(sscanf(line+2*j,"%2x",&octet)==1);
            frame[j]=(uint8_t)octet;
        }
        if(flags_mode) {
            first_config.vlan_id=n%2 ? 37 : UINT16_MAX;
            check_flags(first_config,(OpenIec61850Bytes){frame,digits/2},n/2);
            ++n;
            continue;
        }
        if(n==0) {
            first_size=digits/2; memcpy(first_frame,frame,first_size);
            check_publisher_source(first_config,(OpenIec61850Bytes){frame,first_size},
                                   OPENIEC61850_SV_NUMERIC_BER,1);
        }
        if(n==2) check_expiry(first_config,(OpenIec61850Bytes){first_frame,first_size},
                              (OpenIec61850Bytes){frame,digits/2});
        for(unsigned i=0;i<2;++i) {
            struct check *c=&checks[i];
            c->frame=frame; c->length=digits/2; c->index=n;
            if (n==0) {
                assert(openiec61850_l2_subscriber_feed_with_goose_metadata(subs[i],
                    (OpenIec61850Bytes){frame,13},7,n,delivery,c)==OPENIEC61850_STATUS_MALFORMED_INPUT);
            }
            unsigned before=c->calls;
            for(unsigned attempt=0;attempt<3;++attempt)
                assert(openiec61850_l2_subscriber_feed_with_goose_metadata(subs[i],
                    (OpenIec61850Bytes){frame,digits/2},7,n,delivery,c)==0);
            assert(c->calls-before==(i==n%2 ? (before ? 1u : 2u) : 0u));
        }
        ++n;
    }
    if(flags_mode) {
        assert(n==8);
        for(unsigned i=0;i<2;++i) openiec61850_l2_subscriber_destroy(subs[i]);
        puts("NATIVE GOOSE POLICY PASS cases=32");
        return 0;
    }
    assert(n==6);
    for(unsigned i=0;i<2;++i) {
        for(unsigned tick=300;tick<=301;++tick)
            assert(openiec61850_l2_subscriber_feed_with_goose_metadata(subs[i],
                (OpenIec61850Bytes){NULL,0},7,tick,delivery,&checks[i])==0);
        assert(checks[i].expired==1);
        check_state(subs[i],2,i==0 ? 1 : 0,254+i,1);
        for(unsigned snapshot=0;snapshot<2;++snapshot) {
            OpenIec61850L2Statistics stats;
            assert(openiec61850_l2_subscriber_statistics(subs[i],&stats)==0);
            assert(stats.received==19 && stats.delivered==3 && stats.malformed==1);
            assert(stats.rejected==9 && stats.stale==5 && stats.backpressure==1 && stats.expired==1);
        }
        openiec61850_l2_subscriber_destroy(subs[i]);
    }
    puts("NATIVE GOOSE METADATA PASS frames=6 expiries=2");
    return 0;
}
