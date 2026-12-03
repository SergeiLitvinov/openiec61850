/* Read the pinned publisher's four-ASDU clock metadata frames from stdin. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "native_l2_source.h"

static void check_subscription(const uint8_t *, size_t, unsigned, int);

static void encode_clock_frames(OpenIec61850MulticastLimits limits, OpenIec61850MulticastHeader header,
                                unsigned code, const uint8_t *original, size_t length)
{
    const uint8_t name[] = "meta", dataset[] = "LD/LLN0$set";
    const uint8_t zero[8] = {0}, clock[8] = {128,0,0,0,0,0,(uint8_t)code,255};
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
        OpenIec61850SvEncodeAsdu rows[4] = {0};
        OpenIec61850Bytes identities[4] = {{0}};
        uint8_t samples[4][4] = {{0}};
        for (unsigned k = 0; k < 4; ++k) {
            unsigned i = reverse ? 3-k : k;
            rows[k].stream_id = (OpenIec61850Bytes){name,sizeof(name)-1};
            rows[k].configuration_revision = 1;
            rows[k].sample_count = (uint16_t)i;
            rows[k].synchronization = (uint8_t)code;
            samples[k][3] = (uint8_t)(100+i);
            rows[k].sample = (OpenIec61850Bytes){samples[k],4};
            if (i & 1) {
                rows[k].flags |= 1;
                rows[k].data_set = (OpenIec61850Bytes){dataset,sizeof(dataset)-1};
                identities[k] = (OpenIec61850Bytes){i==1 ? zero : clock,8};
            }
            if (i & 2) {
                rows[k].flags |= 2;
                rows[k].reference_time[3] = 1;
                rows[k].reference_time[4] = 128;
                rows[k].reference_time[7] = (uint8_t)(0x10+i);
            }
        }
        uint8_t out[1522], untouched[1522];
        memset(out, 0xa5, sizeof(out));
        memcpy(untouched, out, sizeof(out));
        size_t size = 0;
        assert(openiec61850_sv_encode_frame_with_clock(limits,header,OPENIEC61850_SV_NUMERIC_FIXED,
            rows,identities,4,NULL,0,&size)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && size==length);
        assert(openiec61850_sv_encode_frame_with_clock(limits,header,OPENIEC61850_SV_NUMERIC_FIXED,
            rows,identities,4,out,size-1,&size)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL && size==length);
        assert(memcmp(out,untouched,sizeof(out))==0);
        OpenIec61850Bytes last = identities[3];
        identities[3] = (OpenIec61850Bytes){zero,7};
        size = 99;
        assert(openiec61850_sv_encode_frame_with_clock(limits,header,OPENIEC61850_SV_NUMERIC_FIXED,
            rows,identities,4,out,sizeof(out),&size)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(size==99 && memcmp(out,untouched,sizeof(out))==0);
        identities[3] = last;
        assert(openiec61850_sv_encode_frame_with_clock(limits,header,OPENIEC61850_SV_NUMERIC_FIXED,
            rows,identities,4,out,sizeof(out),&size)==OPENIEC61850_STATUS_OK && size==length);
        if (reverse) {
            printf("S ");
            for (size_t k=0; k<size; ++k) printf("%02x",(unsigned)out[k]);
            puts("");
        } else {
            assert(memcmp(out,original,length)==0);
            if (code == 128) {
                for (unsigned i=0; i<4; ++i) {
                    if (i & 1) { rows[i].flags |= 4; rows[i].sample_rate = 4800; }
                    if (i & 2) { rows[i].flags |= 8; rows[i].sample_mode = i-2; }
                }
                assert(openiec61850_sv_encode_frame_with_clock(limits,header,OPENIEC61850_SV_NUMERIC_FIXED,
                    rows,identities,4,out,sizeof(out),&size)==OPENIEC61850_STATUS_OK);
                check_subscription(out,size,code,1);
            }
        }
    }
}

struct clock_expectation {
    unsigned code, first, calls;
    int sampling_fields;
};

static uint8_t clock_delivery(void *context, uint32_t kind, uint32_t count, const uint8_t *data,
                              size_t length, uint8_t sync, const uint8_t *identity)
{
    struct clock_expectation *check = context;
    assert(check->calls < 3);
    unsigned i = check->first + (check->calls == 2 ? 2 : 0);
    assert(kind == 2 && count == i && sync == check->code && length == 4);
    const uint8_t expected_sample[] = {0,0,0,(uint8_t)(100+i)};
    assert(memcmp(data, expected_sample, sizeof expected_sample) == 0);
    if (i % 2) {
        uint8_t expected[8] = {0};
        if (i == 3) {
            expected[0] = 128;
            expected[6] = sync;
            expected[7] = 255;
        }
        assert(identity && memcmp(identity, expected, 8) == 0);
    } else {
        assert(identity == NULL);
    }
    return ++check->calls > 1;
}

static uint8_t metadata_delivery(void *context, uint32_t kind, uint32_t count,
    const uint8_t *data, size_t length, const OpenIec61850SvEncodeAsdu *row, const uint8_t *identity)
{
    struct clock_expectation *check = context;
    assert(row && row->sample_count == count && row->configuration_revision == 1);
    assert(row->stream_id.length == 4 && !memcmp(row->stream_id.data,"meta",4));
    assert(row->sample.data == data && row->sample.length == length);
    assert(row->data_set.length == (count%2 ? 11u : 0u));
    if (count%2) assert(!memcmp(row->data_set.data,"LD/LLN0$set",11));
    uint8_t utc[8] = {0};
    if (count & 2) { utc[3]=1; utc[4]=128; utc[7]=(uint8_t)(0x10+count); }
    assert(!memcmp(row->reference_time,utc,8));
    unsigned flags = count & 3;
    if (check->sampling_fields) flags |= (count & 3) << 2;
    assert(row->flags == flags);
    assert(row->sample_rate == ((flags & 4) ? 4800 : 0));
    assert(row->sample_mode == ((flags & 8) ? count-2 : 0));
    return clock_delivery(context,kind,count,data,length,row->synchronization,identity);
}

static void check_subscription(const uint8_t *frame, size_t length, unsigned code, int sampling_fields)
{
    const uint8_t name[] = "meta", dataset[] = "LD/LLN0$set", layout[] = {3};
    for (unsigned first = 0; first < 2; ++first) {
        OpenIec61850L2Config config = {
            .protocol=2, .destination={1,12,205,4,0,1}, .app_id=0x4001, .vlan_id=UINT16_MAX,
            .revision=1, .interface_index=7, .identifier={name, sizeof(name)-1},
            .sample_count_wrap=4000, .sample_types={layout,sizeof layout}
        };
        if (first) config.data_set = (OpenIec61850Bytes){dataset, sizeof(dataset)-1};
        if (code==0 || code==2) {
            for(unsigned permit=0;permit<=1;++permit) {
                OpenIec61850L2Policy policy={.numeric_encoding=OPENIEC61850_SV_NUMERIC_FIXED,
                    .accept_unsynchronized=(uint8_t)permit};
                OpenIec61850L2Subscriber *monitor=NULL;
                assert(openiec61850_l2_subscriber_create_with_policy(config,policy,0,&monitor)==0);
                unsigned calls=0;
                assert(openiec61850_l2_subscriber_feed(monitor,(OpenIec61850Bytes){frame,length},
                    7,1,count_source_delivery,&calls)==0);
                assert(calls==((code || permit) ? 2u : 0u));
                OpenIec61850L2Subscriber *saved=monitor;
                policy.accept_unsynchronized=2;
                assert(openiec61850_l2_subscriber_create_with_policy(config,policy,0,&monitor)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
                assert(monitor==saved);
                openiec61850_l2_subscriber_destroy(monitor);
            }
        }
        if (code==128 && !sampling_fields)
            check_publisher_source(config,(OpenIec61850Bytes){frame,length},
                                   OPENIEC61850_SV_NUMERIC_FIXED,2);
        OpenIec61850L2Subscriber *sub = NULL;
        assert(openiec61850_l2_subscriber_create_with_sv_encoding(config,
            OPENIEC61850_SV_NUMERIC_FIXED,0,&sub)==OPENIEC61850_STATUS_OK);
        struct clock_expectation check = {code,first,0,sampling_fields};
        for (unsigned tick=0; tick<4; ++tick) {
            OpenIec61850Bytes input = {frame,length};
            int status = tick==1 && !sampling_fields
                ? openiec61850_l2_subscriber_feed_with_clock(sub,input,7,tick,clock_delivery,&check)
                : openiec61850_l2_subscriber_feed_with_metadata(sub,input,tick ? 7 : 8,tick,metadata_delivery,&check);
            assert(status == OPENIEC61850_STATUS_OK);
            unsigned calls = code == 0 || tick == 0 ? 0 : tick == 1 ? 1 : 3;
            assert(check.calls == calls);
        }
        OpenIec61850L2Statistics stats;
        assert(openiec61850_l2_subscriber_statistics(sub,&stats)==OPENIEC61850_STATUS_OK);
        assert(stats.received==4 && stats.malformed==0 && stats.expired==0);
        assert(stats.delivered==(code ? 2u : 0u) && stats.backpressure==(code ? 1u : 0u));
        assert(stats.stale==(code ? 2u : 0u) && stats.rejected==(code ? 5u+first : 13u));
        openiec61850_l2_subscriber_destroy(sub);
    }
}

static uint8_t sequence_delivery(void *context,uint32_t kind,uint32_t count,const uint8_t *data,size_t length)
{
    unsigned *calls=context;
    assert(kind==2 && length==4 && count==(3997u+data[3])%4000);
    ++*calls;
    return *calls!=5;
}

static void check_sequence(void)
{
    uint8_t frames[10][256], layout[]={3};
    size_t sizes[10];
    char line[516];
    for(unsigned i=0;i<10;++i) {
        assert(fgets(line,sizeof(line),stdin));
        size_t digits=strcspn(line,"\r\n");
        sizes[i]=digits/2;
        assert(digits%2==0 && sizes[i]<=sizeof frames[i]);
        for(size_t j=0;j<sizes[i];++j) {
            unsigned octet;
            assert(sscanf(line+2*j,"%2x",&octet)==1);
            frames[i][j]=(uint8_t)octet;
        }
    }
    assert(!fgets(line,sizeof(line),stdin));
    OpenIec61850L2Config cfg={.protocol=2,.destination={1,12,205,4,0,1},.app_id=0x4001,
        .vlan_id=UINT16_MAX,.revision=1,.identifier={(const uint8_t *)"sequence",8},
        .sample_count_wrap=4000,.sample_types={layout,1}};
    OpenIec61850L2Subscriber *sub=NULL;
    assert(openiec61850_l2_subscriber_create_with_sv_encoding(cfg,OPENIEC61850_SV_NUMERIC_FIXED,0,&sub)==0);
    OpenIec61850SvSequence state;
    OpenIec61850GooseState goose={.state_number=99};
    assert(openiec61850_l2_subscriber_goose_state(sub,&goose)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(goose.state_number==99);
    assert(openiec61850_l2_subscriber_sv_sequence(sub,&state)==0 && !state.has_last_count);
    assert(!state.accepted && !state.missing);
    const unsigned order[]={0,1,2,3,6,6,6,4,9};
    const unsigned accepted[]={1,2,3,4,4,5,5,5,6};
    const unsigned missing[]={0,0,0,0,0,2,2,2,4};
    const unsigned last[]={3997,3998,3999,0,0,3,3,3,6};
    unsigned calls=0;
    for(unsigned i=0;i<sizeof order/sizeof order[0];++i) {
        unsigned k=order[i];
        assert(openiec61850_l2_subscriber_feed(sub,(OpenIec61850Bytes){frames[k],sizes[k]},
            0,i,sequence_delivery,&calls)==0);
        assert(openiec61850_l2_subscriber_sv_sequence(sub,&state)==0);
        assert(state.has_last_count && state.last_count==last[i]);
        assert(state.accepted==accepted[i] && state.missing==missing[i]);
    }
    assert(calls==7);
    openiec61850_l2_subscriber_destroy(sub);
    puts("NATIVE SV SEQUENCE PASS accepted=6 missing=4");
}

int main(int argc,char **argv)
{
    if(argc==2 && !strcmp(argv[1],"--sequence")) { check_sequence(); return 0; }
    assert(argc==1);
    const OpenIec61850MulticastLimits limits = {1522, 1492, 128, 64, 1400};
    uint8_t frame[1522];
    char line[2 * sizeof(frame) + 4];
    unsigned code = 0;
    while (fgets(line, sizeof(line), stdin)) {
        size_t digits = strcspn(line, "\r\n");
        assert(code < 256 && digits % 2 == 0 && digits / 2 <= sizeof(frame));
        size_t length = digits / 2;
        for (size_t i = 0; i < length; ++i) {
            unsigned octet;
            assert(sscanf(line + 2*i, "%2x", &octet) == 1);
            frame[i] = (uint8_t)octet;
        }
        OpenIec61850SvDecodedFrame result = {0};
        OpenIec61850SvDecodedAsdu rows[4] = {0}, legacy[4] = {0};
        OpenIec61850FrameSpan ids[4] = {{0}};
        rows[0].configuration_revision = 99;
        ids[0].length = 99;
        int status = openiec61850_sv_decode_frame_with_clock(limits, OPENIEC61850_SV_NUMERIC_FIXED,
            frame, length, rows, ids, 3, &result);
        assert(rows[0].configuration_revision == 99 && ids[0].length == 99);
        if (code == 3 || code == 4 || code == 255) {
            assert(status == OPENIEC61850_STATUS_MALFORMED_INPUT && result.asdu_count == 0);
        } else {
            assert(status == OPENIEC61850_STATUS_BUFFER_TOO_SMALL && result.asdu_count == 4);
            assert(openiec61850_sv_decode_frame_with_clock(limits, OPENIEC61850_SV_NUMERIC_FIXED,
                frame, length, rows, ids, 4, &result) == OPENIEC61850_STATUS_OK);
            assert(openiec61850_sv_decode_frame(limits, OPENIEC61850_SV_NUMERIC_FIXED,
                frame, length, legacy, 4, &result) == OPENIEC61850_STATUS_OK);
            encode_clock_frames(limits, result.header, code, frame, length);
            check_subscription(frame, length, code, 0);
            for (unsigned i = 0; i < 4; ++i) {
                assert(rows[i].synchronization == code && legacy[i].sample_count == i);
                assert(rows[i].sample_count == i && legacy[i].synchronization == code);
                if (i % 2 == 0) {
                    assert(ids[i].length == 0 && ids[i].offset == 0);
                } else {
                    uint8_t expected[8] = {0};
                    if (i == 3) {
                        expected[0] = 128;
                        expected[6] = (uint8_t)code;
                        expected[7] = 255;
                    }
                    assert(ids[i].length == 8 && ids[i].offset <= length - 8);
                    assert(memcmp(frame + ids[i].offset, expected, 8) == 0);
                }
            }
        }
        ++code;
    }
    assert(code == 256);
    puts("NATIVE SV CLOCK PASS frames=256");
    return 0;
}
