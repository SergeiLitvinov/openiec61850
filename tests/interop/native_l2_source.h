/* Shared acceptance check over an unchanged frame from the pinned publisher. */
#include "openiec61850.h"
#include <assert.h>

static uint8_t count_source_delivery(void *context, uint32_t kind, uint32_t count,
                                     const uint8_t *data, size_t length)
{
    unsigned *calls = context;
    (void)count;
    assert((kind == 1 || kind == 2) && data && length);
    ++*calls;
    return 1;
}

static void check_publisher_source(OpenIec61850L2Config cfg, OpenIec61850Bytes frame,
                                   uint32_t encoding, unsigned expected)
{
    uint8_t mac[6] = {2,0,0,0,0,1};
    for (unsigned match=0; match<=1; ++match) {
        mac[5] = match ? 1 : 2;
        OpenIec61850Bytes source = {mac,sizeof mac};
        OpenIec61850L2Subscriber *sub = NULL;
        assert(openiec61850_l2_subscriber_create_with_source(cfg,source,encoding,0,&sub)==0);
        OpenIec61850L2Subscriber *saved = sub;
        source.length = 5;
        assert(openiec61850_l2_subscriber_create_with_source(cfg,source,encoding,0,&sub)
               ==OPENIEC61850_STATUS_INVALID_ARGUMENT && sub==saved);
        source.length = 6;
        assert(openiec61850_l2_subscriber_create_with_source(cfg,source,UINT32_MAX,0,&sub)
               ==OPENIEC61850_STATUS_INVALID_ARGUMENT && sub==saved);
        mac[5] = match ? 2 : 1; /* caller storage is no longer retained */
        unsigned calls = 0;
        assert(openiec61850_l2_subscriber_feed(sub,frame,8,1,count_source_delivery,&calls)==0 && !calls);
        assert(openiec61850_l2_subscriber_feed(sub,frame,7,2,count_source_delivery,&calls)==0);
        assert(calls==(match ? expected : 0));
        OpenIec61850L2Statistics stats;
        assert(openiec61850_l2_subscriber_statistics(sub,&stats)==0);
        assert(stats.received==2 && !stats.malformed && stats.delivered==calls);
        if (!match) assert(stats.rejected==2);
        openiec61850_l2_subscriber_destroy(sub);
    }
}
