/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-API vector producer, separately linked to the pinned comparison peer. */
#include "iec61850_common.h"
#include "mms_value.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
static void encoded(MmsValue *value)
{
    uint8_t bytes[32]; int count=MmsValue_encodeMmsData(value,bytes,0,true);
    assert(count>0&&count<=(int)sizeof(bytes));
    for(int i=0;i<count;i++)printf("%02x",bytes[i]);
    putchar('\n');
}
int main(void)
{
    for(unsigned mask=0;mask<8192;mask++){
        Quality quality=(Quality)mask;
        MmsValue *bits=MmsValue_newBitString(13); assert(bits);
        assert(Quality_toMmsValue(&quality,bits)==bits);
        Validity validity=Quality_getValidity(&quality);
        unsigned wire_validity=validity==QUALITY_VALIDITY_INVALID?1u:validity==QUALITY_VALIDITY_RESERVED?2u:validity==QUALITY_VALIDITY_QUESTIONABLE?3u:0u;
        unsigned flags=mask&3u;
        const int known[]={QUALITY_DETAIL_OVERFLOW,QUALITY_DETAIL_OUT_OF_RANGE,QUALITY_DETAIL_BAD_REFERENCE,QUALITY_DETAIL_OSCILLATORY,QUALITY_DETAIL_FAILURE,QUALITY_DETAIL_OLD_DATA,QUALITY_DETAIL_INCONSISTENT,QUALITY_DETAIL_INACCURATE,QUALITY_SOURCE_SUBSTITUTED,QUALITY_TEST,QUALITY_OPERATOR_BLOCKED};
        for(unsigned i=0;i<sizeof(known)/sizeof(known[0]);i++)if(Quality_isFlagSet(&quality,known[i]))flags|=(unsigned)known[i];
        printf("Q %u %u ",flags,wire_validity); encoded(bits); MmsValue_delete(bits);
    }
    const uint32_t seconds[]={0,1,0x7fffffff,0x80000000,0xffffffff};
    const uint32_t fractions[]={0,1,0x800000,0xffffff};
    for(unsigned s=0;s<5;s++)for(unsigned f=0;f<4;f++)for(unsigned q=0;q<256;q++){
        uint8_t raw[8]={(uint8_t)(seconds[s]>>24),(uint8_t)(seconds[s]>>16),(uint8_t)(seconds[s]>>8),(uint8_t)seconds[s],(uint8_t)(fractions[f]>>16),(uint8_t)(fractions[f]>>8),(uint8_t)fractions[f],(uint8_t)q};
        Timestamp *time=Timestamp_createFromByteArray(raw); assert(time);
        MmsValue *value=MmsValue_newUtcTime(0); assert(value); MmsValue_setUtcTimeByBuffer(value,raw);
        printf("T %" PRIu32 " %" PRIu32 " %u %d %u %u %u %" PRIu64 " ",Timestamp_getTimeInSeconds(time),Timestamp_getFractionOfSecondPart(time),q,Timestamp_getSubsecondPrecision(time),Timestamp_isLeapSecondKnown(time)?1u:0u,Timestamp_hasClockFailure(time)?1u:0u,Timestamp_isClockNotSynchronized(time)?1u:0u,(uint64_t)Timestamp_getTimeInNs(time));
        encoded(value); Timestamp_destroy(time); MmsValue_delete(value);
    }
    puts("END 8192 5120"); return 0;
}
