/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original public-API fixture, separately linked to the comparison peer. */
#include "mms_value.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
static void vector(unsigned day, uint32_t millis, bool short_time)
{
    MmsValue *value=MmsValue_newBinaryTime(short_time); assert(value);
    uint64_t unix_ms=UINT64_C(441763200000)+(uint64_t)day*86400000+millis;
    MmsValue_setBinaryTime(value,unix_ms);
    uint64_t decoded=MmsValue_getBinaryTimeAsUtcMs(value);
    assert(decoded==(short_time?millis:unix_ms));
    uint8_t data[8]; int count=MmsValue_encodeMmsData(value,data,0,true);
    assert(count==(short_time?6:8));
    printf("B %u %u %" PRIu32 " %" PRIu64 " ",short_time?4u:6u,day,millis,decoded);
    for(int i=0;i<count;i++)printf("%02x",data[i]);
    putchar('\n'); MmsValue_delete(value);
}
int main(void)
{
    for(unsigned day=0;day<65536;day++) {
        vector(day,0,false); vector(day,86399999,false);
    }
    vector(0,0,true); vector(0,1,true); vector(0,86399999,true);
    puts("END 131072 3"); return 0;
}
