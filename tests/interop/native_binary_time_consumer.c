/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original C ABI consumer. Only our header and library are used by this executable. */
#include "openiec61850.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    unsigned full=0,shorts=0; char line[128]; bool end=false;
    while(fgets(line,sizeof(line),stdin)) {
        if(line[0]=='B') {
            unsigned length,day; uint32_t millis; uint64_t peer; char hex[17],extra;
            assert(sscanf(line,"B %u %u %" SCNu32 " %" SCNu64 " %16s %c",&length,&day,&millis,&peer,hex,&extra)==5);
            uint8_t data[8]; size_t count=strlen(hex)/2; assert(count==length+2&&strlen(hex)==count*2);
            for(size_t i=0;i<count;i++){ unsigned x; assert(sscanf(hex+2*i,"%2x",&x)==1); data[i]=(uint8_t)x; }
            OpenIec61850BinaryTimeValue value={0};
            assert(openiec61850_mms_binary_time_decode_utc((OpenIec61850Bytes){data,count},&value)==0);
            assert(value.raw_length==length&&value.milliseconds_of_day==millis&&!memcmp(value.raw,data+2,length));
            uint8_t rendered[24]; size_t required=99;
            if(length==6) {
                assert(value.has_date==1&&value.days_since_epoch==day&&value.unix_milliseconds_utc==peer);
                uint8_t numeric[6],parsed[6];
                assert(openiec61850_binary_time_from_unix_ms_utc(peer,numeric,6,&required)==0&&required==6&&!memcmp(numeric,data+2,6));
                assert(openiec61850_binary_time_format_utc((OpenIec61850Bytes){data+2,6},rendered,24,&required)==0&&required==24);
                assert(openiec61850_binary_time_parse_utc((OpenIec61850Bytes){rendered,24},parsed,6,&required)==0&&required==6&&!memcmp(parsed,data+2,6));
                full++;
            } else {
                assert(length==4&&value.has_date==0&&value.unix_milliseconds_utc==0&&value.days_since_epoch==0&&peer==millis);
                assert(openiec61850_binary_time_format_utc((OpenIec61850Bytes){data+2,4},rendered,24,&required)==OPENIEC61850_STATUS_INVALID_STATE&&required==99);
                shorts++;
            }
        } else {
            assert(!strcmp(line,"END 131072 3\n")&&!end&&full==131072&&shorts==3); end=true; assert(fgetc(stdin)==EOF); break;
        }
    }
    assert(end&&full==131072&&shorts==3);
    puts("NATIVE BINARY TIME PASS dated=131072 time_only=3"); return 0;
}
