/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original C consumer of the library ABI. No upstream header or implementation is linked here. */
#include "openiec61850.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static OpenIec61850Bytes from_hex(const char *text,uint8_t bytes[32])
{
    size_t length=strlen(text); assert(length>0&&length%2==0&&length<=64);
    for(size_t i=0;i<length/2;i++){ unsigned v=0; assert(sscanf(text+2*i,"%2x",&v)==1); bytes[i]=(uint8_t)v; }
    return (OpenIec61850Bytes){bytes,length/2};
}
int main(void)
{
    const uint8_t numeric[]={0x85,1,42};
    const OpenIec61850Bytes value={numeric,sizeof numeric},absent={NULL,0};
    const OpenIec61850MeasurementConfig measurement={1,0,1.0,0.0,0.0,0,1,0x1ffc,24,6};
    unsigned qualities=0,times=0,differences=0; char line[512]; bool end=false;
    while(fgets(line,sizeof(line),stdin)){
        uint8_t raw[32]; char hex[65],extra;
        if(line[0]=='Q'){
            unsigned flags,validity; assert(sscanf(line,"Q %u %u %64s %c",&flags,&validity,hex,&extra)==3);
            OpenIec61850QualityValue out={0}; OpenIec61850Bytes data=from_hex(hex,raw);
            assert(openiec61850_mms_quality_decode(data,13,&out)==0);
            assert(out.bits==13&&out.unused_bits==3&&out.position_flags==flags&&out.validity==validity&&out.base_profile==1&&out.unknown_flags==0);
            const uint32_t values[]={out.overflow,out.out_of_range,out.bad_reference,out.oscillatory,out.failure,out.old_data,out.inconsistent,out.inaccurate,out.substituted,out.test,out.operator_blocked};
            for(unsigned i=0;i<11;i++)assert(values[i]==((flags>>(i+2))&1u));
            assert(data.length==5&&out.raw_bits[0]==raw[3]&&out.raw_bits[1]==raw[4]); qualities++;
            OpenIec61850MeasurementConfig policy=measurement;policy.flags=8;
            OpenIec61850MeasurementAssessment assessed={0};
            assert(openiec61850_measurement_assess(policy,value,data,absent,-1,&assessed)==0);
            uint32_t state=validity==2?3u:((validity!=0||(flags&0x1ffcu)!=0)?4u:1u);
            assert(assessed.state==state&&assessed.quality.position_flags==flags&&assessed.numeric_bits==42);
            assert(assessed.quality_state==(state==3?4u:(state==4?3u:1u))&&assessed.utc_state==0&&assessed.sample_sync_state==0);
        }else if(line[0]=='T'){
            uint32_t seconds,fraction,q,accuracy,leap,failure,unsync; uint64_t peer_ns;
            assert(sscanf(line,"T %" SCNu32 " %" SCNu32 " %" SCNu32 " %" SCNu32 " %" SCNu32 " %" SCNu32 " %" SCNu32 " %" SCNu64 " %64s %c",&seconds,&fraction,&q,&accuracy,&leap,&failure,&unsync,&peer_ns,hex,&extra)==9);
            OpenIec61850UtcValue out={0},direct={0}; OpenIec61850Bytes data=from_hex(hex,raw);
            assert(openiec61850_mms_utc_decode(data,&out)==0&&data.length==10);
            assert(out.seconds==seconds&&out.fraction==fraction&&out.time_quality==q&&out.accuracy==accuracy&&out.leap_seconds_known==leap&&out.clock_failure==failure&&out.clock_not_synchronized==unsync);
            assert(!memcmp(out.raw,raw+2,8));
            assert(openiec61850_utc_time_inspect((OpenIec61850Bytes){raw+2,8},&direct)==0);
            assert(direct.seconds==out.seconds&&direct.fraction==out.fraction&&direct.calendar_issues==out.calendar_issues);
            uint64_t product=(uint64_t)fraction*UINT64_C(1000000000);
            uint64_t expected=(uint64_t)seconds*UINT64_C(1000000000)+product/UINT64_C(16777216);
            assert(out.unix_nanoseconds_floor==expected&&out.subnanosecond_numerator==product%UINT64_C(16777216));
            assert(out.fraction_denominator==UINT32_C(16777216)&&out.seconds_fit_signed32==(seconds<=UINT32_C(0x7fffffff)));
            uint32_t issues=(failure?1u:0u)|(unsync?2u:0u)|(!leap?4u:0u)|(accuracy==31?8u:0u)|((accuracy>=25&&accuracy<=30)?16u:0u);
            assert(out.calendar_issues==issues);
            OpenIec61850MeasurementConfig policy=measurement;policy.flags=16|32|64|128;
            OpenIec61850MeasurementAssessment assessed={0};
            assert(openiec61850_measurement_assess(policy,value,absent,data,2,&assessed)==0);
            uint32_t state=accuracy>24?3u:((failure||unsync||!leap)?4u:1u);
            assert(assessed.state==state&&!memcmp(assessed.utc.raw,raw+2,8)&&assessed.sample_sync_state==1);
            assert(assessed.utc_state==(state==3?4u:(state==4?3u:1u))&&assessed.quality_state==0);
            if(peer_ns!=expected)differences++;
            times++;
        }else{
            unsigned q,t; assert(sscanf(line,"END %u %u %c",&q,&t,&extra)==2&&!end&&q==8192&&t==5120); end=true;
            assert(qualities==q&&times==t); assert(fgetc(stdin)==EOF); break;
        }
    }
    assert(end&&qualities==8192&&times==5120);
    printf("NATIVE IEC VALUES PASS quality=%u utc=%u peer_ns_differences=%u\n",qualities,times,differences);
    printf("NATIVE MEASUREMENT POLICY PASS quality=%u utc=%u explicit_only=1\n",qualities,times);return 0;
}
