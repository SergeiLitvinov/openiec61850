/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <string.h>

static void quality(void)
{
    OpenIec61850QualityValue value;
    for (unsigned width = 13; width <= 32; ++width) {
        unsigned octets = (width + 7) / 8;
        for (unsigned bit = 0; bit < width; ++bit) {
            uint8_t ber[7] = {0x84, (uint8_t)(octets + 1), (uint8_t)(8 * octets - width)};
            ber[3 + bit / 8] = (uint8_t)(0x80u >> (bit % 8));
            OpenIec61850Bytes input = {ber, 3 + octets};
            assert(openiec61850_mms_quality_decode(input, width, &value) == 0);
            uint32_t mask = UINT32_C(1) << bit;
            assert(value.bits == width && value.unused_bits == ber[2]);
            assert(value.position_flags == mask && value.unknown_flags == (bit < 13 ? 0 : mask));
            assert(value.validity == (bit == 0 ? 2u : bit == 1 ? 1u : 0u));
            assert(value.base_profile == (width == 13));
            assert(memcmp(value.raw_bits, ber + 3, 4) == 0);
        }
    }
    uint8_t ber[17] = {0x84, 3, 3, 0, 0};
    uint8_t before[sizeof value];
    memset(&value, 0xa5, sizeof value);
    memcpy(before, &value, sizeof value);
    assert(openiec61850_mms_quality_decode((OpenIec61850Bytes){ber, 5}, 14, &value)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(openiec61850_mms_quality_decode((OpenIec61850Bytes){ber, sizeof ber}, 13, &value)
           == OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert(openiec61850_mms_quality_decode((OpenIec61850Bytes){value.raw_bits, 4}, 13, &value)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(memcmp(before, &value, sizeof value) == 0);
}

static void utc(void)
{
    for (unsigned flags = 0; flags <= 255; ++flags) {
        uint8_t ber[] = {0x91, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, (uint8_t)flags};
        OpenIec61850UtcValue value;
        assert(openiec61850_mms_utc_decode((OpenIec61850Bytes){ber, sizeof ber}, &value) == 0);
        assert(value.seconds == UINT32_MAX && value.fraction == 0xffffff);
        assert(value.time_quality == flags && value.accuracy == (flags & 31));
        assert(value.nanoseconds_floor == 999999940 && value.seconds_fit_signed32 == 0);
        assert(memcmp(value.raw, ber + 2, 8) == 0);
    }
    OpenIec61850UtcValue value;
    assert(openiec61850_utc_time_from_unix(1, 999999999, 0x80, 0, &value) == 0);
    assert(value.seconds == 1 && value.fraction == 0xffffff);
    assert(openiec61850_utc_time_from_unix(1, 999999999, 0x80, 1, &value) == 0);
    assert(value.seconds == 2 && value.fraction == 0);
    uint8_t before[sizeof value];
    memcpy(before, &value, sizeof value);
    assert(openiec61850_utc_time_from_unix(UINT32_MAX, 999999999, 0, 1, &value)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_utc_time_inspect((OpenIec61850Bytes){value.raw, 8}, &value)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(memcmp(before, &value, sizeof value) == 0);
}

static void binary_time(void)
{
    const uint8_t last[] = {0x05, 0x26, 0x5b, 0xff, 0xff, 0xff};
    OpenIec61850Bytes raw = {last, sizeof last};
    OpenIec61850BinaryTimeValue value;
    assert(openiec61850_binary_time_inspect_utc(raw, &value) == 0);
    assert(value.days_since_epoch == UINT16_MAX && value.milliseconds_of_day == 86399999);
    uint8_t text[25], parsed[7];
    size_t required = 0;
    memset(text, 0xa5, sizeof text);
    memset(parsed, 0xa5, sizeof parsed);
    assert(openiec61850_binary_time_format_utc(raw, NULL, 0, &required)
           == OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required == 24);
    assert(openiec61850_binary_time_format_utc(raw, text, 23, &required)
           == OPENIEC61850_STATUS_BUFFER_TOO_SMALL && required == 24);
    for (size_t i = 0; i < sizeof text; ++i) assert(text[i] == 0xa5);
    assert(openiec61850_binary_time_format_utc(raw, text, 24, &required) == 0);
    assert(required == 24 && text[24] == 0xa5);
    assert(openiec61850_binary_time_parse_utc((OpenIec61850Bytes){text, 24}, parsed, 6, &required) == 0);
    assert(required == 6 && parsed[6] == 0xa5 && memcmp(parsed, last, 6) == 0);
    const uint64_t maximum = value.unix_milliseconds_utc;
    required = 99;
    assert(openiec61850_binary_time_from_unix_ms_utc(maximum + 1, parsed, 6, &required)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(required == 99 && memcmp(parsed, last, 6) == 0);
    raw.length = 4;
    assert(openiec61850_binary_time_inspect_utc(raw, &value) == 0 && value.has_date == 0);
    assert(openiec61850_binary_time_format_utc(raw, parsed, 6, &required)
           == OPENIEC61850_STATUS_INVALID_STATE);
    assert(required == 99 && memcmp(parsed, last, 6) == 0);
}

int main(void)
{
    quality();
    utc();
    binary_time();
    return 0;
}
