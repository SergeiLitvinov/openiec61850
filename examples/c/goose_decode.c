/* Synthetic local fixture, MIT OR Apache-2.0. No captured/vendor frame required.
 * This example is also an executable ABI/ownership check. No network I/O. */
#include "openiec61850.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) {     fprintf(stderr, "GOOSE check failed at line %d\n", __LINE__); return 1; } } while (0)

int main(void)
{
    /* Fields of a synthetic GOOSE PDU, assembled locally without external code. */
    static const uint8_t fields[] = {
        0x80,3,'r','e','f', 0x81,2,3,0xe8, 0x82,2,'d','s',
        0x83,2,'i','d', 0x84,8,1,2,3,4,5,6,7,8,
        0x85,1,1, 0x86,1,2, 0x87,1,0xff, 0x88,1,9,
        0x89,1,0xff, 0x8a,1,2,
        0xab,8, 0xa2,3,0x83,1,0xff, 0x85,1,127,
        0x8c,0
    };
    uint8_t frame[256] = {
        1,12,205,1,0,1, 2,0,0,0,0,2,
        0x81,0,0xb0,42, 0x88,0xb8,
        0x10,1,0,0,0x80,0,0x12,0x34, 0x61,0
    };
    const size_t length = 28 + sizeof(fields);
    const OpenIec61850GooseDecodeConfig config = {1522,1492,256,256,1400};
    OpenIec61850GooseFrame result;
    OpenIec61850GooseData entries[2];
    OpenIec61850GooseData before[2];
    size_t i;
    int32_t status;
    frame[21] = (uint8_t)(sizeof(fields) + 10);
    frame[27] = (uint8_t)sizeof(fields);
    memcpy(frame + 28, fields, sizeof(fields));
    memset(entries, 0x55, sizeof(entries));
    memcpy(before, entries, sizeof(entries));

    /* Query capacity first, then supply your own bounded array. No library free. */
    status = openiec61850_goose_decode_frame(config, frame, length + 4, NULL, 0, &result);
    CHECK(status == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    CHECK(result.data_entry_count == 2);
    status = openiec61850_goose_decode_frame(config, frame, length + 4, entries, 1, &result);
    CHECK(status == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    CHECK(memcmp(entries, before, sizeof(entries)) == 0);
    status = openiec61850_goose_decode_frame(config, frame, length + 4, entries, 2, &result);
    CHECK(status == OPENIEC61850_STATUS_OK);
    CHECK(result.diagnostic == OPENIEC61850_GOOSE_DIAGNOSTIC_NONE);
    CHECK(result.has_vlan == 1 && result.vlan_id == 42 && result.vlan_priority == 5);
    CHECK(result.vlan_drop_eligible == 1 && result.app_id == 0x1001);
    CHECK(result.reserved_1 == 0x8000 && result.reserved_2 == 0x1234);
    CHECK(result.simulation == 1 && result.needs_commissioning == 1);
    CHECK(result.has_security == 1 && result.security.length == 0);
    CHECK(result.trailing.offset == length && result.trailing.length == 4);
    CHECK(result.control_block_reference.length == 3);
    CHECK(memcmp(frame + result.control_block_reference.offset, "ref", 3) == 0);
    CHECK(entries[0].tag_class == 2 && entries[0].constructed == 1 && entries[0].tag_number == 2);
    CHECK(entries[0].value.length == 3 && frame[entries[0].value.offset] == 0x83);
    CHECK(entries[1].value.length == 1 && frame[entries[1].value.offset] == 127);
    for (i = 0; i < length; ++i) {
        CHECK(openiec61850_goose_decode_frame(config, frame, i, entries, 2, &result)
              != OPENIEC61850_STATUS_OK);
    }
    frame[18] = 0; /* APPID changes are not a subscriber admission policy. */
    CHECK(openiec61850_goose_decode_frame(config, frame, length, entries, 2, &result)
          == OPENIEC61850_STATUS_OK);
    puts("GOOSE C ABI: metadata, spans, capacity retry and truncated frames passed");
    return 0;
}
