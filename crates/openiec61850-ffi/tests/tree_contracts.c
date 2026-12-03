/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <string.h>

static const OpenIec61850DataTreeConfig limits = {64, 2, 4, 8};

static void goose_forest(void)
{
    uint8_t frame[] = {
        1,12,205,1,0,1, 2,0,0,0,0,1, 0x88,0xb8,
        0x10,1, 0,54, 0,0,0,0, 0x61,44,
        0x80,1,'g', 0x81,1,1, 0x82,1,'d', 0x84,8,0,0,0,0,0,0,0,0,
        0x85,1,1, 0x86,1,0, 0x88,1,1, 0x8a,1,2, 0xab,11,
        0xa2,5, 0xa1,0, 0x85,1,0xff, 0x84,2,3,0xa8
    };
    OpenIec61850GooseDecodeConfig bounds = {1522,1492,256,256,1400};
    OpenIec61850GooseFrame decoded;
    OpenIec61850GooseData entries[2];
    assert(openiec61850_goose_decode_frame(bounds, frame, sizeof frame, entries, 2, &decoded) == 0);
    assert(decoded.data_entry_count == 2 && decoded.all_data.length == 11);
    assert(decoded.all_data.offset == sizeof frame - 11);
    uint8_t *data = frame + decoded.all_data.offset;
    OpenIec61850DataTreeResult result;
    OpenIec61850DataTreeNode nodes[5];
    memset(nodes, 0xa5, sizeof nodes);
    uint8_t before[sizeof nodes];
    memcpy(before, nodes, sizeof nodes);
    for (size_t capacity = 0; capacity < 4; ++capacity) {
        assert(openiec61850_mms_data_forest_decode(limits, data, 11, capacity ? nodes : NULL,
                                                   capacity, &result) == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(result.nodes == 4 && result.roots == 2 && result.diagnostic == 0);
        assert(memcmp(before, nodes, sizeof nodes) == 0);
    }
    assert(openiec61850_mms_data_forest_decode(limits, data, 11, nodes, 5, &result) == 0);
    assert(result.nodes == 4 && result.roots == 2 && result.diagnostic == 0);
    assert(memcmp(&nodes[4], before + 4 * sizeof *nodes, sizeof *nodes) == 0);
    const size_t parents[] = {SIZE_MAX,0,0,SIZE_MAX}, siblings[] = {3,2,SIZE_MAX,SIZE_MAX};
    const size_t ends[] = {3,2,3,4}, offsets[] = {0,2,4,7}, lengths[] = {7,2,3,4};
    for (size_t i = 0; i < 4; ++i) {
        assert(nodes[i].parent == parents[i] && nodes[i].next_sibling == siblings[i]);
        assert(nodes[i].subtree_end == ends[i] && nodes[i].children == (i == 0 ? 2u : 0u));
        assert(nodes[i].first_child == (i == 0 ? 1u : SIZE_MAX));
        assert(nodes[i].encoded.offset == offsets[i] && nodes[i].encoded.length == lengths[i]);
        assert(nodes[i].content.offset == offsets[i] + 2 && nodes[i].content.length == lengths[i] - 2);
    }
    for (size_t i = 0; i < 2; ++i) {
        const OpenIec61850DataTreeNode *root = &nodes[i == 0 ? 0 : 3];
        assert(decoded.all_data.offset + root->encoded.offset == entries[i].encoded.offset);
        assert(root->encoded.length == entries[i].encoded.length && root->kind == entries[i].tag_number);
    }
    uint8_t copy[11];
    memcpy(copy, data, sizeof copy);
    memset(frame, 0, sizeof frame);
    assert(nodes[2].integer == -1 && copy[nodes[2].content.offset] == 0xff);
    assert(nodes[3].unused_bits == 3 && copy[nodes[3].content.offset + 1] == 0xa8);
    assert(openiec61850_mms_data_tree_decode(limits, copy, 7, nodes, 3, &result) == 0);
    assert(result.roots == 1 && result.nodes == 3 && nodes[0].next_sibling == SIZE_MAX);
}

static void refusal_and_limits(void)
{
    /* The final root contains two levels below it; budget failures follow a valid root. */
    uint8_t data[] = {0x83,1,0, 0xa1,6, 0xa2,4, 0x89,2,1,2};
    OpenIec61850DataTreeConfig exact = {sizeof data, 2, 4, 2};
    OpenIec61850DataTreeNode nodes[4];
    OpenIec61850DataTreeResult result;
    assert(openiec61850_mms_data_forest_decode(exact, data, sizeof data, nodes, 4, &result) == 0);
    uint8_t before[sizeof nodes];
    memcpy(before, nodes, sizeof nodes);
    OpenIec61850DataTreeConfig reduced[] = {exact, exact, exact, exact};
    --reduced[0].max_encoded_octets;
    --reduced[1].max_depth;
    --reduced[2].max_nodes;
    --reduced[3].max_value_octets;
    for (size_t i = 0; i < 4; ++i) {
        assert(openiec61850_mms_data_forest_decode(reduced[i], data, sizeof data, nodes, 4, &result)
               == OPENIEC61850_STATUS_RESOURCE_LIMIT);
        assert(result.diagnostic == 4 && result.roots == 0 && result.nodes == 0);
        assert(memcmp(nodes, before, sizeof nodes) == 0);
    }
    assert(openiec61850_mms_data_tree_decode(exact, data, sizeof data, nodes, 4, &result)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(result.diagnostic == 5 && !result.roots && !result.nodes);
    data[7] = 0x92; /* Unsupported MMS Data alternative in the last subtree. */
    assert(openiec61850_mms_data_forest_decode(exact, data, sizeof data, nodes, 4, &result)
           == OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(result.diagnostic == 3 && !result.roots && !result.nodes);
    assert(memcmp(nodes, before, sizeof nodes) == 0);
    /* Even the unused suffix of the node capacity must be disjoint from input. */
    assert(openiec61850_mms_data_tree_decode(exact, (const uint8_t *)&nodes[3], 3, nodes, 4, &result)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(result.diagnostic == 3 && !result.roots && !result.nodes);
    assert(memcmp(nodes, before, sizeof nodes) == 0);
    assert(openiec61850_mms_data_forest_decode(exact, NULL, 0, NULL, 0, &result) == 0);
    assert(!result.diagnostic && !result.roots && !result.nodes);
}

int main(void)
{
    goose_forest();
    refusal_and_limits();
    return 0;
}
