//! Counted native GOOSE allData forest composition without downstream BER parsing.
use super::*;
use core::ptr;
use openiec61850_ethernet::{apdu::*, *};
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the original frame, native size query and detached forest in one counted-allocation scenario"
)]
fn official_goose_spans_feed_complete_native_data_forest_without_allocation() {
    let data = [0xa2, 3, 0x83, 1, 255, 0x85, 1, 42];
    let mut apdu = [0; 256];
    let n = encode_goose_apdu(
        GoosePdu {
            control_block_reference: "LD/LLN0$GO$g",
            time_allowed_to_live_ms: 10,
            data_set: "LD/LLN0$set",
            goose_id: None,
            timestamp: &[0; 8],
            state_number: 1,
            sequence_number: 0,
            simulation: false,
            configuration_revision: 1,
            needs_commissioning: false,
            data_entry_count: 2,
            all_data: &data,
            security: None,
        },
        &mut apdu,
        ApduLimits::default(),
    )
    .unwrap();
    let mut payload = [0; 300];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: 1,
            reserved_1: 0,
            reserved_2: 0,
            apdu: &apdu[..n],
        },
        &mut payload,
        256,
    )
    .unwrap();
    let mut frame = [0; 384];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new([1, 12, 205, 1, 0, 1]),
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: None,
            ether_type: GOOSE_ETHERTYPE,
            payload: &payload[..n],
        },
        &mut frame,
        EthernetLimits::default(),
    )
    .unwrap();
    let cfg = OpenIec61850GooseDecodeConfig {
        max_frame_octets: 384,
        max_apdu_octets: 256,
        max_string_octets: 129,
        max_entries: 16,
        max_data_octets: 128,
    };
    let mut metadata = OpenIec61850GooseFrame::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_goose_decode_frame(
                cfg,
                frame.as_ptr(),
                n,
                ptr::null_mut(),
                0,
                &raw mut metadata,
            )
        }),
        5
    );
    let input =
        &frame[metadata.all_data.offset..metadata.all_data.offset + metadata.all_data.length];
    let cfg = OpenIec61850DataTreeConfig {
        max_encoded_octets: 128,
        max_depth: 8,
        max_nodes: 16,
        max_value_octets: 128,
    };
    let mut result = OpenIec61850DataTreeResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_mms_data_forest_decode(
                cfg,
                input.as_ptr(),
                input.len(),
                ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        5
    );
    assert_eq!((result.roots, result.nodes), (2, 3));
    let mut nodes = [OpenIec61850DataTreeNode::default(); 3];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_mms_data_forest_decode(
                cfg,
                input.as_ptr(),
                input.len(),
                nodes.as_mut_ptr(),
                nodes.len(),
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!(nodes[0].parent, usize::MAX);
    assert_eq!(nodes[0].next_sibling, 2);
    assert_eq!(nodes[0].children, 1);
    assert_eq!(nodes[1].parent, 0);
    assert_eq!(nodes[1].unsigned_value, 1);
    assert_eq!(nodes[2].integer, 42);
    let actual = metadata.all_data.offset + nodes[2].encoded.offset;
    assert_eq!(
        &frame[actual..actual + nodes[2].encoded.length],
        &[0x85, 1, 42]
    );
}
