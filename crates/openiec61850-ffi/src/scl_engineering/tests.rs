//! Native copied traversal, original IDs, client ownership and atomic output contracts.
use super::*;
mod inspection;
mod model;
mod operation;
mod path_arrays;
mod plans;
mod preparation;
mod projection;
mod publishing;
mod source_link;
mod source_path;
pub(super) fn config() -> OpenIec61850SclEngineeringConfig {
    OpenIec61850SclEngineeringConfig {
        core: OpenIec61850SclConfig {
            compatibility_policy: 0,
            edition: crate::OPENIEC61850_SCL_EDITION_2_1,
            reserved_0: [0; 6],
            max_document_octets: 1024 * 1024,
            max_depth: 64,
            max_attributes: 64,
            max_name_octets: 128,
            max_text_octets: 65536,
            max_ieds: 32,
            max_substations: 32,
            max_connected_ap_references: 32,
        },
        document_kind: 2,
        max_nodes: 4096,
    }
}
fn source() -> String {
    let source=include_str!("../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("</Server>","</Server><LN prefix=\"C\" lnClass=\"XCBR\" inst=\"1\" lnType=\"client\"><Inputs><ExtRef intAddr=\"непривязан &amp; A\"/><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\"/></Inputs></LN>")
        .replace("</DataTypeTemplates>","<LNodeType id=\"client\" lnClass=\"XCBR\"/></DataTypeTemplates>")
        .replace("</DataSet>","<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" fc=\"ST\"/></DataSet>")
        .replace("</LN0>","<GSEControl name=\"goose\" datSet=\"events\" confRev=\"1\" type=\"GOOSE\"/></LN0>")
        .replace("<IED name=", "<Communication><SubNetwork name=\"lan\" type=\"8-MMS\"><ConnectedAP iedName=\"TestIED\" apName=\"AP1\"><GSE ldInst=\"LD0\" cbName=\"goose\"><Address><P type=\"MAC-Address\">01-0C-CD-01-00-01</P></Address></GSE></ConnectedAP></SubNetwork></Communication><IED name=");
    format!("\u{feff}{source}")
}
fn bytes(source: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: source.as_ptr(),
        length: source.len(),
    }
}
fn create(source: &[u8]) -> *mut OpenIec61850SclEngineering {
    let mut handle = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config(),
                bytes(source),
                &raw mut handle,
                &raw mut info,
            )
        },
        0,
        "{info:?}; core failure: {:?}",
        EngineeringDocument::parse_with_validation_limits(
            source,
            openiec61850_scl::model::DocumentKind::Cid,
            openiec61850_scl::version::CompatibilityPolicy::Exact(
                openiec61850_scl::version::SclEdition::Edition2_1
            ),
            crate::scl::validation_limits(config().core),
            config().max_nodes
        )
        .err()
    );
    assert!(!handle.is_null());
    assert_eq!(info.diagnostic, 0);
    handle
}
fn entry(
    handle: *mut OpenIec61850SclEngineering,
    kind: u32,
    index: usize,
    subindex: usize,
) -> usize {
    let mut node = usize::MAX;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_entry_node(handle, kind, index, subindex, &raw mut node)
        },
        0
    );
    node
}
fn row(handle: *mut OpenIec61850SclEngineering, node: usize) -> OpenIec61850SclEngineeringNode {
    let mut out = OpenIec61850SclEngineeringNode::default();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_node(handle, node, &raw mut out) },
        0
    );
    out
}
fn text(handle: *mut OpenIec61850SclEngineering, node: usize, field: u32) -> Vec<u8> {
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_node_text(
                handle,
                node,
                field,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        },
        SMALL
    );
    let mut out = vec![0; required];
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_node_text(
                handle,
                node,
                field,
                out.as_mut_ptr(),
                out.len(),
                &raw mut required,
            )
        },
        0
    );
    out
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one complete graph fixture proves cross-table identity, source ownership and detached storage together"
)]
fn graph_keeps_original_source_ids_client_ownership_and_full_publisher_membership() {
    let mut input = source().into_bytes();
    let original = input.clone();
    let handle = create(&input);
    input.fill(0);
    drop(input);
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_info(handle, &raw mut info) },
        0
    );
    assert_eq!(
        (info.inputs, info.controls, info.data_sets, info.endpoints),
        (2, 2, 1, 1)
    );
    let unbound = entry(handle, 1, 0, 0);
    let bound = entry(handle, 1, 1, 0);
    assert_eq!(row(handle, unbound).input_state, 1);
    assert_eq!(row(handle, bound).input_state, 2);
    let owner = row(handle, bound).owner_node;
    assert_eq!(row(handle, owner).kind, 4);
    assert_eq!(row(handle, row(handle, owner).parent).kind, 2);
    assert_eq!(text(handle, owner, 0), b"LN");
    assert_eq!(row(handle, unbound).owner_node, owner);
    let set = entry(handle, 3, 0, 0);
    assert_eq!(row(handle, set).members, 2);
    assert_eq!(row(handle, set).kind, 6);
    assert_eq!(row(handle, row(handle, set).owner_node).kind, 3);
    for index in 0..2 {
        let member = entry(handle, 4, 0, index);
        assert_eq!(row(handle, member).kind, 7);
        assert_eq!(row(handle, member).related_node, set);
    }
    for index in 0..2 {
        let control = entry(handle, 2, index, 0);
        assert_eq!(row(handle, control).related_node, set);
    }
    let endpoint = entry(handle, 5, 0, 0);
    assert_eq!(
        row(handle, endpoint).related_node,
        row(handle, owner).parent
    );
    let wire = entry(handle, 6, 0, 0);
    assert_eq!(row(handle, endpoint).members, 1);
    assert_eq!(row(handle, wire).kind, 14);
    assert_eq!(row(handle, wire).related_node, entry(handle, 2, 1, 0));
    assert_eq!(row(handle, wire).endpoint, row(handle, endpoint).endpoint);
    let declared = row(handle, unbound);
    let mut decoded = Vec::new();
    for index in 0..declared.attributes {
        let mut output = [0; 64];
        let mut required = 99;
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_attribute_text(
                    handle,
                    unbound,
                    index,
                    2,
                    output.as_mut_ptr(),
                    64,
                    &raw mut required,
                )
            },
            0
        );
        decoded.extend_from_slice(&output[..required]);
    }
    assert_eq!(decoded, "непривязан & A".as_bytes());
    let mut opaque = 0;
    for node in 0..info.nodes {
        let metadata = row(handle, node);
        assert_eq!(
            text(handle, node, 2),
            original[metadata.source.offset..metadata.source.offset + metadata.source.length]
        );
        if metadata.flags & 1 != 0 {
            opaque += 1;
            assert_eq!(metadata.kind, 0);
            assert_eq!(metadata.owner_node, usize::MAX);
        }
        for index in 0..metadata.children {
            let mut child = usize::MAX;
            assert_eq!(
                unsafe { openiec61850_scl_engineering_child(handle, node, index, &raw mut child) },
                0
            );
            assert!(child > node);
            assert_eq!(row(handle, child).parent, node);
        }
    }
    assert!(opaque >= 2);
    let mut restored = vec![0; original.len()];
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source(
                handle,
                restored.as_mut_ptr(),
                restored.len(),
                &raw mut required,
            )
        },
        0
    );
    assert_eq!(restored, original);
    unsafe { openiec61850_scl_engineering_destroy(handle) };
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one shared graph and sentinels exercise related pointer, alias, capacity and index refusals"
)]
fn copied_graph_queries_preserve_outputs_on_index_pointer_capacity_and_alias_failures() {
    let input = source();
    let handle = create(input.as_bytes());
    let mut required = 99;
    let mut output = [0xa5; 8];
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source(handle, output.as_mut_ptr(), 8, &raw mut required)
        },
        SMALL
    );
    assert_eq!(required, input.len());
    assert_eq!(output, [0xa5; 8]);
    required = 99;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_node_text(
                handle,
                0,
                99,
                output.as_mut_ptr(),
                8,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_node_text(
                handle,
                usize::MAX,
                0,
                output.as_mut_ptr(),
                8,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_attribute_text(
                handle,
                0,
                usize::MAX,
                0,
                output.as_mut_ptr(),
                8,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(required, 99);
    assert_eq!(output, [0xa5; 8]);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source(handle, ptr::null_mut(), 8, &raw mut required)
        },
        ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source(
                handle,
                output.as_mut_ptr(),
                8,
                output.as_mut_ptr().cast(),
            )
        },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_scl_engineering_source(handle, handle.cast(), 1, &raw mut required) },
        ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source(handle, output.as_mut_ptr(), 8, ptr::null_mut())
        },
        ARGUMENT
    );
    let mut id = 77;
    for (kind, index, subindex) in [(0, 0, 0), (1, 99, 0), (1, 0, 1), (4, 0, 2), (6, 0, 1)] {
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_entry_node(handle, kind, index, subindex, &raw mut id)
            },
            ARGUMENT
        );
        assert_eq!(id, 77);
    }
    assert_eq!(
        unsafe { openiec61850_scl_engineering_node(handle, 0, handle.cast()) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_scl_engineering_info(ptr::null(), ptr::null_mut()) },
        ARGUMENT
    );
    assert_eq!(required, 99);
    assert_eq!(output, [0xa5; 8]);
    unsafe {
        openiec61850_scl_engineering_destroy(handle);
        openiec61850_scl_engineering_destroy(ptr::null_mut());
    };
}
#[test]
fn failed_creation_preserves_handle_and_arguments_and_never_publishes_partial_rows() {
    let input = source();
    let mut handle = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo {
        nodes: 77,
        ..Default::default()
    };
    let original = info;
    let mut cfg = config();
    cfg.core.reserved_0[0] = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                cfg,
                bytes(input.as_bytes()),
                &raw mut handle,
                &raw mut info,
            )
        },
        ARGUMENT
    );
    assert_eq!(info, original);
    assert!(handle.is_null());
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config(),
                bytes(input.as_bytes()),
                (&raw mut info).cast(),
                &raw mut info,
            )
        },
        ARGUMENT
    );
    assert_eq!(info, original);
    cfg = config();
    cfg.max_nodes = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                cfg,
                bytes(input.as_bytes()),
                &raw mut handle,
                &raw mut info,
            )
        },
        LIMIT
    );
    assert_eq!(info.nodes, 0);
    assert_eq!(info.diagnostic, 7);
    assert!(handle.is_null());
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config(),
                bytes(b"not XML"),
                &raw mut handle,
                &raw mut info,
            )
        },
        MALFORMED
    );
    assert_eq!(info.nodes, 0);
    assert_ne!(info.diagnostic, 0);
    assert!(handle.is_null());
    cfg = config();
    cfg.core.max_ieds = 1;
    let two = input.replace(
        "</IED>",
        "</IED><IED name=\"B\"><AccessPoint name=\"AP\"/></IED>",
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                cfg,
                bytes(two.as_bytes()),
                &raw mut handle,
                &raw mut info,
            )
        },
        LIMIT
    );
    assert_eq!(info.nodes, 0);
    assert_ne!(info.diagnostic, 0);
    assert!(handle.is_null());
}
#[test]
fn lexical_signature_and_xml_quota_diagnostics_remain_distinct() {
    let input = source();
    let mut handle = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    let mut cfg = config();
    cfg.core.max_attributes = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                cfg,
                bytes(input.as_bytes()),
                &raw mut handle,
                &raw mut info,
            )
        },
        LIMIT
    );
    assert_eq!(info.diagnostic, 7);
    assert_eq!(info.nodes, 0);
    assert!(handle.is_null());
    let doubled = format!("\u{feff}{input}");
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config(),
                bytes(doubled.as_bytes()),
                &raw mut handle,
                &raw mut info,
            )
        },
        MALFORMED
    );
    assert_eq!(
        info.source,
        OpenIec61850FrameSpan {
            offset: 3,
            length: 3
        }
    );
    assert!(handle.is_null());
    let buffered = input.replace("buffered=\"false\"", "buffered=\"true\"");
    let graph = create(buffered.as_bytes());
    let report = row(graph, entry(graph, 2, 0, 0));
    assert_eq!(report.flags & 8, 8);
    unsafe { openiec61850_scl_engineering_destroy(graph) };
}
#[test]
fn ambiguous_access_point_is_not_promoted_to_a_unique_endpoint_link() {
    let input = source().replace(
        "</AccessPoint>",
        "</AccessPoint><AccessPoint name=\"AP1\"/>",
    );
    let handle = create(input.as_bytes());
    let endpoint = row(handle, entry(handle, 5, 0, 0));
    assert_eq!(endpoint.related_node, usize::MAX);
    assert_eq!(endpoint.flags & 4, 4);
    unsafe { openiec61850_scl_engineering_destroy(handle) };
}
