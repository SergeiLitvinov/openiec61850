//! Additive source navigation preserves copied outputs on invalid/global refusal.
use super::*;
fn operation() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 1_000_000,
        timeout_ms: 0,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one owned graph verifies atomic page buffers across success and refusal"
)]
fn source_candidate_pages_are_bounded_and_outputs_atomic() {
    let mut config = config();
    config.document_kind = 3;
    let source = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/source_links.scd");
    let source = source.replace(
        "iedName=\"A\" ldInst=\"LD1\" lnClass=\"LLN0\"",
        "iedName=\"None\" lnClass=\"LLN0\"",
    );
    let repeated =
        "<LDevice inst=\"LD1\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice>";
    let source = source.replacen(repeated, &repeated.repeat(3), 1);
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config,
                bytes(source.as_bytes()),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    let node = entry(graph, 4, 0, 0);
    let sentinel = OpenIec61850SclSourceLogicalNodePage {
        link: OpenIec61850SclSourceLogicalNode {
            declaration: 77,
            logical_node: 88,
            state: 99,
        },
        total: 55,
        copied: 66,
    };
    let mut page = sentinel;
    let mut rows = [usize::MAX; 2];
    for offset in [0, 1, 2, 3, usize::MAX] {
        let expected = unsafe { view(graph).unwrap() }
            .document
            .source_logical_node_candidates_with_work(
                node,
                offset,
                1,
                &mut openiec61850_scl::engineering::EngineeringWork::new(1_000_000, &mut || false),
            )
            .unwrap();
        rows.fill(usize::MAX);
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_source_logical_node_candidates(
                    graph,
                    node,
                    offset,
                    operation(),
                    OpenIec61850SclSourceLogicalNodeOutput {
                        rows: rows.as_mut_ptr(),
                        capacity: 1,
                        page: &raw mut page,
                        info: &raw mut info,
                    },
                )
            },
            0
        );
        assert_eq!(page.total, 3);
        assert_eq!(page.copied, expected.candidates.len());
        assert_eq!(page.link.state, 3);
        assert_eq!(page.link.logical_node, usize::MAX);
        assert_eq!(&rows[..page.copied], expected.candidates.as_slice());
        assert_eq!(rows[1], usize::MAX);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node_candidates(
                graph,
                node,
                0,
                operation(),
                OpenIec61850SclSourceLogicalNodeOutput {
                    rows: ptr::null_mut(),
                    capacity: 0,
                    page: &raw mut page,
                    info: &raw mut info,
                },
            )
        },
        0
    );
    assert_eq!((page.total, page.copied), (3, 0));
    page = sentinel;
    let mut short = operation();
    short.max_work_units = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node_candidates(
                graph,
                node,
                0,
                short,
                OpenIec61850SclSourceLogicalNodeOutput {
                    rows: rows.as_mut_ptr(),
                    capacity: 1,
                    page: &raw mut page,
                    info: &raw mut info,
                },
            )
        },
        LIMIT
    );
    assert_eq!(page, sentinel);
    assert_eq!(rows, [usize::MAX; 2]);
    assert_eq!(info.diagnostic, 7);
    let unchanged = info;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node_candidates(
                graph,
                node,
                0,
                operation(),
                OpenIec61850SclSourceLogicalNodeOutput {
                    rows: (&raw mut page).cast(),
                    capacity: 1,
                    page: &raw mut page,
                    info: &raw mut info,
                },
            )
        },
        ARGUMENT
    );
    assert_eq!(page, sentinel);
    assert_eq!(info, unchanged);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_request(token) },
        0
    );
    let mut stopped = operation();
    stopped.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node_candidates(
                graph,
                node,
                0,
                stopped,
                OpenIec61850SclSourceLogicalNodeOutput {
                    rows: rows.as_mut_ptr(),
                    capacity: 1,
                    page: &raw mut page,
                    info: &raw mut info,
                },
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(page, sentinel);
    assert_eq!(rows, [usize::MAX; 2]);
    assert_eq!(info.diagnostic, 8);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live graph checks result and diagnostic preservation across all refusal paths"
)]
fn original_source_links_are_scoped_and_global_failures_are_atomic() {
    let mut config = config();
    config.document_kind = 3;
    let mut graph = ptr::null_mut();
    let mut creation = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config,
                bytes(include_bytes!(
                    "../../../../openiec61850-scl/tests/fixtures/v1/source_links.scd"
                )),
                &raw mut graph,
                &raw mut creation,
            )
        },
        0,
        "{creation:?}"
    );
    let document = &unsafe { view(graph).unwrap() }.document;
    let fcda = entry(graph, 4, 0, 0);
    let expected = document
        .source_logical_node_with_work(
            fcda,
            &mut openiec61850_scl::engineering::EngineeringWork::new(1_000_000, &mut || false),
        )
        .unwrap();
    let sentinel = OpenIec61850SclSourceLogicalNode {
        declaration: 77,
        logical_node: 88,
        state: 99,
    };
    let mut result = sentinel;
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node(
                graph,
                fcda,
                operation(),
                &raw mut result,
                &raw mut info,
            )
        },
        0
    );
    assert_eq!(result.logical_node, expected.logical_node.unwrap());
    assert_eq!(result.state, 0);
    assert_eq!(row(graph, result.logical_node).kind, 3);
    let mut short = operation();
    short.max_work_units = 1;
    result = sentinel;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node(
                graph,
                fcda,
                short,
                &raw mut result,
                &raw mut info,
            )
        },
        LIMIT
    );
    assert_eq!(result, sentinel);
    assert_eq!(info.diagnostic, 7);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_request(token) },
        0
    );
    let mut cancelled = operation();
    cancelled.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node(
                graph,
                fcda,
                cancelled,
                &raw mut result,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(result, sentinel);
    assert_eq!(info.diagnostic, 8);
    let unchanged = info;
    for node in [document.nodes.len(), usize::MAX] {
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_source_logical_node(
                    graph,
                    node,
                    operation(),
                    &raw mut result,
                    &raw mut info,
                )
            },
            ARGUMENT
        );
        assert_eq!(result, sentinel);
        assert_eq!(info, unchanged);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_source_logical_node(
                graph,
                fcda,
                operation(),
                (&raw mut info).cast(),
                &raw mut info,
            )
        },
        ARGUMENT
    );
    assert_eq!(info, unchanged);
    for (node, expected) in document.nodes.iter().enumerate().filter_map(|(id, node)| {
        if node.opaque {
            Some((id, 4))
        } else if node.name == "LNode" && node.attribute("iedName") == Some("None") {
            Some((id, 1))
        } else {
            None
        }
    }) {
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_source_logical_node(
                    graph,
                    node,
                    operation(),
                    &raw mut result,
                    &raw mut info,
                )
            },
            0
        );
        assert_eq!(result.state, expected);
        assert_eq!(result.logical_node, usize::MAX);
    }
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}
