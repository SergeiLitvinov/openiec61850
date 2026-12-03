//! Public copied ABI parity, atomic buffers and nonreused document generations.
use super::*;
use crate::OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT;
#[test]
fn generations_never_wrap_and_contention_control_remains_cooperative() {
    let counter = AtomicU64::new(u64::MAX - 1);
    assert_eq!(
        next_identity(&counter, &mut EngineeringWork::new(10, &mut || false)).unwrap(),
        u64::MAX - 1
    );
    assert_eq!(
        next_identity(&counter, &mut EngineeringWork::new(10, &mut || false))
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    let available = AtomicU64::new(10);
    assert!(
        next_identity(&available, &mut EngineeringWork::new(10, &mut || true))
            .unwrap_err()
            .is_cancelled()
    );
    assert_eq!(available.load(Ordering::Relaxed), 10);
}
const SOURCE: &str =
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/inspection_links.scd");
fn config() -> OpenIec61850SclInspectionGraphConfig {
    let core = crate::scl_engineering::tests::config().core;
    OpenIec61850SclInspectionGraphConfig {
        inspection: OpenIec61850SclInspectionConfig {
            types: crate::OpenIec61850SclTypesConfig {
                core,
                document_kind: 3,
                max_types_per_kind: 128,
                max_members: 4096,
                max_array_count: 1024,
                max_initial_values: 4096,
            },
            max_diagnostics: 128,
            max_work: 1_000_000,
        },
        profile: 0,
        max_nodes: 4096,
        max_retained_bytes: 4 * 1024 * 1024,
    }
}
fn control() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 32_000_000,
        timeout_ms: 0,
    }
}
struct Graph(
    *mut OpenIec61850SclInspectionGraph,
    OpenIec61850SclInspectionGraphInfo,
);
impl Graph {
    fn new() -> Self {
        let mut graph = ptr::null_mut();
        let mut info = OpenIec61850SclInspectionGraphInfo::default();
        assert_eq!(
            unsafe {
                openiec61850_scl_inspection_graph_create(
                    config(),
                    OpenIec61850Bytes {
                        data: SOURCE.as_ptr(),
                        length: SOURCE.len(),
                    },
                    control(),
                    &raw mut graph,
                    &raw mut info,
                )
            },
            0,
            "{info:?}"
        );
        Self(graph, info)
    }
    fn id(&self, name: &str) -> OpenIec61850SclInspectionNodeId {
        let graph = unsafe { &*self.0 };
        let index = (0..graph.document.node_count())
            .find(|index| {
                let node = graph
                    .document
                    .node(graph.document.node_id(*index).unwrap())
                    .unwrap();
                node.name == name && !node.opaque
            })
            .unwrap();
        copied_id(graph, index)
    }
}
impl Drop for Graph {
    fn drop(&mut self) {
        unsafe {
            openiec61850_scl_inspection_graph_destroy(self.0);
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one owned graph lifetime verifies replacement generations and unchanged text buffers"
)]
fn copied_nodes_source_text_and_foreign_replaced_document_ids() {
    let first = Graph::new();
    let second = Graph::new();
    assert_ne!(first.1.document, second.1.document);
    let id = first.id("LNode");
    let mut row = OpenIec61850SclInspectionGraphNode::default();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                first.0,
                id,
                control(),
                &raw mut row,
                &raw mut info,
            )
        },
        0
    );
    let original = row;
    let unchanged = info;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                second.0,
                id,
                control(),
                &raw mut row,
                &raw mut info,
            )
        },
        ARGUMENT
    );
    assert_eq!(row, original);
    assert_eq!(info, unchanged);
    drop(first);
    let replacement = Graph::new();
    assert_ne!(replacement.1.document, id.document);
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                replacement.0,
                id,
                control(),
                &raw mut row,
                &raw mut info,
            )
        },
        ARGUMENT
    );
    assert_eq!(row, original);
    let id = replacement.id("LNode");
    let mut bytes = [0xa5; 16];
    let mut required = 77;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node_text(
                replacement.0,
                id,
                3,
                control(),
                OpenIec61850SclInspectionTextOutput {
                    data: bytes.as_mut_ptr(),
                    capacity: 1,
                    required: &raw mut required,
                    info: &raw mut info,
                },
            )
        },
        SMALL
    );
    assert_eq!(required, b"s:LNode".len());
    assert_eq!(bytes, [0xa5; 16]);
    assert_eq!(info, unchanged);
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node_text(
                replacement.0,
                id,
                3,
                control(),
                OpenIec61850SclInspectionTextOutput {
                    data: bytes.as_mut_ptr(),
                    capacity: bytes.len(),
                    required: &raw mut required,
                    info: &raw mut info,
                },
            )
        },
        0
    );
    assert_eq!(&bytes[..required], b"s:LNode");
    assert_eq!(bytes[required], 0xa5);
    let before = bytes;
    let count = required;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node_text(
                replacement.0,
                id,
                99,
                control(),
                OpenIec61850SclInspectionTextOutput {
                    data: bytes.as_mut_ptr(),
                    capacity: bytes.len(),
                    required: &raw mut required,
                    info: &raw mut info,
                },
            )
        },
        ARGUMENT
    );
    assert_eq!(bytes, before);
    assert_eq!(required, count);
    assert_eq!(info, unchanged);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live document checks successful pages followed by late quota, overlap and cancellation refusal"
)]
fn forward_reverse_pages_match_rust_and_late_refusal_publishes_nothing() {
    let graph = Graph::new();
    let id = graph.id("LNode");
    let native = unsafe { &*graph.0 };
    let mut result = OpenIec61850SclInspectionLinkResult::default();
    let mut rows = [OpenIec61850SclInspectionNodeId {
        document: 77,
        index: 88,
    }; 2];
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_source_links(
                graph.0,
                id,
                0,
                control(),
                OpenIec61850SclInspectionLinkOutput {
                    rows: rows.as_mut_ptr(),
                    capacity: 1,
                    result: &raw mut result,
                    info: &raw mut info,
                },
            )
        },
        0
    );
    assert_eq!((result.state, result.total, result.copied), (0, 1, 1));
    assert_eq!(rows[0], result.logical_node);
    assert_eq!(rows[1].document, 77);
    let mut back = [OpenIec61850SclInspectionReference::default(); 3];
    let mut summary = OpenIec61850SclInspectionReferenceResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_source_references(
                graph.0,
                result.logical_node,
                0,
                control(),
                OpenIec61850SclInspectionReferenceOutput {
                    rows: back.as_mut_ptr(),
                    capacity: 3,
                    result: &raw mut summary,
                    info: &raw mut info,
                },
            )
        },
        0
    );
    assert_eq!((summary.total, summary.copied), (2, 2));
    assert_eq!(back[0].declaration, id);
    let mut never = || false;
    let mut work = EngineeringWork::new(usize::MAX, &mut never);
    native
        .document
        .source_links_with_work(key(native, id).unwrap(), 0, 1, &mut work)
        .unwrap();
    let mut short = control();
    short.max_work_units = work.used();
    let before = result;
    let old_rows = rows;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_source_links(
                graph.0,
                id,
                0,
                short,
                OpenIec61850SclInspectionLinkOutput {
                    rows: rows.as_mut_ptr(),
                    capacity: 1,
                    result: &raw mut result,
                    info: &raw mut info,
                },
            )
        },
        LIMIT
    );
    assert_eq!(result, before);
    assert_eq!(rows, old_rows);
    assert_eq!(info.diagnostic, 7);
    let old_info = info;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_source_links(
                graph.0,
                id,
                0,
                control(),
                OpenIec61850SclInspectionLinkOutput {
                    rows: (&raw mut result).cast(),
                    capacity: 1,
                    result: &raw mut result,
                    info: &raw mut info,
                },
            )
        },
        ARGUMENT
    );
    assert_eq!(result, before);
    assert_eq!(info, old_info);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_request(token) },
        0
    );
    let mut stopped = control();
    stopped.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_source_links(
                graph.0,
                id,
                0,
                stopped,
                OpenIec61850SclInspectionLinkOutput {
                    rows: rows.as_mut_ptr(),
                    capacity: 1,
                    result: &raw mut result,
                    info: &raw mut info,
                },
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(result, before);
    assert_eq!(rows, old_rows);
    assert_eq!(info.diagnostic, 8);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
    }
}
#[test]
fn failed_construction_preserves_handle_and_legacy_evidence_stays_unknown() {
    let original = Graph::new();
    let mut output = original.0;
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    let mut bounded = config();
    bounded.max_retained_bytes = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_create(
                bounded,
                OpenIec61850Bytes {
                    data: SOURCE.as_ptr(),
                    length: SOURCE.len(),
                },
                control(),
                &raw mut output,
                &raw mut info,
            )
        },
        LIMIT
    );
    assert_eq!(output, original.0);
    assert_eq!(info.diagnostic, 7);
    let source = SOURCE
        .replace("xmlns:s=\"http://www.iec.ch/61850/2003/SCL\"", "")
        .replace("<s:", "<")
        .replace("</s:", "</");
    let mut legacy = config();
    legacy.profile = 1;
    legacy.inspection.types.core.edition = 0;
    let mut graph = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_create(
                legacy,
                OpenIec61850Bytes {
                    data: source.as_ptr(),
                    length: source.len(),
                },
                control(),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    assert_eq!(info.edition, 0);
    assert_eq!(info.profile, 1);
    assert!(info.diagnostics > 0);
    unsafe {
        openiec61850_scl_inspection_graph_destroy(graph);
    }
}
