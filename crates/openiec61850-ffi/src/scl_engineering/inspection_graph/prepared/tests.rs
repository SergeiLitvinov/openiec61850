//! Copied native instance sizing, ownership, exact group selection and atomic refusal.
use super::super::{
    OpenIec61850Bytes, OpenIec61850SclInspectionGraphConfig, OpenIec61850SclInspectionGraphNode,
    openiec61850_scl_inspection_graph_create, openiec61850_scl_inspection_graph_destroy,
    openiec61850_scl_inspection_graph_node,
};
use super::*;
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT,
    OpenIec61850SclInspectionConfig, OpenIec61850SclTypesConfig,
};
use std::ptr;
const SOURCE: &str =
    include_str!("../../../../../openiec61850-scl/tests/fixtures/v1/instance_navigation.cid");
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one complete batch exercises both output arrays and all atomic refusal cases"
)]
fn objref_batches_copy_qualified_targets_and_preserve_outputs_on_refusal() {
    let owner = Owner::new();
    let values = [
        "NavLD0/LLN0.Mod.stVal",
        "NavLD0/LLN0.Mod.cfg.sample(1)",
        "Other/LLN0.Mod",
        "",
        "not a model path",
        "NavLD0/LLN0$ST$Mod",
    ];
    let text = values.concat();
    let mut offset = 0;
    let requests: Vec<_> = values
        .iter()
        .map(|value| {
            let lexical = crate::OpenIec61850FrameSpan {
                offset,
                length: value.len(),
            };
            offset += value.len();
            OpenIec61850SclObjRefRequest {
                lexical,
                access_point: OpenIec61850SclInspectionNodeId {
                    document: 0,
                    index: usize::MAX,
                },
            }
        })
        .collect();
    let mut results = [OpenIec61850SclObjRefResult::default(); 6];
    let mut targets = [OpenIec61850SclObjRefTarget::default(); 6];
    let mut sizes = OpenIec61850SclObjRefSizes::default();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    let mut output = OpenIec61850SclObjRefOutput {
        results: results.as_mut_ptr(),
        result_capacity: 0,
        targets: targets.as_mut_ptr(),
        target_capacity: 0,
        required: &raw mut sizes,
        info: &raw mut info,
    };
    let run = |profile, control, output| unsafe {
        openiec61850_scl_inspection_types_resolve_objrefs(
            owner.0,
            profile,
            OpenIec61850Bytes {
                data: text.as_ptr(),
                length: text.len(),
            },
            requests.as_ptr(),
            requests.len(),
            control,
            output,
        )
    };
    assert_eq!(run(0, control(), output), SMALL);
    assert_eq!(
        sizes,
        OpenIec61850SclObjRefSizes {
            results: 6,
            targets: 2
        }
    );
    assert_eq!(results, [OpenIec61850SclObjRefResult::default(); 6]);
    output.result_capacity = results.len();
    output.target_capacity = targets.len();
    assert_eq!(run(0, control(), output), 0);
    assert_eq!(results.map(|row| row.state), [0, 0, 4, 1, 6, 5]);
    assert_eq!(
        (
            targets[1].kind,
            targets[1].count,
            targets[1].index,
            targets[1].has_index
        ),
        (8, 2, 1, 1)
    );
    assert_eq!(targets[0].node.document, owner.member(0).document);
    let before = (results, targets, sizes, info);
    assert_eq!(run(1, control(), output), ARGUMENT);
    assert_eq!((results, targets, sizes, info), before);
    let mut tiny = control();
    tiny.max_work_units = 1;
    assert_eq!(run(0, tiny, output), LIMIT);
    assert_eq!((results, targets, sizes), (before.0, before.1, before.2));
    let foreign = Owner::new();
    let mut bad = requests[0];
    bad.access_point = foreign.member(0);
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_resolve_objrefs(
                owner.0,
                0,
                OpenIec61850Bytes {
                    data: text.as_ptr(),
                    length: text.len(),
                },
                &raw const bad,
                1,
                control(),
                output,
            )
        },
        ARGUMENT
    );
    assert_eq!((results, targets, sizes), (before.0, before.1, before.2));
}
#[test]
fn scoped_reverse_copies_native_array_choices_and_rejects_duplicate_components() {
    let owner = Owner::new();
    let member = owner.member(7);
    let original = unsafe { &*owner.0 };
    let forward = original
        .shared
        .view()
        .fcda_instances_with_work(
            key(original, member).unwrap(),
            &[
                openiec61850_scl::engineering::inspection::InstanceArraySelection {
                    component: 1,
                    index: 1,
                },
            ],
            openiec61850_scl::engineering::inspection::InstanceValueSelection {
                setting_group: None,
                allow_template_defaults: true,
            },
            0,
            10,
            &mut openiec61850_scl::engineering::EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let value = id(original, forward.rows[0].selected_value.unwrap().index());
    let selections = [OpenIec61850SclInstanceReferenceSelection {
        declaration: member,
        component: 1,
        index: 1,
    }; 2];
    let mut rows = [OpenIec61850SclInstanceReference::default(); 32];
    let mut required = 0;
    let mut result = OpenIec61850SclInstanceReferenceResult::default();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    let output = OpenIec61850SclInstanceReferenceOutput {
        rows: rows.as_mut_ptr(),
        capacity: rows.len(),
        required: &raw mut required,
        result: &raw mut result,
        info: &raw mut info,
    };
    let run = |count, control| unsafe {
        openiec61850_scl_inspection_types_instance_references_scoped(
            owner.0,
            value,
            request(),
            selections.as_ptr(),
            count,
            control,
            output,
        )
    };
    assert_eq!(run(1, control()), 0);
    let exact = rows[..required]
        .iter()
        .find(|row| row.declaration == member)
        .unwrap();
    assert_eq!(
        (exact.matched_rows, exact.has_refusal, exact.path_diagnostic),
        (1, 0, 0)
    );
    let before = (rows, required, result, info);
    assert_eq!(run(2, control()), ARGUMENT);
    assert_eq!((rows, required, result, info), before);
    let mut tiny = control();
    tiny.max_work_units = 1;
    assert_eq!(run(1, tiny), LIMIT);
    assert_eq!((rows, required, result), (before.0, before.1, before.2));
}
fn control() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 64_000_000,
        timeout_ms: 0,
    }
}
fn create() -> (*mut OpenIec61850SclInspectionGraph, u64) {
    let core = crate::scl_engineering::tests::config().core;
    let config = OpenIec61850SclInspectionGraphConfig {
        inspection: OpenIec61850SclInspectionConfig {
            types: OpenIec61850SclTypesConfig {
                core,
                document_kind: 2,
                max_types_per_kind: 128,
                max_members: 4096,
                max_array_count: 1_000_000,
                max_initial_values: 4096,
            },
            max_diagnostics: 256,
            max_work: 4_000_000,
        },
        profile: 0,
        max_nodes: 4096,
        max_retained_bytes: 4 * 1024 * 1024,
    };
    let mut output = ptr::null_mut();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_create(
                config,
                OpenIec61850Bytes {
                    data: SOURCE.as_ptr(),
                    length: SOURCE.len(),
                },
                control(),
                &raw mut output,
                &raw mut info,
            )
        },
        0,
        "{info:?}"
    );
    (output, info.document)
}
fn request() -> OpenIec61850SclInstanceQuery {
    OpenIec61850SclInstanceQuery {
        offset: 0,
        limit: 32,
        setting_group: 0,
        has_setting_group: 0,
        allow_template_defaults: 1,
        choices: ptr::null(),
        choice_count: 0,
    }
}
struct Owner(*mut OpenIec61850SclInspectionTypes);
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            openiec61850_scl_inspection_types_destroy(self.0);
        }
    }
}
impl Owner {
    fn new() -> Self {
        let (graph, identity) = create();
        let mut output = ptr::null_mut();
        let mut result = OpenIec61850SclInspectionPreparationInfo::default();
        let mut info = OpenIec61850SclInspectionGraphInfo::default();
        assert_eq!(
            unsafe {
                openiec61850_scl_inspection_types_prepare(
                    graph,
                    OpenIec61850SclInspectionPreparationConfig {
                        declaration_profile: 0,
                        max_retained_bytes: 4 * 1024 * 1024,
                        max_query_records: 65536,
                        max_query_bytes: 4 * 1024 * 1024,
                    },
                    control(),
                    &raw mut output,
                    &raw mut result,
                    &raw mut info,
                )
            },
            0,
            "{info:?}"
        );
        assert_eq!(identity, result.document);
        unsafe {
            openiec61850_scl_inspection_graph_destroy(graph);
        }
        Self(output)
    }
    fn member(&self, index: usize) -> OpenIec61850SclInspectionNodeId {
        let document = unsafe { &*self.0 }.shared.document();
        let index = (0..document.node_count())
            .filter(|index| {
                let node = document.node(document.node_id(*index).unwrap()).unwrap();
                !node.opaque && node.name == "FCDA"
            })
            .nth(index)
            .unwrap();
        id(unsafe { &*self.0 }, index)
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one source-owner lifetime verifies copied buffers, independent graph ownership and exact groups"
)]
fn prepared_owner_keeps_original_graph_and_copied_source_instances_alive() {
    let owner = Owner::new();
    let member = owner.member(0);
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_graph(
                owner.0,
                control(),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    let mut node = OpenIec61850SclInspectionGraphNode::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                graph,
                member,
                control(),
                &raw mut node,
                &raw mut info,
            )
        },
        0
    );
    let mut required = OpenIec61850SclInstanceSizes::default();
    let mut result = OpenIec61850SclInstanceResult::default();
    let output = OpenIec61850SclInstanceOutput {
        rows: ptr::null_mut(),
        row_capacity: 0,
        traces: ptr::null_mut(),
        trace_capacity: 0,
        candidates: ptr::null_mut(),
        candidate_capacity: 0,
        text: ptr::null_mut(),
        text_capacity: 0,
        required: &raw mut required,
        result: &raw mut result,
        info: &raw mut info,
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                owner.0,
                member,
                request(),
                control(),
                output,
            )
        },
        SMALL
    );
    assert_eq!((required.rows, required.traces, required.text), (1, 2, 4));
    let mut rows = vec![OpenIec61850SclInstanceRow::default(); required.rows + 1];
    let mut traces = vec![OpenIec61850SclInstanceTrace::default(); required.traces];
    let mut text = vec![0xa5; required.text + 1];
    let output = OpenIec61850SclInstanceOutput {
        rows: rows.as_mut_ptr(),
        row_capacity: required.rows,
        traces: traces.as_mut_ptr(),
        trace_capacity: traces.len(),
        text: text.as_mut_ptr(),
        text_capacity: text.len(),
        ..output
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                owner.0,
                member,
                request(),
                control(),
                output,
            )
        },
        0
    );
    assert_eq!(
        (
            rows[0].state,
            rows[0].value_origin,
            rows[0].declaration_val_kind,
            rows[0].instance_val_kind
        ),
        (0, 1, 2, 3)
    );
    assert_eq!(&text[..4], b"true");
    assert_eq!(text[4], 0xa5);
    assert_eq!(rows[1], OpenIec61850SclInstanceRow::default());
    assert_eq!(traces[0].instance.document, member.document);
    let mut source = OpenIec61850SclInspectionGraphNode::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                graph,
                rows[0].selected_value,
                control(),
                &raw mut source,
                &raw mut info,
            )
        },
        0
    );
    assert!(
        SOURCE[source.source.offset..source.source.offset + source.source.length].contains("true")
    );
    let mut grouped = request();
    grouped.has_setting_group = 1;
    grouped.setting_group = 3;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                owner.0,
                member,
                grouped,
                control(),
                output,
            )
        },
        0
    );
    assert_eq!(rows[0].value_origin, 4);
    assert_eq!(required.text, 0);
    assert_eq!(rows[0].selected_value.index, usize::MAX);
    drop(owner);
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_graph_node(
                graph,
                member,
                control(),
                &raw mut node,
                &raw mut info,
            )
        },
        0
    );
    unsafe {
        openiec61850_scl_inspection_graph_destroy(graph);
    }
}
#[test]
fn invalid_foreign_quota_and_cancelled_instance_queries_preserve_caller_buffers() {
    let owner = Owner::new();
    let foreign = Owner::new();
    let member = owner.member(0);
    let mut rows = [OpenIec61850SclInstanceRow::default(); 2];
    let mut trace = [OpenIec61850SclInstanceTrace::default(); 8];
    let mut text = [0xa5; 64];
    let mut required = OpenIec61850SclInstanceSizes {
        rows: 77,
        traces: 88,
        candidates: 99,
        text: 111,
    };
    let mut result = OpenIec61850SclInstanceResult::default();
    let mut info = OpenIec61850SclInspectionGraphInfo::default();
    let output = OpenIec61850SclInstanceOutput {
        rows: rows.as_mut_ptr(),
        row_capacity: 2,
        traces: trace.as_mut_ptr(),
        trace_capacity: 8,
        candidates: ptr::null_mut(),
        candidate_capacity: 0,
        text: text.as_mut_ptr(),
        text_capacity: text.len(),
        required: &raw mut required,
        result: &raw mut result,
        info: &raw mut info,
    };
    let before = (rows, trace, text, required, result, info);
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                foreign.0,
                member,
                request(),
                control(),
                output,
            )
        },
        ARGUMENT
    );
    assert_eq!((rows, trace, text, required, result, info), before);
    let mut short = control();
    short.max_work_units = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                owner.0,
                member,
                request(),
                short,
                output,
            )
        },
        LIMIT
    );
    assert_eq!(
        (rows, trace, text, required, result),
        (before.0, before.1, before.2, before.3, before.4)
    );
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
    let mut stopped = control();
    stopped.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_inspection_types_fcda_instances(
                owner.0,
                member,
                request(),
                stopped,
                output,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(
        (rows, trace, text, required, result),
        (before.0, before.1, before.2, before.3, before.4)
    );
    assert_eq!(info.diagnostic, 8);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
    }
}
