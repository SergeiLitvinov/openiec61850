//! Original controlled graph/inventory and atomic copied-inspection contracts.
use super::*;
use crate::{
    OpenIec61850Bytes, OpenIec61850SclEngineering, OpenIec61850SclEngineeringConfig,
    OpenIec61850SclEngineeringInfo, OpenIec61850SclEngineeringNode,
    OpenIec61850SclEngineeringOperation, OpenIec61850SclInputInspection,
    OpenIec61850SclInputSelection, OpenIec61850SclInspectionControl,
    OpenIec61850SclInspectionOutput, OpenIec61850SclPathArraySelection,
    OpenIec61850SclPreparationControl, OpenIec61850SclPreparationResult,
    openiec61850_cancellation_create, openiec61850_cancellation_destroy,
    openiec61850_cancellation_request, openiec61850_scl_engineering_create_cancellable,
    openiec61850_scl_engineering_destroy, openiec61850_scl_engineering_inspect_inputs_cancellable,
    openiec61850_scl_engineering_inspect_inputs_paths_cancellable,
};
use core::mem;
use openiec61850_scl::engineering::EngineeringWork;
fn byte_span(data: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: data.as_ptr(),
        length: data.len(),
    }
}
fn operation() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 128_000_000,
        timeout_ms: 0,
    }
}
fn config() -> OpenIec61850SclEngineeringConfig {
    let mut config = super::config();
    config.document_kind = 3;
    config
}
fn source() -> &'static [u8] {
    include_bytes!("../../../../openiec61850-scl/tests/fixtures/v1/engineering_work.scd")
}
fn control() -> OpenIec61850SclInspectionControl {
    OpenIec61850SclInspectionControl {
        preparation: OpenIec61850SclPreparationControl {
            cancellation: ptr::null(),
            max_inputs: 65536,
            max_path_depth: 64,
            max_work_units: 128_000_000,
            max_member_checks: 16_000_000,
        },
        max_operation_work_units: 128_000_000,
        timeout_ms: 0,
    }
}
fn create_graph() -> *mut OpenIec61850SclEngineering {
    let mut out = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create_cancellable(
                config(),
                byte_span(source()),
                operation(),
                &raw mut out,
                &raw mut info,
            )
        },
        0,
        "{info:?}"
    );
    assert_eq!((info.inputs, info.controls, info.endpoints), (2, 3, 1));
    out
}
#[test]
fn native_inventory_cancels_at_every_checkpoint_and_refuses_final_budget_before_publication() {
    let graph = create_graph();
    let document = unsafe { view(graph).unwrap() }.document.clone();
    let mut total = 0;
    let mut cancelled = || {
        total += 1;
        false
    };
    let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
    rows::build(document.clone(), &mut work, config().core.max_depth).unwrap();
    let used = work.used();
    assert!(used > document.nodes.len() * mem::size_of::<OpenIec61850SclEngineeringNode>());
    for stop in 0..total {
        let mut calls = 0;
        let mut cancel = || {
            let hit = calls == stop;
            calls += 1;
            hit
        };
        let mut work = EngineeringWork::new(usize::MAX, &mut cancel);
        let result = rows::build(document.clone(), &mut work, config().core.max_depth);
        let Err(error) = result else {
            panic!("checkpoint {stop} published partial inventory")
        };
        assert!(error.is_cancelled());
        assert_eq!(calls, stop + 1);
    }
    // All graph/native phases share this quota; C publication adds the final checkpoint.
    let mut never = || false;
    let mut all = EngineeringWork::new(usize::MAX, &mut never);
    let document = EngineeringDocument::parse_with_work(
        source(),
        openiec61850_scl::model::DocumentKind::Scd,
        openiec61850_scl::version::CompatibilityPolicy::Exact(
            openiec61850_scl::version::SclEdition::Edition2_1,
        ),
        crate::scl::validation_limits(config().core),
        config().max_nodes,
        &mut all,
    )
    .unwrap();
    rows::build(document, &mut all, config().core.max_depth).unwrap();
    let mut unchanged = graph;
    let mut info = OpenIec61850SclEngineeringInfo::default();
    let limited = OpenIec61850SclEngineeringOperation {
        max_work_units: all.used(),
        ..operation()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create_cancellable(
                config(),
                byte_span(source()),
                limited,
                &raw mut unchanged,
                &raw mut info,
            )
        },
        4
    );
    assert_eq!(unchanged, graph);
    assert_eq!(info.diagnostic, 7);
    assert_eq!(info.nodes, 0);
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn graph_pre_cancel_and_invalid_arguments_preserve_existing_handle_and_expected_info() {
    let graph = create_graph();
    let mut out = graph;
    let mut info = OpenIec61850SclEngineeringInfo::default();
    let mut token = ptr::null_mut();
    unsafe {
        assert_eq!(openiec61850_cancellation_create(&raw mut token), 0);
        assert_eq!(openiec61850_cancellation_request(token), 0);
    }
    let stopped = OpenIec61850SclEngineeringOperation {
        cancellation: token,
        ..operation()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create_cancellable(
                config(),
                byte_span(source()),
                stopped,
                &raw mut out,
                &raw mut info,
            )
        },
        9
    );
    assert_eq!(out, graph);
    assert_eq!(info.diagnostic, 8);
    let saved = info;
    let invalid = OpenIec61850SclEngineeringOperation {
        max_work_units: 0,
        ..operation()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create_cancellable(
                config(),
                byte_span(source()),
                invalid,
                &raw mut out,
                &raw mut info,
            )
        },
        1
    );
    assert_eq!(info, saved);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create_cancellable(
                config(),
                byte_span(source()),
                operation(),
                &raw mut out,
                ptr::from_mut(&mut out).cast(),
            )
        },
        1
    );
    assert_eq!(out, graph);
    unsafe {
        openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}
fn sentinel() -> OpenIec61850SclInputInspection {
    OpenIec61850SclInputInspection {
        input: 55,
        source: OpenIec61850FrameSpan::default(),
        state: 55,
        issue: 55,
        control: 55,
        data_set: 55,
        member: 55,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One native snapshot must survive the complete copied-inspection query/cancel/quota/alias sequence"
)]
fn copied_inspection_query_success_cancel_quota_and_alias_are_atomic() {
    let graph = create_graph();
    let mut rows = [sentinel(); 3];
    let mut required = 99;
    let mut info = OpenIec61850SclPreparationResult {
        diagnostic: 55,
        ..Default::default()
    };
    let output = OpenIec61850SclInspectionOutput {
        rows: rows.as_mut_ptr(),
        capacity: 3,
        required: &raw mut required,
        result: &raw mut info,
    };
    let query = OpenIec61850SclInspectionOutput {
        rows: ptr::null_mut(),
        capacity: 0,
        ..output
    };
    unsafe {
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                control(),
                query
            ),
            5
        );
        assert_eq!(required, 2);
        assert_eq!(info.diagnostic, 55);
        assert_eq!(rows, [sentinel(); 3]);
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                control(),
                output
            ),
            0
        );
        assert_eq!((rows[0].state, rows[1].state), (1, 3));
        assert_eq!(rows[2], sentinel());
        let saved = rows;
        required = 99;
        let mut token = ptr::null_mut();
        assert_eq!(openiec61850_cancellation_create(&raw mut token), 0);
        assert_eq!(openiec61850_cancellation_request(token), 0);
        let mut cancelled = control();
        cancelled.preparation.cancellation = token;
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                cancelled,
                output
            ),
            9
        );
        assert_eq!(info.diagnostic, 1);
        assert_eq!(required, 99);
        assert_eq!(rows, saved);
        let limited = OpenIec61850SclInspectionControl {
            max_operation_work_units: 1,
            ..control()
        };
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                limited,
                output
            ),
            4
        );
        assert_eq!(info.diagnostic, 3);
        assert_eq!(required, 99);
        assert_eq!(rows, saved);
        let mut membership_limited = control();
        membership_limited.preparation.max_member_checks = 2;
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                membership_limited,
                output,
            ),
            4
        );
        assert_eq!(info.diagnostic, 3);
        let original = (&*graph).document().original();
        assert!(
            original[info.source.offset..info.source.offset + info.source.length]
                .starts_with(b"<FCDA")
        );
        assert_eq!(required, 99);
        assert_eq!(rows, saved);
        let copied_info = info;
        let alias = OpenIec61850SclInspectionOutput {
            result: output.required.cast(),
            ..output
        };
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                control(),
                alias
            ),
            1
        );
        assert_eq!(info, copied_info);
        assert_eq!(required, 99);
        let choices = output.result.cast::<OpenIec61850SclInputSelection>();
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                choices,
                1,
                control(),
                output
            ),
            1
        );
        assert_eq!(rows, saved);
        openiec61850_cancellation_destroy(token);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn copied_path_inspection_preserves_per_row_failures_and_rejects_invalid_dimensions() {
    let graph = super::create(include_bytes!(
        "../../../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid"
    ));
    let choices = [
        OpenIec61850SclPathArraySelection {
            input: 0,
            kind: 1,
            component: 1,
            index: 1,
        },
        OpenIec61850SclPathArraySelection {
            input: 0,
            kind: 2,
            component: 0,
            index: 2,
        },
        OpenIec61850SclPathArraySelection {
            input: 0,
            kind: 2,
            component: 1,
            index: 3,
        },
    ];
    let mut row = sentinel();
    let mut required = 99;
    let mut info = OpenIec61850SclPreparationResult::default();
    let output = OpenIec61850SclInspectionOutput {
        rows: &raw mut row,
        capacity: 1,
        required: &raw mut required,
        result: &raw mut info,
    };
    unsafe {
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
                graph,
                choices.as_ptr(),
                3,
                control(),
                output
            ),
            0
        );
        assert_eq!(row.state, 3);
        assert_eq!(required, 1);
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
                graph,
                ptr::null(),
                0,
                control(),
                output
            ),
            0
        );
        assert_eq!(row.state, 0);
        assert_eq!(row.issue, 14);
        assert!(row.source.length > 0);
        let saved = row;
        let saved_info = info;
        required = 99;
        let invalid = OpenIec61850SclPathArraySelection {
            kind: 3,
            ..choices[0]
        };
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
                graph,
                &raw const invalid,
                1,
                control(),
                output
            ),
            1
        );
        assert_eq!(row, saved);
        assert_eq!(info, saved_info);
        assert_eq!(required, 99);
        let alias = output.result.cast::<OpenIec61850SclPathArraySelection>();
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
                graph,
                alias,
                1,
                control(),
                output
            ),
            1
        );
        assert_eq!(row, saved);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn monotonic_deadlines_abort_graph_and_inspection_without_publishing_output() {
    // Source growth is outside the deadline; opaque elements exercise real parser checkpoints.
    let source = core::str::from_utf8(source()).unwrap().replacen(
        "</Private>",
        &format!("{}</Private>", "<x/>".repeat(65536)),
        1,
    );
    let mut config = config();
    config.max_nodes = 70000;
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    unsafe {
        let short = OpenIec61850SclEngineeringOperation {
            timeout_ms: 1,
            ..operation()
        };
        assert_eq!(
            openiec61850_scl_engineering_create_cancellable(
                config,
                byte_span(source.as_bytes()),
                short,
                &raw mut graph,
                &raw mut info
            ),
            4
        );
        assert_eq!(info.diagnostic, 9);
        assert!(graph.is_null());
        assert_eq!(info.nodes, 0);
        assert_eq!(
            openiec61850_scl_engineering_create_cancellable(
                config,
                byte_span(source.as_bytes()),
                operation(),
                &raw mut graph,
                &raw mut info
            ),
            0,
            "{info:?}"
        );
        let mut rows = [sentinel(); 2];
        let mut required = 99;
        let mut result = OpenIec61850SclPreparationResult::default();
        let output = OpenIec61850SclInspectionOutput {
            rows: rows.as_mut_ptr(),
            capacity: 2,
            required: &raw mut required,
            result: &raw mut result,
        };
        let short = OpenIec61850SclInspectionControl {
            timeout_ms: 1,
            ..control()
        };
        assert_eq!(
            openiec61850_scl_engineering_inspect_inputs_cancellable(
                graph,
                ptr::null(),
                0,
                short,
                output
            ),
            4
        );
        assert_eq!(result.diagnostic, 4);
        assert_eq!(rows, [sentinel(); 2]);
        assert_eq!(required, 99);
        assert!(result.source.offset + result.source.length <= source.len());
        openiec61850_scl_engineering_destroy(graph);
    }
}
