//! Hosted C ABI resource acceptance on an explicitly sized worker stack.
use super::measured_allocations;
use openiec61850_ffi::*;
use std::{mem, ptr, thread};

const SOURCE: &[u8] =
    include_bytes!("../../../openiec61850-scl/tests/fixtures/v1/engineering_work.scd");
const STACK: usize = 512 * 1024;

#[test]
fn preparation_and_copied_inspection_fit_the_host_budgets() {
    thread::Builder::new()
        .stack_size(STACK)
        .spawn(profile)
        .unwrap()
        .join()
        .unwrap();
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn profile() {
    let config = OpenIec61850SclEngineeringConfig {
        document_kind: 3,
        max_nodes: 4096,
        core: OpenIec61850SclConfig {
            compatibility_policy: 0,
            edition: OPENIEC61850_SCL_EDITION_2_1,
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
    };
    let operation = OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 1_000_000,
        timeout_ms: 0,
    };
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    let (status, _, graph_bytes) = measured_allocations(|| unsafe {
        openiec61850_scl_engineering_create_cancellable(
            config,
            OpenIec61850Bytes {
                data: SOURCE.as_ptr(),
                length: SOURCE.len(),
            },
            operation,
            &raw mut graph,
            &raw mut info,
        )
    });
    assert_eq!(status, 0);
    assert_eq!(info.inputs, 2);
    assert!(graph_bytes <= 1024 * 1024, "{graph_bytes}");
    let control = OpenIec61850SclInspectionControl {
        preparation: OpenIec61850SclPreparationControl {
            cancellation: ptr::null(),
            max_inputs: 4096,
            max_path_depth: 64,
            max_work_units: 1_000_000,
            max_member_checks: 100_000,
        },
        max_operation_work_units: 1_000_000,
        timeout_ms: 0,
    };
    let sentinel = OpenIec61850SclInputInspection {
        input: usize::MAX,
        source: Default::default(),
        state: 99,
        issue: 99,
        control: usize::MAX,
        data_set: usize::MAX,
        member: usize::MAX,
    };
    let mut rows = [sentinel; 2];
    let mut required = usize::MAX;
    let mut result = OpenIec61850SclPreparationResult::default();
    let output = OpenIec61850SclInspectionOutput {
        rows: rows.as_mut_ptr(),
        capacity: rows.len(),
        required: &raw mut required,
        result: &raw mut result,
    };
    let insufficient = OpenIec61850SclInspectionControl {
        max_operation_work_units: mem::size_of_val(&rows) + 1,
        ..control
    };
    let terminal = vec![OpenIec61850SclInputSelection { input: 0, index: 0 }; 4096];
    let paths = vec![
        OpenIec61850SclPathArraySelection {
            input: 0,
            kind: 1,
            component: 0,
            index: 0
        };
        4096 * 64
    ];
    for path in [false, true] {
        let (status, _, bytes) = measured_allocations(|| unsafe {
            if path {
                openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
                    graph,
                    paths.as_ptr(),
                    paths.len(),
                    insufficient,
                    output,
                )
            } else {
                openiec61850_scl_engineering_inspect_inputs_cancellable(
                    graph,
                    terminal.as_ptr(),
                    terminal.len(),
                    insufficient,
                    output,
                )
            }
        });
        assert_eq!((status, result.diagnostic), (4, 3));
        assert_eq!((rows, required), ([sentinel; 2], usize::MAX));
        assert!(bytes <= 1024, "{bytes}");
        eprintln!("selection refusal paths={path}: {bytes} requested bytes");
    }
    let (status, _, copy_bytes) = measured_allocations(|| unsafe {
        openiec61850_scl_engineering_inspect_inputs_cancellable(
            graph,
            ptr::null(),
            0,
            control,
            output,
        )
    });
    assert_eq!((status, required, result.inputs), (0, 2, 2));
    assert_eq!(rows.map(|row| row.state), [1, 3]);
    assert!(copy_bytes <= 256 * 1024, "{copy_bytes}");
    let selected = [1usize];
    let selection = OpenIec61850SclEngineeringSelection {
        rows: selected.as_ptr(),
        row_count: 1,
        selections: ptr::null(),
        selection_count: 0,
    };
    let mut plan = ptr::null_mut();
    let (status, _, plan_bytes) = measured_allocations(|| unsafe {
        openiec61850_scl_engineering_report_inputs_create_cancellable(
            graph,
            selection,
            1,
            control.preparation,
            &raw mut plan,
            &raw mut result,
        )
    });
    assert_eq!((status, result.inputs), (0, 1));
    assert!(plan_bytes <= 256 * 1024, "{plan_bytes}");
    unsafe { openiec61850_scl_report_inputs_destroy(plan) };
    eprintln!(
        "graph={graph_bytes} copied={copy_bytes} plan={plan_bytes} requested bytes, stack={STACK}"
    );
    unsafe { openiec61850_scl_engineering_destroy(graph) };
}
