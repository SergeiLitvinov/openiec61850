//! Native path-array ownership, metadata, output preservation and graph provenance.
use super::*;
use crate::{
    OpenIec61850SclMulticastInputs, OpenIec61850SclReportInputs,
    openiec61850_scl_multicast_inputs_destroy, openiec61850_scl_report_inputs_destroy,
};

fn source() -> &'static str {
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid")
}
fn choices() -> [OpenIec61850SclPathArraySelection; 3] {
    [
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
    ]
}
fn selection(
    rows: &[usize],
    choices: &[OpenIec61850SclPathArraySelection],
) -> OpenIec61850SclEngineeringPathSelection {
    OpenIec61850SclEngineeringPathSelection {
        rows: rows.as_ptr(),
        row_count: rows.len(),
        arrays: choices.as_ptr(),
        array_count: choices.len(),
    }
}
#[test]
fn report_path_indices_are_copied_and_refusals_preserve_outputs() {
    let graph = create(source().as_bytes());
    let foreign = create(source().as_bytes());
    let rows = [0];
    let mut choices = choices();
    let mut plan: *mut OpenIec61850SclReportInputs = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create_paths(
                graph,
                selection(&rows, &choices),
                1,
                &raw mut plan,
            )
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, foreign) },
        crate::OPENIEC61850_STATUS_INVALID_STATE
    );
    choices[0].index = 99; // Plan owns its original choices.
    let mut metadata = OpenIec61850SclArrayProjection::default();
    for (step, (position, count, index)) in
        [(1, 2, 1), (2, 3, 2), (3, 4, 3)].into_iter().enumerate()
    {
        assert_eq!(
            unsafe {
                openiec61850_scl_report_inputs_array_projection(plan, 0, step, &raw mut metadata)
            },
            0
        );
        assert_eq!(
            (
                metadata.steps,
                metadata.has_step,
                metadata.before_component,
                metadata.count,
                metadata.index
            ),
            (3, 1, position, count, index)
        );
    }
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_array_projection(plan, 0, 3, &raw mut metadata) },
        ARGUMENT
    );
    assert_eq!(metadata.index, 3);
    let mut refused = plan;
    assert_ne!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create_paths(
                graph,
                selection(&rows, &choices),
                1,
                &raw mut refused,
            )
        },
        0
    );
    assert_eq!(refused, plan);
    choices[0].kind = 77;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create_paths(
                graph,
                selection(&rows, &choices),
                1,
                &raw mut refused,
            )
        },
        ARGUMENT
    );
    assert_eq!(refused, plan);
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_array_projection(plan, 0, 0, plan.cast()) },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    }
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_array_projection(plan, 0, 0, &raw mut metadata) },
        0
    );
    assert_eq!(metadata.index, 1);
    unsafe {
        openiec61850_scl_report_inputs_destroy(plan);
    }
}
#[test]
fn multicast_path_plan_uses_the_same_graph_and_array_metadata() {
    let source=source().replace("serviceType=\"MMS\"", "serviceType=\"GOOSE\"")
        .replace("<ReportControl name=\"report\" datSet=\"events\" confRev=\"1\" buffered=\"false\" indexed=\"true\"><RptEnabled max=\"1\"/></ReportControl>",
                 "<GSEControl name=\"report\" datSet=\"events\" confRev=\"1\" type=\"GOOSE\" appID=\"array-stream\"/>")
        .replace("<IED name=", "<Communication><SubNetwork name=\"lan\" type=\"8-MMS\"><ConnectedAP iedName=\"TestIED\" apName=\"AP1\"><GSE ldInst=\"LD0\" cbName=\"report\"><Address><P type=\"MAC-Address\">01-0c-cd-01-00-01</P><P type=\"APPID\">1001</P></Address></GSE></ConnectedAP></SubNetwork></Communication><IED name=");
    let graph = create(source.as_bytes());
    let rows = [0];
    let choices = choices();
    let mut plan: *mut OpenIec61850SclMulticastInputs = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_multicast_inputs_create_paths(
                graph,
                selection(&rows, &choices),
                0,
                &raw mut plan,
            )
        },
        0
    );
    let mut metadata = OpenIec61850SclArrayProjection::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_inputs_array_projection(plan, 0, 2, &raw mut metadata)
        },
        0
    );
    assert_eq!(
        (metadata.before_component, metadata.count, metadata.index),
        (3, 4, 3)
    );
    assert_eq!(
        unsafe { openiec61850_scl_multicast_inputs_check_engineering(plan, graph) },
        0
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_multicast_inputs_destroy(plan);
    }
}
#[test]
fn indexed_root_with_no_remaining_intermediate_arrays_has_metadata_without_fake_step() {
    let source = source()
        .replace(
            "name=\"bank\" type=\"bank\" count=\"2\"",
            "name=\"bank\" type=\"bank\"",
        )
        .replace(
            "name=\"values\" bType=\"Struct\" type=\"value\" count=\"4\"",
            "name=\"values\" bType=\"Struct\" type=\"value\"",
        )
        .replace(
            "doName=\"Mod\" fc=",
            "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
        );
    let graph = create(source.as_bytes());
    let rows = [0];
    let choices = [choices()[1]];
    let mut plan: *mut OpenIec61850SclReportInputs = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create_paths(
                graph,
                selection(&rows, &choices),
                1,
                &raw mut plan,
            )
        },
        0
    );
    let mut metadata = OpenIec61850SclArrayProjection::default();
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_array_projection(plan, 0, 0, &raw mut metadata) },
        0
    );
    assert_eq!(
        (
            metadata.steps,
            metadata.has_step,
            metadata.has_indexed_count,
            metadata.indexed_count
        ),
        (0, 0, 1, 3)
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_report_inputs_destroy(plan);
    }
}
