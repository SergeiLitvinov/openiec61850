//! Original graph generation, retained metadata and strict factory refusal contracts.
use super::*;
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850SclInputSelection,
    OpenIec61850SclMulticastInput, OpenIec61850SclMulticastInputs,
    OpenIec61850SclMulticastProjection, OpenIec61850SclReportInput, OpenIec61850SclReportInputs,
    OpenIec61850SclReportProjection, openiec61850_scl_multicast_inputs_create,
    openiec61850_scl_multicast_inputs_destroy, openiec61850_scl_multicast_inputs_projection,
    openiec61850_scl_report_inputs_create, openiec61850_scl_report_inputs_destroy,
    openiec61850_scl_report_inputs_projection,
};

pub(super) fn report_source() -> String {
    source()
        .replace(
            "doName=\"Mod\" daName=\"stVal\"/>",
            "doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/>",
        )
        .replace(
            "doName=\"Mod\" fc=\"ST\"/>",
            "doName=\"Mod\" daName=\"q\" fc=\"ST\"/>",
        )
        .replace(
            "</DOType>",
            "<DA name=\"q\" bType=\"Quality\" fc=\"ST\"/></DOType>",
        )
}
pub(super) fn multicast_source(goose: bool) -> String {
    if goose {
        return report_source()
            .replace(
                "serviceType=\"MMS\" srcCBName=\"report\"",
                "serviceType=\"GOOSE\" srcCBName=\"goose\"",
            )
            .replace(
                "name=\"goose\" datSet=",
                "name=\"goose\" appID=\"goose-stream\" datSet=",
            )
            .replace(
                "</P></Address>",
                "</P><P type=\"APPID\">1001</P><P type=\"VLAN-ID\">007</P></Address>",
            );
    }
    report_source().replace("doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"",
            "doName=\"Amp\" daName=\"mag.f\" serviceType=\"SMV\" srcCBName=\"sv\"")
        .replace("<DataSet name=\"events\">","<DataSet name=\"samples\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Amp\" daName=\"mag\" fc=\"MX\"/><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Amp\" daName=\"q\" fc=\"MX\"/></DataSet><DataSet name=\"events\">")
        .replace("</LN0>","<SampledValueControl name=\"sv\" smvID=\"sv-stream\" datSet=\"samples\" confRev=\"1\" nofASDU=\"1\" smpRate=\"4000\" smpMod=\"SmpPerSec\" multicast=\"true\"/></LN0>")
        .replace("<DO name=\"Mod\" type=\"sps\"/>","<DO name=\"Mod\" type=\"sps\"/><DO name=\"Amp\" type=\"measurement\"/>")
        .replace("</DataTypeTemplates>","<DOType id=\"measurement\" cdc=\"MV\"><DA name=\"mag\" bType=\"Struct\" type=\"analog\" fc=\"MX\"/><DA name=\"q\" bType=\"Quality\" fc=\"MX\"/></DOType><DAType id=\"analog\"><BDA name=\"f\" bType=\"FLOAT32\"/></DAType></DataTypeTemplates>")
        .replace("</ConnectedAP>","<SMV ldInst=\"LD0\" cbName=\"sv\"><Address><P type=\"MAC-Address\">01-0c-cd-04-00-01</P><P type=\"APPID\">4001</P><P type=\"VLAN-ID\">007</P></Address></SMV></ConnectedAP>")
}
fn selection(rows: &[usize]) -> OpenIec61850SclEngineeringSelection {
    OpenIec61850SclEngineeringSelection {
        rows: rows.as_ptr(),
        row_count: rows.len(),
        selections: ptr::null(),
        selection_count: 0,
    }
}
fn report(graph: *const OpenIec61850SclEngineering) -> *mut OpenIec61850SclReportInputs {
    let rows = [1];
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create(
                graph,
                selection(&rows),
                1,
                &raw mut plan,
            )
        },
        0
    );
    assert!(!plan.is_null());
    plan
}
fn multicast(graph: *const OpenIec61850SclEngineering) -> *mut OpenIec61850SclMulticastInputs {
    let rows = [1];
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_multicast_inputs_create(
                graph,
                selection(&rows),
                0,
                &raw mut plan,
            )
        },
        0
    );
    assert!(!plan.is_null());
    plan
}
#[test]
fn report_factory_keeps_original_rows_and_non_reusable_graph_origin() {
    let xml = report_source();
    let graph = create(xml.as_bytes());
    let foreign = create(xml.as_bytes());
    let plan = report(graph);
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, foreign) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let rows = [1];
    let mut legacy = ptr::null_mut();
    let input = OpenIec61850SclReportInput {
        xml: bytes(xml.as_bytes()),
        kind: bytes(b"cid"),
        edition: 21,
        rows: rows.as_ptr(),
        row_count: 1,
        selections: ptr::null(),
        selection_count: 0,
        instance: 1,
    };
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_create(input, &raw mut legacy) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(legacy, graph) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let source_node = entry(graph, 1, 1, 0);
    assert_eq!(row(graph, source_node).input, 1);
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    };
    let replacement = create(xml.as_bytes());
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, replacement) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let mut metadata = OpenIec61850SclReportProjection::default();
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_projection(plan, 0, &raw mut metadata) },
        0
    );
    assert_eq!(
        (
            metadata.input,
            metadata.member,
            metadata.inputs,
            metadata.members
        ),
        (1, 0, 1, 2)
    );
    unsafe {
        openiec61850_scl_engineering_destroy(replacement);
        openiec61850_scl_report_inputs_destroy(plan);
        openiec61850_scl_report_inputs_destroy(legacy);
    };
}
#[test]
fn goose_and_sv_factories_retain_origin_partition_named_projection_and_detached_state() {
    for goose in [true, false] {
        let xml = multicast_source(goose);
        let graph = create(xml.as_bytes());
        let foreign = create(xml.as_bytes());
        let plan = multicast(graph);
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_check_engineering(plan, graph) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_check_engineering(plan, foreign) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        let rows = [1];
        let mut legacy = ptr::null_mut();
        let input = OpenIec61850SclMulticastInput {
            xml: bytes(xml.as_bytes()),
            kind: bytes(b"cid"),
            edition: 21,
            rows: rows.as_ptr(),
            row_count: 1,
            selections: ptr::null(),
            selection_count: 0,
            endpoint: 0,
        };
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_create(input, &raw mut legacy) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_check_engineering(legacy, graph) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
            openiec61850_scl_engineering_destroy(foreign);
        };
        let mut metadata = OpenIec61850SclMulticastProjection::default();
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_projection(plan, 0, &raw mut metadata) },
            0
        );
        assert_eq!(
            (
                metadata.input,
                metadata.member,
                metadata.inputs,
                metadata.members
            ),
            (1, 0, 1, 2)
        );
        assert_eq!(metadata.protocol, if goose { 1 } else { 2 });
        assert_eq!(metadata.vlan_id, 7);
        assert_eq!(metadata.app_id, if goose { 0x1001 } else { 0x4001 });
        assert_eq!(metadata.components, usize::from(!goose));
        let replacement = create(xml.as_bytes());
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_check_engineering(plan, replacement) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        unsafe {
            openiec61850_scl_engineering_destroy(replacement);
            openiec61850_scl_multicast_inputs_destroy(plan);
            openiec61850_scl_multicast_inputs_destroy(legacy);
        };
    }
}
#[test]
fn factory_refusals_preserve_existing_outputs_and_origin_and_reject_invalid_array_choices() {
    let xml = report_source();
    let graph = create(xml.as_bytes());
    let plan = report(graph);
    let rows = [1];
    let mut out = plan;
    for selected in [&[0][..], &[1, 1][..], &[99][..]] {
        assert_ne!(
            unsafe {
                openiec61850_scl_engineering_report_inputs_create(
                    graph,
                    selection(selected),
                    1,
                    &raw mut out,
                )
            },
            0
        );
        assert_eq!(out, plan);
    }
    let mut input = selection(&rows);
    input.rows = ptr::null();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_report_inputs_create(graph, input, 1, &raw mut out) },
        ARGUMENT
    );
    assert_eq!(out, plan);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create(
                graph,
                selection(&[]),
                1,
                &raw mut out,
            )
        },
        ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create(
                graph,
                selection(&rows),
                1,
                graph.cast(),
            )
        },
        ARGUMENT
    );
    let choice = OpenIec61850SclInputSelection { input: 1, index: 0 };
    input = selection(&rows);
    input.selections = &raw const choice;
    input.selection_count = 1;
    assert_ne!(
        unsafe { openiec61850_scl_engineering_report_inputs_create(graph, input, 1, &raw mut out) },
        0
    );
    assert_eq!(out, plan);
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(plan, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(ptr::null(), graph) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_check_engineering(graph.cast(), graph) },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_report_inputs_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    };
}
#[test]
fn strict_factories_refuse_the_ambiguous_access_point_that_catalog_inspection_preserves() {
    let rows = [1];
    let xml = report_source().replace(
        "</AccessPoint>",
        "</AccessPoint><AccessPoint name=\"AP1\"/>",
    );
    let graph = create(xml.as_bytes());
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_report_inputs_create(
                graph,
                selection(&rows),
                1,
                &raw mut plan,
            )
        },
        MALFORMED
    );
    assert!(plan.is_null());
    let legacy = OpenIec61850SclReportInput {
        xml: bytes(xml.as_bytes()),
        kind: bytes(b"cid"),
        edition: 21,
        rows: rows.as_ptr(),
        row_count: 1,
        selections: ptr::null(),
        selection_count: 0,
        instance: 1,
    };
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_create(legacy, &raw mut plan) },
        MALFORMED
    );
    assert!(plan.is_null());
    unsafe { openiec61850_scl_engineering_destroy(graph) };
    for goose in [true, false] {
        let xml = multicast_source(goose).replace(
            "</AccessPoint>",
            "</AccessPoint><AccessPoint name=\"AP1\"/>",
        );
        let graph = create(xml.as_bytes());
        let mut plan = ptr::null_mut();
        assert_eq!(row(graph, entry(graph, 5, 0, 0)).flags & 4, 4);
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_multicast_inputs_create(
                    graph,
                    selection(&rows),
                    0,
                    &raw mut plan,
                )
            },
            MALFORMED
        );
        assert!(plan.is_null());
        let legacy = OpenIec61850SclMulticastInput {
            xml: bytes(xml.as_bytes()),
            kind: bytes(b"cid"),
            edition: 21,
            rows: rows.as_ptr(),
            row_count: 1,
            selections: ptr::null(),
            selection_count: 0,
            endpoint: 0,
        };
        assert_eq!(
            unsafe { openiec61850_scl_multicast_inputs_create(legacy, &raw mut plan) },
            MALFORMED
        );
        assert!(plan.is_null());
        unsafe { openiec61850_scl_engineering_destroy(graph) };
    }
}
#[test]
fn explicit_array_choices_keep_original_input_and_distinguish_indexed_fcda_from_payload_indexing() {
    let rows = [1];
    let choice = OpenIec61850SclInputSelection { input: 1, index: 1 };
    for indexed in [false, true] {
        let xml = report_source().replace(
            "name=\"stVal\" bType=\"BOOLEAN\"",
            "name=\"stVal\" bType=\"BOOLEAN\" count=\"2\"",
        );
        let xml = if indexed {
            xml.replace(
                "daName=\"stVal\" fc=\"ST\"/>",
                "daName=\"stVal\" fc=\"ST\" ix=\"1\"/>",
            )
        } else {
            xml
        };
        let graph = create(xml.as_bytes());
        let mut selected = selection(&rows);
        selected.selections = &raw const choice;
        selected.selection_count = 1;
        let mut plan = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_report_inputs_create(graph, selected, 1, &raw mut plan)
            },
            0
        );
        let mut metadata = OpenIec61850SclReportProjection::default();
        assert_eq!(
            unsafe { openiec61850_scl_report_inputs_projection(plan, 0, &raw mut metadata) },
            0
        );
        assert_eq!(
            (
                metadata.input,
                metadata.array_index,
                metadata.has_array_index
            ),
            (1, 1, 1)
        );
        assert_eq!(metadata.has_payload_index, u8::from(!indexed));
        assert_eq!(metadata.payload_index, u32::from(!indexed));
        assert_eq!(
            unsafe { openiec61850_scl_report_inputs_check_engineering(plan, graph) },
            0
        );
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
            openiec61850_scl_report_inputs_destroy(plan);
        };
    }
}
