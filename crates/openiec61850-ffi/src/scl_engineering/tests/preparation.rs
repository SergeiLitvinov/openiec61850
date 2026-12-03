//! Shared native cancellation/quotas preserve published output and original provenance.
use super::*;
use crate::*;
fn control() -> OpenIec61850SclPreparationControl {
    OpenIec61850SclPreparationControl {
        cancellation: ptr::null(),
        max_inputs: 65536,
        max_path_depth: 64,
        max_work_units: 128_000_000,
        max_member_checks: 16_000_000,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Preserve one original plan across the complete native cancellation/quota/alias refusal sequence"
)]
fn report_cancellation_quota_alias_and_argument_failures_preserve_original_plan() {
    let source=include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("<DataSet", r#"<Inputs><ExtRef serviceType="MMS" srcCBName="report" iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal"/></Inputs><DataSet"#);
    let graph = create(source.as_bytes());
    let rows = [0];
    let selection = OpenIec61850SclEngineeringSelection {
        rows: rows.as_ptr(),
        row_count: 1,
        selections: ptr::null(),
        selection_count: 0,
    };
    let mut plan = ptr::null_mut();
    let mut info = OpenIec61850SclPreparationResult::default();
    unsafe {
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_cancellable(
                graph,
                selection,
                1,
                control(),
                &raw mut plan,
                &raw mut info
            ),
            0
        );
        assert_eq!(info.inputs, 1);
        let original = plan;
        let mut token = ptr::null_mut();
        assert_eq!(openiec61850_cancellation_create(&raw mut token), 0);
        assert_eq!(openiec61850_cancellation_request(token), 0);
        let cancelled = OpenIec61850SclPreparationControl {
            cancellation: token,
            ..control()
        };
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_cancellable(
                graph,
                selection,
                1,
                cancelled,
                &raw mut plan,
                &raw mut info
            ),
            9
        );
        assert_eq!(plan, original);
        assert_eq!(info.diagnostic, 1);
        assert_eq!(info.inputs, 0);
        assert_eq!(
            openiec61850_scl_report_inputs_check_engineering(plan, graph),
            0
        );
        let small = OpenIec61850SclPreparationControl {
            max_work_units: 1,
            ..control()
        };
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_cancellable(
                graph,
                selection,
                1,
                small,
                &raw mut plan,
                &raw mut info
            ),
            4
        );
        assert_eq!(info.diagnostic, 3);
        assert_eq!(plan, original);
        let saved = info;
        let invalid = OpenIec61850SclPreparationControl {
            max_inputs: 0,
            ..control()
        };
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_cancellable(
                graph,
                selection,
                1,
                invalid,
                &raw mut plan,
                &raw mut info
            ),
            1
        );
        assert_eq!(info, saved);
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_cancellable(
                graph,
                selection,
                1,
                control(),
                &raw mut plan,
                ptr::from_mut(&mut plan).cast()
            ),
            1
        );
        assert_eq!(plan, original);
        openiec61850_cancellation_destroy(token);
        openiec61850_scl_report_inputs_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Compare terminal and explicit-array native lifecycle with one shared source/provenance fixture"
)]
fn multicast_terminal_and_path_constructors_share_controlled_original_engine() {
    let original = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid");
    for arrays in [false, true] {
        let mut source=original.replace("serviceType=\"MMS\"","serviceType=\"GOOSE\"")
            .replace("<ReportControl name=\"report\" datSet=\"events\" confRev=\"1\" buffered=\"false\" indexed=\"true\"><RptEnabled max=\"1\"/></ReportControl>","<GSEControl name=\"report\" datSet=\"events\" confRev=\"1\" type=\"GOOSE\"/>")
            .replace("<IED name=","<Communication><SubNetwork name=\"lan\" type=\"8-MMS\"><ConnectedAP iedName=\"TestIED\" apName=\"AP1\"><GSE ldInst=\"LD0\" cbName=\"report\"><Address><P type=\"MAC-Address\">01-0c-cd-01-00-01</P><P type=\"APPID\">1001</P></Address></GSE></ConnectedAP></SubNetwork></Communication><IED name=");
        if !arrays {
            source = source
                .replace(" count=\"2\"", "")
                .replace(" count=\"3\"", "")
                .replace(" count=\"4\"", "")
                .replace(
                    "doName=\"Mod\" fc=",
                    "doName=\"Mod.bank\" daName=\"settings\" fc=",
                );
        }
        let graph = create(source.as_bytes());
        let rows = [0];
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
        let selected = OpenIec61850SclEngineeringSelection {
            rows: rows.as_ptr(),
            row_count: 1,
            selections: ptr::null(),
            selection_count: 0,
        };
        let paths = OpenIec61850SclEngineeringPathSelection {
            rows: rows.as_ptr(),
            row_count: 1,
            arrays: choices.as_ptr(),
            array_count: 3,
        };
        let mut plan = ptr::null_mut();
        let mut info = OpenIec61850SclPreparationResult::default();
        unsafe {
            let result = if arrays {
                openiec61850_scl_engineering_multicast_inputs_create_paths_cancellable(
                    graph,
                    paths,
                    0,
                    control(),
                    &raw mut plan,
                    &raw mut info,
                )
            } else {
                openiec61850_scl_engineering_multicast_inputs_create_cancellable(
                    graph,
                    selected,
                    0,
                    control(),
                    &raw mut plan,
                    &raw mut info,
                )
            };
            assert_eq!(result, 0, "{info:?}");
            assert_eq!(info.inputs, 1);
            assert_eq!(
                openiec61850_scl_multicast_inputs_check_engineering(plan, graph),
                0
            );
            let original = plan;
            let mut token = ptr::null_mut();
            assert_eq!(openiec61850_cancellation_create(&raw mut token), 0);
            assert_eq!(openiec61850_cancellation_request(token), 0);
            let cancelled = OpenIec61850SclPreparationControl {
                cancellation: token,
                ..control()
            };
            let result = if arrays {
                openiec61850_scl_engineering_multicast_inputs_create_paths_cancellable(
                    graph,
                    paths,
                    0,
                    cancelled,
                    &raw mut plan,
                    &raw mut info,
                )
            } else {
                openiec61850_scl_engineering_multicast_inputs_create_cancellable(
                    graph,
                    selected,
                    0,
                    cancelled,
                    &raw mut plan,
                    &raw mut info,
                )
            };
            assert_eq!(result, 9);
            assert_eq!(info.diagnostic, 1);
            assert_eq!(plan, original);
            openiec61850_cancellation_destroy(token);
            openiec61850_scl_multicast_inputs_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
    }
}
#[test]
fn explicit_path_controlled_plan_retains_exact_array_steps_and_source_diagnostics() {
    let source = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid");
    let graph = create(source.as_bytes());
    let rows = [0];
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
    let input = OpenIec61850SclEngineeringPathSelection {
        rows: rows.as_ptr(),
        row_count: 1,
        arrays: choices.as_ptr(),
        array_count: 3,
    };
    let mut plan = ptr::null_mut();
    let mut info = OpenIec61850SclPreparationResult::default();
    unsafe {
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_paths_cancellable(
                graph,
                input,
                1,
                control(),
                &raw mut plan,
                &raw mut info
            ),
            0
        );
        let original = plan;
        let mut projection = OpenIec61850SclArrayProjection::default();
        assert_eq!(
            openiec61850_scl_report_inputs_array_projection(plan, 0, 2, &raw mut projection),
            0
        );
        assert_eq!((projection.count, projection.index), (4, 3));
        let bad_input = OpenIec61850SclEngineeringPathSelection {
            array_count: 0,
            ..input
        };
        assert_eq!(
            openiec61850_scl_engineering_report_inputs_create_paths_cancellable(
                graph,
                bad_input,
                1,
                control(),
                &raw mut plan,
                &raw mut info
            ),
            3
        );
        assert_eq!(plan, original);
        assert_eq!(info.diagnostic, 2);
        assert!(info.source.length > 0);
        openiec61850_scl_report_inputs_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
