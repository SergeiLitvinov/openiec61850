//! Original common cancellation across strict binding, report naming and ordered members.
#![cfg(feature = "scl")]
use openiec61850_mms::ied::scl_inputs::{SclReportInputs, SclReportPlanError};
use openiec61850_scl::{
    engineering::*,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn graph(source: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn exhaustive(
    mut run: impl FnMut(&mut dyn FnMut() -> bool) -> Result<SclReportInputs, SclReportPlanError>,
) -> usize {
    let mut total = 0;
    let expected = run(&mut || {
        total += 1;
        false
    })
    .unwrap();
    for stop in 0..total {
        let mut calls = 0;
        let error = run(&mut || {
            let hit = calls == stop;
            calls += 1;
            hit
        })
        .unwrap_err();
        assert!(
            matches!(error,SclReportPlanError::Engineering(ref cause) if cause.is_cancelled()),
            "{error}"
        );
        assert_eq!(calls, stop + 1);
    }
    let plan = run(&mut || false).unwrap();
    assert_eq!(plan.inputs(), expected.inputs());
    assert_eq!(plan.data_set(), expected.data_set());
    total
}
#[test]
fn report_plan_keeps_the_publisher_domain_and_cross_device_data_member() {
    use openiec61850_mms::ied::scl_inputs::SclReportReference;
    let original = include_str!("../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid");
    let start = original.find("<DataSet ").unwrap();
    let end = original.find("</ReportControl>").unwrap() + "</ReportControl>".len();
    let publisher = &original[start..end];
    let source = original.replace(
        publisher,
        r#"<Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcLDInst="LD1" srcCBName="report"/></Inputs>"#,
    ).replace(
        "</Server>",
        &format!(r#"<LDevice inst="LD1" ldName="PUBLISHER"><LN0 lnClass="LLN0" inst="" lnType="ln0">{publisher}</LN0></LDevice></Server>"#),
    );
    let graph = graph(&source);
    let mut limits = PublisherBindingLimits {
        max_member_checks: graph.nodes.len() + 2,
        ..PublisherBindingLimits::default()
    };
    let build = |limits| {
        SclReportInputs::from_document_cancellable(&graph, &[0], &[], Some(1), limits, &mut || {
            false
        })
    };
    assert!(matches!(
        build(limits),
        Err(SclReportPlanError::Resource(
            "SCL report membership work limit"
        ))
    ));
    limits.max_member_checks += 1;
    let plan = build(limits).unwrap();
    let SclReportReference::Unbuffered(reference) = plan.reference() else {
        panic!("expected an unbuffered report");
    };
    assert_eq!(reference.domain(), "PUBLISHER");
    assert_eq!(plan.data_set(), "PUBLISHER/LLN0$events");
    assert_eq!(plan.inputs()[0].input.source.domain(), "TestIEDLD0");
    assert_eq!(plan.members(), 1);
}

#[test]
fn ordinary_and_path_report_plans_cancel_through_final_publication() {
    let source=include_str!("../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid").replace("<DataSet",r#"<Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs><DataSet"#);
    let document = graph(&source);
    let limits = PublisherBindingLimits::default();
    let binding_calls = {
        let mut n = 0;
        document
            .resolve_publisher_bindings_selected_cancellable(limits, &[], &mut || {
                n += 1;
                false
            })
            .unwrap();
        n
    };
    let total = exhaustive(|cancel| {
        SclReportInputs::from_document_cancellable(&document, &[0], &[], Some(1), limits, cancel)
    });
    assert!(total > binding_calls + 3);
    let arrays = graph(include_str!(
        "../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid"
    ));
    let choices = [
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataObject(1),
            index: 1,
        },
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataAttribute(0),
            index: 2,
        },
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataAttribute(1),
            index: 3,
        },
    ];
    exhaustive(|cancel| {
        SclReportInputs::from_document_paths_cancellable(
            &arrays,
            &[0],
            &choices,
            Some(1),
            limits,
            cancel,
        )
    });
    assert_eq!(document.original(), source.as_bytes());
}
