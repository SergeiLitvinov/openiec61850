//! Original external binding cases; no IEC source fixtures are redistributed.
#[path = "input_binding/publisher_binding.rs"]
mod publisher_binding;
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits, InputBindingLimits},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn xml(attributes: &str) -> String {
    include_str!("fixtures/v1/ed2_1.cid").replace(
        "<DataSet name=",
        &format!("<Inputs><ExtRef {attributes}/></Inputs><DataSet name="),
    )
}
fn parse(input: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        input.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
const BOUND: &str =
    "iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\"";

#[test]
fn cancellation_inside_extref_lookup_discards_prepared_bindings() {
    let source = xml(BOUND).replace("</Inputs>", &format!("<ExtRef {BOUND}/></Inputs>"));
    let graph = parse(&source);
    let limits = InputBindingLimits::default();
    let mut checkpoints = 0;
    let bindings = graph
        .resolve_input_bindings_cancellable(limits, &mut || {
            checkpoints += 1;
            false
        })
        .unwrap();
    assert_eq!(bindings.len(), 2);
    assert!(bindings.iter().all(Option::is_some));
    let second_span = graph.nodes[graph.inputs[1].node].span;
    let mut stops_at_second_input = 0;
    for stop in 1..=checkpoints {
        let mut checks = 0;
        let error = graph
            .resolve_input_bindings_cancellable(limits, &mut || {
                checks += 1;
                checks == stop
            })
            .unwrap_err();
        assert_eq!(error.code, "SCL_CANCELLED", "checkpoint {stop}");
        stops_at_second_input += usize::from(error.span == second_span);
    }
    // The second ExtRef has one preflight and one row-entry checkpoint.
    assert!(stops_at_second_input > 2);
}

#[test]
fn nested_sdo_and_qualified_control_selectors_resolve_exactly() {
    let xml = xml(&BOUND.replace("doName=\"Mod\" daName=\"stVal\"", "doName=\"Mod.child\" daName=\"value\""))
        .replace("<DOType id=\"sps\" cdc=\"SPS\">", "<DOType id=\"sps\" cdc=\"SPS\"><SDO name=\"child\" type=\"child\"/>")
        .replace("</DataTypeTemplates>", "<DOType id=\"child\" cdc=\"SPS\"><DA name=\"value\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates>");
    let graph = parse(&xml);
    assert_eq!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .functional_constraint
            .as_deref(),
        Some("ST")
    );
    let xml = self::xml(&format!("{BOUND} serviceType=\"MMS\" srcCBName=\"report\" srcLNClass=\"LLN0\""))
        .replace("</LDevice>", "<LN prefix=\"P\" lnClass=\"LPHD\" inst=\"1\" lnType=\"physical\"><ReportControl name=\"report\" confRev=\"1\" buffered=\"false\"/></LN></LDevice>")
        .replace("</DataTypeTemplates>", "<LNodeType id=\"physical\" lnClass=\"LPHD\"/></DataTypeTemplates>");
    let graph = parse(&xml);
    assert_eq!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .control,
        Some(0)
    );
    let graph = parse(&xml.replace(" srcLNClass=\"LLN0\"", ""));
    assert!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap_err()
            .detail
            .contains("ambiguous")
    );
}

#[test]
fn source_control_qualifiers_select_a_different_logical_device_from_the_data() {
    let source = xml(&format!(
        r#"{BOUND} serviceType="MMS" srcLDInst="LD1" srcPrefix="P" srcLNClass="LPHD" srcLNInst="1" srcCBName="report""#
    ))
    .replace(
        "</Server>",
        r#"<LDevice inst="LD1"><LN0 lnClass="LLN0" inst="" lnType="ln0"/><LN prefix="P" lnClass="LPHD" inst="1" lnType="physical"><ReportControl name="report" confRev="1" buffered="false"/></LN></LDevice></Server>"#,
    )
    .replace("</DataTypeTemplates>", r#"<LNodeType id="physical" lnClass="LPHD"/></DataTypeTemplates>"#);
    let graph = parse(&source);
    let bindings = graph
        .resolve_input_bindings(InputBindingLimits::default())
        .unwrap();
    let binding = bindings[0].as_ref().unwrap();
    assert_eq!(binding.source.logical_device, "LD0");
    let control = &graph.controls[binding.control.unwrap()];
    assert_eq!(control.owner.logical_device, "LD1");
    assert_eq!(control.owner.logical_node, "PLPHD1");
    let wrong_instance = source.replace("srcLNInst=\"1\"", "srcLNInst=\"2\"");
    assert!(
        parse(&wrong_instance)
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap_err()
            .detail
            .contains("missing external source control")
    );
}

#[test]
fn source_and_explicit_report_control_resolve_without_losing_original_xml() {
    let xml = xml(&format!(
        "{BOUND} serviceType=\"MMS\" srcLDInst=\"LD0\" srcLNClass=\"LLN0\" srcCBName=\"report\""
    ));
    let graph = parse(&xml);
    let bindings = graph
        .resolve_input_bindings(InputBindingLimits::default())
        .unwrap();
    let binding = bindings[0].as_ref().unwrap();
    assert_eq!(binding.source.access_point, "AP1");
    assert_eq!(binding.source.domain(), "TestIEDLD0");
    assert_eq!(binding.functional_constraint.as_deref(), Some("ST"));
    assert_eq!(binding.control, Some(0));
    assert_eq!(graph.original(), xml.as_bytes());
}

#[test]
fn do_and_da_share_one_component_budget_and_keep_the_extref_span() {
    let source = xml(BOUND);
    let graph = parse(&source);
    let mut limits = InputBindingLimits {
        max_path_depth: 1,
        ..InputBindingLimits::default()
    };
    let rows = graph.inspect_input_bindings(limits).unwrap();
    let error = rows[0].as_ref().unwrap_err();
    assert_eq!(
        error.issue,
        openiec61850_scl::engineering::InputBindingIssue::PathDepth
    );
    assert_eq!(
        &source[error.span.start..error.span.end],
        format!("<ExtRef {BOUND}/>")
    );
    limits.max_path_depth = 2;
    assert!(graph.resolve_input_bindings(limits).unwrap()[0].is_some());
}

#[test]
fn input_budget_charges_only_candidate_controls_after_indexing() {
    use std::fmt::Write as _;
    let input = format!(r#"<ExtRef {BOUND} serviceType="MMS" srcCBName="report"/>"#);
    let mut unrelated = String::new();
    for index in 0..80 {
        write!(
            unrelated,
            r#"<ReportControl name="other{index}" confRev="1"/>"#
        )
        .unwrap();
    }
    let source = xml(&format!(r#"{BOUND} serviceType="MMS" srcCBName="report""#))
        .replace("</Inputs>", &format!("{}</Inputs>", input.repeat(23)))
        .replace("</LN0>", &format!("{unrelated}</LN0>"));
    let mut engineering = EngineeringLimits::default();
    engineering.xml.max_depth = 16;
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        engineering,
    )
    .unwrap();
    let bindings = graph
        .resolve_input_bindings(InputBindingLimits {
            max_work_units: 14_000,
            ..InputBindingLimits::default()
        })
        .unwrap();
    assert_eq!(bindings.len(), 24);
    assert!(
        bindings
            .iter()
            .all(|row| row.as_ref().is_some_and(|row| row.control == Some(0)))
    );
}

#[test]
fn input_work_budget_charges_source_index_once_for_mixed_batches() {
    let source = xml(BOUND).replace(
        "</Inputs>",
        &format!("{}</Inputs>", r#"<ExtRef intAddr="local"/>"#.repeat(48)),
    );
    let graph = parse(&source);
    let limits = InputBindingLimits {
        max_work_units: 60_000,
        ..InputBindingLimits::default()
    };
    let bindings = graph.resolve_input_bindings(limits).unwrap();
    assert_eq!(bindings.len(), 49);
    assert!(bindings[0].is_some());
    assert!(bindings[1..].iter().all(Option::is_none));
}

#[test]
fn unbound_rows_stay_unbound_and_bad_bound_sources_have_extref_spans() {
    let unbound = parse(&xml("intAddr=\"local-input\""));
    assert_eq!(
        unbound
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap(),
        [None]
    );
    for attributes in [
        BOUND.replace("TestIED", "Absent"),
        BOUND.replace("LD0", "Missing"),
        BOUND.replace("stVal", "missing"),
        BOUND.replace("Mod", "Missing"),
        BOUND.replace("stVal", "stVal.child"),
        BOUND.replace("stVal", "stVal..child"),
        format!("{BOUND} srcCBName=\"missing\""),
        format!("{BOUND} serviceType=\"GOOSE\" srcCBName=\"report\""),
    ] {
        let xml = xml(&attributes);
        let graph = parse(&xml);
        let error = graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap_err();
        assert_eq!(error.code, "SCL_REFERENCE");
        assert!(xml[error.span.start..error.span.end].starts_with("<ExtRef"));
    }
}

#[test]
fn ambiguity_quotas_and_mutated_parent_cycles_never_choose_an_arbitrary_source() {
    let xml = xml(BOUND);
    let start = xml.find("<AccessPoint").unwrap();
    let end = xml.find("</AccessPoint>").unwrap() + "</AccessPoint>".len();
    let duplicate = xml[start..end].replace("AP1", "AP2");
    let xml = xml.replace("</IED>", &format!("{duplicate}</IED>"));
    let graph = parse(&xml);
    assert!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .is_err()
    );
    let mut graph = parse(&self::xml(BOUND));
    for limits in [
        InputBindingLimits {
            max_work_units: 1,
            ..InputBindingLimits::default()
        },
        InputBindingLimits {
            max_path_depth: 1,
            ..InputBindingLimits::default()
        },
        InputBindingLimits {
            max_inputs: 0,
            ..InputBindingLimits::default()
        },
    ] {
        assert!(graph.resolve_input_bindings(limits).is_err());
    }
    let ln = graph.elements("LN0").next().unwrap().0;
    graph.nodes[ln].parent = Some(ln);
    assert_eq!(graph.owner(ln), None);
    assert_eq!(graph.owner(usize::MAX), None);
    assert!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .is_err()
    );
}

#[test]
fn nested_data_attributes_inherit_the_root_fc_and_whole_do_keeps_it_unspecified() {
    let xml = xml(&BOUND.replace("stVal", "cfg.value"))
        .replace("<DA name=\"stVal\"", "<DA name=\"cfg\" bType=\"Struct\" type=\"cfg\" fc=\"CF\"/><DA name=\"stVal\"")
        .replace("</DataTypeTemplates>", "<DAType id=\"cfg\"><BDA name=\"value\" bType=\"BOOLEAN\"/></DAType></DataTypeTemplates>");
    let graph = parse(&xml);
    assert_eq!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .functional_constraint
            .as_deref(),
        Some("CF")
    );
    let graph = parse(&xml.replace(" daName=\"cfg.value\"", ""));
    assert!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .functional_constraint
            .is_none()
    );
}
