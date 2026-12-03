//! Authored structural diagnostics; failed rows must not hide unrelated results.
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, InputBindingIssue as K,
        InputBindingLimits, PublisherBindingLimits, PublisherInput,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};

fn graph(rows: &str) -> EngineeringDocument {
    let source = include_str!("fixtures/v1/ed2_1.cid").replace(
        "<DataSet name=",
        &format!("<Inputs>{rows}</Inputs><DataSet name="),
    );
    EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn row(ied: &str, object: &str, attribute: &str, extra: &str) -> String {
    format!(
        "<ExtRef iedName=\"{ied}\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"{object}\" daName=\"{attribute}\" {extra}/>"
    )
}

#[test]
fn whole_sdo_projection_shares_one_depth_limit_with_the_explicit_path() {
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace(
            "<DataSet name=",
            "<Inputs><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod.child\"/></Inputs><DataSet name=",
        )
        .replace(
            "<DOType id=\"sps\" cdc=\"SPS\">",
            "<DOType id=\"sps\" cdc=\"SPS\"><SDO name=\"child\" type=\"branch\"/>",
        )
        .replace(
            "</DataTypeTemplates>",
            "<DOType id=\"branch\" cdc=\"SPS\"><SDO name=\"leaf\" type=\"leaf\"/></DOType><DOType id=\"leaf\" cdc=\"SPS\"><DA name=\"value\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates>",
        );
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let mut limits = InputBindingLimits {
        max_path_depth: 2,
        ..InputBindingLimits::default()
    };
    let rows = graph.inspect_input_bindings(limits).unwrap();
    let failure = rows[0].as_ref().unwrap_err();
    assert_eq!(failure.issue, K::PathDepth);
    assert!(graph.resolve_input_bindings(limits).is_err());
    limits.max_path_depth = 3;
    let rows = graph.resolve_input_bindings(limits).unwrap();
    assert_eq!(
        rows[0].as_ref().unwrap().available_functional_constraints,
        ["ST"]
    );
}

#[test]
fn edited_extref_node_and_owner_fail_without_hiding_other_rows() {
    let mut graph = graph(&format!(
        "<ExtRef intAddr=\"local\"/>{}",
        row("TestIED", "Mod", "stVal", "")
    ));
    let original = graph.inputs[0].node;
    for node in [0, usize::MAX] {
        graph.inputs[0].node = node;
        let rows = graph
            .inspect_input_bindings(InputBindingLimits::default())
            .unwrap();
        assert_eq!(rows[0].as_ref().unwrap_err().issue, K::InvalidNode);
        assert!(matches!(rows[1], Ok(Some(_))));
    }
    graph.inputs[0].node = original;
    let openiec61850_scl::engineering::InputOwner::Server(owner) = &mut graph.inputs[0].owner
    else {
        panic!("expected server ExtRef");
    };
    owner.logical_node = "Different".into();
    let rows = graph
        .inspect_input_bindings(InputBindingLimits::default())
        .unwrap();
    assert_eq!(rows[0].as_ref().unwrap_err().issue, K::InvalidNode);
    assert!(matches!(rows[1], Ok(Some(_))));
}

#[test]
fn mixed_rows_keep_typed_failures_original_spans_and_successes() {
    let rows = [
        "<ExtRef intAddr=\"unbound\"/>".to_owned(),
        row("absent", "Mod", "stVal", ""),
        row("TestIED", "Missing", "stVal", ""),
        row("TestIED", "Mod", "missing", ""),
        row("TestIED", "Mod", "stVal.child", ""),
        row("TestIED", "Mod", "stVal", "srcCBName=\"absent\""),
        row(
            "TestIED",
            "Mod",
            "stVal",
            "srcCBName=\"report\" serviceType=\"Poll\"",
        ),
        row(
            "TestIED",
            "Mod",
            "stVal",
            "srcCBName=\"report\" serviceType=\"MMS\"",
        ),
        row("TestIED", "Mod", "stVal", ""),
        "<ExtRef iedName=\"TestIED\"/>".to_owned(),
    ]
    .join("");
    let graph = graph(&rows);
    let inspected = graph
        .inspect_input_bindings(InputBindingLimits::default())
        .unwrap();
    assert_eq!(inspected.len(), 10);
    assert_eq!(inspected[0], Ok(None));
    for (index, expected) in [
        (1, K::MissingSource),
        (2, K::MissingMember),
        (3, K::MissingMember),
        (4, K::NonStructuredPath),
        (5, K::MissingControl),
        (6, K::UnsupportedService),
        (9, K::MissingAttribute),
    ] {
        let diagnostic = inspected[index].as_ref().unwrap_err();
        assert_eq!(diagnostic.input, index);
        assert_eq!(diagnostic.issue, expected);
        assert_eq!(diagnostic.span, graph.nodes[graph.inputs[index].node].span);
        assert!(
            graph.original()[diagnostic.span.start..diagnostic.span.end].starts_with(b"<ExtRef")
        );
    }
    assert_eq!(inspected[7].as_ref().unwrap().as_ref().unwrap().input, 7);
    assert!(
        inspected[8]
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .control
            .is_none()
    );
    let strict = graph
        .resolve_input_bindings(InputBindingLimits::default())
        .unwrap_err();
    assert_eq!(strict.code, "SCL_REFERENCE");
    assert_eq!(strict.span, inspected[1].as_ref().unwrap_err().span);
    assert_eq!(strict.detail, inspected[1].as_ref().unwrap_err().detail);
    let publishers = graph
        .inspect_publisher_bindings_selected(PublisherBindingLimits::default(), &[])
        .unwrap();
    assert!(matches!(publishers[0], Ok(PublisherInput::Unbound)));
    assert_eq!(
        publishers[1].as_ref().unwrap_err(),
        inspected[1].as_ref().unwrap_err()
    );
    assert!(matches!(publishers[7], Ok(PublisherInput::Publisher(_))));
    assert!(matches!(publishers[8], Ok(PublisherInput::SourceOnly(_))));
    assert_eq!(
        graph
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .unwrap_err(),
        strict
    );
}

#[test]
fn publisher_member_failure_and_bad_choice_are_local_and_retry_is_clean() {
    let rows = format!(
        "<ExtRef/>{}",
        row("TestIED", "Mod", "stVal", "srcCBName=\"report\"")
    );
    let mut graph = graph(&rows);
    graph.data_sets[0].members[0].functional_constraint = "MX".into();
    let choices = [InputArraySelection { input: 0, index: 0 }];
    let inspected = graph
        .inspect_publisher_bindings_selected(PublisherBindingLimits::default(), &choices)
        .unwrap();
    assert_eq!(
        inspected[0].as_ref().unwrap_err().issue,
        K::InvalidArraySelection
    );
    assert_eq!(
        inspected[1].as_ref().unwrap_err().issue,
        K::MissingPublisherMember
    );
    graph.data_sets[0].members[0].functional_constraint = "ST".into();
    let inspected = graph
        .inspect_publisher_bindings_selected(PublisherBindingLimits::default(), &[])
        .unwrap();
    assert!(matches!(inspected[1], Ok(PublisherInput::Publisher(_))));
    let invalid = [InputArraySelection { input: 2, index: 0 }];
    assert!(
        graph
            .inspect_publisher_bindings_selected(PublisherBindingLimits::default(), &invalid)
            .is_err()
    );
}

#[test]
fn aggregate_quotas_remain_fatal_and_depth_has_a_typed_row_diagnostic() {
    let graph = graph(&row("TestIED", "Mod", "stVal", ""));
    let quota = InputBindingLimits {
        max_inputs: 0,
        ..Default::default()
    };
    assert_eq!(
        graph.inspect_input_bindings(quota).unwrap_err().code,
        "SCL_LIMIT"
    );
    let quota = InputBindingLimits {
        max_work_units: 0,
        ..Default::default()
    };
    assert_eq!(
        graph.inspect_input_bindings(quota).unwrap_err().code,
        "SCL_LIMIT"
    );
    let depth = InputBindingLimits {
        max_path_depth: 1,
        ..Default::default()
    };
    assert_eq!(
        graph.inspect_input_bindings(depth).unwrap()[0]
            .as_ref()
            .unwrap_err()
            .issue,
        K::PathDepth
    );
    let quota = PublisherBindingLimits {
        max_member_checks: 0,
        ..Default::default()
    };
    assert_eq!(
        graph
            .inspect_publisher_bindings_selected(quota, &[])
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
}

#[test]
fn duplicate_ap_is_typed_and_strict_type_errors_are_not_partial_success() {
    let rows = row("TestIED", "Mod", "stVal", "");
    let original = graph(&rows);
    let source = String::from_utf8(original.original().to_vec())
        .unwrap()
        .replace("</IED>", "<AccessPoint name=\"AP1\"/></IED>");
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(
        graph
            .inspect_input_bindings(InputBindingLimits::default())
            .unwrap()[0]
            .as_ref()
            .unwrap_err()
            .issue,
        K::AmbiguousAccessPoint
    );
    let limits = InputBindingLimits {
        types: openiec61850_scl::type_model::TypeModelLimits {
            max_types_per_kind: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        graph.inspect_input_bindings(limits).unwrap_err().code,
        "SCL_TYPE"
    );
}
