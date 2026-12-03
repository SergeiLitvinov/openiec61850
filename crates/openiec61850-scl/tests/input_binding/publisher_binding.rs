//! Original publisher membership, FC containment, column ambiguity and explicit-array tests.
use super::*;
use openiec61850_scl::engineering::InputArraySelection;
use openiec61850_scl::engineering::{PublisherBinding, PublisherBindingLimits, PublisherInput};

#[test]
fn explicit_array_choice_selects_the_matching_column_and_rejects_bad_or_missing_choices() {
    let input = direct()
        .replace("name=\"stVal\" bType", "name=\"stVal\" count=\"2\" bType")
        .replace("<FCDA ldInst=", "<FCDA ix=\"0\" ldInst=")
        .replace("</DataSet>", "<FCDA ix=\"1\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>");
    let graph = parse(&input);
    assert!(
        graph
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .is_err()
    );
    for index in 0..2 {
        let mut bound = graph
            .resolve_publisher_bindings_selected(
                PublisherBindingLimits::default(),
                &[InputArraySelection { input: 0, index }],
            )
            .unwrap();
        let PublisherInput::Publisher(binding) = bound.remove(0) else {
            panic!("publisher");
        };
        assert_eq!(binding.member, usize::try_from(index).unwrap());
        assert_eq!(binding.array_index, Some(index));
        assert_eq!(binding.payload_array_index, None);
        assert_eq!(binding.input.array_count, 2);
        assert_eq!(binding.projection, [] as [std::string::String; 0]);
    }
    for choices in [
        vec![InputArraySelection { input: 0, index: 2 }],
        vec![InputArraySelection { input: 1, index: 0 }],
        vec![InputArraySelection { input: 0, index: 0 }; 2],
    ] {
        assert!(
            graph
                .resolve_publisher_bindings_selected(PublisherBindingLimits::default(), &choices)
                .is_err()
        );
    }
    let scalar = parse(&direct());
    assert!(
        scalar
            .resolve_publisher_bindings_selected(
                PublisherBindingLimits::default(),
                &[InputArraySelection { input: 0, index: 0 }]
            )
            .is_err()
    );
    let missing = parse(&input.replace("ix=\"1\"", "ix=\"0\""));
    assert!(
        missing
            .resolve_publisher_bindings_selected(
                PublisherBindingLimits::default(),
                &[InputArraySelection { input: 0, index: 1 }]
            )
            .is_err()
    );
    assert!(
        missing
            .resolve_publisher_bindings_selected(
                PublisherBindingLimits::default(),
                &[InputArraySelection { input: 0, index: 0 }]
            )
            .is_err()
    );
    assert_eq!(graph.original(), input.as_bytes());
}

fn publisher(xml: &str) -> PublisherBinding {
    let mut result = parse(xml)
        .resolve_publisher_bindings(PublisherBindingLimits::default())
        .unwrap();
    let PublisherInput::Publisher(binding) = result.remove(0) else {
        panic!("publisher");
    };
    binding
}
fn direct() -> String {
    xml(&format!("{BOUND} serviceType=\"MMS\" srcCBName=\"report\""))
}

#[test]
fn whole_fc_member_projects_nested_sdo_in_both_binding_paths() {
    let source = direct()
        .replace(r#"doName="Mod" daName="stVal" serviceType"#, r#"doName="Mod.a" daName="value" serviceType"#)
        .replace(r#"daName="stVal" fc="ST""#, r#"fc="ST""#)
        .replace(r#"<DOType id="sps" cdc="SPS">"#, r#"<DOType id="sps" cdc="SPS"><SDO name="a" type="nested"/>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="nested" cdc="SPS"><DA name="value" bType="BOOLEAN" fc="ST"/></DOType></DataTypeTemplates>"#);
    let simple = publisher(&source);
    assert_eq!(simple.projection, ["a", "value"]);
    let graph = parse(&source);
    let path = graph
        .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &[])
        .unwrap();
    let PublisherInput::Publisher(path) = &path[0] else {
        panic!("publisher")
    };
    assert_eq!(path.projection, simple.projection);
    assert_eq!(path.member, simple.member);
}

#[test]
fn whole_object_fc_requires_a_declared_attribute_and_includes_reachable_sdo_constraints() {
    let whole = direct().replace(" daName=\"stVal\"", "");
    let binding = publisher(&whole);
    assert_eq!(binding.input.available_functional_constraints, ["ST"]);
    assert!(
        parse(&whole.replace("fc=\"ST\"/>", "fc=\"MX\"/>"))
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .is_err()
    );
    let nested = whole
        .replace("<DOType id=\"sps\" cdc=\"SPS\">", "<DOType id=\"sps\" cdc=\"SPS\"><SDO name=\"a\" type=\"nested\"/><SDO name=\"b\" type=\"nested\"/>")
        .replace("</DataTypeTemplates>", "<DOType id=\"nested\" cdc=\"SPS\"><DA name=\"configuration\" bType=\"BOOLEAN\" fc=\"CF\"/></DOType></DataTypeTemplates>")
        .replace("fc=\"ST\"/>", "fc=\"CF\"/>");
    let binding = publisher(&nested);
    assert_eq!(binding.input.available_functional_constraints, ["CF", "ST"]);
    assert_eq!(binding.functional_constraint, "CF");
    let cyclic = whole.replace(
        "<DOType id=\"sps\" cdc=\"SPS\">",
        "<DOType id=\"sps\" cdc=\"SPS\"><SDO name=\"cycle\" type=\"sps\"/>",
    );
    assert!(
        parse(&cyclic)
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .is_err()
    );
    assert_eq!(parse(&nested).original(), nested.as_bytes());
}

#[test]
fn shared_type_height_is_checked_even_when_a_shallow_branch_was_cached_first() {
    let input = direct().replace(" daName=\"stVal\"", "")
        .replace("<DOType id=\"sps\" cdc=\"SPS\">", "<DOType id=\"sps\" cdc=\"SPS\"><SDO name=\"deep\" type=\"middle\"/><SDO name=\"shallow\" type=\"leaf\"/>")
        .replace("</DataTypeTemplates>", "<DOType id=\"middle\" cdc=\"SPS\"><SDO name=\"child\" type=\"leaf\"/></DOType><DOType id=\"leaf\" cdc=\"SPS\"><SDO name=\"tail\" type=\"tail\"/></DOType><DOType id=\"tail\" cdc=\"SPS\"><DA name=\"value\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates>");
    let graph = parse(&input);
    let limits = |depth| PublisherBindingLimits {
        inputs: InputBindingLimits {
            max_path_depth: depth,
            ..InputBindingLimits::default()
        },
        ..PublisherBindingLimits::default()
    };
    assert!(graph.resolve_publisher_bindings(limits(4)).is_ok());
    let error = graph.resolve_publisher_bindings(limits(3)).unwrap_err();
    assert!(error.detail.contains("depth"));
    assert!(input[error.span.start..error.span.end].starts_with("<ExtRef"));
}

#[test]
fn whole_array_member_retains_a_payload_index_and_mixed_representations_are_ambiguous() {
    let input = direct().replace("name=\"stVal\" bType", "name=\"stVal\" count=\"2\" bType");
    let graph = parse(&input);
    let bound = graph
        .resolve_publisher_bindings_selected(
            PublisherBindingLimits::default(),
            &[InputArraySelection { input: 0, index: 1 }],
        )
        .unwrap();
    let PublisherInput::Publisher(binding) = &bound[0] else {
        panic!("publisher");
    };
    assert_eq!(binding.member, 0);
    assert_eq!(binding.array_index, Some(1));
    assert_eq!(binding.payload_array_index, Some(1));
    assert_eq!(binding.projection, [] as [std::string::String; 0]);
    assert_eq!(publisher(&input).payload_array_index, None);
    let whole_fc = input.replace(" daName=\"stVal\" fc=\"ST\"", " fc=\"ST\"");
    let bound = parse(&whole_fc)
        .resolve_publisher_bindings_selected(
            PublisherBindingLimits::default(),
            &[InputArraySelection { input: 0, index: 1 }],
        )
        .unwrap();
    let PublisherInput::Publisher(binding) = &bound[0] else {
        panic!("publisher");
    };
    assert_eq!(binding.projection, ["stVal"]);
    assert_eq!(binding.payload_array_index, Some(1));
    let mixed = input.replace("</DataSet>", "<FCDA ix=\"1\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>");
    assert!(
        parse(&mixed)
            .resolve_publisher_bindings_selected(
                PublisherBindingLimits::default(),
                &[InputArraySelection { input: 0, index: 1 }]
            )
            .unwrap_err()
            .detail
            .contains("ambiguous")
    );
}

#[test]
fn exact_member_and_whole_fc_object_keep_the_original_column_and_constraint() {
    let input = direct();
    let exact = publisher(&input);
    assert_eq!((exact.data_set, exact.member), (0, 0));
    assert_eq!(exact.functional_constraint, "ST");
    assert_eq!(exact.projection, [] as [std::string::String; 0]);
    let whole = input.replace(
        " doName=\"Mod\" daName=\"stVal\" fc=\"ST\"",
        " doName=\"Mod\" fc=\"ST\"",
    );
    assert_eq!(publisher(&whole).projection, ["stVal"]);
    let object = whole.replace(" daName=\"stVal\"", "");
    let whole = publisher(&object);
    assert_eq!(whole.projection, [] as [std::string::String; 0]);
    assert_eq!(whole.functional_constraint, "ST");
}

#[test]
fn parent_structured_member_projects_the_bda_and_whole_array_needs_no_guessed_element() {
    let input = direct().replace("daName=\"stVal\"", "daName=\"cfg.value\"")
        .replace("<DA name=\"stVal\"", "<DA name=\"cfg\" bType=\"Struct\" type=\"cfg\" fc=\"CF\"/><DA name=\"stVal\"")
        .replace("</DataTypeTemplates>", "<DAType id=\"cfg\"><BDA name=\"value\" bType=\"BOOLEAN\"/></DAType></DataTypeTemplates>")
        .replace("daName=\"cfg.value\" fc=\"ST\"", "daName=\"cfg\" fc=\"CF\"");
    let binding = publisher(&input);
    assert_eq!(binding.projection, ["value"]);
    assert_eq!(binding.functional_constraint, "CF");
    let array = input.replace("name=\"cfg\" bType", "name=\"cfg\" count=\"2\" bType");
    assert!(
        parse(&array)
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .is_err()
    );
    let array = array.replace("daName=\"cfg.value\"", "daName=\"cfg\"");
    assert_eq!(publisher(&array).projection, [] as [std::string::String; 0]);
}

#[test]
fn absence_is_distinct_and_wrong_fc_missing_duplicate_or_indexed_members_are_rejected() {
    let unbound = parse(&xml("intAddr=\"local\""))
        .resolve_publisher_bindings(PublisherBindingLimits::default())
        .unwrap();
    assert_eq!(unbound, [PublisherInput::Unbound]);
    let source = parse(&xml(BOUND))
        .resolve_publisher_bindings(PublisherBindingLimits::default())
        .unwrap();
    assert!(matches!(&source[0], PublisherInput::SourceOnly(_)));
    let input = direct();
    for invalid in [
        input.replace("fc=\"ST\"/>", "fc=\"MX\"/>"),
        input.replace("<FCDA ldInst=", "<FCDA ix=\"0\" ldInst="),
        input.replace("daName=\"stVal\" fc=\"ST\"", "daName=\"q\" fc=\"ST\"")
            .replace("<DOType id=\"sps\" cdc=\"SPS\">", "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"q\" bType=\"Quality\" fc=\"ST\"/>"),
        input.replace("</DataSet>", "<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>"),
        input.replace("name=\"report\" datSet=\"events\"", "name=\"report\""),
    ] {
        let error = parse(&invalid).resolve_publisher_bindings(PublisherBindingLimits::default()).unwrap_err();
        assert_eq!(error.code, "SCL_REFERENCE");
        assert!(invalid[error.span.start..error.span.end].starts_with("<ExtRef"));
    }
    let graph = parse(&input);
    assert_eq!(
        graph
            .resolve_publisher_bindings(PublisherBindingLimits {
                max_member_checks: 0,
                ..PublisherBindingLimits::default()
            })
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    assert_eq!(graph.original(), input.as_bytes());
}
