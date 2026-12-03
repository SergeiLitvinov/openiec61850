//! Explicit path dimensions, publisher root indexing and conservative legacy refusal.
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArrayLocation as L,
        InputPathArraySelection as Choice, PublisherBinding, PublisherBindingLimits,
        PublisherInput,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn graph(xml: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn xml() -> &'static str {
    include_str!("fixtures/v1/extref_arrays.cid")
}
fn choices() -> [Choice; 3] {
    [
        Choice {
            input: 0,
            location: L::DataObject(1),
            index: 1,
        },
        Choice {
            input: 0,
            location: L::DataAttribute(0),
            index: 2,
        },
        Choice {
            input: 0,
            location: L::DataAttribute(1),
            index: 3,
        },
    ]
}
fn bound(graph: &EngineeringDocument, choices: &[Choice]) -> PublisherBinding {
    let mut bindings = graph
        .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), choices)
        .unwrap();
    let PublisherInput::Publisher(binding) = bindings.remove(0) else {
        panic!("publisher")
    };
    binding
}
#[test]
fn intermediate_do_da_bda_arrays_require_all_explicit_dimensions() {
    let graph = graph(xml());
    assert!(
        graph
            .resolve_publisher_bindings(PublisherBindingLimits::default())
            .is_err()
    );
    let binding = bound(&graph, &choices());
    assert_eq!(binding.projection, ["bank", "settings", "values", "flag"]);
    assert_eq!(
        binding
            .input
            .array_ancestors
            .iter()
            .map(|d| d.count)
            .collect::<Vec<_>>(),
        [2, 3, 4]
    );
    assert_eq!(
        binding
            .projection_arrays
            .iter()
            .map(|d| (d.before_component, d.count, d.index))
            .collect::<Vec<_>>(),
        [(1, 2, 1), (2, 3, 2), (3, 4, 3)]
    );
    assert_eq!(binding.array_index, None);
    assert_eq!(binding.indexed_array_count, None);
    for omit in 0..3 {
        let mut chosen = choices().to_vec();
        chosen.remove(omit);
        assert!(
            graph
                .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &chosen)
                .is_err()
        );
    }
    assert_eq!(graph.original(), xml().as_bytes());
}
#[test]
fn invalid_duplicate_scalar_foreign_and_out_of_range_dimensions_fail() {
    let graph = graph(xml());
    for (slot, replacement) in [
        (0, L::DataObject(0)),
        (1, L::DataAttribute(3)),
        (2, L::DataAttribute(0)),
    ] {
        let mut chosen = choices();
        chosen[slot].location = replacement;
        assert!(
            graph
                .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &chosen)
                .is_err()
        );
    }
    for slot in 0..3 {
        let mut chosen = choices();
        chosen[slot].index = [2, 3, 4][slot];
        assert!(
            graph
                .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &chosen)
                .is_err()
        );
    }
    let mut chosen = choices();
    chosen[0].input = 1;
    assert!(
        graph
            .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &chosen)
            .is_err()
    );
    let limits = PublisherBindingLimits {
        max_member_checks: 1,
        ..Default::default()
    };
    assert!(
        graph
            .resolve_publisher_bindings_paths(limits, &choices())
            .is_err()
    );
}
#[test]
fn indexed_structured_publisher_root_is_not_indexed_twice_or_through_hidden_arrays() {
    let input = xml()
        .replace(
            "name=\"bank\" type=\"bank\" count=\"2\"",
            "name=\"bank\" type=\"bank\"",
        )
        .replace(
            "doName=\"Mod\" fc=",
            "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
        );
    let binding = bound(&graph(&input), &choices()[1..]);
    assert_eq!(binding.projection, ["values", "flag"]);
    assert_eq!(binding.indexed_array_count, Some(3));
    assert_eq!(
        binding
            .projection_arrays
            .iter()
            .map(|d| (d.before_component, d.count, d.index))
            .collect::<Vec<_>>(),
        [(1, 4, 3)]
    );
    assert!(
        graph(&input.replace("ix=\"2\"", "ix=\"1\""))
            .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &choices()[1..])
            .is_err()
    );
    let hidden = xml().replace(
        "doName=\"Mod\" fc=",
        "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
    );
    assert!(
        graph(&hidden)
            .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), &choices())
            .is_err()
    );
}

#[cfg(feature = "std")]
#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES and OPENIEC61850_JAVA"]
#[allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "Bounded field or fixture width. Keep the ordered steps together"
)]
fn upstream_mhai_indexed_members_resolve_to_generated_report_columns() {
    use openiec61850_scl::engineering::InputBindingIssue as Issue;
    use sha2::{Digest, Sha256};
    use std::{env, fs, path::PathBuf, process::Command};

    let examples = PathBuf::from(env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let cid = examples.join("server_example_complex_array/mhai_array.cid");
    let original = fs::read(&cid).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&original)),
        "4cb74bbd61f251d68a09e36e1b8a6c2fc1166931313585b949f0b70b2e98a37f"
    );
    let original = String::from_utf8(original).unwrap();
    // Add only a subscriber to the original publisher's unmodified five columns.
    let ext = r#"<Inputs><ExtRef iedName="test" ldInst="ComplexArray" lnClass="MHAI" lnInst="1" doName="HA.phsAHar" daName="cVal.mag.f" serviceType="Report" srcCBName="MHAIRCB"/></Inputs>"#;
    let xml = original.replacen("</LN0>", &format!("{ext}</LN0>"), 1);
    let parse = |s: &str| {
        EngineeringDocument::parse(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition1),
            Default::default(),
        )
        .unwrap()
    };
    let graph = parse(&xml);
    let scratch = env::temp_dir().join(format!("openiec-mhai-columns-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let result = Command::new(env::var_os("OPENIEC61850_JAVA").unwrap())
        .current_dir(&scratch)
        .arg("-jar")
        .arg(
            examples
                .parent()
                .unwrap()
                .join("tools/model_generator/genmodel.jar"),
        )
        .arg(cid)
        .args(["-out", "publisher"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let c = fs::read_to_string(scratch.join("publisher.c")).unwrap();
    fs::remove_dir_all(scratch).unwrap();
    let choices = |index| {
        [Choice {
            input: 0,
            location: L::DataObject(1),
            index,
        }]
    };
    for (column, (component, remaining)) in [
        ("NULL", vec!["cVal", "mag", "f"]),
        ("NULL", vec!["cVal", "mag", "f"]),
        ("\"cVal\"", vec!["mag", "f"]),
        ("\"cVal$mag\"", vec!["f"]),
        ("\"cVal$mag$f\"", vec![]),
    ]
    .into_iter()
    .enumerate()
    {
        let index = 7 + column as u32;
        let marker =
            format!("DataSetEntry iedModelds_ComplexArray_MHAI1_TestMHAI_fcda{column} = {{");
        let fields: Vec<_> = c
            .split_once(&marker)
            .unwrap()
            .1
            .lines()
            .skip(1)
            .take(5)
            .map(|s| s.trim().trim_end_matches(','))
            .collect();
        assert_eq!(
            fields,
            [
                "\"ComplexArray\"",
                "false",
                "\"MHAI1$MX$HA$phsAHar\"",
                &index.to_string(),
                component
            ]
        );
        let b = bound(&graph, &choices(index));
        assert_eq!(b.member, column);
        assert_eq!(graph.controls[b.input.control.unwrap()].name, "MHAIRCB");
        assert_eq!(graph.data_sets[b.data_set].name, "TestMHAI");
        assert_eq!(b.indexed_array_count, Some(16));
        assert_eq!(b.projection, remaining);
        assert!(b.projection_arrays.is_empty() && b.payload_array_index.is_none());
    }
    let issue = |g: &EngineeringDocument, c: &[Choice]| {
        g.inspect_publisher_bindings_paths(Default::default(), c)
            .unwrap()
            .remove(0)
            .unwrap_err()
            .issue
    };
    assert_eq!(issue(&graph, &[]), Issue::ArraySelectionRequired);
    assert_eq!(issue(&graph, &choices(16)), Issue::ArrayIndexOutOfRange);
    assert_eq!(issue(&graph, &choices(6)), Issue::MissingPublisherMember);
    let conflict = xml.replace("phsAHar(7)", "phsAHar(8)");
    assert_eq!(
        issue(&parse(&conflict), &choices(7)),
        Issue::MissingPublisherMember
    );
    let duplicate = conflict.replace("ix=\"7\"", "ix=\"8\"");
    assert_eq!(
        issue(&parse(&duplicate), &choices(8)),
        Issue::AmbiguousPublisherMember
    );
}
