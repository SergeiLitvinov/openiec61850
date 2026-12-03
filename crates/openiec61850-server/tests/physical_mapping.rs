//! Original authored caller-origin SCL physical provenance/retention corpus, MIT OR Apache-2.0.
#![cfg(feature = "std")]
use openiec61850_mms::{
    iec_values::measurement::{IntegerPolicy, Mapping, Policy, Unit},
    ied::multicast_schema::MulticastControlProfile,
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, EngineeringWork, InputArraySelection,
        PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::multicast::{
    SclMulticastSchemaSource as Source, SclPhysicalError as Error, SclPhysicalLimits as Limits,
    SclPhysicalRole, SclPhysicalSpec as Spec,
};
const XML: &str = include_str!("fixtures/multicast_schema.cid");
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one immutable source exercises mixed parameter origins, request lifetime and atomic refusal without unrelated fixture owners"
)]
fn path_parameters_mix_with_original_fcda_values_and_keep_copied_reference_scopes() {
    use openiec61850_scl::engineering::inspection::InstanceValueSelection;
    use openiec61850_server::multicast::{
        SclPhysicalParameter, SclPhysicalParameterField as F, SclPhysicalPathParameter,
    };
    let xml=XML.replace("bType=\"INT32\" fc=\"MX\" count=\"3\"/>","bType=\"INT32\" fc=\"MX\" count=\"3\"><Val>10</Val></DA><DA name=\"factor\" bType=\"FLOAT64\" fc=\"CF\"><Val>2.5</Val></DA>");
    let source = build_source(&xml, false);
    assert!(!source.document().nodes.iter().any(|n| {
        n.name == "FCDA"
            && n.attributes
                .iter()
                .any(|a| a.name == "daName" && a.value == "factor")
    }));
    let selected = [spec(role(&source, 1))];
    let fcda = source
        .document()
        .nodes
        .iter()
        .position(|n| {
            n.name == "FCDA"
                && n.attributes
                    .iter()
                    .any(|a| a.name == "daName" && a.value == "values")
        })
        .unwrap();
    let selection = InstanceValueSelection {
        setting_group: None,
        allow_template_defaults: true,
    };
    let parameter = SclPhysicalParameter {
        measurement: 0,
        field: F::Base,
        fcda,
        choices: &[],
        selection,
    };
    let mapping = {
        let reference = String::from("PeerLD0/LLN0.Samples.factor");
        let path = SclPhysicalPathParameter {
            measurement: 0,
            field: F::Scale,
            reference: &reference,
            access_point: None,
            selection,
        };
        source
            .prepare_physical_mapping_with_parameter_paths(
                &selected,
                &[parameter],
                &[path],
                Limits::default(),
                &mut EngineeringWork::new(128_000_000, &mut || false),
            )
            .unwrap()
    };
    assert_eq!(mapping.definitions()[0].mapping.scale, 2.5);
    assert_eq!(mapping.definitions()[0].mapping.base, Some(10.0));
    assert_eq!(mapping.parameters()[0].fcda, fcda);
    assert_eq!(mapping.parameters()[1].fcda, usize::MAX);
    assert_eq!(mapping.parameter_paths()[0].parameter, 1);
    assert_eq!(
        mapping.parameter_paths()[0].reference,
        "PeerLD0/LLN0.Samples.factor"
    );
    let path = SclPhysicalPathParameter {
        measurement: 0,
        field: F::Base,
        reference: "PeerLD0/LLN0.Samples.factor",
        access_point: None,
        selection,
    };
    assert!(matches!(
        source.prepare_physical_mapping_with_parameter_paths(
            &selected,
            &[parameter],
            &[path],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::Conflict(0))
    ));
    assert!(mapping.is_current());
    let missing = SclPhysicalPathParameter {
        field: F::Offset,
        reference: "PeerLD0/LLN0.Samples.absent",
        ..path
    };
    assert!(matches!(
        source.prepare_physical_mapping_with_parameter_paths(
            &selected,
            &[],
            &[missing],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::Unsupported(_))
    ));
    assert!(
        matches!(source.prepare_physical_mapping_with_parameter_paths(&selected,&[],&[path],Limits::default(),&mut EngineeringWork::new(128_000_000,&mut ||true)),Err(Error::Engineering(e)) if e.is_cancelled())
    );
    source.retire();
    assert!(!mapping.is_current());
    assert_eq!(
        mapping.parameter_paths()[0].reference,
        "PeerLD0/LLN0.Samples.factor"
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one source-owner transaction checks all numeric destinations and atomic refusals without rebuilding an unrelated model"
)]
fn original_numeric_parameters_freeze_source_values_without_replacing_live_owners() {
    use openiec61850_scl::engineering::inspection::{InstanceValueOrigin, InstanceValueSelection};
    use openiec61850_server::multicast::{
        SclPhysicalParameter as Parameter, SclPhysicalParameterField as Field,
    };
    for (instance, cross_ln) in [(false, false), (true, false), (false, true)] {
        let xml = XML.replace("count=\"3\"/>", "count=\"3\"/><DA name=\"factor\" bType=\"FLOAT64\" fc=\"CF\"><Val>2.5</Val></DA>")
            .replace("<GSEControl", "<DataSet name=\"metadata\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"factor\" fc=\"CF\"/></DataSet><GSEControl");
        let xml = if instance {
            xml.replace(
                "</LN0>",
                "<DOI name=\"Samples\"><DAI name=\"factor\"><Val>4</Val></DAI></DOI></LN0>",
            )
        } else {
            xml
        };
        let xml = if cross_ln {
            xml.replace("<DataSet name=\"metadata\"><FCDA ldInst=\"LD0\"", "<DataSet name=\"metadata\"><FCDA ldInst=\"LD1\"")
                .replace("</Server>", "<LDevice inst=\"LD1\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"/></LDevice></Server>")
        } else {
            xml
        };
        let source = build_source(&xml, false);
        let selected = [spec(role(&source, 1))];
        let fcda = source
            .document()
            .nodes
            .iter()
            .position(|node| {
                node.name == "FCDA"
                    && node
                        .attributes
                        .iter()
                        .any(|a| a.name == "daName" && a.value == "factor")
            })
            .unwrap();
        let parameters = [Parameter {
            measurement: 0,
            field: Field::Scale,
            fcda,
            choices: &[],
            selection: InstanceValueSelection {
                setting_group: None,
                allow_template_defaults: true,
            },
        }];
        if cross_ln {
            assert!(matches!(
                source.prepare_physical_mapping_with_parameters(
                    &selected,
                    &parameters,
                    Limits::default(),
                    &mut EngineeringWork::new(128_000_000, &mut || false)
                ),
                Err(Error::Conflict(0))
            ));
            continue;
        }
        let mapping = source
            .prepare_physical_mapping_with_parameters(
                &selected,
                &parameters,
                Limits::default(),
                &mut EngineeringWork::new(128_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(
            mapping.definitions()[0].mapping.scale,
            if instance { 4.0 } else { 2.5 }
        );
        assert_eq!(
            mapping.parameters()[0].origin,
            if instance {
                InstanceValueOrigin::Instance
            } else {
                InstanceValueOrigin::TemplateDefault
            }
        );
        assert_eq!(mapping.parameters()[0].fcda, fcda);
        for field in [Field::Offset, Field::Base] {
            let mut parameter = parameters[0];
            parameter.field = field;
            let derived = source
                .prepare_physical_mapping_with_parameters(
                    &selected,
                    &[parameter],
                    Limits::default(),
                    &mut EngineeringWork::new(128_000_000, &mut || false),
                )
                .unwrap();
            if field == Field::Offset {
                assert_eq!(
                    derived.definitions()[0].mapping.offset,
                    if instance { 4.0 } else { 2.5 }
                );
            } else {
                assert_eq!(
                    derived.definitions()[0].mapping.base,
                    Some(if instance { 4.0 } else { 2.5 })
                );
            }
        }
        assert!(matches!(
            source.prepare_physical_mapping_with_parameters(
                &selected,
                &[parameters[0], parameters[0]],
                Limits::default(),
                &mut EngineeringWork::new(128_000_000, &mut || false)
            ),
            Err(Error::Conflict(0))
        ));
        let bad = [Parameter {
            measurement: 0,
            field: Field::Base,
            fcda,
            choices: &[],
            selection: InstanceValueSelection {
                setting_group: Some(99),
                allow_template_defaults: true,
            },
        }];
        assert!(matches!(
            source.prepare_physical_mapping_with_parameters(
                &selected,
                &bad,
                Limits::default(),
                &mut EngineeringWork::new(128_000_000, &mut || false)
            ),
            Err(Error::Unsupported(_))
        ));
        assert!(mapping.is_current());
        assert!(
            matches!(source.prepare_physical_mapping_with_parameters(&selected,&parameters,Limits::default(),&mut EngineeringWork::new(128_000_000,&mut ||true)),Err(Error::Engineering(e)) if e.is_cancelled())
        );
        mapping.retire();
        assert!(!mapping.is_current());
        assert_eq!(mapping.parameters().len(), 1);
    }
}
fn source(extra: bool) -> Source {
    let mut xml = XML.replace("original-multicast-schema-peer", "исходная модель ⚡");
    if extra {
        xml=xml.replace("</Inputs>","<ExtRef iedName=\"Peer\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"q\" serviceType=\"GOOSE\" srcCBName=\"gcb\"/><ExtRef iedName=\"Peer\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"t\" serviceType=\"GOOSE\" srcCBName=\"gcb\"/></Inputs>");
        xml=xml.replace("</DataSet>","<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"q\" fc=\"MX\"/><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"t\" fc=\"MX\"/></DataSet>");
        xml=xml.replace("bType=\"INT32\" fc=\"MX\" count=\"3\"/>","bType=\"INT32\" fc=\"MX\" count=\"3\"/><DA name=\"q\" bType=\"Quality\" fc=\"MX\"/><DA name=\"t\" bType=\"Timestamp\" fc=\"MX\"/>");
    }
    build_source(&xml, extra)
}
fn build_source(xml: &str, extra: bool) -> Source {
    let doc = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    source_from_graph(doc, extra)
}

fn source_from_graph(doc: EngineeringDocument, extra: bool) -> Source {
    Source::from_document(
        doc,
        if extra { &[0, 1, 4, 5] } else { &[0, 1] },
        &[
            InputArraySelection { input: 1, index: 1 },
            InputArraySelection { input: 3, index: 1 },
        ],
        0,
        MulticastControlProfile::Goose,
        PublisherBindingLimits::default(),
    )
    .unwrap()
}
#[test]
fn physical_mapping_rejects_edits_to_extref_source_evidence() {
    for edit_node in [false, true] {
        let mut graph = EngineeringDocument::parse(
            XML.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default(),
        )
        .unwrap();
        let node = graph.inputs[1].node;
        if edit_node {
            graph.nodes[node]
                .attributes
                .iter_mut()
                .find(|attribute| attribute.name == "ldInst")
                .unwrap()
                .value = "OtherDevice".into();
        } else {
            graph.inputs[1].internal_address = Some("foreign-local-channel".into());
        }
        let source = source_from_graph(graph, false);
        let error = source
            .prepare_physical_mapping(
                &[spec(role(&source, 1))],
                Limits::default(),
                &mut EngineeringWork::new(128_000_000, &mut || false),
            )
            .err();
        if edit_node {
            assert!(matches!(
                error,
                Some(Error::Argument("original source attributes differ"))
            ));
        } else {
            assert!(
                matches!(error, Some(Error::Conflict(id)) if id == node),
                "{error:?}"
            );
        }
    }
}

#[test]
fn physical_mapping_rejects_corrupted_fcda_parent_or_source_identity() {
    for parent in [Some(0), Some(usize::MAX), None] {
        let mut graph = EngineeringDocument::parse(
            XML.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default(),
        )
        .unwrap();
        let member = graph.data_sets[0].members[0].span;
        let node = graph
            .nodes
            .iter_mut()
            .find(|node| node.name == "FCDA" && (node.span == member || node.opening == member))
            .unwrap();
        if let Some(parent) = parent {
            node.parent = Some(parent);
        } else {
            node.attributes
                .iter_mut()
                .find(|attribute| attribute.name == "lnClass")
                .unwrap()
                .value = "GGIO".into();
        }
        let source = source_from_graph(graph, false);
        assert!(
            source
                .prepare_physical_mapping(
                    &[spec(role(&source, 0))],
                    Limits::default(),
                    &mut EngineeringWork::new(128_000_000, &mut || false)
                )
                .is_err()
        );
    }
}
fn role(source: &Source, index: usize) -> SclPhysicalRole {
    source
        .physical_role(
            source.document().inputs[index].node,
            &mut EngineeringWork::new(128_000_000, &mut || false),
        )
        .unwrap()
}
fn spec(value: SclPhysicalRole) -> Spec {
    Spec {
        value,
        quality: None,
        utc: None,
        mapping: Mapping {
            unit: Unit::Ampere,
            exponent: 0,
            scale: 2.0,
            offset: 1.0,
            base: None,
            negate: false,
            integers: IntegerPolicy::Exact,
        },
        policy: Policy {
            require_quality: false,
            allowed_validities: 1,
            rejected_quality_flags: 0x1ffc,
            require_utc: false,
            reject_clock_failure: true,
            reject_unsynchronized_utc: true,
            require_leap_known: true,
            maximum_accuracy: 24,
            require_sample_sync: false,
            allowed_sample_sync: 6,
        },
    }
}
#[test]
fn original_roles_type_fc_spans_and_selected_arrays_remain_exact() {
    let source = source(true);
    let mut selected = spec(role(&source, 1));
    selected.quality = Some(role(&source, 4));
    selected.utc = Some(role(&source, 5));
    let mapping = source
        .prepare_physical_mapping(
            &[selected],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false),
        )
        .unwrap();
    let row = &mapping.definitions()[0];
    let doc = mapping.document();
    assert_eq!(
        (
            row.value.array_count,
            row.value.array_index,
            row.value.member
        ),
        (3, Some(1), 1)
    );
    assert_eq!(row.value.ext_ref, doc.inputs[1].node);
    for (proof, kind) in [
        (row.value, "INT32"),
        (row.quality.unwrap(), "Quality"),
        (row.utc.unwrap(), "Timestamp"),
    ] {
        assert_eq!(doc.nodes[proof.declaration].attribute("bType"), Some(kind));
        assert_eq!(doc.nodes[proof.fc_source].attribute("fc"), Some("MX"));
        let span = proof.declaration_span;
        assert!(
            std::str::from_utf8(&doc.original()[span.start..span.end])
                .unwrap()
                .contains(kind)
        );
        assert_eq!(doc.nodes[proof.logical_node].name, "LN0");
        assert_eq!(doc.nodes[proof.fcda].name, "FCDA");
    }
    assert!(mapping.is_current());
    drop(source);
    assert!(!mapping.is_current());
    assert_eq!(mapping.definitions().len(), 1);
}
#[test]
fn foreign_roles_conflicts_wrong_types_and_retirement_are_explicit_refusals() {
    let source = source(false);
    let foreign = self::source(false);
    assert!(matches!(
        source.prepare_physical_mapping(
            &[spec(role(&foreign, 1))],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::ForeignRole)
    ));
    assert!(matches!(
        source.prepare_physical_mapping(
            &[spec(role(&source, 0))],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::Unsupported(_))
    ));
    let mut conflict = spec(role(&source, 1));
    conflict.quality = Some(conflict.value.clone());
    assert!(matches!(
        source.prepare_physical_mapping(
            &[conflict],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::Conflict(0))
    ));
    let selected = spec(role(&source, 1));
    source.retire();
    assert!(matches!(
        source.prepare_physical_mapping(
            &[selected],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false)
        ),
        Err(Error::Retired)
    ));
}
#[test]
fn original_preparation_has_shared_exact_work_byte_and_cancellation_bounds() {
    let source = source(false);
    let selected = [spec(role(&source, 1))];
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    let mut work = EngineeringWork::new(128_000_000, &mut counter);
    let result = source
        .prepare_physical_mapping(&selected, Limits::default(), &mut work)
        .unwrap();
    let used = work.used();
    for stop in [0, calls / 2, calls - 1] {
        let mut seen = 0;
        let mut cancel = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        assert!(
            matches!(source.prepare_physical_mapping(&selected,Limits::default(),&mut EngineeringWork::new(128_000_000,&mut cancel)),Err(Error::Engineering(e)) if e.is_cancelled())
        );
    }
    assert!(
        matches!(source.prepare_physical_mapping(&selected,Limits::default(),&mut EngineeringWork::new(used-1,&mut ||false)),Err(Error::Engineering(e)) if e.code=="SCL_LIMIT")
    );
    assert!(
        source
            .prepare_physical_mapping(
                &selected,
                Limits {
                    max_bytes: 1,
                    ..Limits::default()
                },
                &mut EngineeringWork::new(128_000_000, &mut || false)
            )
            .is_err()
    );
    assert!(source.is_current());
    assert!(result.is_current());
}
#[test]
fn aggregate_byte_budget_cannot_be_reused_for_original_and_prepared_storage() {
    use openiec61850_scl::{
        engineering::inspection::{
            InspectionDocument, InspectionGraphLimits, InspectionTypeLimits,
        },
        type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits, TypeProfile},
    };
    let source = source(false);
    let selected = [spec(role(&source, 1))];
    let types = TypeInspectionLimits {
        types: TypeModelLimits::default(),
        max_diagnostics: 4096,
        max_work: 128_000_000,
    };
    let original = InspectionDocument::parse_with_work(
        source.document().original(),
        Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
        TypeInspectionProfile::SclNamespace,
        InspectionGraphLimits {
            types,
            max_nodes: source.document().nodes.len(),
            max_retained_bytes: 16 * 1024 * 1024,
        },
        &mut EngineeringWork::new(128_000_000, &mut || false),
    )
    .unwrap();
    let prepared = original
        .prepare_types_with_work(
            InspectionTypeLimits {
                types,
                declarations: TypeProfile::Supported,
                max_retained_bytes: 16 * 1024 * 1024,
                max_query_records: 256,
                max_query_bytes: 16 * 1024,
            },
            &mut EngineeringWork::new(128_000_000, &mut || false),
        )
        .unwrap();
    let too_small = original.retained_bytes() + prepared.retained_bytes() - 1;
    assert!(
        source
            .prepare_physical_mapping(
                &selected,
                Limits {
                    max_bytes: too_small,
                    ..Limits::default()
                },
                &mut EngineeringWork::new(128_000_000, &mut || false)
            )
            .is_err()
    );
    assert!(source.is_current());
}

#[path = "physical_mapping/array_paths.rs"]
mod array_paths;
