//! Original project-authored selected DO/SDO/DA/BDA evidence, without CDC semantics.
use super::*;
use openiec61850_scl::engineering::{InputArrayLocation as L, InputPathArraySelection as Choice};
const ARRAYS: &str = include_str!("../fixtures/physical_array_paths.cid");
fn choices() -> Vec<Choice> {
    (0..3)
        .flat_map(|input| {
            [
                (L::DataObject(1), 1),
                (L::DataAttribute(0), 2),
                (L::DataAttribute(1), 3),
            ]
            .map(|(location, index)| Choice {
                input,
                location,
                index,
            })
        })
        .collect()
}
fn source(
    xml: &str,
    choices: &[Choice],
    sample: bool,
) -> Result<Source, openiec61850_server::multicast::MulticastError> {
    let xml = if sample {
        xml.replace(
            "serviceType=\"GOOSE\" srcCBName=\"report\"",
            "serviceType=\"SMV\" srcCBName=\"sample\"",
        )
    } else {
        xml.into()
    };
    let doc = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    Source::from_document_paths(
        doc,
        &[0, 1, 2],
        choices,
        0,
        if sample {
            MulticastControlProfile::MulticastSampledValues
        } else {
            MulticastControlProfile::Goose
        },
        PublisherBindingLimits::default(),
    )
}
fn mapping(source: &Source) -> openiec61850_server::multicast::SclPhysicalMapping {
    let mut selected = spec(role(source, 0));
    selected.quality = Some(role(source, 1));
    selected.utc = Some(role(source, 2));
    source
        .prepare_physical_mapping(
            &[selected],
            Limits::default(),
            &mut EngineeringWork::new(128_000_000, &mut || false),
        )
        .unwrap()
}
#[test]
fn nested_numeric_quality_and_utc_roles_preserve_all_original_selections() {
    for sample in [false, true] {
        let source = source(ARRAYS, &choices(), sample).unwrap();
        let mapping = mapping(&source);
        let row = &mapping.definitions()[0];
        let doc = mapping.document();
        for (proof, kind) in [
            (row.value, "INT32"),
            (row.quality.unwrap(), "Quality"),
            (row.utc.unwrap(), "Timestamp"),
        ] {
            assert_eq!(doc.nodes[proof.declaration].attribute("bType"), Some(kind));
            assert_eq!(doc.nodes[proof.fc_source].attribute("fc"), Some("ST"));
            assert_eq!(proof.array_count, 0);
            assert_eq!(proof.array_index, None);
        }
        for input in mapping.inputs() {
            assert_eq!(
                input
                    .projection_arrays
                    .iter()
                    .map(|a| (a.before_component, a.count, a.index))
                    .collect::<Vec<_>>(),
                [(1, 2, 1), (2, 3, 2), (3, 4, 3)]
            );
        }
        drop(source);
        assert!(!mapping.is_current());
        assert_eq!(mapping.inputs().len(), 3);
        assert_eq!(
            mapping.document().original(),
            if sample {
                ARRAYS
                    .replace(
                        "serviceType=\"GOOSE\" srcCBName=\"report\"",
                        "serviceType=\"SMV\" srcCBName=\"sample\"",
                    )
                    .into_bytes()
            } else {
                ARRAYS.as_bytes().to_vec()
            }
        );
    }
}
#[test]
fn indexed_fcda_root_and_terminal_element_are_distinct_original_choices() {
    let xml = ARRAYS
        .replace(
            "name=\"bank\" type=\"bank\" count=\"2\"",
            "name=\"bank\" type=\"bank\"",
        )
        .replace(
            "doName=\"Mod\" fc=",
            "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
        )
        .replace(
            "name=\"flag\" bType=\"INT32\"/>",
            "name=\"flag\" bType=\"INT32\" count=\"5\"/>",
        );
    let mut selected: Vec<_> = choices()
        .into_iter()
        .filter(|c| c.location != L::DataObject(1))
        .collect();
    selected.push(Choice {
        input: 0,
        location: L::DataAttribute(2),
        index: 4,
    });
    for sample in [false, true] {
        let source = source(&xml, &selected, sample).unwrap();
        let mapping = mapping(&source);
        let row = &mapping.definitions()[0];
        assert_eq!((row.value.array_count, row.value.array_index), (5, Some(4)));
        assert_eq!(mapping.inputs()[0].indexed_array_count, Some(3));
        for input in mapping.inputs() {
            assert_eq!(
                input
                    .projection_arrays
                    .iter()
                    .map(|a| (a.before_component, a.count, a.index))
                    .collect::<Vec<_>>(),
                [(1, 4, 3)]
            );
        }
        assert_eq!(mapping.inputs()[0].payload_array_index, Some(4));
    }
    assert!(source(&xml.replace("ix=\"2\"", "ix=\"1\""), &selected, false).is_err());
}
#[test]
fn missing_conflicting_and_out_of_range_source_choices_never_reach_mapping() {
    for sample in [false, true] {
        for omitted in 0..9 {
            let mut selected = choices();
            selected.remove(omitted);
            assert!(source(ARRAYS, &selected, sample).is_err());
        }
        for dimension in 0..3 {
            let mut selected = choices();
            selected[dimension].index = [2, 3, 4][dimension];
            assert!(source(ARRAYS, &selected, sample).is_err());
        }
        let mut duplicate = choices();
        duplicate.push(duplicate[0]);
        assert!(source(ARRAYS, &duplicate, sample).is_err());
    }
}
#[test]
fn nested_mapping_uses_one_cancellable_work_budget_without_partial_owner() {
    let source = source(ARRAYS, &choices(), false).unwrap();
    let mut selected = spec(role(&source, 0));
    selected.quality = Some(role(&source, 1));
    selected.utc = Some(role(&source, 2));
    let mut checkpoints = 0;
    let mut count = || {
        checkpoints += 1;
        false
    };
    let mut work = EngineeringWork::new(128_000_000, &mut count);
    let result = source
        .prepare_physical_mapping(&[selected.clone()], Limits::default(), &mut work)
        .unwrap();
    let used = work.used();
    drop(result);
    assert!(source.is_current());
    for stop in [0, checkpoints / 2, checkpoints - 1] {
        let mut calls = 0;
        let mut cancelled = || {
            let hit = calls == stop;
            calls += 1;
            hit
        };
        assert!(
            matches!(source.prepare_physical_mapping(&[selected.clone()],Limits::default(),&mut EngineeringWork::new(128_000_000,&mut cancelled)),Err(Error::Engineering(e)) if e.is_cancelled())
        );
    }
    assert!(
        matches!(source.prepare_physical_mapping(&[selected],Limits::default(),&mut EngineeringWork::new(used-1,&mut ||false)),Err(Error::Engineering(e)) if e.code=="SCL_LIMIT")
    );
    assert!(source.is_current());
}
