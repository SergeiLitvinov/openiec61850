//! Omitted metadata must not erase identifier ambiguity or bypass declaration budgets.
use openiec61850_scl::{
    namespace::NamespaceError,
    type_model::{self as types, *},
    version::{CompatibilityPolicy, SclEdition},
};

fn limits() -> TypeInspectionLimits {
    TypeInspectionLimits {
        types: TypeModelLimits::default(),
        max_diagnostics: 64,
        max_work: 100_000,
    }
}
fn inspect(
    input: &str,
    standard: bool,
    limits: TypeInspectionLimits,
    cancel: &mut dyn FnMut() -> bool,
) -> Result<TypeInspection, TypeModelError> {
    types::inspect_with_profile_cancellable(
        input.as_bytes(),
        standard.then_some(CompatibilityPolicy::Exact(SclEdition::Edition2_0)),
        if standard {
            TypeInspectionProfile::SclNamespace
        } else {
            TypeInspectionProfile::LegacyNoNamespace
        },
        limits,
        cancel,
    )
}
fn document(templates: &str, standard: bool) -> String {
    let root = if standard {
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="inspection"/>"#
    } else {
        "<SCL>"
    };
    format!("{root}<DataTypeTemplates>{templates}</DataTypeTemplates></SCL>")
}
#[test]
fn missing_required_metadata_retains_each_duplicate_at_original_second_and_later_tags() {
    for standard in [false, true] {
        for (kind, attribute, valid) in [("DOType", "cdc", "SPS"), ("LNodeType", "lnClass", "LLN0")]
        {
            for (first, second) in [(false, false), (false, true), (true, false), (true, true)] {
                let declaration = |complete| {
                    if complete {
                        format!("<{kind} id='T' {attribute}='{valid}'/>")
                    } else {
                        format!("<{kind} id='T'/>")
                    }
                };
                let input = document(
                    &format!(
                        "{}{}{}",
                        declaration(first),
                        declaration(second),
                        declaration(false)
                    ),
                    standard,
                );
                let value = inspect(&input, standard, limits(), &mut || false).unwrap();
                let duplicates: Vec<_> = value.diagnostics.iter().filter(|error| {
                    matches!(&error.kind, TypeModelErrorKind::DuplicateIdentifier(k, id) if *k == kind && id == "T")
                }).collect();
                let starts: Vec<_> = input
                    .match_indices(&format!("<{kind} "))
                    .map(|(index, _)| index)
                    .collect();
                assert_eq!(duplicates.len(), 2, "{input}");
                for (error, start) in duplicates.iter().zip(&starts[1..]) {
                    assert_eq!(error.span.start, *start, "{input}");
                    assert!(
                        input[error.span.start..error.span.end].starts_with(&format!("<{kind} "))
                    );
                }
                let missing = usize::from(!first) + usize::from(!second) + 1;
                assert_eq!(
                    value
                        .diagnostics
                        .iter()
                        .filter(|error| matches!(
                    error.kind, TypeModelErrorKind::InvalidAttribute(name) if name == attribute))
                        .count(),
                    missing
                );
            }
        }
    }
}
#[test]
fn all_kinds_have_separate_identity_spaces_and_hidden_declarations_remain_opaque() {
    for standard in [false, true] {
        let declarations = r#"<LNodeType id="T" lnClass="LLN0"/><DOType id="T" cdc="SPS"/><DAType id="T"/><EnumType id="T"/>"#;
        let input = document(
            &format!(
                r#"<Private>{declarations}</Private><v:Extension xmlns:v="urn:vendor"><DataTypeTemplates>{declarations}</DataTypeTemplates></v:Extension>{declarations}"#
            ),
            standard,
        );
        let mut bounded = limits();
        bounded.types.max_types_per_kind = 1;
        let value = inspect(&input, standard, bounded, &mut || false).unwrap();
        assert!(
            !value
                .diagnostics
                .iter()
                .any(|error| matches!(error.kind, TypeModelErrorKind::DuplicateIdentifier(..)))
        );
        assert_eq!(
            (
                value.declarations.logical_node_types.len(),
                value.declarations.data_object_types.len(),
                value.declarations.data_attribute_types.len(),
                value.declarations.enum_types.len()
            ),
            (1, 1, 1, 1)
        );
        let input = document(&format!("{declarations}{declarations}"), standard);
        let value = inspect(&input, standard, limits(), &mut || false).unwrap();
        assert_eq!(
            value
                .diagnostics
                .iter()
                .filter(|error| matches!(error.kind, TypeModelErrorKind::DuplicateIdentifier(..)))
                .count(),
            4
        );
    }
}
#[test]
fn omitted_declarations_count_against_quota_and_each_cancel_checkpoint_is_terminal() {
    let input = document("<DOType id='T'/><DOType id='T'/>", false);
    let mut bounded = limits();
    bounded.types.max_types_per_kind = 1;
    assert!(matches!(
        inspect(&input, false, bounded, &mut || false)
            .unwrap_err()
            .kind,
        TypeModelErrorKind::ResourceLimit("type declarations", 1)
    ));
    let mut calls = 0;
    inspect(&input, false, limits(), &mut || {
        calls += 1;
        false
    })
    .unwrap();
    for stop in 0..calls {
        let mut seen = 0;
        let error = inspect(&input, false, limits(), &mut || {
            let hit = seen == stop;
            seen += 1;
            hit
        })
        .unwrap_err();
        assert!(
            matches!(
                error.kind,
                TypeModelErrorKind::Namespace(NamespaceError::Cancelled)
            ),
            "{stop}: {error}"
        );
        assert_eq!(seen, stop + 1);
    }
    let mut bounded = limits();
    bounded.max_diagnostics = 3;
    assert!(matches!(
        inspect(&input, false, bounded, &mut || false)
            .unwrap_err()
            .kind,
        TypeModelErrorKind::ResourceLimit("inspection diagnostics", 3)
    ));
    let standard = document("<DOType id='T'/><DOType id='T'/>", true);
    assert!(
        types::generate(
            standard.as_bytes(),
            openiec61850_scl::model::DocumentKind::Scd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            TypeModelLimits::default()
        )
        .is_err()
    );
}
