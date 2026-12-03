//! Original unverified syntax, exact spans and bounded parser isolation; strict APIs stay strict.
use openiec61850_scl::{
    model::DocumentKind,
    type_model::{self as types, *},
    version::{CompatibilityPolicy, SCL_NAMESPACE, SclEdition},
};
const SOURCE: &[u8] = include_bytes!("fixtures/v1/legacy_templates.xml");
fn limits() -> TypeInspectionLimits {
    TypeInspectionLimits {
        types: TypeModelLimits::default(),
        max_diagnostics: 64,
        max_work: 100_000,
    }
}
fn inspect(
    input: &[u8],
    limits: TypeInspectionLimits,
    cancel: &mut dyn FnMut() -> bool,
) -> Result<TypeInspection, TypeModelError> {
    types::inspect_with_profile_cancellable(
        input,
        None,
        TypeInspectionProfile::LegacyNoNamespace,
        limits,
        cancel,
    )
}
#[test]
fn explicit_legacy_keeps_unknown_edition_original_root_and_only_proven_templates() {
    let original = SOURCE.to_vec();
    let inspected = inspect(SOURCE, limits(), &mut || false).unwrap();
    assert_eq!(
        inspected.source.profile,
        TypeInspectionProfile::LegacyNoNamespace
    );
    assert_eq!(inspected.source.edition, None);
    assert_eq!(inspected.source.version.as_deref(), Some("future-legacy"));
    assert_eq!(inspected.source.revision.as_deref(), Some(""));
    assert_eq!(inspected.source.release.as_deref(), Some("Z&amp;1"));
    assert_eq!(inspected.diagnostics.len(), 1);
    assert!(matches!(
        inspected.diagnostics[0].kind,
        TypeModelErrorKind::UnverifiedInspectionNamespace
    ));
    let model = &inspected.declarations;
    assert_eq!(
        (
            model.logical_node_types.len(),
            model.data_object_types.len(),
            model.data_attribute_types.len(),
            model.enum_types.len()
        ),
        (1, 2, 2, 1)
    );
    assert_eq!(model.logical_node_types[0].id, "LN");
    assert_eq!(model.logical_node_types[0].class, "LLN0");
    assert_eq!(model.enum_types[0].values[1].value, "on");
    assert!(SOURCE[inspected.source.span.start..inspected.source.span.end].starts_with(b"<SCL "));
    for span in &inspected.sources {
        assert_eq!(SOURCE[span.start], b'<');
        assert!(span.start < span.end && span.end <= SOURCE.len());
    }
    assert_eq!(SOURCE, original);
    let known = core::str::from_utf8(SOURCE)
        .unwrap()
        .replace("future-legacy", "2007")
        .replace("revision=\"\"", "revision=\"A\"");
    assert_eq!(
        inspect(known.as_bytes(), limits(), &mut || false)
            .unwrap()
            .source
            .edition,
        None
    );
    assert!(
        types::generate(
            SOURCE,
            DocumentKind::Scd,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            TypeModelLimits::default()
        )
        .is_err()
    );
    assert!(
        types::inspect_cancellable(
            SOURCE,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            limits(),
            &mut || false
        )
        .is_err()
    );
}
#[test]
fn private_foreign_rebound_namespaces_and_collection_limits_cannot_inject_templates() {
    let text = core::str::from_utf8(SOURCE).unwrap();
    let mut quota = limits();
    quota.types.validation.max_ieds = 1;
    let injected = text.replace(
        "<IED name=\"hidden\"/>",
        &"<IED name=\"hidden\"/>".repeat(20),
    );
    let inspected = inspect(injected.as_bytes(), quota, &mut || false).unwrap();
    assert_eq!(inspected.declarations.logical_node_types.len(), 1);
    let namespaced = format!(
        r#"<SCL xmlns="{SCL_NAMESPACE}" version="2007" revision="A"><Private><DataTypeTemplates><LNodeType id="hidden" lnClass="LLN0"/></DataTypeTemplates></Private><Header id="strict"/><DataTypeTemplates><LNodeType id="real" lnClass="LLN0"/></DataTypeTemplates><v:x xmlns:v="urn:foreign"><DataTypeTemplates><LNodeType id="hidden2" lnClass="LLN0"/></DataTypeTemplates></v:x></SCL>"#
    );
    let strict = types::generate(
        namespaced.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        TypeModelLimits::default(),
    )
    .unwrap();
    assert_eq!(strict.logical_node_types.len(), 1);
    assert_eq!(strict.logical_node_types[0].id, "real");
    assert!(inspect(namespaced.as_bytes(), limits(), &mut || false).is_err());
    let value=b"<SCL><DataTypeTemplates><DOType id=\"T\" cdc=\"SPS\"><DA name=\"a\" bType=\"BOOLEAN\" fc=\"ST\"><Val>tr<v:x xmlns:v=\"urn:foreign\"/>ue</Val></DA></DOType></DataTypeTemplates></SCL>";
    assert!(inspect(value, limits(), &mut || false).is_err());
}
#[test]
fn every_legacy_checkpoint_cancels_globally_and_semantic_diagnostics_remain_local() {
    let mut total = 0;
    let expected = inspect(SOURCE, limits(), &mut || {
        total += 1;
        false
    })
    .unwrap();
    assert!(total > 100);
    for stop in 0..total {
        let mut calls = 0;
        let error = inspect(SOURCE, limits(), &mut || {
            let hit = calls == stop;
            calls += 1;
            hit
        })
        .unwrap_err();
        assert!(
            matches!(
                error.kind,
                TypeModelErrorKind::Namespace(
                    openiec61850_scl::namespace::NamespaceError::Cancelled
                )
            ),
            "{stop}: {error}"
        );
        assert_eq!(calls, stop + 1);
    }
    assert_eq!(
        inspect(SOURCE, limits(), &mut || false)
            .unwrap()
            .declarations,
        expected.declarations
    );
    let broken = core::str::from_utf8(SOURCE).unwrap().replace(
        "</DataTypeTemplates>",
        "<DAType id=\"unused\"><BDA name=\"bad\" bType=\"vendor\"/></DAType></DataTypeTemplates>",
    );
    let result = inspect(broken.as_bytes(), limits(), &mut || false).unwrap();
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| matches!(d.kind, TypeModelErrorKind::InvalidBasicType(_)))
    );
    assert_eq!(result.declarations.logical_node_types.len(), 1);
}
#[test]
fn malformed_roots_wrong_namespaces_and_resource_limits_publish_nothing() {
    for source in [
        "",
        "<Other/>",
        "<SCL xmlns=\"urn:wrong\"/>",
        "<SCL><DataTypeTemplates></SCL>",
        "<SCL/><SCL/>",
        "text<SCL/>",
        "<SCL/><![CDATA[ ]]>",
        "<!DOCTYPE SCL><SCL/>",
    ] {
        assert!(
            inspect(source.as_bytes(), limits(), &mut || false).is_err(),
            "{source}"
        );
    }
    let mut quota = limits();
    quota.max_work = 1;
    assert!(matches!(
        inspect(SOURCE, quota, &mut || false).unwrap_err().kind,
        TypeModelErrorKind::ResourceLimit(..)
    ));
    let mut quota = limits();
    quota.types.max_members = 1;
    assert!(matches!(
        inspect(SOURCE, quota, &mut || false).unwrap_err().kind,
        TypeModelErrorKind::ResourceLimit(..)
    ));
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    assert!(
        types::inspect_with_profile_cancellable(
            SOURCE,
            Some(policy),
            TypeInspectionProfile::LegacyNoNamespace,
            limits(),
            &mut || false
        )
        .is_err()
    );
}
