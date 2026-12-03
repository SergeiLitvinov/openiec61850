//! Project-authored module composition experiment, independent of any IEC draft.
#![cfg(feature = "nsd")]
use openiec61850_scl::{
    XmlLimits,
    nsd::{
        ImportedNsd, NsdCatalogBundleLimits, NsdCatalogPreparationError, NsdManifest,
        NsdNamespaceCatalogLimits, NsdSourcePin, import,
    },
};
use sha2::{Digest, Sha256};

fn module(id: &str, revision: &str, body: &str) -> String {
    format!(
        r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="{id}" version="2007" revision="{revision}">{body}</NS>"#
    )
}

fn admit<'a>(xml: &'a str, id: &'a str, revision: &'a str) -> ImportedNsd<'a> {
    let manifest = NsdManifest {
        id,
        version: "2007",
        revision,
        release: None,
        sha256: Sha256::digest(xml.as_bytes()).into(),
        source: "project-authored",
        license: "MIT OR Apache-2.0",
    };
    import(xml.as_bytes(), manifest, XmlLimits::default(), |_| {
        Ok::<_, ()>(())
    })
    .unwrap()
}

#[test]
fn independent_ln_revision_reuses_cdc_and_refuses_invalid_replacement() {
    let cdc_body = r#"<CDCs><CDC name="Sample"/></CDCs>"#;
    let cdc = module("sample-cdc", "A", cdc_body);
    let collision = module("sample-cdc", "A", &format!("{cdc_body} "));
    let ln_body = r#"<DependsOn id="sample-cdc" version="2007" revision="A"/><LNClasses><LNClass name="EXMP"><DataObject name="Reading" type="Sample"/></LNClass></LNClasses>"#;
    let first = module("sample-ln", "A", ln_body);
    let next = module("sample-ln", "B", ln_body);
    let invalid = module(
        "sample-ln",
        "C",
        &ln_body.replace("type=\"Sample\"", "type=\"Absent\""),
    );
    let cdc_source = || admit(&cdc, "sample-cdc", "A");
    let pin = NsdSourcePin::from(cdc_source().manifest());
    let limits = NsdCatalogBundleLimits {
        nodes: NsdNamespaceCatalogLimits {
            max_documents: 2,
            max_dependencies: 1,
            max_classes: 1,
            max_data_objects: 1,
        },
        max_cdcs: 1,
        max_cdc_members: 0,
        max_attribute_types: 0,
        max_attribute_members: 0,
        max_presence_conditions: 0,
    };
    let sources = [cdc_source(), admit(&collision, "sample-cdc", "A")];
    let prepare_for = |xml, revision, pins: &[_]| {
        admit(xml, "sample-ln", revision).validated_dependency_catalogs_with_pins(
            &sources,
            pins,
            limits,
            1,
            1,
            &mut || false,
        )
    };
    let mut active = prepare_for(&first, "A", &[pin]).unwrap();
    assert_eq!(active.documents()[1].namespace.manifest.revision, "A");
    active = prepare_for(&next, "B", &[pin]).unwrap();
    let original = active.documents().as_ptr();
    for (candidate, collision_expected) in [
        (prepare_for(&first, "A", &[]), true),
        (prepare_for(&invalid, "C", &[pin]), false),
    ] {
        let result = candidate.map(|replacement| active = replacement);
        if collision_expected {
            assert!(matches!(
                result,
                Err(NsdCatalogPreparationError::Extraction(_))
            ));
        } else {
            assert!(matches!(
                result,
                Err(NsdCatalogPreparationError::Validation(_))
            ));
        }
        assert_eq!(active.documents().as_ptr(), original);
        assert_eq!(active.documents()[0].namespace.manifest.sha256, pin.sha256);
        assert_eq!(active.documents()[1].namespace.manifest.revision, "B");
    }
}
