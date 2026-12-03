//! Opt-in external XSD validation; package provenance and usage rights remain caller-owned.
#![cfg(feature = "std")]

use openiec61850_scl::xsd::{XsdEdition, XsdError, XsdLimits, XsdValidator};
use std::path::PathBuf;

#[test]
#[ignore = "requires OPENIEC61850_XMLLINT, OPENIEC61850_XSD_BUNDLE and OPENIEC61850_XSD_DOCUMENT"]
fn validates_external_edition_2_2_document() {
    let input = |name| {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name} explicitly")))
    };
    let bundle = input("OPENIEC61850_XSD_BUNDLE");
    let document = input("OPENIEC61850_XSD_DOCUMENT");
    let edition = XsdEdition::Edition2_2;
    let document_limit = std::fs::metadata(&document).unwrap().len() - 1;
    let unavailable_validator = PathBuf::new();
    let constrained = XsdValidator::new(
        &unavailable_validator,
        &bundle,
        edition,
        XsdLimits {
            max_document_size: document_limit,
            ..XsdLimits::default()
        },
    )
    .unwrap();
    assert!(matches!(
        constrained.validate_file(&document),
        Err(XsdError::DocumentLimit(limit)) if limit == document_limit
    ));
    assert!(matches!(
        XsdValidator::new(
            unavailable_validator,
            &bundle,
            edition,
            XsdLimits {
                max_root_schema_size: 1,
                ..XsdLimits::default()
            },
        ),
        Err(XsdError::RootSchemaLimit(1))
    ));
    let validator = XsdValidator::new(
        input("OPENIEC61850_XMLLINT"),
        bundle,
        edition,
        XsdLimits::default(),
    )
    .expect("external bundle must declare the selected edition");
    validator
        .validate_file(document)
        .expect("selected document must validate against the external bundle");
}
