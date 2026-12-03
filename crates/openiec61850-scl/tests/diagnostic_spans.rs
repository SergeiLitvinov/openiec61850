//! Source ranges for root/version failures survive every public SCL generation layer.
use openiec61850_scl::{
    SourceSpan,
    model::{self, DocumentKind},
    runtime, type_model,
    validation::{self, ValidationLimits},
    version::{CompatibilityPolicy, SclEdition},
};
fn expected_graph_range(input: &str, target: &str, category: &str) -> SourceSpan {
    let mut start = input.rfind(target).unwrap();
    let mut length = target.len();
    if category == "duplicate" {
        let key = if target.starts_with("<DOType ") {
            "id=\""
        } else {
            "name=\""
        };
        start += target.find(key).unwrap() + key.len();
        length = input[start..].find('"').unwrap();
    }
    SourceSpan {
        start,
        end: start + length,
    }
}

#[test]
fn graph_failures_identify_the_exact_declaration_or_value() {
    use type_model::TypeModelErrorKind as K;
    let cases = [
        (
            r#"<LNodeType id="L" lnClass="LLN0"><DO name="Beh" type="missing"/></LNodeType>"#,
            "missing",
            "reference",
        ),
        (
            r#"<DOType id="D" cdc="SPS"><SDO name="nested" type="missing"/></DOType>"#,
            "missing",
            "reference",
        ),
        (
            r#"<DOType id="D" cdc="SPS"/><DOType id="D" cdc="DPS"/>"#,
            r#"<DOType id="D" cdc="DPS"/>"#,
            "duplicate",
        ),
        (
            r#"<LNodeType id="L" lnClass="LLN0"><DO name="Beh" type="D"/><f:DO name="Beh"/><DO name="Beh" type="D"/></LNodeType><DOType id="D" cdc="SPS"/>"#,
            r#"<DO name="Beh" type="D"/>"#,
            "duplicate",
        ),
        (
            r#"<DOType id="D" cdc="SPS"><DA name="v" bType="BOOLEAN" fc="ST"/><DA name="v" bType="BOOLEAN" fc="ST"/></DOType>"#,
            r#"<DA name="v" bType="BOOLEAN" fc="ST"/>"#,
            "duplicate",
        ),
        (
            r#"<DAType id="A"><BDA name="v" bType="BOOLEAN"/><BDA name="v" bType="BOOLEAN"/></DAType>"#,
            r#"<BDA name="v" bType="BOOLEAN"/>"#,
            "duplicate",
        ),
        (
            r#"<DOType id="D" cdc="SPS"><DA name="v" bType="WRONG" fc="ST"/></DOType>"#,
            "WRONG",
            "basic",
        ),
        (
            r#"<DOType id="D" cdc="SPS"><DA name="v" bType="BOOLEAN" fc="XX"/></DOType>"#,
            "XX",
            "fc",
        ),
        (
            r#"<DAType id="A"><BDA name="v" bType="Struct"/></DAType>"#,
            r#"<BDA name="v" bType="Struct"/>"#,
            "type",
        ),
        (
            r#"<DOType id="D" cdc="SPS"><DA name="v" bType="BOOLEAN" fc="ST"><Val>true</Val><Val sGroup="2">wrong</Val></DA></DOType>"#,
            "wrong",
            "value",
        ),
        (
            r#"<DAType id="A"><BDA name="v" bType="BOOLEAN"><Val>wrong</Val></BDA></DAType>"#,
            "wrong",
            "value",
        ),
        (
            r#"<EnumType id="E"><EnumVal ord="1">one</EnumVal><EnumVal ord="1">two</EnumVal></EnumType>"#,
            r#"<EnumVal ord="1">"#,
            "enum",
        ),
    ];
    for (templates, target, category) in cases {
        let input = format!(
            r#"<!-- Ж --><SCL xmlns="http://www.iec.ch/61850/2003/SCL" xmlns:f="urn:foreign" version="2007" revision="A"><Header id="test"/><DataTypeTemplates>{templates}</DataTypeTemplates></SCL>"#
        );
        let error = type_model::generate(
            input.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            type_model::TypeModelLimits::default(),
        )
        .unwrap_err();
        assert_eq!(
            error.span,
            expected_graph_range(&input, target, category),
            "{error}"
        );
        let actual = match error.kind {
            K::InvalidReference { .. } => "reference",
            K::DuplicateIdentifier(..) => "duplicate",
            K::InvalidBasicType(_) => "basic",
            K::InvalidFunctionalConstraint(_) => "fc",
            K::InvalidTypeReference { .. } => "type",
            K::InvalidInitialValue { .. } => "value",
            K::InvalidEnumValue => "enum",
            _ => panic!("unexpected error"),
        };
        assert_eq!(actual, category);
    }
}

#[test]
fn namespace_errors_keep_the_tag_in_every_owned_model() {
    use openiec61850_scl::{
        engineering::{EngineeringDocument, EngineeringLimits},
        instance_model::{self, InstanceLimits},
        namespace::NamespaceReader,
    };
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    for tag in [
        r#"<x:IED name="A"/>"#,
        r#"<IED name="A" x:attr="v"/>"#,
        r#"<IED name="A" xmlns:xml="urn:wrong"/>"#,
        r#"<IED name="A" xmlns:p="urn:a&amp;b"/>"#,
        r#"<IED name="A" xmlns:a="urn:same" xmlns:b="urn:same" a:key="1" b:key="2"/>"#,
        r#"<a:b:IED xmlns:a="urn:a" name="A"/>"#,
    ] {
        let input = format!(
            r#"<!-- Ж --><SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="test"/><!-- before -->{tag}</SCL>"#
        );
        let start = input.find(tag).unwrap();
        let expected = SourceSpan {
            start,
            end: start + tag.len(),
        };
        let bytes = input.as_bytes();
        let mut reader = NamespaceReader::new(bytes).unwrap();
        loop {
            match reader.next_spanned_event() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("expected namespace failure"),
                Err(_) => break,
            }
        }
        assert_eq!(reader.diagnostic_span(), expected);
        assert_eq!(
            validation::validate(bytes, policy, ValidationLimits::default())
                .unwrap_err()
                .span,
            expected
        );
        assert_eq!(
            runtime::generate(
                bytes,
                DocumentKind::Scd,
                policy,
                runtime::RuntimeLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
        assert_eq!(
            type_model::generate(
                bytes,
                DocumentKind::Scd,
                policy,
                type_model::TypeModelLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
        assert_eq!(
            EngineeringDocument::parse(
                bytes,
                DocumentKind::Scd,
                policy,
                EngineeringLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
        assert_eq!(
            instance_model::generate(
                bytes,
                DocumentKind::Scd,
                policy,
                runtime::RuntimeLimits::default(),
                type_model::TypeModelLimits::default(),
                InstanceLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
    }
}

#[test]
fn reader_diagnostic_cursor_resets_on_cancel_success_and_eof() {
    use openiec61850_scl::namespace::{NamespaceError, NamespaceReader};
    let mut reader = NamespaceReader::new(b"<!--prefix--><bad:tag/>").unwrap();
    assert!(matches!(
        reader.next_event(),
        Err(NamespaceError::UndeclaredPrefix(_))
    ));
    assert!(reader.diagnostic_span().end > reader.diagnostic_span().start);
    assert_eq!(
        reader.next_spanned_event_cancellable(&mut || true),
        Err(NamespaceError::Cancelled)
    );
    assert_eq!(
        reader.diagnostic_span(),
        SourceSpan {
            start: reader.offset(),
            end: reader.offset()
        }
    );
    let bytes = b"<ok/> <!-- trailing -->";
    let mut reader = NamespaceReader::new(bytes).unwrap();
    assert!(reader.next_event().unwrap().is_some());
    assert_eq!(reader.diagnostic_span(), SourceSpan { start: 5, end: 5 });
    while reader.next_event().unwrap().is_some() {}
    assert_eq!(
        reader.diagnostic_span(),
        SourceSpan {
            start: bytes.len(),
            end: bytes.len()
        }
    );
    let mut broken = NamespaceReader::new(b"<!--prefix--><tag bad").unwrap();
    let Err(NamespaceError::Xml(error)) = broken.next_event() else {
        panic!("XML error")
    };
    assert_eq!(
        broken.diagnostic_span(),
        SourceSpan {
            start: error.offset,
            end: error.offset
        }
    );
}

#[test]
fn root_errors_keep_exact_byte_range_through_all_models() {
    let prefix = "<?xml version=\"1.0\"?>\n<!-- comment: Ж -->\n";
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    for root in [
        "<Wrong xmlns=\"http://www.iec.ch/61850/2003/SCL\"/>",
        "<SCL xmlns=\"wrong\"/>",
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2099\"/>",
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"200&#55;\"/>",
        "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"C\" release=\"5\"/>",
    ] {
        let input = format!("{prefix}{root}");
        let expected = SourceSpan {
            start: prefix.len(),
            end: input.len(),
        };
        assert_eq!(
            validation::validate(input.as_bytes(), policy, ValidationLimits::default())
                .unwrap_err()
                .span,
            expected
        );
        let model::ModelError::Validation(error) = model::parse(
            input.as_bytes(),
            DocumentKind::Scd,
            policy,
            ValidationLimits::default(),
        )
        .unwrap_err() else {
            panic!("core validation error")
        };
        assert_eq!(error.span, expected);
        assert_eq!(
            runtime::generate(
                input.as_bytes(),
                DocumentKind::Scd,
                policy,
                runtime::RuntimeLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
        assert_eq!(
            type_model::generate(
                input.as_bytes(),
                DocumentKind::Scd,
                policy,
                type_model::TypeModelLimits::default()
            )
            .unwrap_err()
            .span,
            expected
        );
    }
}

#[test]
fn missing_root_and_xml_failure_use_real_cursor_not_zero() {
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let empty = b" <!-- only a comment --> \n";
    let error = validation::validate(empty, policy, ValidationLimits::default()).unwrap_err();
    assert_eq!(
        error.span,
        SourceSpan {
            start: empty.len(),
            end: empty.len()
        }
    );
    let mut invalid = b"<!-- prefix --> ".to_vec();
    let offset = invalid.len();
    invalid.push(0xff);
    let error = validation::validate(&invalid, policy, ValidationLimits::default()).unwrap_err();
    assert_eq!(
        error.span,
        SourceSpan {
            start: offset,
            end: offset
        }
    );
    let malformed = b"<!-- prefix --> <SCL bad";
    let error = validation::validate(malformed, policy, ValidationLimits::default()).unwrap_err();
    assert!(error.span.start >= 16 && error.span.start <= malformed.len());
    assert_eq!(error.span.start, error.span.end);
}
