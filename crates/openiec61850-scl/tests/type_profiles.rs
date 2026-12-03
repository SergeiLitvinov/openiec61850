//! Explicit engineering policy is distinct from XML edition and runtime integer width.
use openiec61850_scl::{
    model::DocumentKind,
    type_model::{
        self, DataObjectMember, LexicalValueStatus as S, TypeModel, TypeModelErrorKind as E,
        TypeModelLimits, TypeProfile, lexical_value_status, validates_lexical_value,
    },
    version::{CompatibilityPolicy, SclEdition},
};
fn xml(kind: &str, value: Option<&str>) -> String {
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("bType=\"BOOLEAN\"", &format!("bType=\"{kind}\""));
    source.replace(
        "<Val>false</Val>",
        &value.map_or_else(String::new, |v| format!("<Val>{v}</Val>")),
    )
}
fn model(xml: &str, profile: TypeProfile) -> Result<TypeModel, type_model::TypeModelError> {
    type_model::generate_with_profile(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        profile,
        TypeModelLimits::default(),
    )
}
fn attribute(model: &TypeModel) -> &type_model::DataAttribute {
    let DataObjectMember::Attribute(attribute) = &model.data_object_types[0].members[0] else {
        panic!("attribute")
    };
    attribute
}
#[test]
fn document_boundaries_accept_only_xml_whitespace_in_both_inspection_profiles() {
    use type_model::{TypeInspectionProfile, inspect_with_profile_cancellable};
    let namespaced = xml("Unicode255", Some("\u{a0}label\u{2003}"));
    let namespaced = &namespaced[namespaced.find("<SCL ").unwrap()..];
    let legacy = namespaced.replace(r#" xmlns="http://www.iec.ch/61850/2003/SCL""#, "");
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);
    for (space, valid) in [
        (" \t\n\r", true),
        ("\u{a0}", false),
        ("\u{85}", false),
        ("\u{2003}", false),
    ] {
        for leading in [true, false] {
            for (source, profile, edition) in [
                (
                    namespaced,
                    TypeInspectionProfile::SclNamespace,
                    Some(policy),
                ),
                (
                    legacy.as_str(),
                    TypeInspectionProfile::LegacyNoNamespace,
                    None,
                ),
            ] {
                let input = if leading {
                    format!("{space}{source}")
                } else {
                    format!("{source}{space}")
                };
                if edition.is_some() {
                    let parsed = model(&input, TypeProfile::Supported);
                    assert_eq!(parsed.is_ok(), valid);
                    if let Ok(parsed) = parsed {
                        assert_eq!(
                            attribute(&parsed).initial_values[0].lexical,
                            "\u{a0}label\u{2003}"
                        );
                    }
                    if leading {
                        assert_eq!(
                            openiec61850_scl::version::detect(input.as_bytes()).is_ok(),
                            valid
                        );
                    }
                }
                let limits = type_model::TypeInspectionLimits {
                    types: Default::default(),
                    max_diagnostics: 32,
                    max_work: 10_000,
                };
                let inspected = inspect_with_profile_cancellable(
                    input.as_bytes(),
                    edition,
                    profile,
                    limits,
                    &mut || false,
                );
                assert_eq!(
                    inspected.is_ok(),
                    valid,
                    "{profile:?} {space:?} leading={leading}"
                );
            }
        }
    }
}

#[test]
fn initial_text_keeps_spaces_and_uses_the_untrimmed_length() {
    for (kind, text, width, letter) in [
        ("VisString32", "  A &amp; B  ", 32, "a"),
        ("Unicode255", "  Ж &amp; Я  ", 255, "Ж"),
    ] {
        let parsed = model(&xml(kind, Some(text)), TypeProfile::Supported).unwrap();
        assert_eq!(
            attribute(&parsed).initial_values[0].lexical,
            text.replace("&amp;", "&")
        );
        let boundary = format!(" {}", letter.repeat(width - 1));
        assert!(model(&xml(kind, Some(&boundary)), TypeProfile::Supported).is_ok());
        let overflow = format!("{boundary} ");
        assert!(matches!(
            model(&xml(kind, Some(&overflow)), TypeProfile::Supported)
                .unwrap_err()
                .kind,
            E::InvalidInitialValue { .. }
        ));
    }
    assert!(model(&xml("BOOLEAN", Some(" \t true \n")), TypeProfile::Supported).is_ok());
    assert!(matches!(
        model(&xml("BOOLEAN", Some("\u{a0}true")), TypeProfile::Supported)
            .unwrap_err()
            .kind,
        E::InvalidInitialValue { .. }
    ));
}
#[test]
fn unicode_scalar_api_and_scl_import_agree_on_xml_characters_and_width() {
    let profile = TypeProfile::Supported;
    let limit = "😀".repeat(255);
    let overflow = format!("{limit}x");
    let types = model(&xml("Unicode255", None), profile).unwrap();
    for (text, valid) in [
        (limit.as_str(), true),
        (overflow.as_str(), false),
        (" \t\r\n", true),
        ("\u{10ffff}", true),
        ("nul\0", false),
        ("\u{b}", false),
        ("\u{fffe}", false),
        ("\u{ffff}", false),
    ] {
        assert_eq!(
            type_model::lexical_scalar_value_status(profile, "Unicode255", text) == S::Valid,
            valid
        );
        assert_eq!(
            validates_lexical_value(&types, attribute(&types), text),
            valid
        );
        assert_eq!(
            model(&xml("Unicode255", Some(text)), profile).is_ok(),
            valid
        );
    }
}

#[test]
fn edited_enums_reject_non_xml_labels_and_mistyped_attributes() {
    let source = xml("Enum",Some("normal")).replace(r#"bType="Enum""#,r#"bType="Enum" type="Kind""#)
        .replace("</DataTypeTemplates>",r#"<EnumType id="Kind"><EnumVal ord="1">normal</EnumVal></EnumType></DataTypeTemplates>"#);
    let mut types = model(&source, TypeProfile::Supported).unwrap();
    let mut attr = attribute(&types).clone();
    assert!(type_model::checked_enum(&types, &attr).is_some());
    attr.basic_type = "Struct".into();
    assert!(type_model::checked_enum(&types, &attr).is_none());
    types.enum_types[0].values[0].value.push('\0');
    assert!(type_model::initial_enum_entry(&types, attribute(&types), None).is_none());
    assert_eq!(
        lexical_value_status(&types, attribute(&types), "normal\0"),
        S::Unsupported
    );
}

#[test]
fn type_template_references_and_flags_expand_xml_character_references() {
    let source = xml("BOOLEAN", Some("true"))
        .replace("type=\"sps\"", "type=\"sp&#115;\"")
        .replace("dchg=\"true\"", "dchg=\"tr&#117;e\"");
    let types = model(&source, TypeProfile::Supported).unwrap();
    assert_eq!(types.data_object_types[0].id, "sps");
    let duplicate = source.replace(
        "</DataTypeTemplates>",
        "<DOType id=\"sp&#115;\" cdc=\"SPS\"/></DataTypeTemplates>",
    );
    assert!(matches!(
        model(&duplicate, TypeProfile::Supported).unwrap_err().kind,
        E::DuplicateIdentifier("DOType", ref id) if id == "sps"
    ));
}

#[test]
fn float_initial_values_reject_underflow_at_the_declared_width() {
    for (kind, subnormal, underflow) in [
        ("FLOAT32", "1e-45", "1e-46"),
        ("FLOAT64", "5e-324", "1e-325"),
    ] {
        for value in [subnormal, "-0e-1000"] {
            assert!(model(&xml(kind, Some(value)), TypeProfile::Supported).is_ok());
        }
        let source = xml(kind, Some(underflow));
        let error = model(&source, TypeProfile::Supported).unwrap_err();
        assert!(matches!(error.kind, E::InvalidInitialValue { .. }));
        assert_eq!(&source[error.span.start..error.span.end], underflow);
    }
    assert!(
        openiec61850_scl::lexical::decode_float32("-0")
            .unwrap()
            .is_sign_negative()
    );
    assert!(
        openiec61850_scl::lexical::decode_float64("-0")
            .unwrap()
            .is_sign_negative()
    );
}

#[test]
fn public_scalar_decoders_match_import_for_surrounding_xml_whitespace() {
    use openiec61850_scl::lexical::{
        decode_entry_time, decode_float32, decode_float64, decode_timestamp,
    };
    for (kind, token) in [
        ("FLOAT32", "-0.0"),
        ("FLOAT64", "-0.0"),
        ("Timestamp", "1984-01-01T01:00:00.5+01:00"),
        ("EntryTime", "1984-01-01T01:00:00.5+01:00"),
    ] {
        let decode = |text: &str| match kind {
            "FLOAT32" => decode_float32(text).map(|v| v.to_be_bytes().to_vec()),
            "FLOAT64" => decode_float64(text).map(|v| v.to_be_bytes().to_vec()),
            "Timestamp" => decode_timestamp(text).map(|v| v.to_vec()),
            _ => decode_entry_time(text).map(|v| v.to_vec()),
        };
        let expected = decode(token).unwrap();
        let padded = format!(" \t{token}\r\n");
        let parsed = model(&xml(kind, Some(&padded)), TypeProfile::Supported).unwrap();
        let initial = &attribute(&parsed).initial_values[0].lexical;
        assert_eq!(decode(initial).as_ref(), Some(&expected));
        assert_eq!(decode(&padded).as_ref(), Some(&expected));
        for invalid in [
            format!("\u{a0}{token}"),
            format!("{} {}", &token[..1], &token[1..]),
        ] {
            assert!(decode(&invalid).is_none());
            assert!(model(&xml(kind, Some(&invalid)), TypeProfile::Supported).is_err());
        }
    }
    assert_eq!(
        decode_timestamp(" \t1970-01-01T00:00:00.5Z\n"),
        Some([0, 0, 0, 0, 128, 0, 0, 0])
    );
    for invalid in [" 2016-12-31T23:59:60Z ", " 2017-01-01T00:00:00-00:00 "] {
        assert!(decode_timestamp(invalid).is_none());
        assert!(decode_entry_time(invalid).is_none());
    }
}

#[test]
fn explicit_time_rejects_leap_seconds_and_unknown_offsets_at_the_value_span() {
    for kind in ["Timestamp", "EntryTime"] {
        for value in ["2016-12-31T23:59:60Z", "2017-01-01T00:00:00-00:00"] {
            let source = xml(kind, Some(value));
            let error = model(&source, TypeProfile::Supported).unwrap_err();
            assert!(matches!(error.kind, E::InvalidInitialValue { .. }));
            assert_eq!(&source[error.span.start..error.span.end], value);
        }
    }
}

#[test]
fn duplicate_setting_group_template_points_to_second_value() {
    let source = xml("BOOLEAN", Some("true</Val><Val>false"));
    let error = model(&source, TypeProfile::Supported).unwrap_err();
    assert!(matches!(error.kind, E::InvalidInitialValue { .. }));
    assert_eq!(&source[error.span.start..error.span.end], "false");
}
#[test]
fn inspection_and_strict_generation_locate_invalid_setting_group_attribute() {
    let source = xml("BOOLEAN", Some("true")).replace("<Val>", "<Val sGroup=\"bad\">");
    let strict = model(&source, TypeProfile::Supported).unwrap_err();
    assert!(matches!(strict.kind, E::InvalidAttribute("sGroup")));
    assert_eq!(&source[strict.span.start..strict.span.end], "bad");
    let inspection = type_model::inspect_cancellable(
        source.as_bytes(),
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        type_model::TypeInspectionLimits {
            types: TypeModelLimits::default(),
            max_diagnostics: 32,
            max_work: 10000,
        },
        &mut || false,
    )
    .unwrap();
    assert!(inspection.diagnostics.iter().any(|error| {
        matches!(error.kind, E::InvalidAttribute("sGroup")) && error.span == strict.span
    }));
}

#[test]
fn entry_id_accepts_xml_whitespace_and_rejects_unicode_whitespace() {
    let valid = xml("EntryID", Some(" \t AAECAwQFBgc=\n"));
    let model = model(&valid, TypeProfile::Supported).unwrap();
    let attribute = attribute(&model);
    assert!(validates_lexical_value(
        &model,
        attribute,
        " AAECAwQFBgc=\t"
    ));
    assert!(!validates_lexical_value(
        &model,
        attribute,
        "\u{a0}AAECAwQFBgc="
    ));
    let invalid = xml("EntryID", Some("\u{a0}AAECAwQFBgc="));
    assert!(matches!(
        self::model(&invalid, TypeProfile::Supported)
            .unwrap_err()
            .kind,
        E::InvalidInitialValue { .. }
    ));
}
#[test]
fn default_rejects_legacy_declarations_with_or_without_values_at_the_basic_type_span() {
    for value in [None, Some("0")] {
        let source = xml("INT128", value);
        let error = type_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            TypeModelLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(error.kind,E::LegacyTypeRequiresProfile(ref name) if name=="INT128"));
        assert_eq!(
            &source.as_bytes()[error.span.start..error.span.end],
            b"INT128"
        );
    }
}
#[test]
fn explicit_legacy_profile_preserves_full_precision_and_rejects_overflow() {
    for value in [i128::MIN.to_string(), i128::MAX.to_string(), "0".to_owned()] {
        let model = model(&xml("INT128", Some(&value)), TypeProfile::LegacyInt128).unwrap();
        assert_eq!(model.profile, TypeProfile::LegacyInt128);
        assert_eq!(attribute(&model).initial_values[0].lexical, value);
        assert_eq!(
            lexical_value_status(&model, attribute(&model), &value),
            S::Valid
        );
    }
    for value in [
        "170141183460469231731687303715884105728",
        "-170141183460469231731687303715884105729",
        "1.5",
        "NaN",
    ] {
        assert!(matches!(
            model(&xml("INT128", Some(value)), TypeProfile::LegacyInt128)
                .unwrap_err()
                .kind,
            E::InvalidInitialValue { .. }
        ));
    }
    let source = xml("INT128", Some("0"));
    assert!(
        type_model::generate_with_profile(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_2),
            TypeProfile::LegacyInt128,
            TypeModelLimits::default()
        )
        .is_err()
    );
}
#[test]
fn unsupported_lexical_forms_are_distinct_from_invalid_supported_values() {
    let physical = model(&xml("PhyComAddr", None), TypeProfile::Supported).unwrap();
    for text in ["", "garbage", "01-0C-CD-01-00-01"] {
        assert_eq!(
            lexical_value_status(&physical, attribute(&physical), text),
            S::Unsupported
        );
        assert!(!validates_lexical_value(
            &physical,
            attribute(&physical),
            text
        ));
    }
    let source = xml("PhyComAddr", Some("garbage"));
    let error = model(&source, TypeProfile::Supported).unwrap_err();
    assert!(matches!(error.kind,E::UnsupportedInitialValue(ref name) if name=="PhyComAddr"));
    assert_eq!(
        &source.as_bytes()[error.span.start..error.span.end],
        b"garbage"
    );
    let boolean = model(&xml("BOOLEAN", None), TypeProfile::Supported).unwrap();
    assert_eq!(
        lexical_value_status(&boolean, attribute(&boolean), "true"),
        S::Valid
    );
    assert_eq!(
        lexical_value_status(&boolean, attribute(&boolean), "garbage"),
        S::Invalid
    );
    let mut forged = attribute(&boolean).clone();
    forged.basic_type = "unknown".into();
    assert_eq!(
        lexical_value_status(&boolean, &forged, "anything"),
        S::Unsupported
    );
}
#[test]
fn inspection_retains_unsupported_declarations_and_typed_diagnostics() {
    let source = xml("INT128", Some("0"));
    let inspection = type_model::inspect_cancellable(
        source.as_bytes(),
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        type_model::TypeInspectionLimits {
            types: TypeModelLimits::default(),
            max_diagnostics: 32,
            max_work: 10000,
        },
        &mut || false,
    )
    .unwrap();
    assert_eq!(inspection.declarations.profile, TypeProfile::Supported);
    assert_eq!(attribute(&inspection.declarations).basic_type, "INT128");
    assert!(
        inspection
            .diagnostics
            .iter()
            .any(|e| matches!(e.kind, E::LegacyTypeRequiresProfile(_)))
    );
    assert_eq!(
        lexical_value_status(
            &inspection.declarations,
            attribute(&inspection.declarations),
            "0"
        ),
        S::Unsupported
    );
}

#[test]
fn instance_value_decodes_xml_references_but_keeps_cdata_literal() {
    let literal = " A\r\n&#38;&#13; <![CDATA[&amp;\rB]]> ";
    let expected = " A\n&\r &amp;\nB ";
    let source = xml("Unicode255", Some(literal)).replace(
        "</LN0>",
        &format!("<DOI name=\"Mod\"><DAI name=\"stVal\"><Val>{literal}</Val></DAI></DOI></LN0>"),
    );
    let parse = |source: &str| {
        openiec61850_scl::instance_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            openiec61850_scl::runtime::RuntimeLimits::default(),
            TypeModelLimits::default(),
            openiec61850_scl::instance_model::InstanceLimits::default(),
        )
    };
    let parsed = parse(&source).unwrap();
    assert_eq!(
        parsed.logical_nodes[0].data_objects[0].overrides[0].values[0].lexical,
        expected
    );
    assert_eq!(attribute(&parsed.types).initial_values[0].lexical, expected);
    let malformed = source.replace("&#38;", "&unknown;");
    assert!(parse(&malformed).is_err());
    for character in ['\0', '\u{b}', '\u{fffe}', '\u{ffff}'] {
        assert!(parse(&source.replace(" A", &format!(" A{character}"))).is_err());
        assert!(parse(&source.replace("&amp;\rB", &format!("B{character}"))).is_err());
        assert!(parse(&source.replace("&#38;", &format!("&#{};", u32::from(character)))).is_err());
        assert!(
            parse(&source.replace("name=\"stVal\"", &format!("name=\"stVal{character}\"")))
                .is_err()
        );
    }
}

#[test]
fn instance_generation_expands_runtime_and_override_references() {
    let source = xml("BOOLEAN", Some("false"))
        .replace(
            "id=\"openiec61850-authored-v1\"",
            "id=\"openiec61850-authored-v&#49;\"",
        )
        .replace("name=\"TestIED\"", "name=\"TestIE&#68;\"")
        .replace("lnType=\"ln0\"", "lnType=\"ln&#48;\"")
        .replace("inst=\"LD0\"", "inst=\"LD&#48;\"")
        .replace(
            "</LN0>",
            "<DOI name=\"Mo&#100;\"><DAI name=\"stVa&#108;\"><Val>true</Val></DAI></DOI></LN0>",
        );
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        openiec61850_scl::runtime::RuntimeLimits::default(),
        TypeModelLimits::default(),
        openiec61850_scl::instance_model::InstanceLimits::default(),
    )
    .unwrap();
    assert_eq!(model.runtime.header_id, "openiec61850-authored-v1");
    assert_eq!(model.runtime.ieds[0].name, "TestIED");
    assert_eq!(model.logical_nodes[0].data_objects[0].name, "Mod");
    assert_eq!(
        model.logical_nodes[0].data_objects[0].overrides[0].values[0].lexical,
        "true"
    );
}

#[test]
fn unsupported_instance_override_keeps_its_original_value_span() {
    let source = xml("PhyComAddr", None).replace(
        "</LN0>",
        "<DOI name=\"Mod\"><DAI name=\"stVal\"><Val>unknown-format</Val></DAI></DOI></LN0>",
    );
    let error = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        openiec61850_scl::runtime::RuntimeLimits::default(),
        TypeModelLimits::default(),
        openiec61850_scl::instance_model::InstanceLimits::default(),
    )
    .unwrap_err();
    assert!(
        matches!(error.kind,openiec61850_scl::instance_model::InstanceErrorKind::UnsupportedValue(ref name) if name=="PhyComAddr")
    );
    assert_eq!(
        &source.as_bytes()[error.span.start..error.span.end],
        b"unknown-format"
    );
}

#[test]
fn lexical_enum_checks_require_one_original_declaration_without_last_match_wins() {
    let source=xml("Enum",None).replace("bType=\"Enum\"","bType=\"Enum\" type=\"enum\"")
        .replace("</DataTypeTemplates>","<EnumType id=\"enum\"><EnumVal ord=\"0\">off</EnumVal><EnumVal ord=\"1\">on</EnumVal></EnumType></DataTypeTemplates>");
    let mut model = model(&source, TypeProfile::Supported).unwrap();
    let attribute = attribute(&model).clone();
    assert_eq!(lexical_value_status(&model, &attribute, "on"), S::Valid);
    // A nonbreaking space is part of the label, while XML whitespace is not.
    let distinct = source.replace(">off</EnumVal>", ">\u{a0}on</EnumVal>");
    let distinct = self::model(&distinct, TypeProfile::Supported).unwrap();
    assert_eq!(distinct.enum_types[0].values[0].value, "\u{a0}on");
    for value in [" \t on\n", "\u{a0}on"] {
        assert_eq!(lexical_value_status(&distinct, &attribute, value), S::Valid);
    }
    let mut conflicting = model.enum_types[0].values[1].clone();
    conflicting.ordinal = 42;
    conflicting.value = " on ".into();
    model.enum_types[0].values.push(conflicting);
    assert_eq!(
        lexical_value_status(&model, &attribute, "on"),
        S::Unsupported
    );
    model.enum_types[0].values.pop();
    assert_eq!(
        lexical_value_status(&model, &attribute, "unknown"),
        S::Invalid
    );
    model.enum_types.push(model.enum_types[0].clone());
    assert_eq!(
        lexical_value_status(&model, &attribute, "on"),
        S::Unsupported
    );
    model.enum_types.clear();
    assert_eq!(
        lexical_value_status(&model, &attribute, "on"),
        S::Unsupported
    );
}

#[test]
fn coded_enum_labels_are_type_specific_and_preserve_binary_tokens() {
    for (kind, labels) in [
        (
            "Dbpos",
            &["intermediate-state", "off", "on", "bad-state"][..],
        ),
        ("Tcmd", &["stop", "lower", "higher"][..]),
    ] {
        for (index, label) in labels.iter().enumerate() {
            let digits = format!("{index:02b}");
            assert_eq!(
                openiec61850_scl::lexical::bit_string_digits(kind, label),
                Some(digits.as_str())
            );
            assert!(model(&xml(kind, Some(label)), TypeProfile::Supported).is_ok());
            assert!(model(&xml(kind, Some(&digits)), TypeProfile::Supported).is_ok());
        }
    }
    for (kind, label) in [
        ("Tcmd", "on"),
        ("Dbpos", "stop"),
        ("Check", "off"),
        ("Dbpos", "ON"),
    ] {
        assert!(model(&xml(kind, Some(label)), TypeProfile::Supported).is_err());
    }
}

#[test]
fn predefined_functional_constraints_follow_the_document_edition() {
    for (source, edition) in [
        (include_str!("fixtures/v1/ed1.cid"), SclEdition::Edition1),
        (
            include_str!("fixtures/v1/ed2_0.cid"),
            SclEdition::Edition2_0,
        ),
        (
            include_str!("fixtures/v1/ed2_1.cid"),
            SclEdition::Edition2_1,
        ),
        (
            include_str!("fixtures/v1/ed2_2.cid"),
            SclEdition::Edition2_2,
        ),
    ] {
        for fc in ["ST", "MX", "SR", "BL", "OR", "X", "XX", "x", "X1", "XXX"] {
            let source = source.replace(r#"fc="ST" dchg"#, &format!(r#"fc="{fc}" dchg"#));
            let result = type_model::generate(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(edition),
                TypeModelLimits::default(),
            );
            if matches!(fc, "x" | "X1" | "XXX")
                || (matches!(fc, "X" | "XX") && edition != SclEdition::Edition2_2)
                || (edition == SclEdition::Edition1 && matches!(fc, "SR" | "BL" | "OR"))
            {
                let err = result.unwrap_err();
                assert_eq!(err.kind, E::InvalidFunctionalConstraint(fc.into()));
                assert_eq!(&source[err.span.start..err.span.end], fc);
            } else {
                assert_eq!(
                    attribute(&result.unwrap()).functional_constraint.as_deref(),
                    Some(fc)
                );
            }
        }
    }
}

#[test]
fn ggio_indication_profile_checks_selected_cdc_and_substitution_members() {
    use openiec61850_scl::information_model::{
        IndicationError as ErrKind, validate_ggio_indication,
    };
    let source = xml("BOOLEAN", Some("false"))
        .replace(
            r#"<LNodeType id="ln0" lnClass="LLN0">"#,
            r#"<LNodeType id="ln0" lnClass="GGIO">"#,
        )
        .replace(r#"<DO name="Mod""#, r#"<DO name="Ind1""#);
    let source = source.replace("</DOType>", r#"<DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>"#);
    let check = |source: &str, enabled| {
        validate_ggio_indication(
            &model(source, TypeProfile::Supported).unwrap(),
            "ln0",
            "Ind1",
            enabled,
        )
    };
    assert_eq!(check(&source, false), Ok(()));
    assert_eq!(check(&source, true), Err(ErrKind::Presence("subEna")));
    let full = source.replace("</DOType>", r#"<DA name="subEna" bType="BOOLEAN" fc="SV"/><DA name="subVal" bType="BOOLEAN" fc="SV"/><DA name="subQ" bType="Quality" fc="SV"/><DA name="subID" bType="VisString64" fc="SV"/></DOType>"#);
    assert_eq!(check(&full, true), Ok(()));
    assert_eq!(check(&full, false), Err(ErrKind::Presence("subEna")));
    assert_eq!(
        check(&source.replace(r#"cdc="SPS""#, r#"cdc="INS""#), false),
        Err(ErrKind::ObjectType)
    );
    assert_eq!(
        check(
            &source.replace(r#"bType="Quality" fc="ST""#, r#"bType="Quality" fc="MX""#),
            false
        ),
        Err(ErrKind::Attribute("q"))
    );
}

#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
fn status_template(
    class: &str,
    object: &str,
    cdc: &str,
    attrs: &[(&str, &str, &str)],
) -> TypeModel {
    let mut source = xml("BOOLEAN", None);
    let start = source.find("<DataTypeTemplates>").unwrap();
    let end = source.find("</DataTypeTemplates>").unwrap();
    let mut types = format!(
        r#"<DataTypeTemplates><LNodeType id="ln0" lnClass="{class}"><DO name="{object}" type="T"/></LNodeType><DOType id="T" cdc="{cdc}">"#
    );
    for (name, basic, fc) in attrs {
        let reference = if *basic == "Enum" { r#" type="E""# } else { "" };
        types.push_str(&format!(
            r#"<DA name="{name}" bType="{basic}" fc="{fc}"{reference}/>"#
        ));
    }
    types.push_str(r#"</DOType><EnumType id="E"><EnumVal ord="0">zero</EnumVal></EnumType>"#);
    source.replace_range(start..end, &types);
    model(&source, TypeProfile::Supported).unwrap()
}

#[test]
fn directional_start_groups_are_independent_and_operation_uses_act() {
    use openiec61850_scl::information_model::{IndicationError as E, validate_ptoc_status};
    let mut fields = vec![
        ("general", "BOOLEAN", "ST"),
        ("q", "Quality", "ST"),
        ("t", "Timestamp", "ST"),
    ];
    assert_eq!(
        validate_ptoc_status(&status_template("PTOC", "Op", "ACT", &fields), "ln0", "Op"),
        Ok(())
    );
    fields.push(("dirGeneral", "Enum", "ST"));
    let check = |fields: &[_]| {
        validate_ptoc_status(&status_template("PTOC", "Str", "ACD", fields), "ln0", "Str")
    };
    assert_eq!(check(&fields), Ok(()));
    fields.push(("phsA", "BOOLEAN", "ST"));
    fields.push(("dirPhsB", "Enum", "ST"));
    assert_eq!(check(&fields), Err(E::Presence("dirPhsA")));
    fields.push(("dirPhsA", "Enum", "ST"));
    assert_eq!(check(&fields), Err(E::Presence("phsB")));
    fields.push(("phsB", "BOOLEAN", "ST"));
    assert_eq!(check(&fields), Ok(()));
    fields.push(("dirNeut", "BOOLEAN", "ST"));
    assert_eq!(check(&fields), Err(E::Attribute("dirNeut")));
}

#[cfg(feature = "nsd")]
#[test]
fn switch_position_uses_the_selected_control_capabilities() {
    use openiec61850_scl::{
        information_model::{IndicationError as E, validate_switch_position},
        nsd::ControlPresence,
    };
    let base = [
        ("stVal", "Dbpos", "ST"),
        ("q", "Quality", "ST"),
        ("t", "Timestamp", "ST"),
        ("ctlModel", "Enum", "CF"),
    ];
    for class in ["XCBR", "XSWI", "CSWI"] {
        for sbo in [false, true] {
            for enhanced in [false, true] {
                let mut fields = base.to_vec();
                let control = ControlPresence {
                    select_before_operate: sbo,
                    enhanced_security: enhanced,
                };
                let check = |fields: &[_]| {
                    validate_switch_position(
                        &status_template(class, "Pos", "DPC", fields),
                        "ln0",
                        false,
                        control,
                    )
                };
                if sbo {
                    assert_eq!(check(&fields), Err(E::Presence("stSeld")));
                    fields.push(("stSeld", "BOOLEAN", "ST"));
                    assert_eq!(check(&fields), Err(E::Presence("sboTimeout")));
                    fields.push(("sboTimeout", "INT32U", "CF"));
                }
                if enhanced {
                    assert_eq!(check(&fields), Err(E::Presence("operTimeout")));
                    fields.push(("operTimeout", "INT32U", "CF"));
                }
                assert_eq!(check(&fields), Ok(()));
            }
        }
    }
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "Bounded field or fixture width. Bounded signed range"
)]
fn switch_configuration_resolves_enum_literals_and_instance_precedence() {
    use openiec61850_scl::information_model::{
        IndicationError as E, configured_control_presence, validate_configured_switch_position,
    };
    use openiec61850_scl::type_model::{DataObjectMember, EnumValue, InitialValue};
    let mut model = status_template(
        "XSWI",
        "Pos",
        "DPC",
        &[
            ("ctlModel", "Enum", "CF"),
            ("stVal", "Dbpos", "ST"),
            ("q", "Quality", "ST"),
            ("t", "Timestamp", "ST"),
        ],
    );
    let literals = [
        "status",
        "direct",
        "select",
        "direct-enhanced",
        "select-enhanced",
    ];
    model.enum_types[0].values = literals
        .iter()
        .enumerate()
        .rev()
        .map(|(i, value)| EnumValue {
            ordinal: i as i32,
            value: (*value).into(),
        })
        .collect();
    let check =
        |model: &TypeModel, value| validate_configured_switch_position(model, "ln0", false, value);
    assert_eq!(check(&model, None), Err(E::Attribute("ctlModel")));
    let DataObjectMember::Attribute(ctl) = &mut model.data_object_types[0].members[0] else {
        panic!()
    };
    ctl.initial_values.push(InitialValue {
        setting_group: None,
        lexical: "select".into(),
    });
    assert_eq!(check(&model, None), Err(E::Presence("stSeld")));
    for (i, literal) in literals.into_iter().enumerate() {
        let caps = configured_control_presence(&model, &model.data_object_types[0], Some(literal))
            .unwrap();
        assert_eq!(
            (caps.select_before_operate, caps.enhanced_security),
            (matches!(i, 2 | 4), matches!(i, 3 | 4))
        );
    }
    assert_eq!(check(&model, Some("direct")), Ok(()));
    assert_eq!(
        check(&model, Some("direct-enhanced")),
        Err(E::Presence("operTimeout"))
    );
    assert_eq!(check(&model, Some("1")), Err(E::Attribute("ctlModel")));
    assert_eq!(check(&model, Some(" \tdirect\r\n")), Ok(()));
    assert_eq!(
        check(&model, Some("\u{a0}direct")),
        Err(E::Attribute("ctlModel"))
    );
    model.enum_types[0].values.push(EnumValue {
        ordinal: 1,
        value: "alias".into(),
    });
    assert_eq!(check(&model, Some("direct")), Err(E::Attribute("ctlModel")));
    assert_eq!(check(&model, Some("status")), Err(E::Attribute("ctlModel")));
    model.enum_types[0].values.pop();
    model.enum_types[0].values[0].ordinal = 8;
    assert_eq!(
        check(&model, Some("select-enhanced")),
        Err(E::Attribute("ctlModel"))
    );
}

#[test]
#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
fn initial_switch_position_resolves_all_double_point_states() {
    use openiec61850_scl::information_model::{SwitchPosition, initial_switch_position};
    let base = include_str!("fixtures/v1/ed2_1.cid");
    for class in ["CSWI", "XCBR", "XSWI"] {
        let mut instances = format!(r#"<LN lnClass="{class}" inst="1" lnType="switch"/>"#);
        let values = [
            ("intermediate-state", "00", SwitchPosition::Intermediate),
            ("off", "01", SwitchPosition::Off),
            ("on", "10", SwitchPosition::On),
            ("bad-state", "11", SwitchPosition::BadState),
        ];
        for (i, (label, bits, _)) in values.iter().enumerate() {
            for (j, token) in [label, bits].iter().enumerate() {
                let inst = 2 + i * 2 + j;
                instances.push_str(&format!(r#"<LN lnClass="{class}" inst="{inst}" lnType="switch"><DOI name="Pos"><DAI name="stVal"><Val>{token}</Val></DAI><DAI name="q"><Val>0000000000000</Val></DAI><DAI name="t"><Val>1970-01-01T00:00:01.5Z</Val></DAI></DOI></LN>"#));
            }
        }
        let source = base.replace("</LN0>", &format!("</LN0>{instances}")).replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="switch" lnClass="{class}"><DO name="Pos" type="position"/></LNodeType><DOType id="position" cdc="DPC"><DA name="stVal" bType="Dbpos" fc="ST"><Val>off</Val></DA><DA name="q" bType="Quality" fc="ST"><Val>1010101010101</Val></DA><DA name="t" bType="Timestamp" fc="ST"/></DOType></DataTypeTemplates>"#));
        let model = openiec61850_scl::instance_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            initial_switch_position(&model, 1),
            Ok(Some(SwitchPosition::Off))
        );
        use openiec61850_scl::information_model::initial_switch_position_status;
        let initial = initial_switch_position_status(&model, 1).unwrap();
        assert_eq!(initial.quality_bits, Some("1010101010101"));
        assert_eq!(initial.timestamp, None);
        for (i, (_, _, expected)) in values.into_iter().enumerate() {
            for node in [2 + i * 2, 3 + i * 2] {
                let status = initial_switch_position_status(&model, node).unwrap();
                assert_eq!(status.position, Some(expected));
                assert_eq!(status.quality_bits, Some("0000000000000"));
                assert_eq!(status.timestamp, Some([0, 0, 0, 1, 128, 0, 0, 0]));
            }
        }
        assert_eq!(
            openiec61850_scl::information_model::switch_pulse_configuration(&model, 1),
            Ok(None)
        );
        let timeouts =
            openiec61850_scl::information_model::switch_control_timeouts(&model, 1).unwrap();
        assert_eq!(
            (timeouts.select_timeout_ms, timeouts.operate_timeout_ms),
            (None, None)
        );
        assert!(initial_switch_position(&model, 0).is_err());
    }
}

#[test]
fn switch_substitution_keeps_its_own_position_quality_and_identifier() {
    use openiec61850_scl::information_model::{
        IndicationError, SwitchPosition, initial_switch_position, initial_switch_substitution,
    };
    let base = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="XSWI" inst="1" lnType="switch"/><LN lnClass="XSWI" inst="2" lnType="switch"><DOI name="Pos"><DAI name="subEna"><Val>false</Val></DAI><DAI name="subQ"><Val>0000000000000</Val></DAI><DAI name="subID"><Val> test </Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="switch" lnClass="XSWI"><DO name="Pos" type="position"/></LNodeType><DOType id="position" cdc="DPC"><DA name="stVal" fc="ST" bType="Dbpos"><Val>off</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/><DA name="subEna" fc="SV" bType="BOOLEAN"><Val>true</Val></DA><DA name="subVal" fc="SV" bType="Dbpos"><Val>10</Val></DA><DA name="subQ" fc="SV" bType="Quality"/><DA name="subID" fc="SV" bType="VisString64"/></DOType></DataTypeTemplates>"#);
    let parse = |input: &str| {
        openiec61850_scl::instance_model::generate(
            input.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&base);
    for node in [1, 2] {
        let sub = initial_switch_substitution(&model, node).unwrap().unwrap();
        assert_eq!(sub.enabled, Some(node == 1));
        assert_eq!(sub.position, Some(SwitchPosition::On));
        assert_eq!(sub.quality_bits, (node == 2).then_some("0000000000000"));
        assert_eq!(sub.identifier, (node == 2).then_some(" test "));
        assert_eq!(
            initial_switch_position(&model, node),
            Ok(Some(SwitchPosition::Off))
        );
    }
    let partial = parse(&base.replace(
        r#"<DA name="subVal" fc="SV" bType="Dbpos"><Val>10</Val></DA>"#,
        "",
    ));
    assert_eq!(
        initial_switch_substitution(&partial, 1),
        Err(IndicationError::Presence("subVal"))
    );
}

#[test]
fn switch_operation_status_resolves_each_feedback_attribute() {
    use openiec61850_scl::information_model::{
        InitialAttribute::{Assigned, Unassigned},
        initial_switch_operation_status,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="CSWI" inst="1" lnType="switch"/><LN lnClass="CSWI" inst="2" lnType="switch"><DOI name="Pos"><DAI name="opOk"><Val>false</Val></DAI><DAI name="tOpOk"><Val>1970-01-01T00:00:01.5Z</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="switch" lnClass="CSWI"><DO name="Pos" type="position"/></LNodeType><DOType id="position" cdc="DPC"><DA name="opOk" fc="OR" bType="BOOLEAN"><Val>true</Val></DA><DA name="opRcvd" fc="OR" bType="BOOLEAN"/><DA name="tOpOk" fc="OR" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    let parse = |input: &str| {
        openiec61850_scl::instance_model::generate(
            input.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    let first = initial_switch_operation_status(&model, 1).unwrap();
    assert_eq!(first.ok, Assigned(true));
    assert_eq!(first.ok_time, Unassigned);
    let second = initial_switch_operation_status(&model, 2).unwrap();
    assert_eq!(second.ok, Assigned(false));
    assert_eq!(second.received, Unassigned);
    assert_eq!(second.ok_time, Assigned([0, 0, 0, 1, 128, 0, 0, 0]));
    let wrong_fc = parse(&source.replace(r#"name="opRcvd" fc="OR""#, r#"name="opRcvd" fc="ST""#));
    assert!(initial_switch_operation_status(&wrong_fc, 1).is_err());
}

#[test]
fn switch_instances_sharing_a_template_select_their_own_control_model() {
    use openiec61850_scl::information_model::{
        IndicationError, instance_control_presence, validate_switch_position_instance,
    };
    use openiec61850_scl::instance_model;
    let source = include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>", r#"</LN0>
        <LN lnClass="XCBR" inst="1" lnType="switch"><DOI name="Pos"><DAI name="ctlModel"><Val>select</Val></DAI></DOI></LN>
        <LN lnClass="XCBR" inst="2" lnType="switch"/>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="switch" lnClass="XCBR"><DO name="Pos" type="position"/></LNodeType>
        <DOType id="position" cdc="DPC"><DA name="ctlModel" bType="Enum" type="mode" fc="CF"><Val>direct</Val></DA>
        <DA name="stVal" bType="Dbpos" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
        <EnumType id="mode"><EnumVal ord="1">direct</EnumVal><EnumVal ord="2">select</EnumVal></EnumType></DataTypeTemplates>"#);
    for has_default in [true, false] {
        let xml = if has_default {
            source.clone()
        } else {
            source.replace("<Val>direct</Val>", "")
        };
        let model = instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let exact = |index| {
            openiec61850_scl::information_model::instance_control_catalog(&model, index, "Pos")
                .unwrap()
        };
        assert_eq!(exact(1).selected.unwrap().ordinal, 2);
        assert_eq!(
            exact(2).selected.map(|entry| entry.ordinal),
            has_default.then_some(1)
        );
        assert_eq!(exact(2).catalog.entry("select").unwrap().ordinal, 2);
        assert!(
            instance_control_presence(&model, 1, "Pos")
                .unwrap()
                .select_before_operate
        );
        assert_eq!(
            validate_switch_position_instance(&model, 1, false),
            Err(IndicationError::Presence("stSeld"))
        );
        assert_eq!(
            validate_switch_position_instance(&model, 2, false),
            if has_default {
                Ok(())
            } else {
                Err(IndicationError::Attribute("ctlModel"))
            }
        );
        assert_eq!(
            instance_control_presence(&model, 1, "Missing"),
            Err(IndicationError::Object)
        );
        assert_eq!(
            validate_switch_position_instance(&model, 0, false),
            Err(IndicationError::LogicalNode)
        );
        assert_eq!(
            instance_control_presence(&model, 3, "Pos"),
            Err(IndicationError::LogicalNode)
        );
    }
}

#[test]
fn measured_values_resolve_the_selected_analogue_structure_and_range() {
    use openiec61850_scl::information_model::{IndicationError as E, validate_measurement};
    for (class, object) in [
        ("WTUR", "W"),
        ("DGEN", "TotWh"),
        ("RSYN", "DifAngClc"),
        ("RSYN", "DifHzClc"),
        ("RSYN", "DifVClc"),
        ("PTOC", "ImbNgA"),
        ("MSTA", "AvAmps1"),
        ("MSTA", "AvAmps2"),
        ("MSTA", "AvAmps3"),
        ("MSTA", "MaxAmps1"),
        ("MSTA", "MaxAmps2"),
        ("MSTA", "MaxAmps3"),
        ("GGIO", "AnIn2"),
        ("MMXN", "Amp"),
        ("MMXN", "Vol"),
        ("MMXN", "Watt"),
        ("MMXU", "TotPF"),
        ("MMXU", "TotPFAng"),
        ("MMXU", "TotW"),
        ("MMXU", "TotVA"),
        ("MMXU", "TotVAr"),
        ("MMXU", "Hz"),
        ("MHAI", "Hz"),
    ] {
        let template = format!(
            r#"<DataTypeTemplates><LNodeType id="ln0" lnClass="{class}"><DO name="{object}" type="M"/></LNodeType>
        <DOType id="M" cdc="MV"><DA name="mag" bType="Struct" fc="MX" type="AV"/><DA name="q" bType="Quality" fc="MX"/><DA name="t" bType="Timestamp" fc="MX"/>
        <DA name="sVC" bType="Struct" fc="CF" type="Scale"/><DA name="range" fc="MX" bType="Enum" type="R"><Val>low</Val></DA></DOType>
        <DAType id="Scale"><BDA name="scaleFactor" bType="FLOAT32"/><BDA name="offset" bType="FLOAT32"/></DAType><DAType id="AV"><BDA name="i" bType="INT32"/><BDA name="f" bType="FLOAT32"/></DAType>
        <EnumType id="R"><EnumVal ord="1">high</EnumVal><EnumVal ord="0">normal</EnumVal><EnumVal ord="2">low</EnumVal><EnumVal ord="3">high-high</EnumVal><EnumVal ord="4">low-low</EnumVal></EnumType>"#
        );
        let mut source = xml("BOOLEAN", None);
        source.replace_range(
            source.find("<DataTypeTemplates>").unwrap()
                ..source.find("</DataTypeTemplates>").unwrap(),
            &template,
        );
        let check = |input: &str, subst| {
            validate_measurement(
                &model(input, TypeProfile::Supported).unwrap(),
                "ln0",
                object,
                subst,
            )
        };
        assert_eq!(check(&source, false), Ok(()));
        if matches!(class, "MSTA" | "DGEN") {
            let wrong_class = source.replace(&format!("lnClass=\"{class}\""), "lnClass=\"GGIO\"");
            assert_eq!(check(&wrong_class, false), Err(E::LogicalNode));
            let float_only = source
                .replace(r#"<BDA name="i" bType="INT32"/>"#, "")
                .replace(
                    r#"<DA name="sVC" bType="Struct" fc="CF" type="Scale"/>"#,
                    "",
                );
            assert_eq!(check(&float_only, false), Ok(()));
        }
        if class == "WTUR" {
            let upstream_shape = source.replace(
                r#"<DA name="sVC" bType="Struct" fc="CF" type="Scale"/>"#,
                r#"<DA name="instMag" bType="Struct" fc="MX" type="AV"/>"#,
            );
            assert_eq!(check(&upstream_shape, false), Ok(()));
            assert!(
                check(
                    &upstream_shape.replace(r#"lnClass="WTUR""#, r#"lnClass="MMXU""#),
                    false
                )
                .is_err()
            );
        }
        assert_eq!(check(&source, true), Err(E::Presence("subMag")));
        let full = source.replace("</DOType>",r#"<DA name="subMag" fc="SV" bType="Struct" type="AV"/><DA name="subQ" fc="SV" bType="Quality"/><DA name="subEna" fc="SV" bType="BOOLEAN"/><DA name="subID" fc="SV" bType="VisString64"/></DOType>"#);
        assert_eq!(check(&full, true), Ok(()));
        assert_eq!(
            check(&source.replace("INT32", "INT16"), false),
            Err(E::Attribute("mag"))
        );
        assert_eq!(
            check(&source.replace("high-high", "very-high"), false),
            Err(E::Attribute("range"))
        );
    }
}

fn with_component_metadata(document: &str, scale: &str) -> String {
    document.replace(
        &format!(r#"<DA name="{scale}""#),
        &format!(r#"<DA name="units" fc="CF" bType="Struct" type="PhaseUnits"/><DA name="rangeAng" fc="MX" bType="Enum" type="AngleRange"><Val>normal</Val></DA><DA name="{scale}""#),
    ).replace(
        &format!(r#"<SDI name="{scale}">"#),
        &format!(r#"<SDI name="units"><DAI name="multiplier"><Val>k</Val></DAI></SDI><DAI name="rangeAng"><Val>low</Val></DAI><SDI name="{scale}">"#),
    ).replace("</DataTypeTemplates>", r#"<DAType id="PhaseUnits"><BDA name="SIUnit" bType="Enum" type="Unit"><Val>A</Val></BDA><BDA name="multiplier" bType="Enum" type="Prefix"/></DAType><EnumType id="Unit"><EnumVal ord="5">A</EnumVal></EnumType><EnumType id="Prefix"><EnumVal ord="3">k</EnumVal></EnumType><EnumType id="AngleRange"><EnumVal ord="0">normal</EnumVal><EnumVal ord="1">high</EnumVal><EnumVal ord="2">low</EnumVal><EnumVal ord="3">high-high</EnumVal><EnumVal ord="4">low-low</EnumVal></EnumType></DataTypeTemplates>"#)
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn phase_measurements_validate_each_vector_and_its_scaling() {
    use openiec61850_scl::information_model::{IndicationError as E, validate_measurement};
    for (object, cdc, phase) in [
        ("W", "WYE", "phsB"),
        ("PhV", "WYE", "phsB"),
        ("A", "WYE", "neut"),
        ("PPV", "DEL", "phsCA"),
        ("TddA", "WYE", "phsB"),
        ("ThdA", "WYE", "phsA"),
        ("ThdPhV", "WYE", "phsC"),
        ("SeqA", "SEQ", "c2"),
        ("SeqV", "SEQ", "c3"),
        ("DifCurFltr", "WYE", "phsA"),
        ("DifCurFltr", "WYE", "phsB"),
        ("DifCurFltr", "WYE", "phsC"),
    ] {
        let template = format!(
            r#"<DataTypeTemplates><LNodeType id="ln0" lnClass="MMXU"><DO name="{object}" type="P"/></LNodeType>
        <DOType id="P" cdc="{cdc}"><SDO name="{phase}" type="C"/></DOType>
        <DOType id="C" cdc="CMV"><DA name="cVal" bType="Struct" type="V" fc="MX"/><DA name="q" bType="Quality" fc="MX"/><DA name="t" bType="Timestamp" fc="MX"/>
        <DA name="angSVC" bType="Struct" type="S" fc="CF"/></DOType>
        <DAType id="V"><BDA name="mag" bType="Struct" type="F"/><BDA name="ang" bType="Struct" type="I"/></DAType>
        <DAType id="I"><BDA name="i" bType="INT32"/></DAType><DAType id="F"><BDA name="f" bType="FLOAT32"/></DAType>
        <DAType id="S"><BDA name="scaleFactor" bType="FLOAT32"><Val>0.5</Val></BDA><BDA name="offset" bType="FLOAT32"><Val>-2</Val></BDA></DAType>"#
        );
        let mut source = xml("BOOLEAN", None);
        source.replace_range(
            source.find("<DataTypeTemplates>").unwrap()
                ..source.find("</DataTypeTemplates>").unwrap(),
            &template,
        );
        let class = if cdc == "SEQ" {
            source = source.replace("MMXU", "MSQI").replace(r#"<DOType id="P" cdc="SEQ">"#,
                r#"<EnumType id="K"><EnumVal ord="0">pos-neg-zero</EnumVal><EnumVal ord="1">dir-quad-zero</EnumVal></EnumType><DOType id="P" cdc="SEQ"><DA name="seqT" bType="Enum" type="K" fc="MX"/>"#);
            for other in ["c1", "c2", "c3"].into_iter().filter(|p| *p != phase) {
                source = source.replacen(
                    "</DOType>",
                    &format!(r#"<SDO name="{other}" type="C"/></DOType>"#),
                    1,
                );
            }
            "MSQI"
        } else if object == "DifCurFltr" {
            source = source.replace("MMXU", "PPHC")
                .replace(r#"<DO name="DifCurFltr""#, r#"<DO name="NamPlt" type="Plate"/><DO name="DifCurFltr""#)
                .replace("</DataTypeTemplates>", r#"<DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType></DataTypeTemplates>"#);
            "PPHC"
        } else if matches!(object, "TddA" | "ThdA" | "ThdPhV") {
            source = source.replace("MMXU", "MHAI");
            "MHAI"
        } else {
            "MMXU"
        };
        // Two LNs share the same type; only the second has a phase-specific override.
        let document = source.replace("lnType=\"ln0\"", "lnType=\"base\"").replace("<DataTypeTemplates>",r#"<DataTypeTemplates><LNodeType id="base" lnClass="LLN0"/>"#)
            .replace("</LDevice>", &format!(r#"<LN lnClass="{class}" inst="1" lnType="ln0"/><LN lnClass="{class}" inst="2" lnType="ln0"><DOI name="{object}"><SDI name="{phase}"><SDI name="angSVC"><DAI name="offset"><Val>-7.25</Val></DAI></SDI></SDI></DOI></LN></LDevice>"#));
        let document = with_component_metadata(&document, "angSVC")
            .replace(r#"<BDA name="f" bType="FLOAT32"/>"#, r#"<BDA name="f" bType="FLOAT32"><Val>12.5</Val></BDA>"#)
            .replace(r#"<DAI name="rangeAng">"#, r#"<SDI name="cVal"><SDI name="ang"><DAI name="i"><Val>-90</Val></DAI></SDI></SDI><DAI name="rangeAng">"#)
            .replace(r#"<DA name="angSVC""#,r#"<DA name="instCVal" type="V" bType="Struct" fc="MX"/><DA name="angSVC""#);
        let document = if cdc == "SEQ" {
            document
                .replace(
                    r#"type="K" fc="MX"/>"#,
                    r#"type="K" fc="MX"><Val>pos-neg-zero</Val></DA>"#,
                )
                .replace(
                    &format!(r#"<DOI name="{object}">"#),
                    &format!(
                        r#"<DOI name="{object}"><DAI name="seqT"><Val>dir-quad-zero</Val></DAI>"#
                    ),
                )
        } else {
            document
        };
        let instances = openiec61850_scl::instance_model::generate(
            document.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        use openiec61850_scl::information_model::{
            MeasurementScale, MeasurementScaling, measurement_scaling,
        };
        if object == "DifCurFltr" {
            let wrong = document.replace("RU61850:2017/A", "other");
            let model = openiec61850_scl::instance_model::generate(
                wrong.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            assert_eq!(
                measurement_scaling(&model, 1, object, MeasurementScale::Angle(phase), false),
                Err(E::Attribute("lnNs"))
            );
            assert!(matches!(
                openiec61850_scl::information_model::declared_measurement_components(
                    &model, 1, object, false
                ),
                Err(E::Attribute("lnNs"))
            ));
        }
        let components = openiec61850_scl::information_model::declared_measurement_components(
            &instances, 1, object, false,
        )
        .unwrap()
        .collect::<Vec<_>>();
        let mut expected = vec![phase];
        if cdc == "SEQ" {
            for (node, ordinal) in [(1, 0), (2, 1)] {
                let catalog = openiec61850_scl::information_model::sequence_type_catalog(
                    &instances, node, object, false,
                )
                .unwrap();
                assert_eq!(catalog.selected.unwrap().ordinal, ordinal);
            }
            expected.extend(["c1", "c2", "c3"].into_iter().filter(|p| *p != phase));
        }
        assert_eq!(
            components.iter().map(|c| c.name).collect::<Vec<_>>(),
            expected
        );
        assert!(
            components
                .iter()
                .all(|c| c.count.is_none() && c.type_id == "C")
        );
        for (index, offset) in [(1, -2.0), (2, -7.25)] {
            use openiec61850_scl::information_model::{ComplexRange, complex_measurement_range};
            use openiec61850_scl::information_model::{
                VectorAttribute, complex_measurement_vector,
            };
            let vector = |attr| {
                complex_measurement_vector(&instances, index, object, phase, None, attr, false)
                    .unwrap()
            };
            let units = openiec61850_scl::information_model::complex_measurement_units(
                &instances, index, object, phase, None, false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(units.unit.unwrap().label, "A");
            let catalogs = openiec61850_scl::information_model::complex_measurement_unit_catalogs(
                &instances, index, object, phase, None, false,
            )
            .unwrap()
            .unwrap();
            let prefix = catalogs.multiplier.unwrap();
            assert_eq!(prefix.catalog.entry("k").unwrap().ordinal, 3);
            assert_eq!(prefix.selected, units.multiplier);
            assert_eq!(
                units.multiplier.map(|entry| entry.ordinal),
                (index == 2).then_some(3)
            );
            let measured = vector(VectorAttribute::Measured).unwrap();
            assert_eq!(measured.magnitude.float, Some(12.5));
            assert_eq!(measured.angle.unwrap().integer, (index == 2).then_some(-90));
            assert_eq!(
                vector(VectorAttribute::Instantaneous)
                    .unwrap()
                    .angle
                    .unwrap()
                    .integer,
                None
            );
            assert!(vector(VectorAttribute::Substitute).is_none());
            let read = |field, ix| {
                complex_measurement_range(&instances, index, object, phase, ix, field, false)
            };
            assert_eq!(
                read(ComplexRange::Angle, None)
                    .unwrap()
                    .unwrap()
                    .selected
                    .unwrap()
                    .ordinal,
                if index == 2 { 2 } else { 0 }
            );
            assert!(read(ComplexRange::Magnitude, None).unwrap().is_none());
            assert!(read(ComplexRange::Angle, Some(0)).is_err());
            assert_eq!(
                measurement_scaling(
                    &instances,
                    index,
                    object,
                    MeasurementScale::Angle(phase),
                    false
                ),
                Ok(MeasurementScaling {
                    scale_factor: Some(0.5),
                    offset: Some(offset)
                })
            );
        }
        assert!(
            measurement_scaling(
                &instances,
                2,
                object,
                MeasurementScale::Magnitude(phase),
                false
            )
            .is_err()
        );
        let check = |input: &str| {
            validate_measurement(
                &model(input, TypeProfile::Supported).unwrap(),
                "ln0",
                object,
                false,
            )
        };
        if cdc == "SEQ" {
            assert_eq!(
                check(&source.replace("dir-quad-zero", "unknown")),
                Err(E::Attribute("seqT"))
            );
            assert_eq!(check(&source.replace("MSQI", "MMXU")), Err(E::LogicalNode));
        }
        assert_eq!(check(&source), Ok(()));
        assert_eq!(
            check(&source.replace("angSVC", "magSVC")),
            Err(E::Presence("magSVC"))
        );
        assert_eq!(
            check(&source.replace("offset", "other")),
            Err(E::Presence("offset"))
        );
        let float = source.replace(
            r#"name="ang" bType="Struct" type="I""#,
            r#"name="ang" bType="Struct" type="F""#,
        );
        assert_eq!(check(&float), Err(E::Presence("angSVC")));
        assert_eq!(
            check(&float.replace(r#"<DA name="angSVC" bType="Struct" type="S" fc="CF"/>"#, "")),
            Ok(())
        );
        assert_eq!(
            check(&source.replace(r#"cdc="CMV""#, r#"cdc="MV""#)),
            Err(E::ObjectType)
        );
        assert_eq!(
            check(&source.replace(&format!(r#"<SDO name="{phase}" type="C"/>"#), "")),
            Err(E::Presence(if cdc == "SEQ" { phase } else { "CMV phase" }))
        );
    }
}

fn harmonic_source(object: &str) -> String {
    let template = format!(
        r#"<DataTypeTemplates><LNodeType id="ln0" lnClass="MHAI"><DO name="{object}" type="H"/></LNodeType>
        <DOType id="H" cdc="HWYE"><SDO name="phsAHar" count="3" type="V"/><SDO name="phsBHar" count="3" type="V"/><SDO name="phsCHar" count="3" type="V"/>
        <DA name="hvRef" type="R" fc="CF" bType="Enum"><Val>rms</Val></DA><DA name="numHar" fc="CF" bType="INT16U"/><DA name="numCyc" fc="CF" bType="INT16U"/><DA name="evalTm" fc="CF" bType="INT16U"/><DA name="frequency" fc="CF" bType="FLOAT32"/></DOType>
        <DOType id="V" cdc="CMV"><DA name="q" fc="MX" bType="Quality"/><DA name="t" fc="MX" bType="Timestamp"/><DA name="cVal" fc="MX" bType="Struct" type="Z"/></DOType>
        <DAType id="Z"><BDA name="mag" type="M" bType="Struct"/></DAType><DAType id="M"><BDA name="f" bType="FLOAT32"/></DAType>
        <EnumType id="R"><EnumVal ord="2">absolute</EnumVal><EnumVal ord="0">fundamental</EnumVal><EnumVal ord="1">rms</EnumVal></EnumType>"#
    );
    let mut source = xml("BOOLEAN", None);
    source.replace_range(
        source.find("<DataTypeTemplates>").unwrap()..source.find("</DataTypeTemplates>").unwrap(),
        &template,
    );
    source
}

#[test]
fn harmonic_component_queries_follow_instance_array_bounds() {
    use openiec61850_scl::information_model::{
        complex_measurement_unit_catalogs, declared_measurement_components,
    };
    let source = harmonic_source("HA")
        .replace(r#"lnType="ln0""#, r#"lnType="base""#)
        .replace("<DataTypeTemplates>", r#"<DataTypeTemplates><LNodeType id="base" lnClass="LLN0"/>"#)
        .replace(r#"name="phsBHar" count="3""#, r#"name="phsBHar" count="numHar""#)
        .replace(r#"name="numHar" fc="CF" bType="INT16U"/>"#, r#"name="numHar" fc="CF" bType="INT16U"><Val>3</Val></DA>"#)
        .replace("</LDevice>", r#"<LN lnClass="MHAI" inst="1" lnType="ln0"/>
            <LN lnClass="MHAI" inst="2" lnType="ln0"><DOI name="HA"><DAI name="numHar"><Val>5</Val></DAI></DOI></LN>
            <LN lnClass="MHAI" inst="3" lnType="ln0"><DOI name="HA"><DAI name="numHar"><Val>1</Val></DAI></DOI></LN></LDevice>"#);
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (node, bound) in [(1, 3), (2, 5), (3, 1)] {
        let sizes: Vec<_> = declared_measurement_components(&model, node, "HA", false)
            .unwrap()
            .map(|component| component.count.unwrap().get())
            .collect();
        assert_eq!(sizes, [3, bound, 3]);
        let units =
            |ix| complex_measurement_unit_catalogs(&model, node, "HA", "phsBHar", Some(ix), false);
        assert_eq!(units(bound - 1).unwrap(), None);
        assert!(units(bound).is_err());
    }
}

#[test]
fn harmonic_profiles_check_phase_arrays_and_reference_configuration() {
    use openiec61850_scl::information_model::{IndicationError as E, validate_measurement};
    for object in ["HA", "HPhV"] {
        let source = harmonic_source(object);
        let check = |input: &str| {
            validate_measurement(
                &model(input, TypeProfile::Supported).unwrap(),
                "ln0",
                object,
                false,
            )
        };
        assert_eq!(check(&source), Ok(()));
        for (from, to, error) in [
            ("MHAI", "MMXU", E::LogicalNode),
            ("phsBHar", "other", E::Presence("phsBHar")),
            (r#" count="3""#, "", E::Attribute("phsAHar")),
            ("absolute", "unknown", E::Attribute("hvRef")),
            (r#"ord="2""#, r#"ord="5""#, E::Attribute("hvRef")),
            (
                r#"type="R" fc="CF""#,
                r#"type="R" fc="MX""#,
                E::Attribute("hvRef"),
            ),
            ("evalTm", "other", E::Presence("evalTm")),
            ("FLOAT32", "FLOAT64", E::Attribute("frequency")),
            (r#"cdc="CMV""#, r#"cdc="MV""#, E::ObjectType),
        ] {
            assert_eq!(check(&source.replace(from, to)), Err(error));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn mmtr_counter_units_width_and_instance_overrides() {
    use openiec61850_scl::information_model::{IndicationError, energy_meter_configuration};
    use openiec61850_scl::instance_model;
    for (object, unit, width) in [
        ("SupWh", "Wh", 32),
        ("DmdWh", "Wh", 64),
        ("SupVArh", "VArh", 64),
        ("DmdVArh", "VArh", 32),
    ] {
        let source = include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>", &format!(r#"</LN0>
        <LN lnClass="MMTR" inst="1" lnType="meter"/><LN lnClass="MMTR" inst="2" lnType="meter"><DOI name="{object}"><SDI name="units"><DAI name="multiplier"><Val>k</Val></DAI></SDI><DAI name="pulsQty"><Val>2.5</Val></DAI></DOI></LN>"#)).replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="meter" lnClass="MMTR"><DO name="{object}" type="B"/></LNodeType>
        <DOType id="B" cdc="BCR"><DA name="actVal" bType="INT{width}" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/><DA name="units" bType="Struct" type="U" fc="CF"/><DA name="pulsQty" bType="FLOAT32" fc="CF"/></DOType>
        <DAType id="U"><BDA name="SIUnit" bType="Enum" type="Energy"><Val>{unit}</Val></BDA><BDA name="multiplier" bType="Enum" type="Prefix"><Val></Val></BDA></DAType>
        <EnumType id="Energy"><EnumVal ord="72">Wh</EnumVal><EnumVal ord="73">VArh</EnumVal></EnumType>
        <EnumType id="Prefix"><EnumVal ord="3">k</EnumVal><EnumVal ord="0"/></EnumType></DataTypeTemplates>"#));
        let parse = |input: &str| {
            instance_model::generate(
                input.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
        };
        let model = parse(&source).unwrap();
        let initialized = source
            .replace(
                &format!(r#"name="actVal" bType="INT{width}" fc="ST"/>"#),
                &format!(r#"name="actVal" bType="INT{width}" fc="ST"><Val>-4</Val></DA>"#),
            )
            .replace(
                r#"<DAI name="pulsQty">"#,
                r#"<DAI name="actVal"><Val>7</Val></DAI><DAI name="pulsQty">"#,
            );
        let with_preset = initialized.replace(
            &format!(r#"<DO name="{object}" type="B"/>"#),
            &format!(r#"<DO name="{object}" type="B"/><DO name="Ini{object}" type="preset"/>"#),
        ).replace("</DataTypeTemplates>", r#"<DOType id="preset" cdc="ING"><DA name="setVal" fc="SP" bType="INT32"><Val>19</Val></DA><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType></DataTypeTemplates>"#);
        let without_override = parse(&with_preset).unwrap();
        let channel = openiec61850_scl::information_model::energy_counter_channel;
        assert_eq!(
            channel(&without_override, 2, object, "local")
                .unwrap()
                .preset
                .value,
            Some(19)
        );
        let with_override = with_preset.replace(&format!(r#"<DOI name="{object}">"#),
            &format!(r#"<DOI name="Ini{object}"><DAI name="setVal"><Val>32</Val></DAI></DOI><DOI name="{object}">"#));
        let with_override = parse(&with_override).unwrap();
        let first_channel = channel(&with_override, 1, object, "local").unwrap();
        let second_channel = channel(&with_override, 2, object, "local").unwrap();
        assert_eq!(
            (first_channel.count, first_channel.preset.value),
            (Some(-4), Some(19))
        );
        assert_eq!(
            (second_channel.count, second_channel.preset.value),
            (Some(7), Some(32))
        );
        assert!(channel(&with_override, 2, object, "other").is_err());
        assert!(channel(&model, 1, object, "local").is_err());
        let initialized = parse(&initialized).unwrap();
        use openiec61850_scl::information_model::energy_meter_initial_count;
        assert_eq!(
            energy_meter_initial_count(&initialized, 1, object),
            Ok(Some(-4))
        );
        assert_eq!(
            energy_meter_initial_count(&initialized, 2, object),
            Ok(Some(7))
        );
        let first = energy_meter_configuration(&model, 1, object).unwrap();
        assert_eq!(
            (
                first.counter_bits,
                first.unit,
                first.decimal_exponent,
                first.pulse_quantity
            ),
            (width, Some(unit), Some(0), None)
        );
        let second = energy_meter_configuration(&model, 2, object).unwrap();
        assert_eq!(
            (second.decimal_exponent, second.pulse_quantity),
            (Some(3), Some(2.5))
        );
        let missing = parse(&source.replace("<Val></Val>", "")).unwrap();
        assert_eq!(
            energy_meter_configuration(&missing, 1, object)
                .unwrap()
                .decimal_exponent,
            None
        );
        let wrong = if unit == "Wh" { "VArh" } else { "Wh" };
        for (from, to, expected) in [
            (
                format!("<Val>{unit}</Val>"),
                format!("<Val>{wrong}</Val>"),
                "SIUnit",
            ),
            ("ord=\"3\"".into(), "ord=\"2\"".into(), "multiplier"),
            (format!("INT{width}"), "INT16".into(), "actVal"),
        ] {
            let invalid = parse(&source.replace(&from, &to)).unwrap();
            assert_eq!(
                energy_meter_configuration(&invalid, 1, object),
                Err(IndicationError::Attribute(expected))
            );
        }
        assert!(
            parse(&source.replace(r#"<EnumVal ord="3">k</EnumVal>"#, r#"<EnumVal ord="3"/>"#))
                .is_err()
        );
    }
}

#[test]
#[allow(
    clippy::float_cmp,
    clippy::too_many_lines,
    reason = "Exact fixture comparison. Keep the ordered steps together"
)]
fn harmonic_settings_and_scale_select_the_instance_phase_and_index() {
    use openiec61850_scl::information_model::{
        HarmonicReference, MeasurementScale, harmonic_configuration, harmonic_scaling,
    };
    for object in ["HA", "HPhV"] {
        let source = harmonic_source(object)
            .replace(r#"lnType="ln0""#,r#"lnType="base""#)
            .replace("<DataTypeTemplates>",r#"<DataTypeTemplates><LNodeType id="base" lnClass="LLN0"/>"#)
            .replace("</LDevice>", &format!(r#"<LN lnClass="MHAI" inst="1" lnType="ln0"/><LN lnClass="MHAI" inst="2" lnType="ln0"><DOI name="{object}"><DAI name="numCyc"><Val>5</Val></DAI><DAI name="hvRef"><Val>absolute</Val></DAI><SDI name="phsBHar" ix="2"><SDI name="magSVC"><DAI name="offset"><Val>-1</Val></DAI></SDI></SDI></DOI></LN></LDevice>"#))
            .replace(r#"name="f" bType="FLOAT32""#,r#"name="i" bType="INT32""#)
            .replace(r#"<DOType id="V" cdc="CMV">"#,r#"<DAType id="Scale"><BDA name="scaleFactor" bType="FLOAT32"><Val>0.25</Val></BDA><BDA name="offset" bType="FLOAT32"><Val>0</Val></BDA></DAType><DOType id="V" cdc="CMV"><DA name="magSVC" type="Scale" bType="Struct" fc="CF"/>"#)
            .replace(r#"name="numHar" fc="CF" bType="INT16U"/>"#,r#"name="numHar" fc="CF" bType="INT16U"><Val>2</Val></DA>"#)
            .replace(r#"name="frequency" fc="CF" bType="FLOAT32"/>"#,r#"name="frequency" fc="CF" bType="FLOAT32"><Val>50</Val></DA>"#);
        let source = with_component_metadata(&source, "magSVC")
            .replace("<Val>rms</Val>", "<Val>&#x9;rms&#xA;</Val>")
            .replace("<Val>absolute</Val>", "<Val> absolute&#xD;</Val>")
            .replace(r#"<DAI name="numCyc">"#, r#"<DAI name="frequency"><Val> -0e10 </Val></DAI><DAI name="numCyc">"#)
            .replace(r#"<DAI name="rangeAng">"#, r#"<SDI name="cVal"><SDI name="mag"><DAI name="i"><Val>37</Val></DAI></SDI></SDI><DAI name="rangeAng">"#);
        let model = openiec61850_scl::instance_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let components = openiec61850_scl::information_model::declared_measurement_components(
            &model, 1, object, false,
        )
        .unwrap()
        .map(|c| (c.name, c.count.unwrap().get()))
        .collect::<Vec<_>>();
        assert_eq!(components, [("phsAHar", 3), ("phsBHar", 3), ("phsCHar", 3)]);
        let base = harmonic_configuration(&model, 1, object, false).unwrap();
        assert_eq!(
            (
                base.harmonic_count,
                base.cycle_count,
                base.evaluation_time,
                base.frequency,
                base.reference
            ),
            (
                Some(2),
                None,
                None,
                Some(50.0),
                Some(HarmonicReference::Rms)
            )
        );
        let assigned = harmonic_configuration(&model, 2, object, false).unwrap();
        assert_eq!(
            assigned.frequency.map(f32::to_bits),
            Some((-0.0_f32).to_bits())
        );
        assert_eq!(
            (assigned.cycle_count, assigned.reference),
            (Some(5), Some(HarmonicReference::Absolute))
        );
        for (node, phase, index, offset) in [
            (1, "phsBHar", 2, 0.0),
            (2, "phsAHar", 2, 0.0),
            (2, "phsBHar", 1, 0.0),
            (2, "phsBHar", 2, -1.0),
        ] {
            use openiec61850_scl::information_model::{ComplexRange, complex_measurement_range};
            use openiec61850_scl::information_model::{
                VectorAttribute, complex_measurement_vector,
            };
            let vector = complex_measurement_vector(
                &model,
                node,
                object,
                phase,
                Some(index),
                VectorAttribute::Measured,
                false,
            )
            .unwrap()
            .unwrap();
            let units = openiec61850_scl::information_model::complex_measurement_units(
                &model,
                node,
                object,
                phase,
                Some(index),
                false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(units.unit.unwrap().ordinal, 5);
            let catalogs = |ix| {
                openiec61850_scl::information_model::complex_measurement_unit_catalogs(
                    &model, node, object, phase, ix, false,
                )
            };
            let prefix = catalogs(Some(index)).unwrap().unwrap().multiplier.unwrap();
            assert_eq!(prefix.catalog.entry_by_ordinal(3).unwrap().label(), "k");
            assert_eq!(prefix.selected, units.multiplier);
            assert!(catalogs(Some(u32::MAX)).is_err());
            assert_eq!(
                units.multiplier.map(|entry| entry.label),
                (offset == -1.0).then_some("k")
            );
            assert_eq!(vector.magnitude.integer, (offset == -1.0).then_some(37));
            assert!(vector.angle.is_none());
            let read = |ix| {
                complex_measurement_range(
                    &model,
                    node,
                    object,
                    phase,
                    ix,
                    ComplexRange::Angle,
                    false,
                )
            };
            assert_eq!(
                read(Some(index))
                    .unwrap()
                    .unwrap()
                    .selected
                    .unwrap()
                    .ordinal,
                if offset == -1.0 { 2 } else { 0 }
            );
            assert!(read(None).is_err());
            assert!(read(Some(3)).is_err());
            let scaling = harmonic_scaling(
                &model,
                node,
                object,
                MeasurementScale::Magnitude(phase),
                index,
                false,
            )
            .unwrap();
            assert_eq!(
                (scaling.scale_factor, scaling.offset),
                (Some(0.25), Some(offset))
            );
        }
        for (scale, index) in [
            (MeasurementScale::Magnitude("phsBHar"), 3),
            (MeasurementScale::Magnitude("phsB"), 0),
            (MeasurementScale::Angle("phsBHar"), 0),
            (MeasurementScale::Scalar, 0),
        ] {
            assert!(harmonic_scaling(&model, 2, object, scale, index, false).is_err());
        }
    }
}

#[test]
#[allow(clippy::format_collect, reason = "Collect formatted text fragments")]
fn measurement_calculation_checks_one_based_catalogs_and_instance_settings() {
    use openiec61850_scl::information_model::{
        IndicationError, measurement_calculation_setting as read,
        validate_measurement_calculation as validate,
    };
    let methods = [
        "UNSPECIFIED",
        "TRUE_RMS",
        "PEAK_FUNDAMENTAL",
        "RMS_FUNDAMENTAL",
        "MIN",
        "MAX",
        "AVG",
        "SDV",
        "PREDICTION",
        "RATE",
    ];
    let enum_xml = |labels: &[&str]| {
        labels
            .iter()
            .enumerate()
            .rev()
            .map(|(i, s)| format!(r#"<EnumVal ord="{}">{s}</EnumVal>"#, i + 1))
            .collect::<String>()
    };
    for class in ["MMXU", "MHAI"] {
        let source = include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="C"/><LN lnClass="{class}" inst="2" lnType="C">
        <DOI name="ClcMth"><DAI name="setVal"><Val>RATE</Val></DAI></DOI><DOI name="ClcMod"><DAI name="setVal"><Val>SLIDING</Val></DAI></DOI>
        <DOI name="ClcSrc"><DAI name="setSrcRef"><Val>LD0/MMXU1.A</Val></DAI></DOI></LN>"#))
        .replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="C" lnClass="{class}"><DO name="ClcMth" type="A"/><DO name="ClcMod" type="B"/><DO name="ClcSrc" type="S"/></LNodeType>
        <DOType id="A" cdc="ENG"><DA name="setVal" fc="SP" bType="Enum" type="M"><Val>UNSPECIFIED</Val></DA></DOType>
        <DOType id="B" cdc="ENG"><DA name="setVal" fc="SP" bType="Enum" type="K"><Val>PERIOD</Val></DA></DOType>
        <DOType id="S" cdc="ORG"><DA name="setSrcRef" fc="SP" bType="ObjRef"/></DOType>
        <EnumType id="M">{}</EnumType><EnumType id="K">{}</EnumType></DataTypeTemplates>"#,enum_xml(&methods), enum_xml(&["TOTAL","PERIOD","SLIDING"])));
        let instances = openiec61850_scl::instance_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        for (object, default, assigned) in [
            ("ClcMth", Some("UNSPECIFIED"), "RATE"),
            ("ClcMod", Some("PERIOD"), "SLIDING"),
            ("ClcSrc", None, "LD0/MMXU1.A"),
        ] {
            assert_eq!(read(&instances, 1, object), Ok(default));
            assert_eq!(read(&instances, 2, object), Ok(Some(assigned)));
        }
        for (from, to, object, error) in [
            (
                r#"ord="10""#,
                r#"ord="0""#,
                "ClcMth",
                IndicationError::Attribute("setVal"),
            ),
            (
                "TOTAL",
                "total",
                "ClcMod",
                IndicationError::Attribute("setVal"),
            ),
            (
                r#"setSrcRef" fc="SP""#,
                r#"setSrcRef" fc="CF""#,
                "ClcSrc",
                IndicationError::Attribute("setSrcRef"),
            ),
            (
                r#"cdc="ORG""#,
                r#"cdc="ENG""#,
                "ClcSrc",
                IndicationError::ObjectType,
            ),
        ] {
            let edited = model(&source.replace(from, to), TypeProfile::Supported).unwrap();
            assert_eq!(validate(&edited, "C", object), Err(error));
        }
        assert_eq!(
            read(&instances, 0, "ClcMod"),
            Err(IndicationError::LogicalNode)
        );
    }
}

#[test]
fn measurement_extension_settings_follow_the_effective_namespace_and_catalog() {
    use openiec61850_scl::information_model::{
        IndicationError as E, MeasurementEnumSetting, measurement_extension_setting,
        measurement_ing_enum_setting,
    };
    for (class, object, cdc) in [
        ("MMXU", "AMeasMod", "ENG"),
        ("MMXU", "WhDir", "ENG"),
        ("MHAI", "AvgIntv", "ENG"),
        ("MMXU", "AMeasMod", "ING"),
        ("MMXU", "NumPh", "ING"),
        ("MSTA", "DmdItrv", "ING"),
    ] {
        let read = if cdc == "ING" {
            measurement_ing_enum_setting
        } else {
            measurement_extension_setting
        };
        let source = include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>", &format!(r#"</LN0>
        <LN lnClass="{class}" inst="1" lnType="L"/><LN lnClass="{class}" inst="2" lnType="L"><DOI name="{object}"><DAI name="dataNs"><Val>custom:2</Val></DAI><DAI name="setVal"><Val>high</Val></DAI></DOI></LN>"#))
        .replace("</DataTypeTemplates>",&format!(r#"<LNodeType id="L" lnClass="{class}"><DO name="{object}" type="G"/></LNodeType>
        <DOType id="G" cdc="{cdc}"><DA name="setVal" bType="Enum" type="E" fc="SP"><Val>low</Val></DA><DA name="dataNs" bType="VisString255" fc="EX"><Val>custom:1</Val></DA></DOType>
        <EnumType id="E"><EnumVal ord="42">high</EnumVal><EnumVal ord="-1">low</EnumVal></EnumType></DataTypeTemplates>"#));
        let parse = |s: &str| {
            openiec61850_scl::instance_model::generate(
                s.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&source);
        assert_eq!(
            read(&model, 1, object, "custom:1"),
            Ok(Some(MeasurementEnumSetting {
                label: "low",
                ordinal: -1
            }))
        );
        assert_eq!(
            read(&model, 2, object, "custom:2"),
            Ok(Some(MeasurementEnumSetting {
                label: "high",
                ordinal: 42
            }))
        );
        assert_eq!(
            read(&model, 2, object, "custom:1"),
            Err(E::Attribute("dataNs"))
        );
        let blank = parse(&source.replace("<Val>low</Val>", ""));
        assert_eq!(read(&blank, 1, object, "custom:1"), Ok(None));
        let missing = parse(&source.replace("<Val>custom:1</Val>", ""));
        assert_eq!(
            read(&missing, 1, object, "custom:1"),
            Err(E::Attribute("dataNs"))
        );
        let mut ambiguous = model;
        ambiguous.types.enum_types[0].values[1].ordinal = 42;
        assert_eq!(
            read(&ambiguous, 2, object, "custom:2"),
            Err(E::Attribute("setVal"))
        );
    }
}

#[test]
fn measurement_integer_limits_use_effective_instance_values() {
    use openiec61850_scl::information_model::{
        IndicationError as E, measurement_integer_setting as read,
    };
    for (class, object) in [
        ("MSQI", "NgOffTmms"),
        ("MMXU", "OnDlTmms"),
        ("MMTR", "IniSupWh"),
    ] {
        let source=include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>",&format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="L"/><LN lnClass="{class}" inst="2" lnType="L"><DOI name="{object}"><DAI name="setVal"><Val>4</Val></DAI></DOI></LN>"#))
        .replace("</DataTypeTemplates>",&format!(r#"<LNodeType id="L" lnClass="{class}"><DO name="{object}" type="G"/></LNodeType><DOType id="G" cdc="ING"><DA name="setVal" bType="INT32" fc="SP"/><DA name="minVal" bType="INT32" fc="CF"><Val>-2</Val></DA><DA name="maxVal" bType="INT32" fc="CF"><Val>4</Val></DA><DA name="stepSize" bType="INT32U" fc="CF"><Val>2</Val></DA><DA name="dataNs" bType="VisString255" fc="EX"><Val>custom</Val></DA></DOType></DataTypeTemplates>"#));
        let parse = |s: &str| {
            openiec61850_scl::instance_model::generate(
                s.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&source);
        let base = read(&model, 1, object, "custom").unwrap();
        assert_eq!(
            (base.value, base.minimum, base.maximum, base.step_size),
            (None, Some(-2), Some(4), Some(2))
        );
        assert_eq!(read(&model, 2, object, "custom").unwrap().value, Some(4));
        assert_eq!(
            read(&model, 2, object, "other"),
            Err(E::Attribute("dataNs"))
        );
        assert_eq!(
            read(
                &parse(&source.replacen("<Val>4", "<Val>5", 1)),
                2,
                object,
                "custom"
            ),
            Err(E::Attribute("setVal"))
        );
        assert_eq!(
            read(
                &parse(&source.replace("<Val>-2", "<Val>5")),
                1,
                object,
                "custom"
            ),
            Err(E::Attribute("maxVal"))
        );
    }
}

#[test]
fn analogue_extensions_keep_integer_and_float_bounds_independent() {
    use openiec61850_scl::information_model::{
        IndicationError as E, measurement_analogue_setting as read,
    };
    for (class, object) in [("MMTR", "PlsOnTm"), ("MMTR", "PlsOffTm"), ("MHAI", "NomA")] {
        let source=include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>",&format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="L"/><LN lnClass="{class}" inst="2" lnType="L"><DOI name="{object}"><SDI name="setMag"><DAI name="f"><Val>0.5</Val></DAI></SDI></DOI></LN>"#))
        .replace("</DataTypeTemplates>",&format!(r#"<LNodeType id="L" lnClass="{class}"><DO name="{object}" type="G"/></LNodeType>
        <DOType id="G" cdc="ASG"><DA name="setMag" bType="Struct" type="V" fc="SP"/><DA name="minVal" bType="Struct" type="Lo" fc="CF"/><DA name="maxVal" bType="Struct" type="Hi" fc="CF"/><DA name="dataNs" bType="VisString255" fc="EX"><Val>custom</Val></DA></DOType>
        <DAType id="V"><BDA name="i" bType="INT32"><Val>16777217</Val></BDA><BDA name="f" bType="FLOAT32"/></DAType>
        <DAType id="Lo"><BDA name="f" bType="FLOAT32"><Val>-1</Val></BDA></DAType>
        <DAType id="Hi"><BDA name="i" bType="INT32"><Val>16777218</Val></BDA><BDA name="f" bType="FLOAT32"><Val>1</Val></BDA></DAType></DataTypeTemplates>"#));
        let parse = |s: &str| {
            openiec61850_scl::instance_model::generate(
                s.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&source);
        assert_eq!(read(&model, 1, object, "custom").unwrap().value.float, None);
        let cfg = read(&model, 2, object, "custom").unwrap();
        assert_eq!(
            (cfg.value.integer, cfg.value.float, cfg.step_size.float),
            (Some(16_777_217), Some(0.5), None)
        );
        assert_eq!(
            read(&model, 2, object, "other"),
            Err(E::Attribute("dataNs"))
        );
        for (from, to, reason) in [
            (">0.5<", ">1.5<", "setMag"),
            (">16777218<", ">16777216<", "setMag"),
            (">-1<", ">2<", "maxVal"),
            ("type=\"Lo\" fc=\"CF\"", "type=\"Lo\" fc=\"SP\"", "minVal"),
        ] {
            assert_eq!(
                read(&parse(&source.replace(from, to)), 2, object, "custom"),
                Err(E::Attribute(reason))
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn turbine_counter_uses_declared_arrays_and_instance_reset_period() {
    use openiec61850_scl::information_model::{
        IndicationError as E, turbine_counter_configuration as read,
    };
    let xml = include_str!("fixtures/v1/ed2_1.cid").replace("</LN0>", r#"</LN0><LN lnClass="WTUR" lnType="T" inst="1"/><LN lnClass="WTUR" lnType="T" inst="2"><DOI name="TotWh"><DAI name="rsPer"><Val>manual</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="T" lnClass="WTUR"><DO name="TotWh" type="C"/></LNodeType><DOType id="C" cdc="CTE"><DA name="tot" fc="ST" bType="INT32U"/><DA name="ctTot" fc="ST" bType="INT32U"/>
        <DA name="dly" count="7" fc="ST" bType="INT32U"/><DA name="mly" count="4" fc="ST" bType="INT32U"/><DA name="yly" count="2" fc="ST" bType="INT32U"/><DA name="rsPer" fc="CF" bType="Enum" type="R"><Val>wly</Val></DA></DOType>
        <EnumType id="R"><EnumVal ord="5">manual</EnumVal><EnumVal ord="1">dly</EnumVal><EnumVal ord="2">wly</EnumVal><EnumVal ord="3">mly</EnumVal><EnumVal ord="4">yly</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |text: &str| {
        openiec61850_scl::instance_model::generate(
            text.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let c = read(&model, 1).unwrap();
    assert_eq!(
        (
            c.daily_count,
            c.monthly_count,
            c.yearly_count,
            c.reset_period
        ),
        (7, 4, 2, Some("wly"))
    );
    assert_eq!(read(&model, 2).unwrap().reset_period, Some("manual"));
    assert_eq!(read(&model, 0), Err(E::LogicalNode));
    assert_eq!(
        read(&parse(&xml.replace("<Val>wly</Val>", "")), 1)
            .unwrap()
            .reset_period,
        None
    );
    assert_eq!(
        read(&parse(&xml.replace(r#"count="7""#, "")), 1),
        Err(E::Attribute("dly"))
    );
    assert_eq!(
        read(&parse(&xml.replace(r#"ord="3""#, r#"ord="6""#)), 1),
        Err(E::Attribute("rsPer"))
    );
    use openiec61850_scl::information_model::{TurbineHistory, turbine_history_configuration};
    let nested = xml.replace(r#"<DO name="TotWh" type="C"/>"#, r#"<DO name="TotWh" type="C"/><DO name="TurSt" type="State"/>"#)
        .replace(r#"<EnumType id="R">"#,r#"<DOType id="State" cdc="STV"><SDO name="stCt" type="C"/><SDO name="stTm" type="Time"/></DOType>
        <DOType id="Time" cdc="TMS"><DA name="tmTot" fc="ST" bType="INT32U"/><DA name="tot" fc="ST" bType="INT32U"/>
        <DA name="dly" count="9" fc="ST" bType="INT32U"/><DA name="mly" count="3" fc="ST" bType="INT32U"/><DA name="yly" count="1" fc="ST" bType="INT32U"/>
        <DA name="rsPer" fc="CF" bType="Enum" type="R"/></DOType><EnumType id="R">"#)
        .replace("</DOI></LN>",r#"</DOI><DOI name="TurSt"><SDI name="stTm"><DAI name="rsPer"><Val>yly</Val></DAI></SDI></DOI></LN>"#);
    let model = parse(&nested);
    let count = turbine_history_configuration(&model, 2, TurbineHistory::StateCount).unwrap();
    assert_eq!((count.daily_count, count.reset_period), (7, Some("wly")));
    let time = turbine_history_configuration(&model, 2, TurbineHistory::StateTime).unwrap();
    assert_eq!(
        (
            time.daily_count,
            time.monthly_count,
            time.yearly_count,
            time.reset_period
        ),
        (9, 3, 1, Some("yly"))
    );
    assert_eq!(
        turbine_history_configuration(&model, 1, TurbineHistory::StateTime)
            .unwrap()
            .reset_period,
        None
    );
    let wrong = parse(&nested.replace(r#"id="Time" cdc="TMS""#, r#"id="Time" cdc="CTE""#));
    assert_eq!(
        turbine_history_configuration(&wrong, 2, TurbineHistory::StateTime),
        Err(E::Attribute("stTm"))
    );
    use openiec61850_scl::information_model::{
        TurbineHistoryPeriod as Period, turbine_history_entry,
    };
    let sized = nested.replace(r#"name="dly" count="7""#,
        r#"name="slots" fc="CF" bType="INT16U"><Val>7</Val></DA><DA name="dly" count="slots""#)
        .replace(r#"<DOI name="TotWh"><DAI"#,
            r#"<DOI name="TotWh"><DAI name="slots"><Val>9</Val></DAI><DAI name="dly" ix="8"><Val>4294967295</Val></DAI><DAI"#)
        .replace(r#"<DOI name="TurSt"><SDI"#,
            r#"<DOI name="TurSt"><SDI name="stCt"><DAI name="slots"><Val>2</Val></DAI><DAI name="dly" ix="1"><Val>0</Val></DAI></SDI><SDI"#);
    let model = parse(&sized);
    for (node, archive, capacity, last) in [
        (1, TurbineHistory::Energy, 7, None),
        (2, TurbineHistory::Energy, 9, Some(u32::MAX)),
        (2, TurbineHistory::StateCount, 2, Some(0)),
        (2, TurbineHistory::StateTime, 9, None),
    ] {
        let config = turbine_history_configuration(&model, node, archive).unwrap();
        assert_eq!(config.daily_count, capacity);
        let entry = |period, index| turbine_history_entry(&model, node, archive, period, index);
        assert_eq!(entry(Period::Daily, capacity - 1), Ok(last));
        assert_eq!(entry(Period::Daily, capacity), Err(E::Attribute("dly")));
        assert_eq!(entry(Period::Monthly, config.monthly_count - 1), Ok(None));
        assert_eq!(
            entry(Period::Yearly, config.yearly_count),
            Err(E::Attribute("yly"))
        );
    }
}

#[test]
fn turbine_recording_fields_resolve_independently_for_each_instance() {
    use openiec61850_scl::information_model::{
        IndicationError as E, turbine_recording_configuration as read,
    };
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="WTUR" inst="1" lnType="T"/><LN lnClass="WTUR" inst="2" lnType="T"><DOI name="TurSt"><DAI name="smpTmms"><Val>65535</Val></DAI><DAI name="datSetMx"><Val>LD0/LLN0.events</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="T" lnClass="WTUR"><DO name="TurSt" type="S"/></LNodeType>
        <DOType id="S" cdc="STV"><DA name="preTmms" bType="INT32U" fc="CF"><Val>4294967295</Val></DA><DA name="pstTmms" bType="INT32U" fc="CF"><Val>0</Val></DA><DA name="smpTmms" bType="INT16U" fc="CF"><Val>10</Val></DA><DA name="datSetMx" bType="ObjRef" fc="CF"/></DOType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let c = read(&model, 1).unwrap();
    assert_eq!(
        (
            c.pre_time_ms,
            c.post_time_ms,
            c.sample_time_ms,
            c.data_set_reference
        ),
        (Some(u32::MAX), Some(0), Some(10), None)
    );
    let c = read(&model, 2).unwrap();
    assert_eq!(
        (c.pre_time_ms, c.sample_time_ms, c.data_set_reference),
        (Some(u32::MAX), Some(u16::MAX), Some("LD0/LLN0.events"))
    );
    assert_eq!(read(&model, 0), Err(E::LogicalNode));
    assert_eq!(
        read(
            &parse(&xml.replace(
                r#"name="pstTmms" bType="INT32U" fc="CF""#,
                r#"name="pstTmms" bType="INT32U" fc="ST""#
            )),
            1
        ),
        Err(E::Attribute("pstTmms"))
    );
}

fn check_upstream_node_profiles(
    model: &openiec61850_scl::instance_model::InstanceModel,
    turbine: bool,
) {
    use openiec61850_scl::information_model::{
        IndicationError,
        InitialAttribute::{Absent, Unassigned},
        logical_node_integer_status, logical_node_nameplate, physical_nameplate,
    };
    let index = |name| {
        model
            .logical_nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap()
    };
    let ln = index("LLN0");
    let physical = index("LPHD1");
    let plate = logical_node_nameplate(model, ln).unwrap();
    assert_eq!(plate.configuration_revision, Unassigned);
    assert_eq!(
        plate.device_namespace,
        if turbine { Absent } else { Unassigned }
    );
    let device = physical_nameplate(model, physical).unwrap();
    assert_eq!(device.vendor, Unassigned);
    assert_eq!(device.model, if turbine { Unassigned } else { Absent });
    for name in ["Beh", "Health"] {
        assert_eq!(logical_node_integer_status(model, ln, name), Ok(None));
    }
    assert_eq!(
        logical_node_integer_status(model, physical, "PhyHealth"),
        Ok(None)
    );
    assert_eq!(
        logical_node_integer_status(model, ln, "PhyHealth"),
        Err(IndicationError::LogicalNode)
    );
    assert_eq!(
        logical_node_integer_status(model, ln, "Mod"),
        if turbine {
            Ok(None)
        } else {
            Err(IndicationError::Presence("stVal"))
        }
    );
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES in the pinned upstream checkout"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn upstream_inverter_discrete_values() {
    use openiec61850_scl::information_model::{
        GeneratorIndication, IndicationError, inverter_discrete_value,
    };
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let models = examples.parent().unwrap().join("tools/model_generator");
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
    };
    for (name, value) in [
        ("inverter3ph.icd", Some(3)),
        ("inverter_with_report.icd", None),
    ] {
        let xml = std::fs::read_to_string(models.join(name)).unwrap();
        let xml = if name == "inverter_with_report.icd" {
            let err = parse(&xml).unwrap_err();
            let openiec61850_scl::instance_model::InstanceErrorKind::Model(error) = err.kind else {
                panic!("expected model error")
            };
            assert!(matches!(
                *error,
                openiec61850_scl::model::ModelError::Validation(
                    openiec61850_scl::validation::ValidationError {
                        kind: openiec61850_scl::validation::ValidationErrorKind::MissingElement(
                            "Header"
                        ),
                        ..
                    }
                )
            ));
            xml.replacen("<IED ", "<Header id=\"inverter-test\"/><IED ", 1)
        } else {
            xml
        };
        let model = parse(&xml).unwrap();
        let index = model
            .logical_nodes
            .iter()
            .position(|node| node.name == "ZINV1")
            .unwrap();
        use openiec61850_scl::information_model::instance_nameplate_difference;
        let owner = model
            .logical_nodes
            .iter()
            .position(|node| node.name == "LLN0")
            .unwrap();
        assert_eq!(
            instance_nameplate_difference(&model, owner),
            Ok(Some(false))
        );
        assert_eq!(instance_nameplate_difference(&model, index), Ok(None));
        if name == "inverter_with_report.icd" {
            let xml = xml.replace(
                "</LN0>",
                r#"<DOI name="NamPlt"><DAI name="vendor"><Val>test owner</Val></DAI></DOI></LN0>"#,
            );
            assert_eq!(
                instance_nameplate_difference(&parse(&xml).unwrap(), index),
                Ok(Some(true))
            );
        }
        use openiec61850_scl::information_model::{
            inverter_indication, inverter_power_setting, scalar_measurement,
        };
        for flag in ["Stdby", "CurLev"] {
            assert_eq!(
                inverter_indication(&model, index, flag),
                if value.is_some() {
                    Ok(None)
                } else {
                    Err(IndicationError::Object)
                }
            );
        }
        for rating in ["WRtg", "VarRtg", "OutWSet", "OutVarSet"] {
            let result = inverter_power_setting(&model, index, rating);
            if value.is_some() && rating == "WRtg" {
                assert_eq!(result.unwrap_err(), IndicationError::Presence("setMag"));
            } else {
                let result = result.unwrap();
                assert_eq!(result.setting.value.float, None);
                assert_eq!(result.units.is_some(), value.is_none());
            }
        }
        if value.is_some() {
            let edited = xml.replace(r#"<DOI name="ACTyp">"#, r#"
                <DOI name="Stdby"><DAI name="stVal"><Val>false</Val></DAI></DOI>
                <DOI name="CurLev"><DAI name="stVal"><Val>true</Val></DAI></DOI>
                <DOI name="HeatSinkTmp"><SDI name="mag"><DAI name="f"><Val>42.5</Val></DAI></SDI></DOI>
                <DOI name="OutVarSet"><SDI name="setMag"><DAI name="f"><Val>-1.5</Val></DAI></SDI></DOI>
                <DOI name="ACTyp">"#);
            let edited = parse(&edited).unwrap();
            assert_eq!(
                inverter_indication(&edited, index, "Stdby"),
                Ok(Some(false))
            );
            assert_eq!(
                inverter_indication(&edited, index, "CurLev"),
                Ok(Some(true))
            );
            assert_eq!(
                scalar_measurement(&edited, index, "HeatSinkTmp", false)
                    .unwrap()
                    .magnitudes
                    .magnitude
                    .float,
                Some(42.5)
            );
            assert_eq!(
                inverter_power_setting(&edited, index, "OutVarSet")
                    .unwrap()
                    .setting
                    .value
                    .float,
                Some(-1.5)
            );
            assert_eq!(
                inverter_power_setting(&edited, index, "OutWSet")
                    .unwrap()
                    .setting
                    .value
                    .float,
                None
            );
        }
        assert_eq!(
            inverter_discrete_value(&model, index, "ACTyp").unwrap(),
            value.map(|value| GeneratorIndication { value, label: None })
        );
        for object in ["Beh", "Health"] {
            assert_eq!(inverter_discrete_value(&model, index, object), Ok(None));
        }
        assert_eq!(
            inverter_discrete_value(&model, index, "GridModSt"),
            if value.is_some() {
                Ok(None)
            } else {
                Err(IndicationError::Object)
            }
        );
        if value.is_some() {
            let edited = xml.replace(r#"name="setVal" bType="INT32" fc="SP""#,
                r#"name="setVal" bType="Enum" type="acKinds" fc="SP""#)
                .replace("<Val>3</Val>", "<Val>three-phase</Val>")
                .replace("</DataTypeTemplates>", r#"<EnumType id="acKinds"><EnumVal ord="-7">three-phase</EnumVal></EnumType></DataTypeTemplates>"#);
            assert_eq!(
                inverter_discrete_value(&parse(&edited).unwrap(), index, "ACTyp").unwrap(),
                Some(GeneratorIndication {
                    value: -7,
                    label: Some("three-phase")
                })
            );
        }
    }
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_WTUR pointing to the pinned upstream wtur.cid"]
#[allow(
    clippy::format_push_string,
    clippy::too_many_lines,
    reason = "Format generated text in complete fragments. Keep the ordered steps together"
)]
fn upstream_wtur_profiles_with_explicit_edition_metadata() {
    use openiec61850_scl::information_model::{
        TurbineHistory, turbine_history_configuration, turbine_recording_configuration,
        validate_measurement,
    };
    use openiec61850_scl::version::{VersionError, detect};
    let path =
        std::env::var_os("OPENIEC61850_UPSTREAM_WTUR").expect("set OPENIEC61850_UPSTREAM_WTUR");
    let source = std::fs::read_to_string(path).unwrap();
    assert!(
        matches!(detect(source.as_bytes()),Err(VersionError::UnsupportedFingerprint{
        version:Some(v),revision:Some(r),release:None
    }) if v.is_empty() && r.is_empty())
    );
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            Default::default(),
            Default::default(),
            Default::default(),
        )
    };
    assert!(parse(&source).is_err());
    // Exercise the complete type graph under explicit test metadata, preserving the source on disk.
    let input = source.replacen(
        r#"revision="" version="""#,
        r#"revision="A" version="2007""#,
        1,
    );
    let model = parse(&input).expect("WTUR instance model with explicit edition metadata");
    check_upstream_node_profiles(&model, true);
    let assigned = input.replace(r#"<LN0 inst="" lnClass="LLN0" lnType="LLN0"/>"#,
        r#"<LN0 inst="" lnClass="LLN0" lnType="LLN0"><DOI name="Beh"><DAI name="stVal"><Val>-7</Val></DAI></DOI></LN0>"#);
    let assigned = parse(&assigned).unwrap();
    let ln = assigned
        .logical_nodes
        .iter()
        .position(|n| n.name == "LLN0")
        .unwrap();
    assert_eq!(
        openiec61850_scl::information_model::logical_node_integer_status(&assigned, ln, "Beh"),
        Ok(Some(-7))
    );

    let (index, node) = model
        .logical_nodes
        .iter()
        .enumerate()
        .find(|(_, n)| n.name == "WTUR1")
        .unwrap();
    use openiec61850_scl::information_model::{
        IndicationError, TurbineStates, turbine_command_state, turbine_states,
    };
    let unassigned_states = TurbineStates {
        current: None,
        previous: None,
    };
    assert_eq!(turbine_states(&model, index).unwrap(), unassigned_states);
    let command = turbine_command_state(&model, index).unwrap();
    assert_eq!(
        (command.states, command.command_access),
        (unassigned_states, None)
    );

    let instance_states = input.replace(r#"<DA bType="INT32" dchg="true" fc="ST" name="stVal"/>"#,
        r#"<DA bType="INT32" dchg="true" fc="ST" name="stVal"><Val>17</Val></DA>"#)
        .replace(r#"<LN inst="1" lnClass="WTUR" lnType="WTUR"/>"#, r#"<LN inst="1" lnClass="WTUR" lnType="WTUR"/>
        <LN inst="2" lnClass="WTUR" lnType="WTUR">
        <DOI name="TurSt"><SDI name="actSt"><DAI name="stVal"><Val>-2147483648</Val></DAI></SDI></DOI>
        <DOI name="SetTurOp"><SDI name="oldSt"><DAI name="stVal"><Val>2147483647</Val></DAI></SDI>
        <DAI name="cmAcs"><Val>255</Val></DAI></DOI></LN>"#);
    let configured = parse(&instance_states).unwrap();
    let second = configured
        .logical_nodes
        .iter()
        .position(|node| node.name == "WTUR2")
        .unwrap();
    let defaults = TurbineStates {
        current: Some(17),
        previous: Some(17),
    };
    assert_eq!(turbine_states(&configured, index).unwrap(), defaults);
    assert_eq!(
        turbine_command_state(&configured, index).unwrap().states,
        defaults
    );
    assert_eq!(
        turbine_states(&configured, second).unwrap(),
        TurbineStates {
            current: Some(i32::MIN),
            previous: Some(17)
        }
    );
    let command = turbine_command_state(&configured, second).unwrap();
    assert_eq!(
        command.states,
        TurbineStates {
            current: Some(17),
            previous: Some(i32::MAX)
        }
    );
    assert_eq!(command.command_access, Some(u8::MAX));
    let wrong = parse(&input.replace(
        r#"<SDO name="actSt" type="INC"/>"#,
        r#"<SDO name="actSt" type="INS"/>"#,
    ))
    .unwrap();
    assert_eq!(
        turbine_command_state(&wrong, index),
        Err(IndicationError::Attribute("actSt"))
    );
    let wrong =
        parse(&input.replace(r#"fc="CF" name="cmAcs""#, r#"fc="ST" name="cmAcs""#)).unwrap();
    assert_eq!(
        turbine_command_state(&wrong, index),
        Err(IndicationError::Attribute("cmAcs"))
    );
    let component = |name: &str| openiec61850_scl::instance_model::PathComponent {
        name: name.into(),
        index: None,
    };
    let origin = ["actSt", "Oper", "origin", "orCat"].map(component);
    let unassigned = model
        .effective_initial_enum(index, "SetTurOp", &origin, None)
        .unwrap();
    assert_eq!(unassigned.catalog.id, "orCat");
    assert_eq!(unassigned.selected, None);
    let with_default = input.replace(
        r#"<BDA bType="Enum" name="orCat" type="orCat"/>"#,
        r#"<BDA bType="Enum" name="orCat" type="orCat"><Val>station-control</Val></BDA>"#,
    );
    let configured = parse(&with_default).unwrap();
    let selected = configured
        .effective_initial_enum(index, "SetTurOp", &origin, None)
        .unwrap()
        .selected
        .unwrap();
    assert_eq!((selected.ordinal, selected.label()), (2, "station-control"));
    assert!(
        model
            .effective_initial_enum(index, "SetTurOp", &[component("cmAcs")], None)
            .is_err()
    );
    validate_measurement(&model.types, &node.type_id, "W", false).unwrap();
    for archive in [
        TurbineHistory::Energy,
        TurbineHistory::StateCount,
        TurbineHistory::StateTime,
        TurbineHistory::CommandCount,
        TurbineHistory::CommandTime,
    ] {
        let c = turbine_history_configuration(&model, index, archive).unwrap();
        assert_eq!(
            (
                c.daily_count,
                c.monthly_count,
                c.yearly_count,
                c.reset_period
            ),
            (32, 13, 21, None)
        );
    }
    use openiec61850_scl::information_model::{
        TurbineHistoryPeriod as Period, turbine_history_entry,
    };
    // Configure the same slot in both command archives without changing their shared type defaults.
    let mut command = String::new();
    for (branch, value, reset) in [("cmCt", 11, "manual"), ("cmTm", 22, "yly")] {
        command.push_str(&format!(
            r#"<SDI name="{branch}"><DAI name="rsPer"><Val>{reset}</Val></DAI>"#
        ));
        for (field, slot) in [("dly", 31), ("mly", 12), ("yly", 20)] {
            command.push_str(&format!(
                r#"<DAI name="{field}" ix="{slot}"><Val>{value}</Val></DAI>"#
            ));
        }
        command.push_str("</SDI>");
    }
    let edited = input.replace(
        r#"<LN inst="1" lnClass="WTUR" lnType="WTUR"/>"#,
        &format!(
            r#"<LN inst="1" lnClass="WTUR" lnType="WTUR"><DOI name="SetTurOp">{command}</DOI></LN>"#
        ),
    );
    let configured = parse(&edited).unwrap();
    for (archive, last, reset) in [
        (TurbineHistory::CommandCount, Some(11), Some("manual")),
        (TurbineHistory::CommandTime, Some(22), Some("yly")),
        (TurbineHistory::StateCount, None, None),
        (TurbineHistory::StateTime, None, None),
        (TurbineHistory::Energy, None, None),
    ] {
        assert_eq!(
            turbine_history_configuration(&configured, index, archive)
                .unwrap()
                .reset_period,
            reset
        );
        for (period, last_index) in [
            (Period::Daily, 31),
            (Period::Monthly, 12),
            (Period::Yearly, 20),
        ] {
            let entry = |slot| turbine_history_entry(&configured, index, archive, period, slot);
            assert_eq!(entry(last_index).unwrap(), last);
            assert_eq!(entry(last_index - 1).unwrap(), None);
            assert!(entry(last_index + 1).is_err());
        }
    }
    let c = turbine_recording_configuration(&model, index).unwrap();
    assert_eq!(
        (
            c.pre_time_ms,
            c.post_time_ms,
            c.sample_time_ms,
            c.data_set_reference
        ),
        (None, None, None, None)
    );
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
fn upstream_revision_a_deadbands_and_substitute_magnitudes() {
    use openiec61850_scl::information_model::{
        logical_node_status, scalar_deadband_references, scalar_measurement,
        scalar_measurement_deadbands, scalar_measurement_range_limits,
    };
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let parse = |path: &str| {
        let input = std::fs::read(examples.join(path)).unwrap();
        openiec61850_scl::instance_model::generate(
            &input,
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse("server_example_deadband/cid_example_deadband.cid");
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "AnInGGIO1")
        .unwrap();
    assert_eq!(
        logical_node_status(&model, node, "Beh")
            .unwrap()
            .selected
            .unwrap()
            .label,
        "on"
    );
    for (object, db, limit) in [
        ("AnIn1", 10000, None),
        ("AnIn2", 1000, None),
        ("AnIn3", 10000, Some(5.0)),
        ("AnIn4", 1000, Some(100.0)),
    ] {
        let band = scalar_measurement_deadbands(&model, node, object, false).unwrap();
        assert_eq!((band.db, band.zero_db), (Some(db), Some(1000)));
        if let Some(limit) = limit {
            let limits = scalar_measurement_range_limits(&model, node, object, false)
                .unwrap()
                .unwrap();
            assert_eq!(
                (limits.minimum.unwrap().float, limits.maximum.unwrap().float),
                (Some(-limit), Some(limit))
            );
        } else {
            let refs = scalar_deadband_references(&model, node, object, false).unwrap();
            assert_eq!((refs.db_ref, refs.zero_db_ref), (Some(10.0), Some(10.0)));
        }
    }
    let model = parse("server_example_substitution/substitution_example.cid");
    use openiec61850_scl::information_model::{
        InitialAttribute, SubstituteValue, initial_blocking, initial_substitution,
    };
    let input = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "GGIO1")
        .unwrap();
    let binary = initial_substitution(&model, input, "Ind1")
        .unwrap()
        .unwrap();
    assert_eq!(binary.value, SubstituteValue::SinglePoint(None));
    assert_eq!(
        (binary.enabled, binary.quality_bits, binary.identifier),
        (None, None, None)
    );
    assert_eq!(
        initial_blocking(&model, input, "Ind1").unwrap(),
        InitialAttribute::Unassigned
    );
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "MMDC1")
        .unwrap();
    for object in ["Watt", "Amp", "Vol"] {
        let mv = scalar_measurement(&model, node, object, true).unwrap();
        assert_eq!(mv.magnitudes.magnitude.float, None);
        assert_eq!(mv.magnitudes.substitute.unwrap().float, None);
        assert_eq!(
            initial_substitution(&model, node, object)
                .unwrap()
                .unwrap()
                .value,
            SubstituteValue::Magnitude(mv.magnitudes.substitute.unwrap())
        );
        assert_eq!(
            initial_blocking(&model, node, object).unwrap(),
            InitialAttribute::Unassigned
        );
        assert!(scalar_measurement(&model, node, object, false).is_err());
    }
}

#[test]
fn switchgear_blocking_states_follow_the_selected_object_and_instance() {
    use openiec61850_scl::information_model::{
        InitialAttribute::{Absent, Assigned},
        SwitchgearControlState, switchgear_control_state,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace(
            "</LN0>",
            r#"</LN0><LN lnClass="XSWI" inst="1" lnType="switch">
            <DOI name="BlkOpn"><DAI name="stVal"><Val>true</Val></DAI></DOI>
            </LN>"#,
        )
        .replace(
            "</DataTypeTemplates>",
            r#"
            <LNodeType id="switch" lnClass="XSWI">
              <DO name="BlkOpn" type="block"/><DO name="BlkCls" type="block"/>
            </LNodeType>
            <DOType id="block" cdc="SPC">
              <DA name="stVal" bType="BOOLEAN" fc="ST"><Val>false</Val></DA>
              <DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/>
            </DOType></DataTypeTemplates>"#,
        );
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    let index = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "XSWI1")
        .unwrap();
    assert_eq!(
        switchgear_control_state(&model, index).unwrap(),
        SwitchgearControlState {
            local: Absent,
            opening_blocked: Assigned(true),
            closing_blocked: Assigned(false),
            updates_blocked: Absent,
        }
    );
    let wrong_class = parse(&source.replace(r#"cdc="SPC""#, r#"cdc="SPS""#));
    assert!(switchgear_control_state(&wrong_class, index).is_err());
}

#[test]
fn switchgear_operation_count_prefers_the_instance_and_preserves_zero() {
    use openiec61850_scl::information_model::switchgear_operation_count;
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace(
            "</LN0>",
            r#"</LN0>
            <LN lnClass="XCBR" inst="1" lnType="breaker"/>
            <LN lnClass="XCBR" inst="2" lnType="breaker">
              <DOI name="OpCnt"><DAI name="stVal"><Val>0</Val></DAI></DOI>
            </LN>"#,
        )
        .replace(
            "</DataTypeTemplates>",
            r#"
            <LNodeType id="breaker" lnClass="XCBR"><DO name="OpCnt" type="counter"/></LNodeType>
            <DOType id="counter" cdc="INS">
              <DA name="stVal" bType="INT32" fc="ST"><Val>120</Val></DA>
              <DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/>
            </DOType></DataTypeTemplates>"#,
        );
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (name, expected) in [("XCBR1", 120), ("XCBR2", 0)] {
        let index = model
            .logical_nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap();
        assert_eq!(
            switchgear_operation_count(&model, index).unwrap(),
            Some(expected)
        );
    }
}

#[test]
#[ignore = "requires OPENIEC61850_REF630_CID pointing to the external Zx0REF630A1.cid export"]
fn ref630_switchgear_characteristics_use_distinct_status_catalogs() {
    use openiec61850_scl::information_model::{
        SwitchgearCharacteristic::*, switchgear_characteristic,
    };
    let bytes = std::fs::read(std::env::var_os("OPENIEC61850_REF630_CID").unwrap()).unwrap();
    let model = openiec61850_scl::instance_model::generate(
        &bytes,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let index = |name: &str| {
        model
            .logical_nodes
            .iter()
            .position(|node| node.name == name)
            .unwrap()
    };
    for (name, field, expected, selected) in [
        (
            "DAXCBR1",
            BreakerOperatingCapability,
            &[
                "None",
                "Open",
                "Close-Open",
                "Open-Close-Open",
                "Close-Open-Close-Open",
            ][..],
            None,
        ),
        (
            "DAXSWI1",
            SwitchOperatingCapability,
            &["None", "Open", "Close", "Open and Close"][..],
            Some((1, "None")),
        ),
        (
            "DAXSWI2",
            SwitchType,
            &[
                "Load Break",
                "Disconnector",
                "Earthing Switch",
                "High Speed Earthing Switch",
            ][..],
            None,
        ),
    ] {
        let status = switchgear_characteristic(&model, index(name), field).unwrap();
        let entries: Vec<_> = status
            .catalog
            .values
            .iter()
            .map(|v| (v.ordinal, v.value.as_str()))
            .collect();
        assert!(entries.into_iter().eq((1..).zip(expected.iter().copied())));
        assert_eq!(status.selected.map(|v| (v.ordinal, v.label)), selected);
    }
    assert!(switchgear_characteristic(&model, index("DAXCBR1"), SwitchType).is_err());
    use openiec61850_scl::information_model::switchgear_operation_count;
    use openiec61850_scl::information_model::{
        InitialAttribute::{Assigned, Unassigned},
        SwitchgearControlState, switchgear_control_state,
    };
    for name in ["DAXCBR1", "DAXSWI1", "DAXSWI2"] {
        assert_eq!(
            switchgear_operation_count(&model, index(name)).unwrap(),
            None
        );
        assert_eq!(
            switchgear_control_state(&model, index(name)).unwrap(),
            SwitchgearControlState {
                local: Assigned(false),
                opening_blocked: Unassigned,
                closing_blocked: Unassigned,
                updates_blocked: Assigned(false),
            }
        );
    }
    assert!(switchgear_control_state(&model, index("GNRLCSWI1")).is_err());
    assert!(switchgear_operation_count(&model, index("GNRLCSWI1")).is_err());
}

#[test]
#[ignore = "requires OPENIEC61850_REF630_CID pointing to the external Zx0REF630A1.cid export"]
fn ref630_double_point_substitution_uses_each_switch_template() {
    use openiec61850_scl::information_model::{
        InitialAttribute, SubstituteValue, initial_blocking, initial_substitution,
        initial_switch_substitution,
    };
    let bytes = std::fs::read(std::env::var_os("OPENIEC61850_REF630_CID").unwrap()).unwrap();
    let model = openiec61850_scl::instance_model::generate(
        &bytes,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    use openiec61850_scl::information_model::directional_earth_fault_measurements;
    let stage = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "DEFRDIR1")
        .unwrap();
    let values = directional_earth_fault_measurements(&model, stage, "1MRS189725").unwrap();
    for mv in [
        values.operating_current,
        values.polarizing_angle,
        values.characteristic_angle,
    ] {
        assert!(mv.units.is_none());
        assert_eq!(mv.magnitudes.magnitude.float, None);
    }
    assert!(directional_earth_fault_measurements(&model, stage, "$").is_err());
    for name in [
        "DAXCBR1",
        "GNRLCSWI1",
        "DAXSWI1",
        "DAXSWI2",
        "GNRLCSWI3",
        "GNRLCSWI4",
    ] {
        let index = model
            .logical_nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap();
        let sub = initial_substitution(&model, index, "Pos").unwrap().unwrap();
        assert_eq!(sub.value, SubstituteValue::DoublePoint(None), "{name}");
        assert_eq!(sub.identifier, Some("0"), "{name}");
        assert_eq!((sub.enabled, sub.quality_bits), (None, None), "{name}");
        let position = initial_switch_substitution(&model, index).unwrap().unwrap();
        assert_eq!(
            (position.position, position.identifier),
            (None, sub.identifier)
        );
        assert_eq!(
            initial_blocking(&model, index, "Pos").unwrap(),
            InitialAttribute::Absent
        );
    }
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_DGEN pointing to the pinned sampleModel_with_dataset.cid"]
fn upstream_generator_status_and_measurements() {
    use openiec61850_scl::information_model::{
        GeneratorIndication, generator_indication as read, validate_measurement,
    };
    let source = std::fs::read_to_string(
        std::env::var_os("OPENIEC61850_UPSTREAM_DGEN").expect("set OPENIEC61850_UPSTREAM_DGEN"),
    )
    .unwrap();
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    check_upstream_node_profiles(&model, false);
    let (index, node) = model
        .logical_nodes
        .iter()
        .enumerate()
        .find(|(_, n)| n.name == "DGEN1")
        .unwrap();
    validate_measurement(&model.types, &node.type_id, "TotWh", false).unwrap();
    let power = model
        .logical_nodes
        .iter()
        .find(|n| n.name == "MMXU2")
        .unwrap();
    validate_measurement(&model.types, &power.type_id, "TotW", false).unwrap();
    let energy =
        openiec61850_scl::information_model::scalar_measurement(&model, index, "TotWh", false)
            .unwrap();
    assert_eq!(energy.units, None);
    assert_eq!(energy.magnitudes.magnitude.float, None);
    let schedule_index = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == "DSCH1")
        .unwrap();
    let schedule =
        openiec61850_scl::information_model::AbsoluteTimeSchedule::new(&model, schedule_index)
            .unwrap();
    assert_eq!(schedule.slot_count(), 255);
    assert_eq!(schedule.entry(254).unwrap().unwrap().value, None);
    assert_eq!(schedule.entry(255).unwrap(), None);
    for object in ["GnOpSt", "OpTmh", "OpTmsRs"] {
        assert_eq!(read(&model, index, object), Ok(None));
    }

    // Exercise both representations on in-memory variants of the same model.
    let pos = source.find("<LN lnClass=\"DGEN\"").unwrap();
    let end = pos + source[pos..].find("</LN>").unwrap();
    let mut assigned = source.clone();
    assigned.insert_str(
        end,
        r#"<DOI name="GnOpSt"><DAI name="stVal"><Val>-17</Val></DAI></DOI>"#,
    );
    assert_eq!(
        read(&parse(&assigned), index, "GnOpSt"),
        Ok(Some(GeneratorIndication {
            value: -17,
            label: None
        }))
    );
    let variant=assigned.replace(r#"<DO name="GnOpSt" type="ENS_1_Beh" />"#,r#"<DO name="GnOpSt" type="GenState"/>"#)
        .replace("</DataTypeTemplates>",r#"<DOType id="GenState" cdc="ENS"><DA name="stVal" bType="Enum" type="State" fc="ST"><Val>idle</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
        <EnumType id="State"><EnumVal ord="8">idle</EnumVal><EnumVal ord="-17">running</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace("<Val>-17</Val>","<Val>running</Val>");
    assert_eq!(
        read(&parse(&variant), index, "GnOpSt"),
        Ok(Some(GeneratorIndication {
            value: -17,
            label: Some("running")
        }))
    );
}

#[test]
fn schedule_slots_pair_indexed_assignments_and_template_defaults() {
    use openiec61850_scl::information_model::{
        AbsoluteTimeSchedule, IndicationError as E, ScheduleEntry,
    };
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="DSCH" inst="1" lnType="T"><DOI name="SchdAbsTm"><DAI name="time" ix="0"><Val>1970-01-01T00:00:01Z</Val></DAI><DAI name="val" ix="1"><Val>-3.5</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="T" lnClass="DSCH"><DO name="SchdAbsTm" type="S"/></LNodeType><DOType id="S" cdc="SCA"><DA name="val" fc="SP" count="2" bType="FLOAT32"><Val>4</Val></DA><DA name="time" fc="SP" count="2" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let schedule = AbsoluteTimeSchedule::new(&model, 1).unwrap();
    assert_eq!(schedule.slot_count(), 2);
    assert_eq!(
        schedule.entry(0),
        Ok(Some(ScheduleEntry {
            value: Some(4.0),
            timestamp: Some([0, 0, 0, 1, 0, 0, 0, 0])
        }))
    );
    assert_eq!(
        schedule.entry(1),
        Ok(Some(ScheduleEntry {
            value: Some(-3.5),
            timestamp: None
        }))
    );
    assert_eq!(schedule.entry(2), Ok(None));
    let mismatch = parse(&xml.replace(
        r#"count="2" bType="Timestamp""#,
        r#"count="3" bType="Timestamp""#,
    ));
    assert!(matches!(
        AbsoluteTimeSchedule::new(&mismatch, 1),
        Err(E::Attribute("time"))
    ));
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn vendor_measurement_extensions_bind_class_namespace_and_mv_shape() {
    use openiec61850_scl::information_model::{
        IndicationError as E, validate_measurement_extension as check,
    };
    let source=include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="MSTA" lnType="L" inst="1"/><LN lnClass="MSTA" lnType="L" inst="2"><DOI name="MaxAmpsN"><DAI name="dataNs"><Val>local extension</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="L" lnClass="MSTA"><DO name="MaxAmpsN" type="M"/></LNodeType>
        <DOType id="M" cdc="MV"><DA name="mag" bType="Struct" type="V" fc="MX"/><DA name="t" bType="Timestamp" fc="MX"/><DA name="q" bType="Quality" fc="MX"/><DA name="dataNs" bType="VisString255" fc="EX"><Val>REx615 MICS</Val></DA></DOType><DAType id="V"><BDA name="f" bType="FLOAT32"/></DAType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    use openiec61850_scl::information_model::measurement_extension_initial_magnitudes as read;
    use openiec61850_scl::information_model::measurement_extension_units as units;
    assert_eq!(
        units(&parse(&source), 1, "MSTA", "MaxAmpsN", "REx615 MICS", false),
        Ok(None)
    );
    use openiec61850_scl::information_model::{
        measurement_extension_range, scalar_measurement_range,
    };
    let ranged = source.replace(r#"<DA name="dataNs""#, r#"<DA name="range" fc="MX" bType="Enum" type="R"><Val>low</Val></DA><DA name="dataNs""#)
        .replace("</DataTypeTemplates>", r#"<EnumType id="R"><EnumVal ord="0">normal</EnumVal><EnumVal ord="1">high</EnumVal><EnumVal ord="2">low</EnumVal><EnumVal ord="3">high-high</EnumVal><EnumVal ord="4">low-low</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace("<Val>local extension</Val></DAI>", r#"<Val>local extension</Val></DAI><DAI name="range"><Val>high-high</Val></DAI>"#);
    let scalar_limits = ranged.replace("MaxAmpsN","MaxAmps1")
        .replace(r#"<DA name="range""#,r#"<DA name="rangeC" fc="CF" bType="Struct" type="Limits"/><DA name="range""#)
        .replace("</DataTypeTemplates>",r#"<DAType id="Limits"><BDA name="max" bType="Struct" type="V"/></DAType></DataTypeTemplates>"#)
        .replace(r#"<DAI name="range"><Val>high-high"#, r#"<SDI name="rangeC"><SDI name="max"><DAI name="f"><Val>8.5</Val></DAI></SDI></SDI><DAI name="range"><Val>high-high"#);
    let extension_limits = scalar_limits.replace("MaxAmps1", "MaxAmpsN")
        .replace(r#"<DA name="rangeC""#, r#"<DA name="dbRef" fc="CF" bType="FLOAT32"><Val>2.5</Val></DA><DA name="db" fc="CF" bType="INT32U"><Val>1000</Val></DA><DA name="zeroDb" fc="CF" bType="INT32U"/><DA name="rangeC""#)
        .replace(r#"<SDI name="rangeC">"#, r#"<DAI name="zeroDb"><Val>0</Val></DAI><SDI name="rangeC">"#);
    let ext = parse(&extension_limits);
    for (node, ns) in [(1, "REx615 MICS"), (2, "local extension")] {
        use openiec61850_scl::information_model::{
            measurement_extension_deadbands, measurement_extension_range_limits,
        };
        let read = |ns| measurement_extension_deadbands(&ext, node, "MSTA", "MaxAmpsN", ns, false);
        let limits =
            |ns| measurement_extension_range_limits(&ext, node, "MSTA", "MaxAmpsN", ns, false);
        let refs = |ns| {
            openiec61850_scl::information_model::measurement_extension_deadband_references(
                &ext, node, "MSTA", "MaxAmpsN", ns, false,
            )
        };
        assert_eq!(refs(ns).unwrap().db_ref, Some(2.5));
        assert_eq!(refs("unknown"), Err(E::Attribute("dataNs")));
        let bands = read(ns).unwrap();
        assert_eq!(bands.db, Some(1000));
        assert_eq!(bands.zero_db, (node == 2).then_some(0));
        assert_eq!(
            limits(ns).unwrap().unwrap().maximum.unwrap().float,
            (node == 2).then_some(8.5)
        );
        assert_eq!(read("unknown"), Err(E::Attribute("dataNs")));
        assert_eq!(limits("unknown"), Err(E::Attribute("dataNs")));
    }
    let model_with_limits = parse(&scalar_limits);
    for node in [1, 2] {
        let limits = openiec61850_scl::information_model::scalar_measurement_range_limits(
            &model_with_limits,
            node,
            "MaxAmps1",
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(limits.maximum.unwrap().float, (node == 2).then_some(8.5));
        assert!(limits.minimum.is_none());
    }
    let built_in = parse(&ranged.replace("MaxAmpsN", "MaxAmps1"));
    assert_eq!(
        openiec61850_scl::information_model::declared_measurement_components(
            &built_in, 1, "MaxAmps1", false
        )
        .unwrap()
        .count(),
        0
    );
    let extension = parse(&ranged);
    for (index, ns, ordinal) in [(1, "REx615 MICS", 2), (2, "local extension", 3)] {
        let ext = measurement_extension_range(&extension, index, "MSTA", "MaxAmpsN", ns, false)
            .unwrap()
            .unwrap();
        let standard = scalar_measurement_range(&built_in, index, "MaxAmps1", false)
            .unwrap()
            .unwrap();
        for range in [ext, standard] {
            assert_eq!(range.catalog.values.len(), 5);
            assert_eq!(range.selected.unwrap().ordinal, ordinal);
        }
    }
    let unassigned = parse(&ranged.replace("<Val>low</Val>", ""));
    let range =
        measurement_extension_range(&unassigned, 1, "MSTA", "MaxAmpsN", "REx615 MICS", false)
            .unwrap()
            .unwrap();
    assert!(range.selected.is_none());
    assert!(
        measurement_extension_range(&parse(&source), 1, "MSTA", "MaxAmpsN", "REx615 MICS", false)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        measurement_extension_range(&extension, 2, "MSTA", "MaxAmpsN", "REx615 MICS", false),
        Err(E::Attribute("dataNs"))
    ));
    let with_units=source.replace(r#"<DA name="dataNs""#,r#"<DA name="units" bType="Struct" type="U" fc="CF"/><DA name="dataNs""#)
        .replace("</DataTypeTemplates>",r#"<DAType id="U"><BDA name="SIUnit" bType="Enum" type="Unit"><Val>A</Val></BDA><BDA name="multiplier" bType="Enum" type="Prefix"/></DAType><EnumType id="Unit"><EnumVal ord="5">A</EnumVal></EnumType><EnumType id="Prefix"><EnumVal ord="0"/><EnumVal ord="3">k</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace("<Val>local extension</Val></DAI>",r#"<Val>local extension</Val></DAI><SDI name="units"><DAI name="multiplier"><Val/></DAI></SDI>"#);
    let m = parse(&with_units);
    let first = units(&m, 1, "MSTA", "MaxAmpsN", "REx615 MICS", false)
        .unwrap()
        .unwrap();
    assert_eq!(first.unit.unwrap().label, "A");
    assert_eq!(first.multiplier, None);
    let second = units(&m, 2, "MSTA", "MaxAmpsN", "local extension", false)
        .unwrap()
        .unwrap();
    let prefix = second.multiplier.unwrap();
    assert_eq!((prefix.label, prefix.ordinal), ("", 0));
    use openiec61850_scl::information_model::declared_unit_catalogs;
    let catalogs = declared_unit_catalogs(&m, 1, "MaxAmpsN").unwrap().unwrap();
    assert_eq!(catalogs.unit.selected.unwrap().ordinal, 5);
    let prefixes = catalogs.multiplier.unwrap();
    assert!(prefixes.selected.is_none());
    assert_eq!(prefixes.catalog.entry("k").unwrap().ordinal, 3);
    let local = declared_unit_catalogs(&m, 2, "MaxAmpsN").unwrap().unwrap();
    assert_eq!(local.multiplier.unwrap().selected.unwrap().label, "");
    // The importer rejects an indexed top-level DOI. Edited models must also
    // reject it, even if the template supplies an otherwise usable default.
    for keep_valid in [false, true] {
        let mut edited = m.clone();
        let objects = &mut edited.logical_nodes[2].data_objects;
        let pos = objects
            .iter()
            .position(|doi| doi.name == "MaxAmpsN")
            .unwrap();
        let mut indexed = objects[pos].clone();
        indexed.index = Some(0);
        if keep_valid {
            objects.push(indexed);
        } else {
            objects[pos] = indexed;
        }
        use openiec61850_scl::instance_model::{InstanceErrorKind, PathComponent};
        let path = ["units", "SIUnit"].map(|name| PathComponent {
            name: name.into(),
            index: None,
        });
        assert_eq!(
            edited.effective_initial_enum(2, "MaxAmpsN", &path, None),
            Err(InstanceErrorKind::InvalidIndex("MaxAmpsN".into()))
        );
        assert!(declared_unit_catalogs(&edited, 2, "MaxAmpsN").is_err());
        assert!(
            declared_unit_catalogs(&edited, 1, "MaxAmpsN")
                .unwrap()
                .is_some()
        );
    }
    let no_prefix = parse(
        &with_units
            .replace(r#"<BDA name="multiplier" bType="Enum" type="Prefix"/>"#, "")
            .replace(
                r#"<SDI name="units"><DAI name="multiplier"><Val/></DAI></SDI>"#,
                "",
            ),
    );
    assert!(
        declared_unit_catalogs(&no_prefix, 1, "MaxAmpsN")
            .unwrap()
            .unwrap()
            .multiplier
            .is_none()
    );
    assert!(
        declared_unit_catalogs(&extension, 1, "MaxAmpsN")
            .unwrap()
            .is_none()
    );
    let populated = source.replace(r#"<BDA name="f" bType="FLOAT32"/>"#,r#"<BDA name="f" bType="FLOAT32"><Val>1.5</Val></BDA>"#)
        .replace(r#"<DA name="t" bType="Timestamp" fc="MX"/>"#,r#"<DA name="instMag" bType="Struct" type="V" fc="MX"/><DA name="t" bType="Timestamp" fc="MX"/>"#)
        .replace("<Val>local extension</Val></DAI>",r#"<Val>local extension</Val></DAI><SDI name="mag"><DAI name="f"><Val>-2.25</Val></DAI></SDI>"#);
    let substitution = populated.replace(r#"<DA name="q" bType="Quality" fc="MX"/>"#,r#"<DA name="q" bType="Quality" fc="MX"/><DA name="subMag" bType="Struct" type="I" fc="SV"/><DA name="subEna" bType="BOOLEAN" fc="SV"/><DA name="subQ" bType="Quality" fc="SV"/><DA name="subID" bType="VisString64" fc="SV"/><DA name="sVC" bType="Struct" type="Scale" fc="CF"/>"#)
        .replace("</DataTypeTemplates>",r#"<DAType id="I"><BDA name="i" bType="INT32"><Val>-2147483648</Val></BDA></DAType><DAType id="Scale"><BDA name="scaleFactor" bType="FLOAT32"/><BDA name="offset" bType="FLOAT32"/></DAType></DataTypeTemplates>"#);
    use openiec61850_scl::information_model::{MeasurementScaling, measurement_extension_scaling};
    let scaled = substitution
        .replace(r#"<BDA name="scaleFactor" bType="FLOAT32"/>"#, r#"<BDA name="scaleFactor" bType="FLOAT32"><Val>0.25</Val></BDA>"#)
        .replace("<Val>local extension</Val></DAI>", r#"<Val>local extension</Val></DAI><SDI name="sVC"><DAI name="offset"><Val>-2</Val></DAI></SDI>"#);
    let m = parse(&scaled);
    for (index, ns, offset) in [(1, "REx615 MICS", None), (2, "local extension", Some(-2.0))] {
        assert_eq!(
            measurement_extension_scaling(&m, index, "MSTA", "MaxAmpsN", ns, true),
            Ok(Some(MeasurementScaling {
                scale_factor: Some(0.25),
                offset
            }))
        );
    }
    assert_eq!(
        measurement_extension_scaling(&m, 2, "MSTA", "MaxAmpsN", "REx615 MICS", true),
        Err(E::Attribute("dataNs"))
    );
    let substitution = parse(&substitution);
    let substitute = read(&substitution, 1, "MSTA", "MaxAmpsN", "REx615 MICS", true)
        .unwrap()
        .substitute
        .unwrap();
    assert_eq!(
        (substitute.integer, substitute.float),
        (Some(i32::MIN), None)
    );
    let populated = parse(&populated);
    let result = read(&populated, 2, "MSTA", "MaxAmpsN", "local extension", false).unwrap();
    assert_eq!(result.magnitude.float, Some(-2.25));
    assert_eq!(result.instantaneous.unwrap().float, Some(1.5));
    assert_eq!(result.substitute, None);
    let model = parse(&source);
    for (index, namespace) in [(1, "REx615 MICS"), (2, "local extension")] {
        assert_eq!(
            check(&model, index, "MSTA", "MaxAmpsN", namespace, false),
            Ok(())
        );
        assert_eq!(
            check(&model, index, "MMXU", "MaxAmpsN", namespace, false),
            Err(E::LogicalNode)
        );
    }
    assert_eq!(
        check(&model, 2, "MSTA", "MaxAmpsN", "REx615 MICS", false),
        Err(E::Attribute("dataNs"))
    );
    assert_eq!(
        check(
            &parse(&source.replace(r#"bType="FLOAT32""#, r#"bType="FLOAT64""#)),
            1,
            "MSTA",
            "MaxAmpsN",
            "REx615 MICS",
            false
        ),
        Err(E::Attribute("mag"))
    );
}

#[test]
fn legacy_instance_profile_reads_exact_int128_dai_and_reports_overflow() {
    use openiec61850_scl::instance_model::{PathComponent, generate_with_profile};
    let source = xml("INT128", Some("-1")).replace(
        "</LN0>",
        &format!(
            r#"<DOI name="Mod"><DAI name="stVal"><Val>{}</Val></DAI></DOI></LN0>"#,
            i128::MAX
        ),
    );
    let parse = |s: &str, profile, cancel| {
        generate_with_profile(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            profile,
            Default::default(),
            Default::default(),
            Default::default(),
            &mut || cancel,
        )
    };
    let model = parse(&source, TypeProfile::LegacyInt128, false).unwrap();
    let path = [PathComponent {
        name: "stVal".into(),
        index: None,
    }];
    assert_eq!(
        model
            .effective_initial_value(0, "Mod", &path, None)
            .unwrap(),
        Some(i128::MAX.to_string().as_str())
    );
    assert!(parse(&source, TypeProfile::Supported, false).is_err());
    assert!(parse(&source, TypeProfile::LegacyInt128, true).is_err());
    let overflow = "170141183460469231731687303715884105728";
    let invalid = source.replace(&i128::MAX.to_string(), overflow);
    let e = parse(&invalid, TypeProfile::LegacyInt128, false).unwrap_err();
    assert_eq!(&invalid[e.span.start..e.span.end], overflow);
}

#[test]
#[ignore = "requires OPENIEC61850_REF615_CID pointing to the external MNSREF615_1.cid export"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn ref615_legacy_measurements_after_disambiguating_reserved_literal() {
    use openiec61850_scl::information_model::{
        measurement_ing_enum_setting, validate_measurement_extension,
    };
    use openiec61850_scl::instance_model::generate_with_profile;
    let path = std::env::var_os("OPENIEC61850_REF615_CID").unwrap();
    let source = std::fs::read_to_string(path).unwrap();
    let parse = |s: &str| {
        generate_with_profile(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition1),
            TypeProfile::LegacyInt128,
            Default::default(),
            Default::default(),
            Default::default(),
            &mut || false,
        )
    };
    let err = parse(&source).unwrap_err();
    assert!(source[err.span.start..err.span.end].contains(r#"ord="24""#));
    let corrected = source.replacen(
        r#"ord="24">reserved </EnumVal>"#,
        r#"ord="24">reserved-24</EnumVal>"#,
        1,
    );
    let model = parse(&corrected).unwrap();
    let node = |name| {
        model
            .logical_nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap()
    };
    use openiec61850_scl::information_model::{
        SwitchPositionContacts, boolean_extension_indication, interlocking_permission,
        switch_position_contacts,
    };
    use openiec61850_scl::information_model::{
        energy_meter_configuration, energy_meter_initial_count,
    };
    let ns = "REx615 MICS";
    for name in ["CBCSWI1", "DCSXSWI1", "DCSXSWI2", "DCSXSWI3", "ESSXSWI1"] {
        assert_eq!(
            switch_position_contacts(&model, node(name), ns).unwrap(),
            SwitchPositionContacts {
                open: None,
                closed: None,
                position_ok: None
            }
        );
    }
    let interlock = node("CBCILO1");
    for object in ["EnaOpn", "EnaCls"] {
        assert_eq!(
            interlocking_permission(&model, interlock, object).unwrap(),
            None
        );
    }
    for (ln, class, object) in [
        (interlock, "CILO", "ItlByPss"),
        (node("CBCSWI1"), "CSWI", "OpnEna"),
        (node("CBCSWI1"), "CSWI", "ClsEna"),
    ] {
        assert_eq!(
            boolean_extension_indication(&model, ln, class, object, ns).unwrap(),
            None
        );
        assert!(boolean_extension_indication(&model, ln, class, object, "other").is_err());
    }
    let configured = corrected
        .replacen(
            r#"<DOI name="PosOpn" desc="Pos 1-bit opn" />"#,
            r#"<DOI name="PosOpn"><DAI name="stVal"><Val>true</Val></DAI></DOI>"#,
            1,
        )
        .replacen(
            r#"<DOI name="PosCls" desc="Pos 1-bit cls" />"#,
            r#"<DOI name="PosCls"><DAI name="stVal"><Val>false</Val></DAI></DOI>"#,
            1,
        );
    let assigned = parse(&configured).unwrap();
    let cswi = node("CBCSWI1");
    assert_eq!(
        switch_position_contacts(&assigned, cswi, ns).unwrap(),
        SwitchPositionContacts {
            open: Some(true),
            closed: Some(false),
            position_ok: None
        }
    );
    let mixed = configured.replacen(
        r#"<DOI name="PosOk" desc="Position OK" />"#,
        r#"<DOI name="PosOk"><DAI name="dataNs"><Val>other</Val></DAI></DOI>"#,
        1,
    );
    assert!(switch_position_contacts(&parse(&mixed).unwrap(), cswi, ns).is_err());
    for (object, unit) in [
        ("SupWh", "Wh"),
        ("DmdWh", "Wh"),
        ("SupVArh", "VArh"),
        ("DmdVArh", "VArh"),
    ] {
        let meter = energy_meter_configuration(&model, node("PEMMTR1"), object).unwrap();
        assert_eq!(
            (
                meter.counter_bits,
                meter.unit,
                meter.decimal_exponent,
                meter.pulse_quantity
            ),
            (128, Some(unit), Some(3), Some(1.0))
        );
        assert_eq!(
            energy_meter_initial_count(&model, node("PEMMTR1"), object),
            Ok(None)
        );
    }
    let initialized = corrected.replace(
        r#"<DA name="actVal" bType="INT128" fc="ST" dchg="true" />"#,
        &format!(
            r#"<DA name="actVal" bType="INT128" fc="ST" dchg="true"><Val>{}</Val></DA>"#,
            i128::MIN
        ),
    );
    let initialized = parse(&initialized).unwrap();
    assert_eq!(
        energy_meter_initial_count(&initialized, node("PEMMTR1"), "SupWh"),
        Ok(Some(i128::MIN))
    );
    validate_measurement_extension(
        &model,
        node("FLTMSTA1"),
        "MSTA",
        "MaxAmpsN",
        "REx615 MICS",
        false,
    )
    .unwrap();
    check_energy_channels(&model, "REx615 MICS", 128);
    check_protection_measurements(&model, "REx615 MICS");
    use openiec61850_scl::information_model::scalar_measurement;
    for (name, object, unit, prefix) in [
        ("FMMXU1", "Hz", "Hz", None),
        ("PEMMXU1", "TotW", "W", Some("k")),
    ] {
        let measurement = scalar_measurement(&model, node(name), object, false).unwrap();
        let units = measurement.units.unwrap();
        assert_eq!(units.unit.unwrap().label, unit);
        assert_eq!(units.multiplier.map(|m| m.label), prefix);
    }
    use openiec61850_scl::information_model::measurement_extension_units;
    let angle = measurement_extension_units(
        &model,
        node("FLTMSTA1"),
        "MSTA",
        "DifNAngN",
        "REx615 MICS",
        false,
    )
    .unwrap()
    .unwrap();
    let degrees = angle.unit.unwrap();
    assert_eq!((degrees.label, degrees.ordinal), ("deg", 9));
    let mag = openiec61850_scl::information_model::measurement_extension_initial_magnitudes(
        &model,
        node("FLTMSTA1"),
        "MSTA",
        "MaxAmpsN",
        "REx615 MICS",
        false,
    )
    .unwrap();
    assert_eq!(mag.magnitude, Default::default());
    assert_eq!(mag.instantaneous, None);
    assert_eq!(
        measurement_ing_enum_setting(&model, node("CMMXU1"), "AMeasMod", "REx615 MICS")
            .unwrap()
            .unwrap()
            .label,
        "DFT"
    );
    assert_eq!(
        measurement_ing_enum_setting(&model, node("CMSTA1"), "DmdItrv", "REx615 MICS")
            .unwrap()
            .unwrap()
            .label,
        "1 minute"
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn sto_channel_diagnostics_enforce_equipment_conditions() {
    use openiec61850_scl::information_model::{
        ChannelDiagnostics, ChannelEquipment::*, IndicationError, InitialAttribute,
        sto_channel_diagnostics,
    };
    let digital = OpticalOrDigital { transceiver: false };
    let carrier = HighFrequency { transceiver: false };
    for (class, equipment, required) in [
        ("ISTX", digital, vec![]),
        ("ISTX", carrier, vec!["TxSigLev"]),
        (
            "ISRX",
            digital,
            vec!["RxLosInfSeq", "RxErNum", "RxLosSig", "ErProb"],
        ),
        (
            "ISRX",
            OpticalOrDigital { transceiver: true },
            vec![
                "RxLosInfSeq",
                "RxErNum",
                "RxLosSig",
                "RxRdi",
                "ErProb",
                "LoopTest",
            ],
        ),
        ("ISRX", carrier, vec!["SecHzSig", "LoSnr", "RxSigLev"]),
        (
            "ISRX",
            HighFrequency { transceiver: true },
            vec!["SecHzSig", "LoSnr", "RxSigLev", "LoopTest"],
        ),
        (
            "ISRX",
            Vchppk,
            vec!["SecHzSig", "LoSnr", "RxSigLev", "LoopTest"],
        ),
    ] {
        let declaration = |name: &str| {
            let ty = match name {
                "TxSigLev" | "RxSigLev" | "ErProb" | "LoopTest" => "State",
                _ => "Signal",
            };
            format!(r#"<DO name="{name}" type="{ty}"/>"#)
        };
        let objects: String = required.iter().map(|name| declaration(name)).collect();
        let commands = if class == "ISTX" {
            ["TxOp", "CmdTx1", "CmdTx64"]
        } else {
            ["RxOp", "CmdRx1", "CmdRx64"]
        };
        let mut core: String = commands
            .iter()
            .chain(["AutoBlk"].iter())
            .map(|name| declaration(name))
            .collect();
        if class == "ISRX" {
            core.push_str(&declaration("ChAlarm"));
        }
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Channel"/>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="Channel" lnClass="{class}"><DO name="NamPlt" type="Plate"/>{core}{objects}
                <DO name="Beh" type="State"/><DO name="Health" type="State"/><DO name="Mod" type="Mode"/></LNodeType>
                <DOType id="Mode" cdc="ENC"/>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Signal" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>true</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
                <DOType id="State" cdc="ENS"><DA name="stVal" bType="Enum" type="Codes" fc="ST"><Val>ready</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
                <EnumType id="Codes"><EnumVal ord="7">ready</EnumVal></EnumType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        use openiec61850_scl::information_model::validate_sto_channel_objects as validate;
        assert_eq!(validate(&model, 1, equipment), Ok(()));
        assert_eq!(
            openiec61850_scl::information_model::validate_sto_objects(&model, 1, equipment),
            Ok(())
        );
        for name in [commands[0], commands[1], "AutoBlk"] {
            assert_eq!(
                validate(&parse(&xml.replace(&declaration(name), "")), 1, equipment),
                Err(IndicationError::Presence(name))
            );
        }
        let last = declaration(commands[2]);
        assert_eq!(
            validate(
                &parse(&xml.replace(&last, &last.replace("Signal", "State"))),
                1,
                equipment
            ),
            Err(IndicationError::ObjectType)
        );
        let actual = sto_channel_diagnostics(&model, 1, equipment).unwrap();
        match &actual {
            ChannelDiagnostics::Transmitter(level) => assert_eq!(
                level
                    .as_ref()
                    .and_then(|v| v.selected.as_ref())
                    .map(|v| v.ordinal),
                required.contains(&"TxSigLev").then_some(7)
            ),
            ChannelDiagnostics::Receiver(rx) => {
                assert_eq!(
                    rx.remote_defect,
                    if required.contains(&"RxRdi") {
                        InitialAttribute::Assigned(true)
                    } else {
                        InitialAttribute::Absent
                    }
                );
                assert_eq!(
                    rx.loop_test
                        .as_ref()
                        .and_then(|v| v.selected.as_ref())
                        .map(|v| v.label),
                    required.contains(&"LoopTest").then_some("ready")
                );
            }
        }
        assert_eq!(
            sto_channel_diagnostics(&model, 1, Unspecified).unwrap(),
            actual
        );
        for name in required {
            let missing = parse(&xml.replace(&declaration(name), ""));
            assert_eq!(
                validate(&missing, 1, equipment),
                Err(IndicationError::Presence(name))
            );
            assert_eq!(validate(&missing, 1, Unspecified), Ok(()));
            assert_eq!(
                sto_channel_diagnostics(&missing, 1, equipment),
                Err(IndicationError::Presence(name))
            );
        }
    }
}

#[test]
fn sto_common_status_reads_each_instances_catalog_selection() {
    use openiec61850_scl::information_model::{IndicationError, sto_common_status};
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="PSPL" inst="1" lnType="P"/>
          <LN lnClass="PSPL" inst="2" lnType="P"><DOI name="Beh"><DAI name="stVal"><Val>B</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="P" lnClass="PSPL"><DO name="NamPlt" type="Plate"/><DO name="Beh" type="State"/><DO name="Mod" type="Mode"/></LNodeType>
          <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
          <DOType id="State" cdc="ENS"><DA name="stVal" bType="Enum" type="E" fc="ST"><Val>A</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
          <DOType id="Mode" cdc="ENC"><DA name="stVal" bType="Enum" type="M" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
          <EnumType id="E"><EnumVal ord="-2">A</EnumVal><EnumVal ord="17">B</EnumVal></EnumType>
          <EnumType id="M"><EnumVal ord="3">C</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    for (index, ordinal) in [(1, -2), (2, 17)] {
        let status = sto_common_status(&model, index).unwrap();
        assert_eq!(status.behaviour.selected.unwrap().ordinal, ordinal);
        assert_eq!(status.mode.catalog.id, "M");
        assert!(status.mode.selected.is_none());
        assert!(status.health.is_none());
    }
    let required = source.replace("PSPL", "PCRC");
    assert_eq!(
        sto_common_status(&parse(&required), 1),
        Err(IndicationError::Presence("Health"))
    );
    let with_health = required.replace(
        r#"<DO name="Mod""#,
        r#"<DO name="Health" type="State"/><DO name="Mod""#,
    );
    assert_eq!(
        sto_common_status(&parse(&with_health), 2)
            .unwrap()
            .health
            .unwrap()
            .selected
            .unwrap()
            .ordinal,
        -2
    );
    let wrong = source.replace(r#"name="Mod" type="Mode""#, r#"name="Mod" type="State""#);
    assert_eq!(
        sto_common_status(&parse(&wrong), 1),
        Err(IndicationError::ObjectType)
    );
}

#[test]
fn sto_panel_components_keep_instance_values_and_indicator_names() {
    use openiec61850_scl::information_model::{
        IndicationError, InitialAttribute, PanelStatus, sto_panel_status,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0>
            <LN lnClass="IDOR" inst="1" lnType="Door"/>
            <LN lnClass="IHND" inst="1" lnType="Key"><DOI name="KeySt"><DAI name="stVal"><Val>false</Val></DAI></DOI></LN>
            <LN lnClass="ILED" inst="1" lnType="Lamp"><DOI name="LedSt7"><DAI name="stVal"><Val>on</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"
            <LNodeType id="Door" lnClass="IDOR"><DO name="NamPlt" type="Plate"/><DO name="Dopn" type="Signal"/></LNodeType>
            <LNodeType id="Key" lnClass="IHND"><DO name="NamPlt" type="Plate"/><DO name="KeySt" type="Signal"/><DO name="LedSt" type="State"/></LNodeType>
            <LNodeType id="Lamp" lnClass="ILED"><DO name="NamPlt" type="Plate"/><DO name="LedSt7" type="State"/><DO name="LedSt2" type="State"/><DO name="LedStExtra" type="Signal"/><DO name="LedMod" type="Mode"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
            <DOType id="Signal" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
            <DOType id="State" cdc="ENS"><DA name="stVal" bType="Enum" type="Codes" fc="ST"><Val>off</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
            <DOType id="Mode" cdc="ENC"><DA name="stVal" bType="Enum" type="Codes" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
            <EnumType id="Codes"><EnumVal ord="4">off</EnumVal><EnumVal ord="6">on</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    assert_eq!(
        sto_panel_status(&model, 1),
        Ok(PanelStatus::Door(InitialAttribute::Unassigned))
    );
    let PanelStatus::Key {
        state,
        mode,
        indicators,
    } = sto_panel_status(&model, 2).unwrap()
    else {
        panic!()
    };
    assert_eq!(state, InitialAttribute::Assigned(false));
    assert!(mode.is_none());
    assert_eq!(indicators[0].name, "LedSt");
    let PanelStatus::Indicator { mode, indicators } = sto_panel_status(&model, 3).unwrap() else {
        panic!()
    };
    assert!(mode.unwrap().selected.is_none());
    let states: Vec<_> = indicators
        .into_iter()
        .map(|led| (led.name, led.state.selected.unwrap().ordinal))
        .collect();
    assert_eq!(states, [("LedSt7", 6), ("LedSt2", 4)]);
    for (from, to, node, error) in [
        ("Dopn", "Other", 1, IndicationError::Presence("Dopn")),
        ("LedSt", "Other", 3, IndicationError::Presence("LedSt")),
        (
            r#"cdc="ENS""#,
            r#"cdc="ENC""#,
            2,
            IndicationError::ObjectType,
        ),
        (
            "RU61850:2017/A",
            "other",
            3,
            IndicationError::Attribute("lnNs"),
        ),
    ] {
        assert_eq!(
            sto_panel_status(&parse(&source.replace(from, to)), node),
            Err(error)
        );
    }
}

#[test]
fn sto_command_channels_preserve_direction_and_sparse_numbers() {
    use openiec61850_scl::information_model::{
        IndicationError, InitialAttribute::*, sto_command_channel_status,
    };
    for (class, prefix, operation) in [("ISTX", "CmdTx", "TxOp"), ("ISRX", "CmdRx", "RxOp")] {
        let alarm = if class == "ISRX" {
            r#"<DO name="ChAlarm" type="Sig"/>"#
        } else {
            ""
        };
        let source = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Channel"><DOI name="{prefix}64"><DAI name="stVal"><Val>false</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="Channel" lnClass="{class}"><DO name="NamPlt" type="Plate"/>
                <DO name="AutoBlk" type="Sig"/><DO name="{operation}" type="Sig"/>{alarm}
                <DO name="{prefix}1" type="Sig"/><DO name="{prefix}64" type="Sig"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Sig" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType></DataTypeTemplates>"#));
        let read = |xml: &str| {
            let model = openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            sto_command_channel_status(&model, 1)
        };
        let status = read(&source).unwrap();
        assert_eq!(status.commands[0], Unassigned);
        assert!(status.commands[1..63].iter().all(|v| *v == Absent));
        assert_eq!(status.commands[63], Assigned(false));
        assert_eq!(
            status.channel_alarm,
            if class == "ISRX" { Unassigned } else { Absent }
        );
        assert_eq!(
            read(&source.replace(&format!("{prefix}1\""), "Other1\"")),
            Err(IndicationError::Presence(if class == "ISRX" {
                "CmdRx1"
            } else {
                "CmdTx1"
            }))
        );
    }
}

#[test]
fn sto_equipment_monitor_reads_the_selected_instances_alarm_and_catalogs() {
    use openiec61850_scl::information_model::{IndicationError, sto_external_equipment_status};
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="SEEQ" inst="1" lnType="Equipment"/>
        <LN lnClass="SEEQ" inst="2" lnType="Equipment"><DOI name="ExtEqAlm"><DAI name="stVal"><Val>true</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"
        <LNodeType id="Equipment" lnClass="SEEQ"><DO name="NamPlt" type="Plate"/><DO name="ExtEqAlm" type="Signal"/><DO name="Beh" type="State"/><DO name="Health" type="State"/><DO name="Mod" type="Mode"/></LNodeType>
        <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
        <DOType id="Signal" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
        <DOType id="State" cdc="ENS"><DA name="stVal" bType="Enum" type="Codes" fc="ST"><Val>ready</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
        <DOType id="Mode" cdc="ENC"><DA name="stVal" bType="Enum" type="Codes" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
        <EnumType id="Codes"><EnumVal ord="7">ready</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    assert_eq!(
        sto_external_equipment_status(&model, 1).unwrap().alarm,
        None
    );
    let second = sto_external_equipment_status(&model, 2).unwrap();
    assert_eq!(second.alarm, Some(true));
    assert_eq!(second.behaviour.selected.unwrap().ordinal, 7);
    assert_eq!(second.health.selected.unwrap().label, "ready");
    assert!(second.mode.selected.is_none());
    assert_eq!(second.mode.catalog.values.len(), 1);
    for (from, to, error) in [
        (
            "RU61850:2017/A",
            "other",
            IndicationError::Attribute("lnNs"),
        ),
        (r#"cdc="ENC""#, r#"cdc="ENS""#, IndicationError::ObjectType),
        (
            r#"<DO name="Health" type="State"/>"#,
            "",
            IndicationError::Object,
        ),
    ] {
        assert_eq!(
            sto_external_equipment_status(&parse(&source.replace(from, to)), 2),
            Err(error)
        );
    }
}

#[cfg(feature = "nsd")]
#[test]
#[allow(
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Keep the ordered steps together. Names follow the protocol fields"
)]
fn sto_class_namespaces_follow_each_instance_and_preserve_missing_values() {
    use openiec61850_scl::information_model::{
        IndicationError as E, ModelNamespace, NamespaceField as F, instance_namespace as read,
    };
    let source=include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="ABTS" inst="1" lnType="T"/><LN lnClass="ABTS" inst="2" lnType="T"><DOI name="NamPlt"><DAI name="lnNs"><Val>local LN</Val></DAI></DOI><DOI name="Info"><DAI name="dataNs"><Val>local object</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="T" lnClass="ABTS"><DO name="NamPlt" type="L"/><DO name="Info" type="V"/></LNodeType>
        <DOType id="L" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
        <DOType id="V" cdc="VSD"><DA name="cdcNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA><DA name="dataNs" bType="VisString255" fc="EX"/></DOType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let source = source.replace(r#"<DO name="Mod" type="sps"/>"#,r#"<DO name="Mod" type="sps"/><DO name="NamPlt" type="DevicePlate"/>"#)
        .replace("</DataTypeTemplates>",r#"<DOType id="DevicePlate" cdc="LPL"><DA name="ldNs" fc="EX" bType="VisString255"><Val>first LD</Val></DA></DOType></DataTypeTemplates>"#);
    let second_ied = r#"<IED name="Other"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"><DOI name="NamPlt"><DAI name="ldNs"><Val>second LD</Val></DAI></DOI></LN0><LN lnClass="ABTS" inst="1" lnType="T"/></LDevice></Server></AccessPoint></IED>"#;
    let two_ieds = parse(&source.replace("</IED>", &format!("</IED>{second_ied}")));
    assert_eq!(read(&two_ieds, 1, F::LogicalDevice), Ok(Some("first LD")));
    assert_eq!(read(&two_ieds, 4, F::LogicalDevice), Ok(Some("second LD")));
    use openiec61850_scl::information_model::{InstanceNamespaces, instance_namespaces};
    assert_eq!(
        instance_namespaces(&two_ieds, 3),
        Ok(InstanceNamespaces {
            logical_node: None,
            logical_device: Some("second LD"),
        })
    );
    assert_eq!(
        instance_namespaces(&two_ieds, 4),
        Ok(InstanceNamespaces {
            logical_node: Some("RU61850:2017/A"),
            logical_device: Some("second LD"),
        })
    );
    let mut wrong_class = two_ieds.clone();
    wrong_class
        .types
        .logical_node_types
        .iter_mut()
        .find(|ln| ln.id == "T")
        .unwrap()
        .class = "GGIO".into();
    assert_eq!(instance_namespaces(&wrong_class, 4), Err(E::LogicalNode));
    use openiec61850_scl::information_model::{device_group_chain, device_group_reference};
    assert_eq!(device_group_reference(&wrong_class, 4), Err(E::LogicalNode));
    assert_eq!(device_group_chain(&wrong_class, 4), Err(E::LogicalNode));
    assert_eq!(read(&wrong_class, 4, F::LogicalDevice), Err(E::LogicalNode));
    assert_eq!(
        read(&wrong_class, 3, F::LogicalDevice),
        Ok(Some("second LD"))
    );
    let mut wrong_kind = two_ieds.clone();
    wrong_kind.runtime.ieds[1].access_points[0].logical_devices[0].logical_nodes[0].kind =
        openiec61850_scl::runtime::LogicalNodeKind::Ln;
    assert_eq!(device_group_reference(&wrong_kind, 4), Err(E::LogicalNode));
    assert_eq!(device_group_chain(&wrong_kind, 3), Err(E::LogicalNode));
    assert_eq!(read(&wrong_kind, 4, F::LogicalDevice), Err(E::LogicalNode));
    assert_eq!(read(&wrong_kind, 1, F::LogicalDevice), Ok(Some("first LD")));
    let mut stale = two_ieds.clone();
    let device = &mut stale.runtime.ieds[1].access_points[0].logical_devices[0];
    device.logical_nodes.retain(|ln| ln.class != "LLN0");
    assert_eq!(read(&stale, 4, F::LogicalDevice), Err(E::LogicalNode));
    assert_eq!(read(&stale, 4, F::LogicalNode), Ok(Some("RU61850:2017/A")));
    assert_eq!(read(&stale, 1, F::LogicalDevice), Ok(Some("first LD")));
    let mut stale = two_ieds.clone();
    stale.logical_nodes.push(stale.logical_nodes[4].clone());
    for field in [
        F::LogicalDevice,
        F::LogicalNode,
        F::DataObject("Info"),
        F::CommonDataClass("Info"),
    ] {
        assert_eq!(read(&stale, 4, field), Err(E::LogicalNode));
    }
    let context = openiec61850_scl::nsd::DerivedStatisticsContext::default()
        .with_instance_namespaces(&two_ieds, 4)
        .unwrap();
    assert_eq!(
        context.ln_and_ld_namespaces,
        Some(("RU61850:2017/A", "second LD"))
    );
    let model = parse(&source);
    use openiec61850_scl::information_model::{
        StoNamespaceDifference, sto_namespace_differences as compare,
    };
    assert_eq!(
        compare(&model, 0).unwrap(),
        [] as [openiec61850_scl::information_model::StoNamespaceDifference<'_>; 0]
    );
    assert_eq!(
        compare(&model, 1).unwrap(),
        [] as [openiec61850_scl::information_model::StoNamespaceDifference<'_>; 0]
    );
    assert_eq!(
        compare(&model, 2).unwrap(),
        [StoNamespaceDifference {
            field: F::LogicalNode,
            actual: Some("local LN")
        }]
    );
    use openiec61850_scl::information_model::{InitialAttribute, sto_visible_description};
    assert_eq!(
        sto_visible_description(&model, 1, "Info"),
        Err(E::Presence("val"))
    );
    let vsd = source
        .replace(r#"<DOType id="V" cdc="VSD">"#, r#"<DOType id="V" cdc="VSD"><DA name="val" bType="VisString255" fc="DC"><Val> 200 A </Val></DA><DA name="dU" bType="Unicode255" fc="DC"/>"#)
        .replace(r#"<DOI name="Info">"#, r#"<DOI name="Info"><DAI name="val"><Val>400 A</Val></DAI><DAI name="dU"><Val>Ток</Val></DAI>"#);
    use openiec61850_scl::information_model::sto_transformer_ratings;
    for (class, primary, other) in [
        ("TCTR", "NamARtg", "NamVRtg"),
        ("TVTR", "NamVRtg", "NamARtg"),
    ] {
        let assigned = if class == "TCTR" { "400 A" } else { "110 kV" };
        let xml = vsd.replace("400 A", assigned).replace("ABTS", class).replace(r#"name="Info""#, &format!(r#"name="{primary}""#))
            .replace(r#"<DO name="NamPlt" type="L"/>"#, r#"<DO name="NamPlt" type="L"/><DO name="NamAccRtg" type="Accuracy"/>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="Accuracy" cdc="VSD"><DA name="val" bType="VisString255" fc="DC"/><DA name="cdcNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType></DataTypeTemplates>"#);
        let ratings = parse(&xml);
        let row = sto_transformer_ratings(&ratings, 2).unwrap();
        assert_eq!(row.primary.unwrap().value, Some(assigned));
        assert_eq!(row.accuracy.unwrap().value, None);
        assert!(row.clipping.is_none());
        assert!(
            sto_transformer_ratings(&parse(&xml.replace(primary, other)), 2)
                .unwrap()
                .primary
                .is_none()
        );
        let invalid =
            parse(&xml.replace(r#"id="Accuracy" cdc="VSD""#, r#"id="Accuracy" cdc="SPS""#));
        assert_eq!(sto_transformer_ratings(&invalid, 2), Err(E::ObjectType));
    }
    let vsd_model = parse(&vsd);
    let first = sto_visible_description(&vsd_model, 1, "Info").unwrap();
    assert_eq!(first.value, Some(" 200 A "));
    assert_eq!(first.description, InitialAttribute::Absent);
    assert_eq!(first.unicode_description, InitialAttribute::Unassigned);
    let second = sto_visible_description(&vsd_model, 2, "Info").unwrap();
    assert_eq!(second.value, Some("400 A"));
    assert_eq!(
        second.unicode_description,
        InitialAttribute::Assigned("Ток")
    );
    let wrong = parse(&vsd.replace("RU61850:2017/A", "other"));
    assert_eq!(
        sto_visible_description(&wrong, 1, "Info"),
        Err(E::Attribute("cdcNs"))
    );
    use openiec61850_scl::information_model::sto_circuit_unbalance;
    for class in ["SCTR", "SVTR"] {
        let circuits = source.replace("ABTS", class)
            .replace(r#"<DO name="Info" type="V"/>"#, r#"<DO name="UnbVal" type="MV1"/><DO name="Info" type="V"/>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="MV1" cdc="MV"><DA name="mag" bType="Struct" type="AV" fc="MX"/><DA name="q" bType="Quality" fc="MX"/><DA name="t" bType="Timestamp" fc="MX"/></DOType><DAType id="AV"><BDA name="f" bType="FLOAT32"><Val>0.25</Val></BDA></DAType></DataTypeTemplates>"#);
        use openiec61850_scl::information_model::{
            sto_unbalance_block_enabled, sto_unbalance_delay, sto_unbalance_threshold,
        };
        let circuits = circuits.replace(r#"<DO name="UnbVal""#, r#"<DO name="UnbAlmLev" type="Alarm"/><DO name="UnbBlkLev" type="Block"/><DO name="AlmDlTmms" type="Delay"/><DO name="BlkDlTmms" type="Delay"/><DO name="EnaBlk" type="Enabled"/><DO name="UnbVal""#)
            .replace("</DataTypeTemplates>", r#"
            <DOType id="Alarm" cdc="ASG"><DA name="setMag" fc="SG" bType="Struct" type="AV"/></DOType>
            <DOType id="Block" cdc="ASG"><DA name="setMag" fc="SP" bType="Struct" type="AV"/></DOType>
            <DOType id="Delay" cdc="ING"><DA name="setVal" fc="SE" bType="INT32"><Val sGroup="1">10</Val><Val sGroup="2">20</Val></DA></DOType>
            <DOType id="Enabled" cdc="SPG"><DA name="setVal" fc="SP" bType="BOOLEAN"><Val>true</Val></DA></DOType></DataTypeTemplates>"#)
            .replace(r#"inst="1" lnType="T"/>"#, r#"inst="1" lnType="T"><DOI name="UnbAlmLev"><SDI name="setMag"><DAI name="f"><Val sGroup="1">0.5</Val><Val sGroup="2">1.5</Val></DAI></SDI></DOI></LN>"#);
        let model = parse(&circuits);
        use openiec61850_scl::information_model::sto_circuit_indications;
        if class == "SVTR" {
            assert_eq!(sto_circuit_indications(&model, 1), Err(E::Presence("Alm")));
        } else {
            assert_eq!(
                sto_circuit_indications(&model, 1).unwrap().alarm,
                InitialAttribute::Absent
            );
        }
        let signals = circuits.replace(r#"<DO name="UnbVal""#, r#"<DO name="Alm" type="Signal"/><DO name="BlkOp" type="Signal"/><DO name="FuFail" type="Signal"/><DO name="UnbVal""#)
            .replace("</DataTypeTemplates>", r#"<DOType id="Signal" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#)
            .replace(r#"<DOI name="UnbAlmLev">"#, r#"<DOI name="Alm"><DAI name="stVal"><Val>false</Val></DAI></DOI><DOI name="FuFail"><DAI name="stVal"><Val>true</Val></DAI></DOI><DOI name="UnbAlmLev">"#);
        let signals = parse(&signals);
        let status = sto_circuit_indications(&signals, 1).unwrap();
        assert_eq!(status.alarm, InitialAttribute::Assigned(false));
        assert_eq!(status.blocked, InitialAttribute::Unassigned);
        assert_eq!(
            status.fuse_failure,
            if class == "SVTR" {
                InitialAttribute::Assigned(true)
            } else {
                InitialAttribute::Absent
            }
        );
        assert_eq!(
            sto_circuit_indications(&signals, 2),
            Err(E::Attribute("lnNs"))
        );
        for (number, threshold, delay) in [(1, 0.5, 10), (2, 1.5, 20)] {
            let group = core::num::NonZeroU32::new(number).unwrap();
            assert_eq!(
                sto_unbalance_threshold(&model, 1, "UnbAlmLev", group)
                    .unwrap()
                    .value
                    .float,
                Some(threshold)
            );
            let settings = openiec61850_scl::information_model::sto_circuit_unbalance_settings(
                &model, 1, group,
            )
            .unwrap();
            assert_eq!(
                settings.alarm_threshold.unwrap().value.float,
                Some(threshold)
            );
            assert_eq!(settings.blocking_threshold.unwrap().value.float, Some(0.25));
            assert_eq!(settings.alarm_delay.unwrap().value, Some(delay));
            assert_eq!(settings.blocking_delay.unwrap().value, Some(delay));
            assert_eq!(settings.blocking_enabled, InitialAttribute::Assigned(true));
            assert_eq!(
                sto_unbalance_threshold(&model, 1, "UnbBlkLev", group)
                    .unwrap()
                    .value
                    .float,
                Some(0.25)
            );
            for object in ["AlmDlTmms", "BlkDlTmms"] {
                assert_eq!(
                    sto_unbalance_delay(&model, 1, object, group).unwrap().value,
                    Some(delay)
                );
            }
            assert_eq!(
                sto_unbalance_block_enabled(&model, 1, group),
                Ok(Some(true))
            );
            assert_eq!(
                sto_unbalance_block_enabled(&model, 2, group),
                Err(E::Attribute("lnNs"))
            );
        }
        assert_eq!(
            sto_circuit_unbalance(&model, 1, false)
                .unwrap()
                .magnitudes
                .magnitude
                .float,
            Some(0.25)
        );
        let partial = parse(
            &circuits
                .replace(r#"<DO name="BlkDlTmms" type="Delay"/>"#, "")
                .replace(
                    "<Val>true</Val></DA></DOType></DataTypeTemplates>",
                    "</DA></DOType></DataTypeTemplates>",
                ),
        );
        let group = core::num::NonZeroU32::new(3).unwrap();
        let settings =
            openiec61850_scl::information_model::sto_circuit_unbalance_settings(&partial, 1, group)
                .unwrap();
        assert_eq!(settings.alarm_delay.unwrap().value, None);
        assert_eq!(settings.blocking_delay, None);
        assert_eq!(settings.blocking_enabled, InitialAttribute::Unassigned);
        assert_eq!(
            sto_unbalance_delay(&partial, 1, "BlkDlTmms", group),
            Err(E::Object)
        );
        assert_eq!(
            sto_circuit_unbalance(&model, 2, false),
            Err(E::Attribute("lnNs"))
        );
        let overridden = circuits.replace("local LN", "RU61850:2017/A")
            .replace(r#"<DOI name="Info">"#, r#"<DOI name="UnbVal"><SDI name="mag"><DAI name="f"><Val>1.5</Val></DAI></SDI></DOI><DOI name="Info">"#);
        let model = parse(&overridden);
        assert_eq!(
            sto_circuit_unbalance(&model, 2, false)
                .unwrap()
                .magnitudes
                .magnitude
                .float,
            Some(1.5)
        );
        assert!(sto_circuit_unbalance(&model, 2, true).is_err());
    }
    use openiec61850_scl::information_model::sto_operating_circuit_status;
    let socc = source.replace("ABTS", "SOCC");
    assert!(
        sto_operating_circuit_status(&parse(&socc), 1)
            .unwrap()
            .supervision
            .is_none()
    );
    let socc = socc.replace(r#"<DO name="Info" type="V"/>"#, r#"<DO name="Info" type="V"/><DO name="CirSupr" type="State"/><DO name="OCAlm" type="Alarm"/><DO name="CirSt" type="Alarm"/>"#)
        .replace("</DataTypeTemplates>", r#"
        <DOType id="State" cdc="ENS"><DA name="stVal" fc="ST" bType="Enum" type="Circuit"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
        <DOType id="Alarm" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
        <EnumType id="Circuit"><EnumVal ord="3">healthy</EnumVal><EnumVal ord="9">open</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace(r#"inst="1" lnType="T"/>"#, r#"inst="1" lnType="T"><DOI name="CirSupr"><DAI name="stVal"><Val>open</Val></DAI></DOI><DOI name="OCAlm"><DAI name="stVal"><Val>false</Val></DAI></DOI></LN>"#);
    let socc = parse(&socc);
    let state = sto_operating_circuit_status(&socc, 1).unwrap();
    let selected = state.supervision.unwrap().selected.unwrap();
    assert_eq!((selected.ordinal, selected.label), (9, "open"));
    assert_eq!(state.current_alarm, InitialAttribute::Assigned(false));
    assert_eq!(state.circuit_enabled, InitialAttribute::Unassigned);
    assert_eq!(state.open_circuit_alarm, InitialAttribute::Absent);
    assert_eq!(
        sto_operating_circuit_status(&socc, 2),
        Err(E::Attribute("lnNs"))
    );
    use openiec61850_scl::information_model::sto_voltage_circuit_settings;
    let rvtr = source.replace("ABTS", "RVTR")
        .replace(r#"<DO name="Info" type="V"/>"#, r#"<DO name="DUVal" type="A"/><DO name="ValU2" type="A"/><DO name="ValI2" type="A"/><DO name="MinValV" type="A"/><DO name="SpPhs" type="Phase"/><DO name="Info" type="V"/>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="A" cdc="ASG"><DA name="setMag" fc="SP" bType="Struct" type="Magnitude"/></DOType>
        <DAType id="Magnitude"><BDA name="f" bType="FLOAT32"><Val>2.5</Val></BDA></DAType>
        <DOType id="Phase" cdc="ENG"><DA name="setVal" bType="Enum" type="Phases" fc="SE"><Val sGroup="1">first</Val><Val sGroup="2">third</Val></DA></DOType>
        <EnumType id="Phases"><EnumVal ord="1">first</EnumVal><EnumVal ord="3">third</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace(r#"inst="1" lnType="T"/>"#, r#"inst="1" lnType="T"><DOI name="ValI2"><SDI name="setMag"><DAI name="f"><Val>0.8</Val></DAI></SDI></DOI></LN>"#);
    let model_rvtr = parse(&rvtr);
    for (number, phase) in [(1, "first"), (2, "third")] {
        let group = core::num::NonZeroU32::new(number).unwrap();
        let settings = sto_voltage_circuit_settings(&model_rvtr, 1, group).unwrap();
        assert_eq!(
            settings.special_phase,
            openiec61850_scl::information_model::sto_special_phase(&model_rvtr, 1, group).unwrap()
        );
        assert_eq!(settings.special_phase.selected.unwrap().label, phase);
        assert_eq!(settings.negative_sequence_current.value.float, Some(0.8));
        for value in [
            settings.voltage_difference,
            settings.negative_sequence_voltage,
            settings.minimum_voltage,
        ] {
            assert_eq!(value.value.float, Some(2.5));
        }
        assert_eq!(
            sto_voltage_circuit_settings(&model_rvtr, 2, group),
            Err(E::Attribute("lnNs"))
        );
    }
    let incomplete = parse(&rvtr.replace(r#"<DO name="MinValV" type="A"/>"#, ""));
    assert_eq!(
        sto_voltage_circuit_settings(&incomplete, 1, core::num::NonZeroU32::MIN),
        Err(E::Object)
    );
    let missing_cdc = parse(&source.replace(
        r#"name="cdcNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA>"#,
        r#"name="cdcNs" bType="VisString255" fc="EX"/>"#,
    ));
    assert_eq!(
        compare(&missing_cdc, 2).unwrap(),
        [
            StoNamespaceDifference {
                field: F::LogicalNode,
                actual: Some("local LN")
            },
            StoNamespaceDifference {
                field: F::CommonDataClass("Info"),
                actual: None
            },
        ]
    );
    let standard_node = parse(
        &source
            .replace(r#"lnClass="ABTS""#, r#"lnClass="GGIO""#)
            .replace(
                r#"<DAI name="dataNs"><Val>local object</Val></DAI>"#,
                r#"<DAI name="cdcNs"><Val>device CDC</Val></DAI>"#,
            ),
    );
    assert_eq!(
        compare(&standard_node, 2).unwrap(),
        [StoNamespaceDifference {
            field: F::CommonDataClass("Info"),
            actual: Some("device CDC")
        }]
    );
    let sto = Some(ModelNamespace::FskRu61850_2017A.identifier());
    assert_eq!(read(&model, 0, F::LogicalNode), Ok(None));
    assert_eq!(read(&model, 1, F::LogicalNode), Ok(sto));
    assert_eq!(read(&model, 2, F::LogicalNode), Ok(Some("local LN")));
    assert_eq!(read(&model, 2, F::CommonDataClass("Info")), Ok(sto));
    assert_eq!(read(&model, 1, F::DataObject("Info")), Ok(None));
    assert_eq!(
        read(&model, 2, F::DataObject("Info")),
        Ok(Some("local object"))
    );
    assert_eq!(read(&model, 1, F::DataObject("Missing")), Err(E::Object));
    let invalid = parse(&source.replace(
        r#"name="cdcNs" bType="VisString255" fc="EX""#,
        r#"name="cdcNs" bType="VisString255" fc="DC""#,
    ));
    assert_eq!(compare(&invalid, 1), Err(E::Attribute("cdcNs")));
    assert_eq!(
        read(&invalid, 1, F::CommonDataClass("Info")),
        Err(E::Attribute("cdcNs"))
    );
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_thermal_protection(
    model: &openiec61850_scl::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
    rex640: bool,
) {
    use openiec61850_scl::information_model::{
        grouped_analogue_extension, measurement_analogue_setting, scalar_measurement,
        scalar_measurement_extension, thermal_protection_setting,
    };
    let first = core::num::NonZeroU32::MIN;
    use openiec61850_scl::information_model::{
        IndicationError, integer_extension_indication, integer_extension_indication_units,
        thermal_time_constant,
    };
    let constant = thermal_time_constant(model, node, first).unwrap();
    assert_eq!(
        (
            constant.value,
            constant.minimum,
            constant.maximum,
            constant.step_size
        ),
        (None, Some(60), Some(60000), Some(1))
    );
    for object in ["OpTm", "BlkThmRsTm"] {
        assert_eq!(
            integer_extension_indication(model, node, "PTTR", object, namespace),
            Ok(None)
        );
        let units = integer_extension_indication_units(model, node, "PTTR", object, namespace)
            .unwrap()
            .unwrap();
        assert_eq!(units.unit.unwrap().label, "s");
        assert_eq!(
            integer_extension_indication_units(model, node, "PTTR", object, "wrong"),
            Err(IndicationError::Attribute("dataNs"))
        );
    }
    use openiec61850_scl::information_model::{ProtectionComponent, protection_signal};
    for object in ["Str", "Op"] {
        let signal = protection_signal(model, node, object, ProtectionComponent::General)
            .unwrap()
            .unwrap();
        assert_eq!(signal.active, None);
        if object == "Str" {
            let dir = signal.direction.unwrap();
            assert!(dir.selected.is_none());
            assert_eq!(dir.catalog.entry("backward").unwrap().ordinal, 2);
        } else {
            assert!(signal.direction.is_none());
        }
        assert_eq!(
            protection_signal(model, node, object, ProtectionComponent::PhaseA),
            Ok(None)
        );
    }
    let temperature = scalar_measurement(model, node, "Tmp", false).unwrap();
    let used =
        scalar_measurement_extension(model, node, "PTTR", "TmpUsed", namespace, false).unwrap();
    let ambient =
        scalar_measurement_extension(model, node, "PTTR", "TmpAmb", namespace, false).unwrap();
    for reading in [temperature, used, ambient] {
        let unit = reading.units.unwrap().unit.unwrap();
        assert_eq!((unit.label, unit.ordinal), ("°C", 23));
    }
    assert!(scalar_measurement(model, node, "TmpRl", false).is_ok());
    for (object, min, max) in [
        ("TmpMax", if rex640 { 22.0 } else { 20.0 }, 200.0),
        ("AlmVal", 20.0, 150.0),
    ] {
        let setting = thermal_protection_setting(model, node, object, first).unwrap();
        assert_eq!(
            (
                setting.minimum.float,
                setting.maximum.float,
                setting.step_size.float
            ),
            (Some(min), Some(max), Some(0.1))
        );
    }
    let recovery = if rex640 {
        thermal_protection_setting(model, node, "DropoutVal", first)
    } else {
        grouped_analogue_extension(model, node, "PTTR", "RecTmpSet", namespace, first)
    }
    .unwrap();
    assert_eq!(
        (recovery.minimum.float, recovery.maximum.float),
        (Some(20.0), Some(150.0))
    );
    let ambient_setting =
        grouped_analogue_extension(model, node, "PTTR", "EnvTmpSet", namespace, first).unwrap();
    use openiec61850_scl::information_model::{
        analogue_extension_with_units, grouped_analogue_extension_with_units,
    };
    use openiec61850_scl::instance_model::{AttributeOverride, InstanceValue, PathComponent};
    let read = |m: &openiec61850_scl::instance_model::InstanceModel, g| {
        let profile =
            grouped_analogue_extension_with_units(m, node, "PTTR", "EnvTmpSet", namespace, g)
                .unwrap();
        let unit = profile.units.unwrap().unit.unwrap();
        assert_eq!((unit.label, unit.ordinal), ("°C", 23));
        assert_eq!(profile.setting.minimum, ambient_setting.minimum);
        assert_eq!(profile.setting.maximum, ambient_setting.maximum);
        assert_eq!(profile.setting.step_size, ambient_setting.step_size);
        profile.setting.value.float
    };
    assert_eq!(read(model, first), None);
    let mut edited = model.clone();
    let doi = edited.logical_nodes[node]
        .data_objects
        .iter_mut()
        .find(|o| o.name == "EnvTmpSet")
        .unwrap();
    let path = ["setMag", "f"].map(|name| PathComponent {
        name: name.into(),
        index: None,
    });
    doi.overrides.retain(|entry| entry.path != path);
    doi.overrides.push(AttributeOverride {
        path: path.to_vec(),
        value_kind: None,
        value_import: None,
        values: [(1, "-10"), (2, "0")]
            .map(|(group, v)| InstanceValue {
                setting_group: Some(group),
                lexical: v.into(),
            })
            .to_vec(),
    });
    for (group, value) in [(1, Some(-10.0)), (2, Some(0.0)), (3, None)] {
        assert_eq!(
            read(&edited, core::num::NonZeroU32::new(group).unwrap()),
            value
        );
    }
    assert!(analogue_extension_with_units(model, node, "PTTR", "EnvTmpSet", namespace).is_err());
    assert!(
        grouped_analogue_extension_with_units(model, node, "PTTR", "IniTmp", namespace, first)
            .is_err()
    );
    let initial = measurement_analogue_setting(model, node, "IniTmp", namespace).unwrap();
    assert_eq!(
        (
            ambient_setting.minimum.float,
            ambient_setting.maximum.float,
            ambient_setting.step_size.float
        ),
        (Some(-50.0), Some(100.0), Some(1.0))
    );
    assert_eq!(
        (
            initial.minimum.float,
            initial.maximum.float,
            initial.step_size.float
        ),
        (Some(-50.0), Some(100.0), Some(0.1))
    );
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_voltage_unbalance(
    model: &openiec61850_scl::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
    averages: [&str; 2],
) {
    use openiec61850_scl::information_model::{
        IndicationError, enum_extension_catalog, measurement_analogue_setting, scalar_measurement,
        scalar_measurement_extension, voltage_unbalance_method, voltage_unbalance_threshold,
    };
    use openiec61850_scl::information_model::{
        boolean_extension_indication, voltage_unbalance_indication,
    };
    let (start, other) = if namespace == "ABBIED600:2014" {
        ("VaStr", "VarStr")
    } else {
        ("VarStr", "VaStr")
    };
    for name in ["Blk", start] {
        assert_eq!(voltage_unbalance_indication(model, node, name), Ok(None));
    }
    assert_eq!(
        voltage_unbalance_indication(model, node, other),
        Err(IndicationError::Object)
    );
    for name in ["HiPctVUnb", "ObsPerAct", "ObsPerStr", "ObsPerEnd"] {
        assert_eq!(
            boolean_extension_indication(model, node, "QVUB", name, namespace),
            Ok(None)
        );
    }
    assert_eq!(
        boolean_extension_indication(model, node, "QVUB", "HiPctVUnb", "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
    if namespace == "ABBIED600:2014" {
        let calendar = openiec61850_scl::information_model::calendar_extension_setting(
            model,
            node,
            "QVUB",
            "PerStrDate",
            namespace,
        )
        .unwrap();
        assert_eq!(
            calendar.period.map(|v| (v.label, v.ordinal)),
            Some(("Year", 4))
        );
        assert_eq!(
            (
                calendar.occurrence,
                calendar.day,
                calendar.hour,
                calendar.minute
            ),
            (None, None, None, None)
        );
        assert!(
            calendar.month.is_none()
                && calendar.weekday.is_none()
                && calendar.occurrence_type.is_none()
        );
    }
    if namespace.starts_with("REx620") {
        use openiec61850_scl::information_model::nameplate_extension_calendar;
        let read = |ns, name| nameplate_extension_calendar(model, node, "QVUB", ns, name);
        let name = "ABBIED600_LPL_1tsg_setCal";
        let cal = read(namespace, name).unwrap();
        assert_eq!(
            (cal.occurrence, cal.day, cal.hour, cal.minute),
            (Some(2011), Some(1), None, None)
        );
        assert_eq!(cal.period.unwrap().label, "Year");
        assert_eq!(cal.month.unwrap().label, "January");
        assert!(cal.weekday.is_none() && cal.occurrence_type.is_none());
        assert_eq!(
            read("other", name),
            Err(IndicationError::Attribute("cdcNs"))
        );
        assert_eq!(
            read(namespace, "other"),
            Err(IndicationError::Attribute("cdcName"))
        );
    }
    let reading = scalar_measurement(model, node, "MaxVVa", false).unwrap();
    assert!(reading.units.is_some());
    use openiec61850_scl::information_model::voltage_unbalance_measurements;
    let observed = voltage_unbalance_measurements(model, node, namespace).unwrap();
    assert_eq!(observed.maximum, reading);
    for (name, actual) in [
        ("PctUnbVal", observed.percentile),
        (averages[0], observed.three_second_mean),
        (averages[1], observed.ten_minute_mean),
    ] {
        assert!(actual.units.is_some());
        assert_eq!(
            actual,
            scalar_measurement_extension(model, node, "QVUB", name, namespace, false).unwrap()
        );
    }
    assert_eq!(
        voltage_unbalance_measurements(model, node, "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
    let limit = voltage_unbalance_threshold(model, node).unwrap();
    assert_eq!(
        (
            limit.minimum.float,
            limit.maximum.float,
            limit.step_size.float
        ),
        (Some(1.0), Some(100.0), Some(1.0))
    );
    let vendor = measurement_analogue_setting(model, node, "PctUnb", namespace).unwrap();
    assert_eq!(
        (
            vendor.minimum.float,
            vendor.maximum.float,
            vendor.step_size.float
        ),
        (Some(1.0), Some(100.0), Some(1.0))
    );
    let method = voltage_unbalance_method(model, node).unwrap();
    assert!(method.selected.is_none());
    assert_eq!(method.catalog.values.len(), 6);
    assert_eq!(
        method.catalog.entry("Negative sequence").unwrap().ordinal,
        1
    );
    assert_eq!(
        method
            .catalog
            .entry("Phase vector comparison")
            .unwrap()
            .ordinal,
        5
    );
    let trigger = enum_extension_catalog(model, node, "QVUB", "TrgModPQ", namespace).unwrap();
    assert_eq!(trigger.catalog.entry("Single").unwrap().ordinal, 1);
    assert_eq!(
        measurement_analogue_setting(model, node, "PctUnb", "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_voltage_variation(
    model: &openiec61850_scl::instance_model::InstanceModel,
    node: usize,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        IndicationError, grouped_analogue_extension, scalar_measurement,
        scalar_measurement_extension, voltage_variation_setting,
    };
    for object in ["VVa", "VVaTm"] {
        let reading = scalar_measurement(model, node, object, false).unwrap();
        assert_eq!(reading.magnitudes.magnitude, Default::default());
        assert!(reading.units.is_some());
    }
    assert!(scalar_measurement_extension(model, node, "QVVR", "APreVa", namespace, false).is_ok());
    use openiec61850_scl::information_model::{
        enum_extension_indication, integer_extension_indication,
    };
    let rex640 = namespace == "ABBIED600:2014";
    let counts =
        openiec61850_scl::information_model::voltage_variation_counters(model, node, namespace)
            .unwrap();
    for (object, value, assigned) in [
        ("SwlInstCnt", counts.swell.instantaneous, None),
        ("SwlMomCnt", counts.swell.momentary, None),
        ("SwlTmpCnt", counts.swell.temporary, None),
        ("SwlMaxCnt", counts.swell.maximum_duration, None),
        ("DipInstCnt", counts.dip.instantaneous, None),
        ("DipMomCnt", counts.dip.momentary, None),
        ("DipTmpCnt", counts.dip.temporary, None),
        ("DipMaxCnt", counts.dip.maximum_duration, Some(6)),
        ("IntrMomCnt", counts.interruption.momentary, None),
        ("IntrTmpCnt", counts.interruption.temporary, Some(1)),
        ("IntrSstCnt", counts.interruption.sustained, Some(3)),
        ("IntrMaxCnt", counts.interruption.maximum_duration, Some(29)),
    ] {
        assert_eq!(value, if rex640 { assigned } else { None });
        assert_eq!(
            integer_extension_indication(model, node, "QVVR", object, namespace).unwrap(),
            if rex640 { assigned } else { None }
        );
    }
    assert_eq!(
        openiec61850_scl::information_model::integer_extension_indication_units(
            model,
            node,
            "QVVR",
            "IntrMaxCnt",
            namespace
        ),
        Ok(None)
    );
    let kind = enum_extension_indication(model, node, "QVVR", "VVaTyp", namespace).unwrap();
    use openiec61850_scl::information_model::voltage_variation_measurements;
    let event = voltage_variation_measurements(model, node, namespace).unwrap();
    assert_eq!(event.event_type, kind);
    assert_eq!(
        event.variation,
        scalar_measurement(model, node, "VVa", false).unwrap()
    );
    assert_eq!(
        event.duration,
        scalar_measurement(model, node, "VVaTm", false).unwrap()
    );
    assert_eq!(
        event.preceding_current,
        scalar_measurement_extension(model, node, "QVVR", "APreVa", namespace, false).unwrap()
    );
    assert_eq!(
        voltage_variation_measurements(model, node, "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
    assert!(kind.selected.is_none());
    assert_eq!(kind.catalog.values.len(), 8);
    assert_eq!(kind.catalog.entry("Interruption").unwrap().ordinal, 4);
    assert_eq!(
        enum_extension_indication(model, node, "QVVR", "DipInstCnt", namespace),
        Err(IndicationError::Attribute("stVal"))
    );
    assert_eq!(
        integer_extension_indication(model, node, "QVVR", "IntrMaxCnt", "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
    let group = core::num::NonZeroU32::MIN;
    for (object, max) in [
        ("DipStrVal", 100.0),
        ("SwlStrVal", 140.0),
        ("IntrStrVal", 100.0),
    ] {
        let setting = voltage_variation_setting(model, node, object, group).unwrap();
        assert_eq!(
            (setting.maximum.float, setting.step_size.float),
            (Some(max), Some(0.1))
        );
        assert_eq!(setting.value.float, None);
    }
    for (object, min, max) in [
        ("DipStr2Val", 10.0, 100.0),
        ("DipStr3Val", 10.0, 100.0),
        ("SwlStr2Val", 100.0, 140.0),
        ("SwlStr3Val", 100.0, 140.0),
    ] {
        let setting =
            grouped_analogue_extension(model, node, "QVVR", object, namespace, group).unwrap();
        assert_eq!(
            (setting.minimum.float, setting.maximum.float),
            (Some(min), Some(max))
        );
        assert_eq!(
            voltage_variation_setting(model, node, object, group),
            Err(IndicationError::Object)
        );
    }
}

fn check_frequency_stages(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        IndicationError, ProtectionComponent, frequency_protection_delay,
        frequency_protection_pickup, protection_signal,
    };
    let first = core::num::NonZeroU32::MIN;
    let second = core::num::NonZeroU32::new(2).unwrap();
    let shedding = namespace.contains("620");
    let legacy = namespace == "REx615 MICS";
    for (class, value, delay_min) in [("PTOF", 1.05, 80), ("PTUF", 0.95, 80), ("PFRC", 0.01, 120)] {
        let name = if shedding {
            format!("LSHD{class}6")
        } else {
            format!("FR{class}1")
        };
        let node = model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap();
        let frequency_stage = if shedding {
            format!("FR{class}2")
        } else {
            name.clone()
        };
        let stage = model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == frequency_stage)
            .unwrap();
        assert_eq!(
            openiec61850_scl::information_model::measurement_extension_scaling(
                model, stage, class, "StrDur", namespace, false
            ),
            Ok(None)
        );
        let pickup = frequency_protection_pickup(model, node, first).unwrap();
        assert_eq!(pickup.value.float, legacy.then_some(value));
        assert_eq!(
            frequency_protection_pickup(model, node, second)
                .unwrap()
                .value
                .float,
            None
        );
        if class == "PFRC" {
            assert_eq!(pickup.minimum.float, Some(-0.2));
            assert_eq!(
                pickup.maximum.float,
                Some(if shedding { -0.005 } else { 0.2 })
            );
        }
        let delay = frequency_protection_delay(model, node, "OpDlTmms", first);
        if shedding && class == "PTOF" {
            assert_eq!(delay, Err(IndicationError::Object));
        } else {
            assert_eq!(delay.unwrap().minimum, Some(delay_min));
        }
        for object in ["Str", "Op"] {
            let signal = protection_signal(model, node, object, ProtectionComponent::General)
                .unwrap()
                .unwrap();
            assert_eq!(signal.direction.is_some(), object == "Str");
        }
    }
}

#[test]
#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
fn recloser_counters_and_block_state_resolve_per_instance() {
    use openiec61850_scl::information_model::{recloser_blocked, recloser_counter};
    let base = include_str!("fixtures/v1/ed2_1.cid");
    let mut types = String::from(r#"<LNodeType id="Recloser" lnClass="RREC">"#);
    for (name, cdc) in [("RecCyc", "INS"), ("OpCntRs", "INC"), ("BlkRec", "SPC")] {
        types.push_str(&format!(r#"<DO name="{name}" type="Test{cdc}"/>"#));
    }
    types.push_str("</LNodeType>");
    for (cdc, basic, default) in [
        ("INS", "INT32", "1"),
        ("INC", "INT32", "20"),
        ("SPC", "BOOLEAN", "true"),
    ] {
        types.push_str(&format!(r#"<DOType id="Test{cdc}" cdc="{cdc}"><DA name="stVal" fc="ST" bType="{basic}"><Val>{default}</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>"#));
    }
    let input = base.replace("</DataTypeTemplates>", &(types + "</DataTypeTemplates>")).replace("</LDevice>", r#"<LN lnClass="RREC" inst="1" lnType="Recloser"/><LN lnClass="RREC" inst="2" lnType="Recloser"><DOI name="OpCntRs"><DAI name="stVal"><Val>0</Val></DAI></DOI><DOI name="BlkRec"><DAI name="stVal"><Val>false</Val></DAI></DOI></LN></LDevice>"#);
    let model = openiec61850_scl::instance_model::generate(
        input.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (node, count, blocked) in [(1, 20, true), (2, 0, false)] {
        assert_eq!(recloser_counter(&model, node, "OpCntRs"), Ok(Some(count)));
        assert_eq!(recloser_counter(&model, node, "RecCyc"), Ok(Some(1)));
        assert_eq!(recloser_blocked(&model, node), Ok(Some(blocked)));
    }
    assert!(recloser_counter(&model, 0, "RecCyc").is_err());
    assert!(recloser_counter(&model, 1, "BlkRec").is_err());
}

fn check_recloser(model: &openiec61850_scl::instance_model::InstanceModel) {
    use openiec61850_scl::information_model::{
        ProtectionComponent, protection_signal, recloser_delay, recloser_state,
    };
    let node = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == "DARREC1")
        .unwrap();
    use openiec61850_scl::information_model::{recloser_blocked, recloser_counter};
    assert_eq!(recloser_counter(model, node, "OpCntRs"), Ok(None));
    assert_eq!(recloser_counter(model, node, "RecCyc"), Ok(None));
    assert_eq!(recloser_blocked(model, node), Ok(None));
    for (object, ordinal, label) in [
        ("OpCntRs", 0, "status-only"),
        ("BlkRec", 1, "direct-with-normal-security"),
    ] {
        let model_entry =
            openiec61850_scl::information_model::instance_control_catalog(model, node, object)
                .unwrap()
                .selected
                .unwrap();
        assert_eq!((model_entry.ordinal, model_entry.label), (ordinal, label));
    }
    let state = recloser_state(model, node).unwrap();
    assert_eq!(state.catalog.entry("Not defined").unwrap().ordinal, -1);
    assert_eq!(state.catalog.entry("Aborted").unwrap().ordinal, 11);
    assert!(state.selected.is_none());
    for name in ["OpCls", "OpOpn"] {
        let signal = protection_signal(model, node, name, ProtectionComponent::General)
            .unwrap()
            .unwrap();
        assert!(signal.direction.is_none());
    }
    for slot in 1..=7 {
        for family in [1, 3] {
            let timer = recloser_delay(model, node, &format!("Rec{family}Tmms{slot}")).unwrap();
            assert_eq!(timer.maximum, Some(300_000));
            assert_eq!(timer.step_size, Some(10));
        }
    }
    assert_eq!(
        recloser_delay(model, node, "Rec3Tmms1").unwrap().value,
        Some(5000)
    );
    assert_eq!(
        recloser_delay(model, node, "Rec1Tmms1").unwrap().value,
        None
    );
    assert_eq!(
        recloser_delay(model, node, "RclTmms").unwrap().maximum,
        Some(1_800_000)
    );
    assert_eq!(
        recloser_delay(model, node, "PlsTmms").unwrap().minimum,
        Some(10)
    );
    for name in ["Rec1Tmms", "Rec1Tmms01", "Rec3Tmms8", "Rec3Tmms-1"] {
        assert!(recloser_delay(model, node, name).is_err());
    }
}

fn check_switch_controller(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        ProtectionComponent, instance_control_presence, interlocking_permission, protection_signal,
        validate_switch_position_instance,
    };
    let node = |name| {
        model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap()
    };
    use openiec61850_scl::information_model::{SwitchPosition, switch_control_timeouts};
    let (expected, expected_on_duration, select_ms, operate_ms) = match namespace {
        "ABBIED600:2014" => (Some(SwitchPosition::Off), Some(250), 10000, Some(1000)),
        "REx615 MICS" => (None, Some(100), 60000, Some(500)),
        _ => (None, None, 30000, None),
    };
    let switch = node("CBCSWI1");
    let initial_status =
        openiec61850_scl::information_model::initial_switch_position_status(model, switch).unwrap();
    assert_eq!(initial_status.position, expected);
    assert_eq!(
        (initial_status.quality_bits, initial_status.timestamp),
        (None, None)
    );
    assert_eq!(
        openiec61850_scl::information_model::initial_switch_substitution(model, switch),
        Ok(None)
    );
    use openiec61850_scl::information_model::{
        InitialAttribute::{Absent, Unassigned},
        initial_switch_operation_status,
    };
    let status = initial_switch_operation_status(model, switch).unwrap();
    assert_eq!(status.selected, Unassigned);
    let rex = namespace == "ABBIED600:2014";
    assert_eq!(status.received, if rex { Unassigned } else { Absent });
    assert_eq!(status.ok, if rex { Unassigned } else { Absent });
    assert_eq!(status.ok_time, if rex { Unassigned } else { Absent });
    let mode = openiec61850_scl::information_model::instance_control_catalog(model, switch, "Pos")
        .unwrap()
        .selected
        .unwrap();
    assert_eq!(
        (mode.ordinal, mode.label),
        (4, "sbo-with-enhanced-security")
    );
    assert_eq!(
        openiec61850_scl::information_model::initial_switch_position(model, switch),
        Ok(expected)
    );
    let timeouts = switch_control_timeouts(model, switch).unwrap();
    assert_eq!(
        (timeouts.select_timeout_ms, timeouts.operate_timeout_ms),
        (Some(select_ms), operate_ms)
    );
    let pulse = openiec61850_scl::information_model::switch_pulse_configuration(model, switch)
        .unwrap()
        .unwrap();
    assert_eq!(pulse.on_duration, expected_on_duration);
    assert_eq!(pulse.off_duration, None);
    assert_eq!(pulse.pulse_count, Some(1));
    let qualifier = pulse.command_qualifier.unwrap();
    assert_eq!(qualifier.catalog.entry("persistent").unwrap().ordinal, 1);
    assert!(qualifier.selected.is_none());
    validate_switch_position_instance(model, switch, false).unwrap();
    let control = instance_control_presence(model, switch, "Pos").unwrap();
    assert!(control.select_before_operate && control.enhanced_security);
    for name in ["OpCls", "OpOpn"] {
        let state = protection_signal(model, switch, name, ProtectionComponent::General)
            .unwrap()
            .unwrap();
        assert!(state.direction.is_none());
    }
    let interlock = node("CBCILO1");
    for name in ["EnaOpn", "EnaCls"] {
        assert_eq!(interlocking_permission(model, interlock, name), Ok(None));
        assert!(interlocking_permission(model, switch, name).is_err());
    }
    assert!(interlocking_permission(model, interlock, "Pos").is_err());
}

fn check_trip_conditioning(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        ProtectionComponent, boolean_extension_indication, protection_signal,
        trip_conditioning_delay,
    };
    let node = |name| {
        model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap()
    };
    let led = node("LEDPTRC1");
    let trip = node("TRPPTRC1");
    for object in ["Str", "Op"] {
        let phase = protection_signal(model, led, object, ProtectionComponent::PhaseA)
            .unwrap()
            .unwrap();
        assert_eq!(phase.direction.is_some(), object == "Str");
    }
    assert!(
        protection_signal(model, trip, "Tr", ProtectionComponent::General)
            .unwrap()
            .is_some()
    );
    assert!(
        protection_signal(model, trip, "Tr", ProtectionComponent::PhaseA)
            .unwrap()
            .is_none()
    );
    assert!(protection_signal(model, led, "Tr", ProtectionComponent::General).is_err());
    for group in [
        core::num::NonZeroU32::MIN,
        core::num::NonZeroU32::new(2).unwrap(),
    ] {
        let pulse = trip_conditioning_delay(model, trip, "TrPlsTmms", group).unwrap();
        assert_eq!((pulse.minimum, pulse.maximum), (Some(20), Some(60000)));
        assert_eq!(pulse.value, (namespace == "REx615 MICS").then_some(150));
        if namespace.contains("620") {
            let shed = node("LSHDPTRC6");
            assert_eq!(
                trip_conditioning_delay(model, shed, "OpDlTmms", group)
                    .unwrap()
                    .minimum,
                Some(80)
            );
            assert_eq!(
                trip_conditioning_delay(model, shed, "RsDlTmms", group)
                    .unwrap()
                    .maximum,
                Some(60000)
            );
        }
    }
    if namespace != "REx615 MICS" {
        for input in ["InRs", "InOp", "InStr"] {
            assert!(boolean_extension_indication(model, led, "PTRC", input, namespace).is_ok());
            assert!(boolean_extension_indication(model, led, "PTRC", input, "unknown").is_err());
        }
    }
}

fn check_breaker_failure(model: &openiec61850_scl::instance_model::InstanceModel, namespace: &str) {
    use openiec61850_scl::information_model::{
        ProtectionComponent, breaker_failure_delay, breaker_failure_mode,
        breaker_failure_threshold, protection_signal,
    };
    let node = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == "CCBRBRF1")
        .unwrap();
    let legacy = namespace == "REx615 MICS";
    let rex = namespace == "ABBIED600:2014";
    let threshold = breaker_failure_threshold(model, node).unwrap();
    assert_eq!(
        threshold.maximum.float,
        Some(if legacy { 1.0 } else { 2.0 })
    );
    assert_eq!(threshold.value.float, (legacy || rex).then_some(0.3));
    let delay = breaker_failure_delay(model, node, "FailTmms").unwrap();
    assert_eq!(delay.maximum, Some(60000));
    assert_eq!(
        delay.value,
        if rex {
            Some(300)
        } else {
            legacy.then_some(150)
        }
    );
    assert_eq!(
        breaker_failure_delay(model, node, "TPTrTmms")
            .unwrap()
            .value,
        legacy.then_some(20)
    );
    let mode = breaker_failure_mode(model, node, "FailMod").unwrap();
    assert_eq!(
        mode.catalog
            .entry("Either current or breaker status")
            .map(|e| e.ordinal),
        rex.then_some(-1)
    );
    assert_eq!(
        breaker_failure_mode(model, node, "ReTrMod")
            .unwrap()
            .catalog
            .entry("With Current Check")
            .unwrap()
            .ordinal,
        3
    );
    for object in ["Str", "OpEx", "OpIn"] {
        let status = protection_signal(model, node, object, ProtectionComponent::General)
            .unwrap()
            .unwrap();
        assert_eq!(status.direction.is_some(), object == "Str");
    }
    assert!(protection_signal(model, node, "Op", ProtectionComponent::General).is_err());
}

fn check_directional_stage(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        ProtectionComponent, directional_earth_fault_measurements, directional_phase_angles,
        directional_polarization, directional_setting, protection_signal,
    };
    let name = match namespace {
        "REx615 MICS" => return,
        "ABBIED600:2014" => "DEFLRDIR1",
        _ => "DEFLRDIR3",
    };
    let node = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == name)
        .unwrap();
    let rex = name == "DEFLRDIR1";
    for group in [
        core::num::NonZeroU32::MIN,
        core::num::NonZeroU32::new(2).unwrap(),
    ] {
        for object in ["ChrAng", "MinFwdAng", "MinRvAng", "MaxFwdAng", "MaxRvAng"] {
            let setting = directional_setting(model, node, object, group).unwrap();
            assert_eq!(setting.maximum.float, Some(180.0));
            if object == "ChrAng" {
                assert_eq!(setting.minimum.float, Some(-179.0));
            }
        }
        for object in ["BlkValA", "BlkValV"] {
            assert_eq!(
                directional_setting(model, node, object, group)
                    .unwrap()
                    .maximum
                    .float,
                Some(if rex { 100.0 } else { 1.0 })
            );
        }
    }
    let pol = directional_polarization(model, node).unwrap();
    assert_eq!(
        pol.catalog.entry("Zero Sequence Voltage").unwrap().ordinal,
        3
    );
    assert_eq!(
        pol.catalog.entry("Zro vol.OR cur.").map(|v| v.ordinal),
        (!rex).then_some(-1)
    );
    let status = protection_signal(model, node, "Dir", ProtectionComponent::General)
        .unwrap()
        .unwrap();
    assert_eq!(
        status
            .direction
            .unwrap()
            .catalog
            .entry("forward")
            .unwrap()
            .ordinal,
        1
    );
    assert!(
        protection_signal(model, node, "Dir", ProtectionComponent::PhaseA)
            .unwrap()
            .is_none()
    );
    let earth = directional_earth_fault_measurements(model, node, namespace).unwrap();
    assert!(directional_phase_angles(model, node, namespace).is_err());
    if rex {
        for angle in [earth.polarizing_angle, earth.characteristic_angle] {
            assert_eq!(angle.units.unwrap().unit.unwrap().label, "deg");
        }
        let phase_node = model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == "DPHHRDIR1")
            .unwrap();
        for angle in directional_phase_angles(model, phase_node, namespace).unwrap() {
            let unit = angle.units.unwrap().unit.unwrap();
            assert_eq!((unit.label, unit.ordinal), ("deg", 9));
        }
        assert!(directional_earth_fault_measurements(model, phase_node, namespace).is_err());
    }
}

fn check_instrument_transformers(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::{
        enum_extension_catalog, instrument_transformer_setting, measurement_analogue_setting,
    };
    let legacy = namespace == "REx615 MICS";
    let rex = namespace == "ABBIED600:2014";
    for (name, class, rating, old, new, upper, rex_upper) in [
        ("IL1TCTR1", "TCTR", "ARtg", 100.0, 400.0, 6000.0, 15000.0),
        ("UL1TVTR1", "TVTR", "VRtg", 20.0, 33.0, 440.0, 800.0),
    ] {
        let node = model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap();
        let read = |object| instrument_transformer_setting(model, node, object);
        let value = read(rating).unwrap();
        assert_eq!(
            value.value.float,
            if rex {
                Some(new)
            } else {
                legacy.then_some(old)
            }
        );
        assert_eq!(
            value.maximum.float,
            Some(if rex { rex_upper } else { upper })
        );
        assert!(read(if class == "TCTR" { "VRtg" } else { "ARtg" }).is_err());
        let correction = read("Cor").unwrap();
        assert_eq!(
            (correction.minimum.float, correction.maximum.float),
            (Some(0.9), Some(1.1))
        );
        if !legacy {
            let angle = read("AngCor").unwrap();
            assert_eq!(angle.minimum.float, Some(if rex { -8.0 } else { -20.0 }));
        }
        if rex {
            assert_eq!(read("HzRtg").unwrap().value.float, Some(50.0));
            let (object, label, ordinal) = if class == "TCTR" {
                ("ARtgScnd", "5A", 3)
            } else {
                ("VConnTyp", "Delta", 2)
            };
            let catalog = enum_extension_catalog(model, node, class, object, namespace)
                .unwrap()
                .catalog;
            assert_eq!(catalog.entry(label).unwrap().ordinal, ordinal);
        }
        if class == "TVTR" {
            let object = if rex { "VRtgScnd" } else { "VRtgScy" };
            let extension = |ns| measurement_analogue_setting(model, node, object, ns);
            assert_eq!(
                extension(namespace).unwrap().maximum.float,
                Some(if rex { 416.0 } else { 210.0 })
            );
            assert!(extension("unknown").is_err());
        }
    }
}

fn check_energy_channels(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
    width: u8,
) {
    use openiec61850_scl::information_model::{energy_counter_channel, energy_reset_control};
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "PEMMTR1")
        .unwrap();
    let object = if namespace == "ABBIED600:2014" {
        "EnValRs"
    } else {
        "SupDmdRs"
    };
    let reset = energy_reset_control(model, node, object, namespace).unwrap();
    assert_eq!(reset.state, None);
    let selected = reset.control_model.selected.unwrap();
    assert_eq!(
        (selected.label, selected.ordinal),
        ("direct-with-normal-security", 1)
    );
    assert!(energy_reset_control(model, node, object, "other").is_err());
    assert!(energy_reset_control(model, node, "SupWh", namespace).is_err());
    for (object, unit) in [
        ("SupWh", "Wh"),
        ("DmdWh", "Wh"),
        ("SupVArh", "VArh"),
        ("DmdVArh", "VArh"),
    ] {
        let channel = energy_counter_channel(model, node, object, namespace).unwrap();
        assert_eq!(
            (
                channel.configuration.counter_bits,
                channel.configuration.unit
            ),
            (width, Some(unit))
        );
        assert_eq!(
            (channel.preset.minimum, channel.preset.maximum),
            (Some(0), Some(999_999_999))
        );
        assert_eq!((channel.count, channel.preset.value), (None, None));
    }
}

fn check_operating_time_monitor(
    model: &openiec61850_scl::instance_model::InstanceModel,
    ln_ns: &str,
    data_ns: Option<&str>,
) {
    use openiec61850_scl::information_model::operating_time_monitor;
    let index = model
        .logical_nodes
        .iter()
        .position(|node| node.name == "MDSOPT1")
        .unwrap();
    let monitor = operating_time_monitor(model, index, ln_ns, data_ns).unwrap();
    assert_eq!(
        (
            monitor.hours,
            monitor.running,
            monitor.warning,
            monitor.alarm
        ),
        (None, None, None, None)
    );
    for threshold in [
        monitor.warning_hours,
        monitor.alarm_hours,
        monitor.initial_hours,
    ] {
        assert_eq!(
            (threshold.minimum, threshold.maximum),
            (Some(0), Some(299_999))
        );
    }
    assert_eq!(monitor.activation_hour.maximum, Some(23));
    for (label, ordinal) in [("Immediate", 1), ("Timed Warn", 2), ("Timed Warn Alm", 3)] {
        assert_eq!(
            monitor
                .activation_mode
                .catalog
                .entry(label)
                .unwrap()
                .ordinal,
            ordinal
        );
    }
    assert!(operating_time_monitor(model, index, "other", data_ns).is_err());
    let wrong_ns = if data_ns.is_some() {
        None
    } else {
        Some("ABBIED600:2014")
    };
    assert!(operating_time_monitor(model, index, ln_ns, wrong_ns).is_err());
}

fn check_load_profile(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
    used: Option<i32>,
    count: usize,
) {
    use openiec61850_scl::information_model::load_profile_recorder;
    let index = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == "LDPRLRC1")
        .unwrap();
    let recorder = load_profile_recorder(model, index, namespace).unwrap();
    assert_eq!(recorder.memory_used, used);
    assert_eq!((recorder.warning, recorder.alarm), (None, None));
    for level in [recorder.warning_level, recorder.alarm_level] {
        assert_eq!((level.minimum, level.maximum), (Some(0), Some(100)));
    }
    assert_eq!(recorder.quantities.len(), count);
    for (i, (name, setting)) in recorder.quantities.iter().enumerate() {
        assert_eq!(*name, format!("QtySel{}", i + 1));
        assert_eq!(setting.selected.as_ref().unwrap().label, "Disabled");
    }
    assert!(load_profile_recorder(model, index, "other namespace").is_err());
}

fn check_recorder_storage(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
    capacity: Option<i32>,
) {
    use openiec61850_scl::information_model::recorder_storage;
    let node = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name.ends_with("RDRE1"))
        .unwrap();
    let storage = recorder_storage(model, node, namespace).unwrap();
    assert_eq!(storage.remaining_capacity, capacity);
    assert_eq!(storage.memory_full, None);
    assert_eq!(storage.pretrigger_length.maximum, Some(100));
    assert_eq!(storage.record_length.minimum, Some(10));
    assert_eq!(storage.record_length.maximum, Some(500));
    assert_eq!(
        storage
            .storage_rate
            .catalog
            .entry("32 samples / cycle")
            .unwrap()
            .ordinal,
        32
    );
    assert_eq!(
        storage
            .periodic_mode
            .catalog
            .entry("Trend / cycle")
            .unwrap()
            .ordinal,
        1
    );
    assert_eq!(
        storage
            .manual_mode
            .catalog
            .entry("Waveform")
            .unwrap()
            .ordinal,
        0
    );
    assert!(recorder_storage(model, node, "unknown namespace").is_err());
}

#[allow(
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Keep the ordered steps together. Names follow the protocol fields"
)]
fn check_protection_measurements(
    model: &openiec61850_scl::instance_model::InstanceModel,
    namespace: &str,
) {
    use openiec61850_scl::information_model::supervision_indication;
    let supervision_node = |name| {
        model
            .logical_nodes
            .iter()
            .position(|node| node.name == name)
            .unwrap()
    };
    use openiec61850_scl::information_model::breaker_supervision_setting;
    let trip_circuit = supervision_node("TCSSCBR1");
    for (name, legacy_value, maximum) in [("OpDlTmms", 3000, 300_000), ("RsDlTmms", 1000, 60000)] {
        let builtin = breaker_supervision_setting(model, trip_circuit, name);
        let setting = if namespace.contains("620") {
            builtin.unwrap()
        } else {
            assert_eq!(builtin, Err(IndicationError::Attribute("dataNs")));
            integer_extension_setting(model, trip_circuit, "SCBR", name, namespace).unwrap()
        };
        let (minimum, step) = match namespace {
            "REx615 MICS" => (20, Some(1)),
            "ABBIED600:2014" => (1000, Some(1000)),
            _ => (20, None),
        };
        assert_eq!(
            setting.value,
            (namespace == "REx615 MICS").then_some(legacy_value)
        );
        assert_eq!(
            (setting.minimum, setting.maximum, setting.step_size),
            (Some(minimum), Some(maximum), step)
        );
    }
    let breaker = supervision_node("SSCBR1");
    use openiec61850_scl::information_model::breaker_travel_settings;
    let travel = breaker_travel_settings(model, breaker, namespace).unwrap();
    let legacy_travel = namespace == "REx615 MICS";
    use openiec61850_scl::information_model::analogue_extension_with_units;
    let rex = namespace == "ABBIED600:2014";
    for (object, initial, maximum, unit) in [
        ("AExpn", 2.0, if rex { 5.0 } else { 2.0 }, None),
        (
            "AOpRtg",
            1000.0,
            if rex { 6300.0 } else { 5000.0 },
            Some("A"),
        ),
        (
            "AFltRtg",
            5000.0,
            if rex { 99999.0 } else { 75000.0 },
            Some("A"),
        ),
    ] {
        let profile =
            analogue_extension_with_units(model, breaker, "SCBR", object, namespace).unwrap();
        assert_eq!(
            profile.setting.value.float,
            legacy_travel.then_some(initial)
        );
        assert_eq!(profile.setting.maximum.float, Some(maximum));
        assert_eq!(profile.setting.step_size.float, Some(0.01));
        assert_eq!(profile.units.map(|units| units.unit.unwrap().label), unit);
    }
    assert!(analogue_extension_with_units(model, breaker, "SCBR", "AExpn", "other").is_err());
    for correction in [travel.opening, travel.closing] {
        assert_eq!(
            (correction.minimum, correction.maximum),
            (Some(if legacy_travel { 0 } else { -100 }), Some(100))
        );
        assert_eq!(correction.value, legacy_travel.then_some(10));
        assert_eq!(correction.step_size, legacy_travel.then_some(1));
    }
    assert_eq!(
        (travel.difference.minimum, travel.difference.maximum),
        (Some(-10), Some(10))
    );
    assert_eq!(travel.difference.value, legacy_travel.then_some(5));
    if legacy_travel {
        assert!(travel.mode.is_none());
    } else {
        let mode = travel.mode.unwrap();
        assert!(mode.selected.is_none());
        assert_eq!(mode.catalog.entry("From Pos to Pos").unwrap().ordinal, 2);
        assert_eq!(
            mode.catalog.values.len(),
            if namespace.contains("620") { 2 } else { 5 }
        );
    }
    assert!(breaker_travel_settings(model, breaker, "other").is_err());
    use openiec61850_scl::information_model::{BreakerCurrentLayout, breaker_accumulated_currents};
    use openiec61850_scl::instance_model::{AttributeOverride, InstanceValue, PathComponent};
    let (layout, phase_objects) = if namespace == "REx615 MICS" {
        (
            BreakerCurrentLayout::SingleNode(breaker),
            [
                (breaker, "AccAPwrPhA"),
                (breaker, "AccAPwrPhB"),
                (breaker, "AccAPwrPhC"),
            ],
        )
    } else {
        let nodes = ["SPH1SCBR1", "SPH2SCBR1", "SPH3SCBR1"].map(supervision_node);
        assert!(
            breaker_accumulated_currents(
                model,
                BreakerCurrentLayout::PerPhase([nodes[0], nodes[1], nodes[0]]),
                namespace
            )
            .is_err()
        );
        (
            BreakerCurrentLayout::PerPhase(nodes),
            nodes.map(|n| (n, "AccmAPwr")),
        )
    };
    for measurement in breaker_accumulated_currents(model, layout, namespace).unwrap() {
        assert_eq!(measurement.magnitudes.magnitude.float, None);
        assert!(measurement.units.is_some());
    }
    assert!(breaker_accumulated_currents(model, layout, "other").is_err());
    let mut configured = model.clone();
    let path = ["mag", "f"].map(|name| PathComponent {
        name: name.into(),
        index: None,
    });
    for ((node, object), value) in phase_objects.into_iter().zip(["0", "1.5", "20"]) {
        let doi = configured.logical_nodes[node]
            .data_objects
            .iter_mut()
            .find(|d| d.name == object)
            .unwrap();
        doi.overrides.retain(|entry| entry.path != path);
        doi.overrides.push(AttributeOverride {
            path: path.to_vec(),
            value_kind: None,
            value_import: None,
            values: vec![InstanceValue {
                setting_group: None,
                lexical: value.into(),
            }],
        });
    }
    assert_eq!(
        breaker_accumulated_currents(&configured, layout, namespace)
            .unwrap()
            .map(|reading| reading.magnitudes.magnitude.float),
        [Some(0.0), Some(1.5), Some(20.0)]
    );
    use openiec61850_scl::information_model::{
        InitialAttribute::{Absent, Assigned, Unassigned},
        physical_nameplate,
    };
    use openiec61850_scl::information_model::{physical_device_counter, physical_device_health};
    let lphd = supervision_node("LPHD1");
    let plate = physical_nameplate(model, lphd).unwrap();
    use openiec61850_scl::information_model::logical_node_nameplate;
    let logical = logical_node_nameplate(model, supervision_node("LLN0")).unwrap();
    let (revision, ld_ns) = match namespace {
        "REx615 MICS" => ("12080568", "IEC 61850-7-4:2003"),
        "ABBIED600:2014" => ("26459080", "IEC 61850-7-4:2007B"),
        _ => ("7480465", "IEC 61850-7-4:2003"),
    };
    assert_eq!(logical.configuration_revision, Assigned(revision));
    assert_eq!(logical.device_namespace, Assigned(ld_ns));
    assert_eq!(logical.parameter_revision, Unassigned);
    assert_eq!(
        logical.value_revision,
        if namespace == "REx615 MICS" {
            Absent
        } else {
            Unassigned
        }
    );
    let switch_plate = logical_node_nameplate(model, breaker);
    match namespace {
        "ABBIED600:2014" => assert_eq!(switch_plate, Err(IndicationError::Object)),
        "REx615 MICS" => assert_eq!(
            switch_plate.unwrap().node_namespace,
            Assigned("IEC 62271-3:2006")
        ),
        _ => assert_eq!(
            switch_plate.unwrap().node_namespace,
            Assigned("IEC 61850-7-4:2007")
        ),
    }

    let health = physical_device_health(model, lphd)
        .unwrap()
        .selected
        .unwrap();
    assert_eq!((health.label, health.ordinal), ("Ok", 1));
    assert_eq!(
        physical_device_health(model, breaker),
        Err(IndicationError::LogicalNode)
    );
    for object in ["NumPwrUp", "WrmStr", "WacTrg"] {
        assert_eq!(physical_device_counter(model, lphd, object), Ok(None));
    }
    for object in ["Proxy", "PwrUp"] {
        assert_eq!(supervision_indication(model, lphd, object), Ok(None));
    }
    for object in ["PwrDn", "PwrDn1", "OutOv", "OutOv1"] {
        let expected = if namespace == "REx615 MICS" {
            Ok(None)
        } else {
            Err(IndicationError::Object)
        };
        assert_eq!(supervision_indication(model, lphd, object), expected);
    }
    let (device, software, name) = match namespace {
        "REx615 MICS" => ("REF615", Assigned("X.X"), Absent),
        "ABBIED600:2014" => ("REX640", Assigned("1.3.3"), Assigned("ABBJ1REX640A1")),
        _ => ("REF620", Unassigned, Unassigned),
    };
    assert_eq!(
        (plate.vendor, plate.model),
        (Assigned("ABB"), Assigned(device))
    );
    assert_eq!((plate.software_revision, plate.name), (software, name));
    assert_eq!(plate.location, Unassigned);
    assert_eq!(
        physical_nameplate(model, breaker),
        Err(IndicationError::LogicalNode)
    );

    use openiec61850_scl::information_model::logical_node_status;
    let rex = namespace == "ABBIED600:2014";
    let legacy = namespace == "REx615 MICS";
    for (index, is_breaker) in [(breaker, true), (supervision_node("LLN0"), false)] {
        let mode = logical_node_status(model, index, "Mod").unwrap();
        let value = mode.selected.unwrap();
        assert_eq!((value.label, value.ordinal), ("on", 1));
        assert_eq!(mode.catalog.entry("off").is_some(), legacy || is_breaker);
        assert_eq!(mode.catalog.entry("test").is_some(), legacy || !is_breaker);
        let control =
            openiec61850_scl::information_model::instance_control_catalog(model, index, "Mod")
                .unwrap();
        let selected = control.selected.unwrap();
        assert_eq!(
            (selected.label, selected.ordinal),
            ("direct-with-normal-security", 1)
        );
    }
    let behavior = logical_node_status(model, breaker, "Beh").unwrap();
    let state = behavior.selected.unwrap();
    assert_eq!(
        (state.label, state.ordinal),
        if rex { ("off", 5) } else { ("on", 1) }
    );
    let health = logical_node_status(model, supervision_node("LLN0"), "Health").unwrap();
    assert_eq!(
        health.catalog.entry("Waiting").map(|v| v.ordinal),
        (!rex).then_some(-2)
    );
    assert_eq!(health.catalog.entry("Alarm").unwrap().ordinal, 3);
    if rex {
        assert_eq!(
            logical_node_status(model, breaker, "Health"),
            Err(IndicationError::Object)
        );
    } else {
        assert_eq!(
            logical_node_status(model, breaker, "Health")
                .unwrap()
                .selected
                .unwrap()
                .label,
            "Ok"
        );
    }

    use openiec61850_scl::information_model::{
        breaker_operation_count, integer_extension_indication,
    };
    assert_eq!(
        integer_extension_indication(model, breaker, "SCBR", "InaTmdCnt", namespace),
        Ok(None)
    );
    if legacy {
        assert_eq!(
            breaker_operation_count(model, breaker),
            Err(IndicationError::Object)
        );
        assert_eq!(
            integer_extension_indication(model, breaker, "SCBR", "OpCnt", namespace),
            Ok(None)
        );
    } else {
        let alarm = breaker_supervision_setting(model, breaker, "OpAlmNum").unwrap();
        assert_eq!(
            (alarm.value, alarm.minimum, alarm.maximum),
            (None, Some(0), Some(99999))
        );
        assert_eq!(breaker_operation_count(model, breaker), Ok(None));
    }
    for (name, extension) in [("OpTmOpn", "TmmsOpn"), ("OpTmCls", "TmmsCls")] {
        let reading = if legacy {
            assert_eq!(
                scalar_measurement(model, breaker, name, false),
                Err(IndicationError::Object)
            );
            scalar_measurement_extension(model, breaker, "SCBR", extension, namespace, false)
        } else {
            scalar_measurement(model, breaker, name, false)
        }
        .unwrap();
        let units = reading.units.unwrap();
        assert_eq!(units.unit.unwrap().label, "s");
        assert_eq!(units.multiplier.unwrap().label, "m");
    }
    assert_eq!(
        supervision_indication(model, breaker, "PresAlm"),
        Err(IndicationError::LogicalNode)
    );
    if namespace == "REx615 MICS" {
        assert_eq!(
            supervision_indication(model, breaker, "ColOpn"),
            Err(IndicationError::Object)
        );
    } else {
        for object in ["Blk", "ColOpn"] {
            assert_eq!(supervision_indication(model, breaker, object), Ok(None));
        }
        use openiec61850_scl::information_model::{
            boolean_extension_indication, motor_alarm_delay,
        };
        let motor = supervision_node("SSOPM1");
        let rex = namespace == "ABBIED600:2014";
        let (time, delay, maximum, step) = if rex {
            for name in ["MotOp", "MotAlm"] {
                assert_eq!(supervision_indication(model, motor, name), Ok(None));
            }
            ("TmsChaMot", motor_alarm_delay(model, motor).unwrap(), 60, 1)
        } else {
            assert_eq!(
                motor_alarm_delay(model, motor),
                Err(IndicationError::Object)
            );
            for name in ["SprChaAlm", "SprChaStr", "SprChaStop"] {
                assert_eq!(
                    boolean_extension_indication(model, motor, "SOPM", name, namespace),
                    Ok(None)
                );
            }
            (
                "TmsSprCha",
                integer_extension_setting(model, motor, "SOPM", "SprChaTmms", namespace).unwrap(),
                60000,
                10,
            )
        };
        assert_eq!(
            (delay.value, delay.minimum, delay.maximum, delay.step_size),
            (None, Some(0), Some(maximum), Some(step))
        );
        let units = scalar_measurement_extension(model, motor, "SOPM", time, namespace, false)
            .unwrap()
            .units
            .unwrap();
        assert_eq!(units.unit.unwrap().label, "s");
        let gas = supervision_node("SSIMG1");
        assert_eq!(
            boolean_extension_indication(model, gas, "SIMG", "PresBlk", namespace),
            Ok(None)
        );
        for (name, step) in [("InsAlmTmms", None), ("InsBlkTmms", Some(10))] {
            let delay = integer_extension_setting(model, gas, "SIMG", name, namespace).unwrap();
            assert_eq!(
                (delay.value, delay.minimum, delay.maximum, delay.step_size),
                (None, Some(0), Some(60000), step)
            );
        }
        for object in ["InsAlm", "InsBlk", "PresAlm"] {
            assert_eq!(supervision_indication(model, gas, object), Ok(None));
        }
    }
    check_frequency_stages(model, namespace);
    check_instrument_transformers(model, namespace);
    check_directional_stage(model, namespace);
    check_breaker_failure(model, namespace);
    check_trip_conditioning(model, namespace);
    check_switch_controller(model, namespace);
    if namespace.contains("620") {
        check_recloser(model);
    }
    use openiec61850_scl::information_model::scalar_measurement_extension;
    use openiec61850_scl::information_model::{IndicationError, scalar_measurement};
    let index = |name| {
        model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap()
    };
    if namespace != "ABBIED600:2014" {
        let bands = openiec61850_scl::information_model::scalar_measurement_deadbands(
            model,
            index("FMMXU1"),
            "Hz",
            false,
        )
        .unwrap();
        assert_eq!(bands.db, (namespace == "REx615 MICS").then_some(1000));
    }
    use openiec61850_scl::information_model::{
        complex_deadband_references, scalar_deadband_references,
    };
    let rex = namespace == "ABBIED600:2014";
    let refs =
        complex_deadband_references(model, index("CMMXU1"), "A", "phsA", None, false).unwrap();
    assert_eq!(refs.db_ref, rex.then_some(40.0));
    assert_eq!(refs.zero_db_ref, rex.then_some(40.0));
    let refs = scalar_deadband_references(model, index("FMMXU1"), "Hz", false).unwrap();
    assert_eq!(refs.db_ref, rex.then_some(40.0));
    assert_eq!(refs.zero_db_ref, None);
    for (name, object, db, zero_db) in [
        ("CSMSQI1", "SeqA", 2500, 25),
        ("VSMSQI1", "SeqV", 10000, 250),
    ] {
        use openiec61850_scl::information_model::{
            complex_measurement_deadbands, sequence_type_catalog,
        };
        let node = index(name);
        let catalog = sequence_type_catalog(model, node, object, false).unwrap();
        assert_eq!(catalog.catalog.entry("dir-quad-zero").unwrap().ordinal, 1);
        assert!(catalog.selected.is_none());
        let bands = complex_measurement_deadbands(model, node, object, "c1", None, false).unwrap();
        assert_eq!(bands.db, (namespace == "REx615 MICS").then_some(db));
        let limits = openiec61850_scl::information_model::complex_measurement_range_limits(
            model, node, object, "c1", None, false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            limits.maximum.unwrap().float,
            Some(if object == "SeqA" { 40.0 } else { 4.0 })
        );
        assert_eq!(
            limits.high.unwrap().float,
            (namespace == "REx615 MICS").then_some(1.2)
        );
        assert_eq!(
            limits.high_high.unwrap().float,
            (namespace == "REx615 MICS").then_some(1.4)
        );
        assert_eq!(bands.zero_db, Some(zero_db));
    }
    for (name, object) in [
        ("SECRSYN1", "DifAngClc"),
        ("SECRSYN1", "DifHzClc"),
        ("SECRSYN1", "DifVClc"),
        ("PDNSPTOC1", "ImbNgA"),
    ] {
        let mv = scalar_measurement(model, index(name), object, false).unwrap();
        if object == "DifAngClc" {
            let unit = mv.units.unwrap().unit.unwrap();
            assert_eq!((unit.label, unit.ordinal), ("deg", 9));
        }
    }
    let setting = |object, group| {
        openiec61850_scl::information_model::synchronism_setting(
            model,
            index("SECRSYN1"),
            object,
            core::num::NonZeroU32::new(group).unwrap(),
        )
        .unwrap()
    };
    let rex640 = namespace == "ABBIED600:2014";
    if namespace != "REx615 MICS" {
        use openiec61850_scl::information_model::{
            circuit_supervision_switch, circuit_supervision_threshold,
        };
        use openiec61850_scl::information_model::{local_time_settings, local_time_transition};
        let local = index("GNRLLTIM1");
        let settings = local_time_settings(model, local).unwrap();
        assert_eq!(
            (settings.daylight_enabled, settings.daylight_active),
            (Some(false), None)
        );
        assert_eq!(settings.offset_minutes.value, None);
        assert_eq!(
            (
                settings.offset_minutes.minimum,
                settings.offset_minutes.maximum
            ),
            (Some(-840), Some(840))
        );
        for transition in ["TmChgDT", "TmChgST"] {
            let calendar = local_time_transition(model, local, transition);
            if rex640 {
                assert_eq!(calendar.unwrap().period.unwrap().label, "Year");
            } else {
                assert!(calendar.is_err());
            }
        }
        use openiec61850_scl::information_model::namespaced_node_integer_status;
        let ln_ns = if rex640 { "REx615:2014" } else { "REx620:2015" };
        let modes = |object, ns| {
            openiec61850_scl::information_model::namespaced_node_enum_catalog(
                model,
                index("MMSLPRT1"),
                "LPRT",
                object,
                ns,
            )
        };
        let units = modes(if rex640 { "UntMod" } else { "UnitMod" }, ln_ns).unwrap();
        let primary = &units.catalog.values[1];
        assert_eq!((primary.ordinal, primary.value.as_str()), (1, "Primary"));
        assert_eq!(
            units.selected.map(|v| (v.ordinal, v.label)),
            rex640.then_some((1, "Primary"))
        );
        if rex640 {
            let state = modes("EngSt", ln_ns).unwrap();
            assert_eq!(state.catalog.values[1].value, "Custom");
            assert!(state.selected.is_none());
            assert!(modes("EngSt", "wrong").is_err());
        }
        assert!(modes("SucConn", ln_ns).is_err());
        let counter = |node, object, ns| {
            namespaced_node_integer_status(model, index(node), "LPRT", object, ns)
        };
        for (object, count) in [
            ("SucConn", 14),
            ("ConcCnt", 13),
            ("RxRqCnt", 18),
            ("ActConnCnt", 1),
        ] {
            assert_eq!(
                counter("MMSLPRT1", object, ln_ns).unwrap(),
                rex640.then_some(count)
            );
        }
        for (modern, legacy) in [("CfgErrCnt", "ConfErrCnt"), ("DatSetErrCnt", "DSErrCnt")] {
            let (present, missing) = if rex640 {
                (modern, legacy)
            } else {
                (legacy, modern)
            };
            assert_eq!(counter("GSELPRT1", present, ln_ns).unwrap(), None);
            assert!(counter("GSELPRT1", missing, ln_ns).is_err());
        }
        assert!(counter("GSELPRT1", "SucConn", ln_ns).is_err());
        assert!(counter("MMSLPRT1", "SucConn", "other").is_err());
        let seq = index("SEQSPVC1");
        for (object, low, high, assigned) in [
            ("NgSeqLevA", 0.03, 0.2, Some(0.1)),
            ("NgSeqLevV", 0.03, 0.2, None),
            ("ChgRteA", 0.01, 0.5, Some(0.15)),
            ("ChgRteV", 0.25, 0.9, Some(0.4)),
            ("SealInV", 0.01, 1.0, None),
            ("DeaLinValA", 0.05, 1.0, None),
        ] {
            let setting = circuit_supervision_threshold(model, seq, object).unwrap();
            assert_eq!(setting.value.float, if rex640 { assigned } else { None });
            assert_eq!(
                (setting.minimum.float, setting.maximum.float),
                (Some(low), Some(high))
            );
            assert_eq!(setting.step_size.float, Some(0.01));
        }
        for object in ["ChgRteEna", "EnaSealIn"] {
            assert_eq!(
                circuit_supervision_switch(model, seq, object).unwrap(),
                Some(false)
            );
        }
        assert!(circuit_supervision_threshold(model, seq, "MaxOpA").is_err());
        if !rex640 {
            let cc = index("CCSPVC1");
            for (object, bounds) in [("StrVal", (0.05, 0.2)), ("MaxOpA", (1.0, 5.0))] {
                let setting = circuit_supervision_threshold(model, cc, object).unwrap();
                assert_eq!(
                    (setting.minimum.float, setting.maximum.float),
                    (Some(bounds.0), Some(bounds.1))
                );
            }
            assert!(circuit_supervision_switch(model, cc, "ChgRteEna").is_err());
        }
    }
    let harmonic = index("INRPHAR1");
    let group = core::num::NonZeroU32::MIN;
    use openiec61850_scl::information_model::{
        harmonic_restraint_delay, harmonic_restraint_pickup,
    };
    let threshold = harmonic_restraint_pickup(model, harmonic, group).unwrap();
    let assigned = namespace == "REx615 MICS";
    assert_eq!(threshold.value.float, assigned.then_some(20.0));
    assert_eq!(
        (threshold.minimum.float, threshold.maximum.float),
        (Some(5.0), Some(100.0))
    );
    let second = core::num::NonZeroU32::new(2).unwrap();
    assert_eq!(
        harmonic_restraint_pickup(model, harmonic, second)
            .unwrap()
            .value
            .float,
        None
    );
    for (object, minimum) in [("OpDlTmms", 20), ("RsDlTmms", 0)] {
        let delay = harmonic_restraint_delay(model, harmonic, object, group).unwrap();
        assert_eq!((delay.minimum, delay.maximum), (Some(minimum), Some(60000)));
        assert_eq!(delay.value, assigned.then_some(20));
        let next = harmonic_restraint_delay(model, harmonic, object, second).unwrap();
        assert_eq!(next.value, (assigned && object == "RsDlTmms").then_some(20));
    }
    assert!(harmonic_restraint_pickup(model, index("SECRSYN1"), group).is_err());
    let phases = enum_extension_catalog(model, harmonic, "PHAR", "NumPh", namespace);
    if rex640 {
        let phases = phases.unwrap();
        assert!(phases.selected.is_none());
        assert_eq!(
            phases
                .catalog
                .values
                .iter()
                .map(|v| (v.ordinal, v.value.as_str()))
                .collect::<Vec<_>>(),
            [(1, "1 out of 3"), (2, "2 out of 3")]
        );
    } else {
        assert!(phases.is_err());
    }
    for (object, min, max, step, first) in [
        ("DifAng", 5.0, 90.0, 1.0, 5.0),
        ("DifV", 0.01, 0.5, 0.01, 0.05),
        (
            "DifHz",
            if rex640 { 0.0002 } else { 0.001 },
            0.1,
            if rex640 { 0.0001 } else { 0.001 },
            0.001,
        ),
    ] {
        let a = setting(object, 1);
        assert_eq!(
            (a.minimum.float, a.maximum.float, a.step_size.float),
            (Some(min), Some(max), Some(step))
        );
        assert_eq!(a.value.float, (namespace == "REx615 MICS").then_some(first));
        assert_eq!(setting(object, 2).value.float, None);
    }
    use openiec61850_scl::information_model::{grouped_analogue_extension, overcurrent_setting};
    let efi = index("EFIPTOC1");
    let first = core::num::NonZeroU32::MIN;
    let second = core::num::NonZeroU32::new(2).unwrap();
    use openiec61850_scl::information_model::overcurrent_delay;
    let operate = overcurrent_delay(model, efi, "OpDlTmms", first).unwrap();
    assert_eq!(
        (operate.minimum, operate.maximum, operate.step_size),
        (
            Some(20),
            Some(if rex640 { 300_000 } else { 200_000 }),
            Some(10)
        )
    );
    let assigned = (namespace == "REx615 MICS").then_some(20);
    assert_eq!(operate.value, assigned);
    assert_eq!(
        overcurrent_delay(model, efi, "OpDlTmms", second)
            .unwrap()
            .value,
        None
    );
    let reset = overcurrent_delay(model, efi, "RsDlTmms", first).unwrap();
    assert_eq!(reset.maximum, Some(60000));
    assert_eq!(reset.value, assigned);
    assert_eq!(
        overcurrent_delay(model, efi, "RsDlTmms", second).unwrap(),
        reset
    );
    let (stage, lower) = match namespace {
        "REx615 MICS" => ("NSPTOC1", 20),
        "ABBIED600:2014" => ("DEFHPTOC1", 40),
        _ => ("HAEFPTOC1", 100),
    };
    assert_eq!(
        overcurrent_delay(model, index(stage), "MinOpTmms", first)
            .unwrap()
            .minimum,
        Some(lower)
    );
    use openiec61850_scl::information_model::overcurrent_enum_setting;
    let curve = overcurrent_enum_setting(model, index(stage), "TypRsCrv", first).unwrap();
    assert_eq!(curve.selected, None);
    assert!(
        curve
            .catalog
            .values
            .iter()
            .any(|entry| entry.ordinal == 3 && entry.value == "Inverse Reset")
    );
    assert_eq!(
        curve.catalog.values.iter().any(|entry| entry.ordinal == -1),
        namespace == "REx615 MICS"
    );
    if namespace != "REx615 MICS" {
        let direction_node = if rex640 { "DEFHPTOC1" } else { "DEFLPTOC3" };
        let dir = overcurrent_enum_setting(model, index(direction_node), "DirMod", second).unwrap();
        assert_eq!(dir.selected, None);
        assert!(
            dir.catalog
                .values
                .iter()
                .any(|entry| entry.ordinal == 3 && entry.value == "Reverse")
        );
    }
    use openiec61850_scl::information_model::enum_extension_catalog;
    let inspect = |node, object, ns| enum_extension_catalog(model, index(node), "PTOC", object, ns);
    let phases = inspect("PHIPTOC1", "NumPh", namespace).unwrap();
    assert!(phases.selected.is_none());
    assert_eq!(
        phases.catalog.values.len(),
        if namespace.starts_with("REx620") {
            6
        } else {
            3
        }
    );
    let signal = inspect("EFIPTOC1", "AResSigSel", namespace).unwrap();
    assert_eq!(signal.catalog.entry("Calculated Io").unwrap().ordinal, 2);
    assert!(signal.selected.is_none());
    let mode = inspect("EFLPTOC1", "AMeasMod", namespace).unwrap();
    assert_eq!(
        mode.catalog.values.len(),
        if rex640 {
            3
        } else if namespace == "REx615 MICS" {
            4
        } else {
            5
        }
    );
    assert_eq!(
        mode.selected.map(|entry| (entry.label, entry.ordinal)),
        (namespace == "REx615 MICS").then_some(("DFT", 2))
    );
    assert_eq!(
        inspect("PHIPTOC1", "NumPh", "wrong"),
        Err(IndicationError::Attribute("dataNs"))
    );
    use openiec61850_scl::information_model::{
        integer_extension_setting, synchronism_live_dead_mode,
    };
    let rsyn = index("SECRSYN1");
    let live = synchronism_live_dead_mode(model, rsyn, first).unwrap();
    assert!(live.selected.is_none());
    assert_eq!(live.catalog.entry("Off").unwrap().ordinal, -1);
    assert_eq!(
        live.catalog.entry("Live Line, Dead Bus").unwrap().ordinal,
        2
    );
    assert_eq!(
        synchronism_live_dead_mode(model, efi, first),
        Err(IndicationError::LogicalNode)
    );
    let sync = enum_extension_catalog(
        model,
        rsyn,
        "RSYN",
        if rex640 { "SynChkMod" } else { "OpModSC" },
        namespace,
    )
    .unwrap();
    assert_eq!(
        sync.selected.map(|e| (e.label, e.ordinal)),
        (namespace == "REx615 MICS").then_some(("Synchronous", 2))
    );
    let ctl = enum_extension_catalog(model, rsyn, "RSYN", "OpModCtl", namespace).unwrap();
    assert_eq!(ctl.catalog.entry("Command").unwrap().ordinal, 2);
    for (object, max, assigned) in [
        ("EnTmms", 60000, Some(100)),
        ("MinSynTmms", 60000, None),
        ("MaxSynTmms", 6_000_000, Some(2000)),
    ] {
        let time = integer_extension_setting(model, rsyn, "RSYN", object, namespace).unwrap();
        assert_eq!(time.maximum, Some(max));
        assert_eq!(time.step_size, Some(10));
        assert_eq!(
            time.value,
            if namespace == "REx615 MICS" {
                assigned
            } else {
                None
            }
        );
    }
    assert_eq!(
        integer_extension_setting(model, rsyn, "RSYN", "EnTmms", "other"),
        Err(IndicationError::Attribute("dataNs"))
    );
    use openiec61850_scl::information_model::boolean_extension_setting;
    if namespace != "REx615 MICS" {
        for group in [first, second] {
            assert_eq!(
                boolean_extension_setting(model, rsyn, "RSYN", "VSrcSw", namespace, group).unwrap(),
                Some(rex640)
            );
        }
        let stage = if rex640 { "DEFHPTOC1" } else { "DEFLPTOC3" };
        assert_eq!(
            boolean_extension_setting(model, index(stage), "PTOC", "EnaVLim", namespace, first)
                .unwrap(),
            None
        );
        assert_eq!(
            boolean_extension_setting(model, rsyn, "RSYN", "VSrcSw", "other", first),
            Err(IndicationError::Attribute("dataNs"))
        );
    }
    use openiec61850_scl::information_model::grouped_integer_extension;
    if namespace != "REx615 MICS" {
        let (node, averages) = if rex640 {
            ("VSQVUB2", ["VUnb3sAv", "VUnb10mAv"])
        } else {
            ("VSQVUB1", ["VUnb3sMn", "VUnb10mMn"])
        };
        check_thermal_protection(model, index("T1PTTR1"), namespace, rex640);
        check_voltage_unbalance(model, index(node), namespace, averages);
        check_voltage_variation(model, index("PH1QVVR1"), namespace);
        for (object, min, max, step) in [
            ("Dip3Tmms", 2000, 60000, 10),
            ("Swl3Tmms", 2000, 60000, 10),
            ("Intr3Tmms", 2000, 60000, 10),
            ("MaxDurTmms", 100, 3_600_000, 100),
        ] {
            let time = grouped_integer_extension(
                model,
                index("PH1QVVR1"),
                "QVVR",
                object,
                namespace,
                first,
            )
            .unwrap();
            assert_eq!(
                (time.value, time.minimum, time.maximum, time.step_size),
                (None, Some(min), Some(max), Some(step))
            );
            let profile = openiec61850_scl::information_model::integer_extension_with_units(
                model,
                index("PH1QVVR1"),
                "QVVR",
                object,
                namespace,
                Some(first),
            )
            .unwrap();
            assert_eq!(profile.setting, time);
            assert!(profile.units.is_none());
        }
        let voltage_memory = grouped_integer_extension(
            model,
            index("DPHHRDIR1"),
            "RDIR",
            "VMemTmms",
            namespace,
            second,
        )
        .unwrap();
        assert_eq!(voltage_memory.maximum, Some(3000));
        let multiplier =
            grouped_integer_extension(model, index("T1PTTR1"), "PTTR", "AMult", namespace, first)
                .unwrap();
        assert_eq!((multiplier.minimum, multiplier.maximum), (Some(1), Some(5)));
    }
    assert_eq!(
        grouped_integer_extension(model, rsyn, "RSYN", "EnTmms", namespace, first),
        Err(IndicationError::Attribute("setVal"))
    );
    use openiec61850_scl::information_model::grouped_enum_extension_catalog;
    let ptrc = if namespace.starts_with("REx620") {
        "FRPTRC2"
    } else {
        "FRPTRC1"
    };
    let freq =
        grouped_enum_extension_catalog(model, index(ptrc), "PTRC", "OpModProHz", namespace, first)
            .unwrap();
    assert_eq!(freq.catalog.entry("Freq<").unwrap().ordinal, 1);
    assert_eq!(freq.catalog.entry("df/dt").unwrap().ordinal, 3);
    assert!(freq.selected.is_none());
    assert_eq!(
        grouped_enum_extension_catalog(model, index(ptrc), "PTRC", "OpModProHz", "other", first),
        Err(IndicationError::Attribute("dataNs"))
    );
    assert_eq!(
        grouped_enum_extension_catalog(model, index("PHIPTOC1"), "PTOC", "NumPh", namespace, first),
        Err(IndicationError::Attribute("setVal"))
    );
    if namespace != "REx615 MICS" {
        for (class, node, object, label, ordinal) in [
            (
                "RDIR",
                if rex640 { "DEFHRDIR1" } else { "DEFLRDIR3" },
                "OpModEF",
                "IoCos",
                3,
            ),
            (
                "PTUV",
                if rex640 { "PHPTUV2" } else { "PHPTUV3" },
                "TypTmRs",
                "Decrease Op timer",
                2,
            ),
        ] {
            let setting = grouped_enum_extension_catalog(
                model,
                index(node),
                class,
                object,
                namespace,
                second,
            )
            .unwrap();
            assert_eq!(setting.catalog.entry(label).unwrap().ordinal, ordinal);
            assert!(setting.selected.is_none());
        }
    }
    use openiec61850_scl::information_model::{
        ProtectionComponent, protection_signal, voltage_protection_delay, voltage_protection_pickup,
    };
    let legacy = namespace == "REx615 MICS";
    let stages = if legacy {
        ["PHPTUV1", "ROVPTOV1"]
    } else if rex640 {
        ["PHPTUV2", "PHPTOV2"]
    } else {
        ["PHPTUV3", "PHPTOV3"]
    };
    for (under, name) in [(true, stages[0]), (false, stages[1])] {
        let node = index(name);
        let pickup = voltage_protection_pickup(model, node, first).unwrap();
        assert_eq!(
            pickup.value.float,
            legacy.then_some(if under { 0.9 } else { 0.03 })
        );
        assert_eq!(
            pickup.maximum.float,
            Some(if under {
                1.2
            } else if legacy {
                1.0
            } else {
                1.6
            })
        );
        let delay = voltage_protection_delay(model, node, "OpDlTmms", first).unwrap();
        assert_eq!(
            delay.minimum,
            Some(if under {
                if rex640 { 20 } else { 60 }
            } else {
                40
            })
        );
        assert_eq!(delay.value, legacy.then_some(if under { 60 } else { 40 }));
        assert_eq!(
            voltage_protection_delay(model, node, "OpDlTmms", second)
                .unwrap()
                .value,
            None
        );
        let reset = voltage_protection_delay(model, node, "RsDlTmms", second).unwrap();
        assert_eq!(reset.value, legacy.then_some(20));
        for obj in ["Str", "Op"] {
            let phase = protection_signal(model, node, obj, ProtectionComponent::PhaseA).unwrap();
            assert_eq!(phase.is_some(), under || !legacy);
            let general = protection_signal(model, node, obj, ProtectionComponent::General)
                .unwrap()
                .unwrap();
            assert_eq!(general.direction.is_some(), obj == "Str");
        }
    }
    let pickup = overcurrent_setting(model, efi, "StrVal", first).unwrap();
    let multiplier = |namespace, group| {
        grouped_analogue_extension(model, efi, "PTOC", "StrValMult", namespace, group)
    };
    let mult = multiplier(namespace, first).unwrap();
    assert_eq!(
        (
            pickup.minimum.float,
            pickup.maximum.float,
            pickup.step_size.float
        ),
        (Some(1.0), Some(40.0), Some(0.01))
    );
    assert_eq!(
        (mult.minimum.float, mult.maximum.float, mult.step_size.float),
        (Some(0.8), Some(10.0), Some(0.1))
    );
    for value in [pickup.value, mult.value] {
        assert_eq!(value.float, (namespace == "REx615 MICS").then_some(1.0));
    }
    assert_eq!(multiplier(namespace, second).unwrap().value.float, None);
    assert_eq!(
        multiplier("other", first),
        Err(IndicationError::Attribute("dataNs"))
    );
    assert_eq!(
        overcurrent_setting(model, efi, "StrValMult", first),
        Err(IndicationError::Object)
    );
    if namespace != "REx615 MICS" {
        let time = overcurrent_setting(model, index("DEFLPTOC1"), "TmMult", first).unwrap();
        assert_eq!(time.minimum.float, Some(if rex640 { 0.025 } else { 0.05 }));
        assert_eq!(
            time.step_size.float,
            Some(if rex640 { 0.005 } else { 0.01 })
        );
    }
    let duration =
        |ns| scalar_measurement_extension(model, index("EFIPTOC1"), "PTOC", "StrDur", ns, false);
    let duration_value = duration(namespace).unwrap();
    assert_eq!(duration_value.magnitudes.magnitude, Default::default());
    assert!(duration_value.units.is_some());
    assert_eq!(
        duration("wrong namespace"),
        Err(IndicationError::Attribute("dataNs"))
    );
    assert_eq!(
        scalar_measurement(model, index("PDNSPTOC1"), "DifAngClc", false),
        Err(IndicationError::LogicalNode)
    );
}
#[test]
#[ignore = "requires OPENIEC61850_REF620_CID pointing to the external ZS1REF620A1.cid export"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn ref620_protection_measurements_from_original_cid() {
    use openiec61850_scl::information_model::{
        VectorAttribute, complex_measurement_units, complex_measurement_vector,
        declared_measurement_components,
    };
    let input = std::fs::read(std::env::var_os("OPENIEC61850_REF620_CID").unwrap()).unwrap();
    let model = openiec61850_scl::instance_model::generate(
        &input,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let recorder = model
        .logical_nodes
        .iter()
        .position(|node| node.name == "FLTRFRC1")
        .unwrap();
    check_voltage_reset_curves(&model, ["PHPTUV3", "PHPTOV3"], &[1, 2, 3]);
    check_recorder_catalogs(&model, recorder, 5, "ProFcn", 214, None);
    check_frequency_mode_catalog(&model, "LSHDPTRC6", "LodShdMod");
    check_direction_catalogs(
        &model,
        &[
            ("MFADPSDE1", "PSDE"),
            ("INTRPTEF1", "PTEF"),
            ("EFPADM2", "PADM"),
            ("DEFLPTOC3", "PTOC"),
        ],
    );
    let cc = model
        .logical_nodes
        .iter()
        .position(|node| node.name == "CCSPVC1")
        .unwrap();
    let components: Vec<_> = declared_measurement_components(&model, cc, "DifAClc", false)
        .unwrap()
        .map(|component| (component.name, component.count))
        .collect();
    assert_eq!(components, [("res", None)]);
    let vector =
        |model: &openiec61850_scl::instance_model::InstanceModel, node, part, index, attr| {
            complex_measurement_vector(model, node, "DifAClc", part, index, attr, false)
        };
    let measured = vector(&model, cc, "res", None, VectorAttribute::Measured)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            measured.magnitude.float,
            measured.magnitude.integer,
            measured.angle
        ),
        (None, None, None)
    );
    assert!(
        complex_measurement_units(&model, cc, "DifAClc", "res", None, false)
            .unwrap()
            .is_some()
    );
    assert!(
        vector(&model, cc, "res", None, VectorAttribute::Instantaneous)
            .unwrap()
            .is_none()
    );
    assert!(vector(&model, cc, "phsA", None, VectorAttribute::Measured).is_err());
    assert!(vector(&model, cc, "res", Some(0), VectorAttribute::Measured).is_err());
    assert!(vector(&model, recorder, "res", None, VectorAttribute::Measured).is_err());
    let duration = openiec61850_scl::information_model::namespaced_node_scalar_measurement(
        &model,
        recorder,
        "RFRC",
        "StrDur",
        "REx620:2015",
        false,
    )
    .unwrap();
    assert_eq!(duration.measurement.magnitudes.magnitude.float, None);
    assert!(duration.measurement.units.is_some());
    assert!(duration.scaling.is_none());
    let stamp = openiec61850_scl::information_model::namespaced_node_quality_time(
        &model,
        recorder,
        "RFRC",
        "StrDur",
        "REx620:2015",
    )
    .unwrap();
    assert_eq!((stamp.quality_bits, stamp.timestamp), (None, None));
    assert!(
        openiec61850_scl::information_model::namespaced_node_scalar_measurement(
            &model, recorder, "RFRC", "StrDur", "other", false
        )
        .is_err()
    );

    let index = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "CSMSQI1")
        .unwrap();
    assert!(matches!(
        openiec61850_scl::information_model::sequence_supervision(
            &model,
            index,
            "SeqA",
            "ABBIED600:2014"
        ),
        Err(openiec61850_scl::information_model::IndicationError::Object)
    ));
    let meter = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "PEMMTR1")
        .unwrap();
    assert!(matches!(
        openiec61850_scl::information_model::energy_pulse_configuration(
            &model,
            meter,
            "ABBIED600:2014"
        ),
        Err(openiec61850_scl::information_model::IndicationError::Object)
    ));
    use openiec61850_scl::information_model::nameplate_time_transition;
    let clock = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "GNRLLTIM1")
        .unwrap();
    let namespace = "REx620 MICS:2015>IEC 61850-7-4:2003";
    let nameplate = "ABBIED600_LPL_LD0_LTIM";
    for transition in ["TmChgDT", "TmChgST"] {
        assert_eq!(
            nameplate_time_transition(&model, clock, transition, namespace, nameplate)
                .unwrap()
                .hour,
            None
        );
    }
    assert!(nameplate_time_transition(&model, clock, "TmChgDT", namespace, "other").is_err());
    let assigned = std::str::from_utf8(&input).unwrap()
        .replace(r#"<DOI name="DifAClc" desc="IDIFF">"#, r#"<DOI name="DifAClc" desc="IDIFF"><SDI name="res"><SDI name="cVal"><SDI name="mag"><DAI name="f"><Val>0.625</Val></DAI></SDI></SDI></SDI>"#)
        .replace(r#"<DA name="hrDT" bType="INT8U" fc="EX" />"#, r#"<DA name="hrDT" bType="INT8U" fc="EX"><Val>2</Val></DA>"#)
        .replace(r#"<DA name="hrST" bType="INT8U" fc="EX" />"#, r#"<DA name="hrST" bType="INT8U" fc="EX"><Val>3</Val></DA>"#);
    let assigned = openiec61850_scl::instance_model::generate(
        assigned.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let measured = vector(&assigned, cc, "res", None, VectorAttribute::Measured)
        .unwrap()
        .unwrap();
    assert_eq!(measured.magnitude.float, Some(0.625));
    for (transition, hour) in [("TmChgDT", 2), ("TmChgST", 3)] {
        let calendar =
            nameplate_time_transition(&assigned, clock, transition, namespace, nameplate).unwrap();
        assert_eq!(calendar.hour, Some(hour));
        assert_eq!(calendar.minute, None);
    }
    check_energy_channels(&model, "REx620 MICS:2015>IEC 61850-7-4:2003", 32);
    check_operating_time_monitor(&model, "REx620:2015", None);
    check_load_profile(&model, "REx620:2015", None, 12);
    check_recorder_storage(&model, "REx620 MICS:2015>IEC 61850-7-4:2003", None);
    check_protection_measurements(&model, "REx620 MICS:2015>IEC 61850-7-4:2003");
}
#[test]
#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
fn group_chain_resolves_long_local_paths_and_only_requires_unique_visited_devices() {
    use openiec61850_scl::information_model::{DeviceGroupChainEnd, device_group_chain};
    let mut devices = String::new();
    for index in 0..256 {
        let link = if index == 255 {
            String::new()
        } else {
            format!(
                r#"<DOI name="GrRef"><DAI name="setSrcRef"><Val>@D{}</Val></DAI></DOI>"#,
                index + 1
            )
        };
        devices.push_str(&format!(r#"<LDevice inst="D{index}"><LN0 lnClass="LLN0" inst="" lnType="L">{link}</LN0></LDevice>"#));
    }
    let source = format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"><Header id="groups"/><IED name="I"><AccessPoint name="AP"><Server>{devices}</Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="L" lnClass="LLN0"><DO name="GrRef" type="org"/></LNodeType><DOType id="org" cdc="ORG"><DA name="setSrcRef" bType="ObjRef" fc="SP"/></DOType></DataTypeTemplates></SCL>"#
    );
    let mut model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let chain = device_group_chain(&model, 0).unwrap();
    assert_eq!(chain.logical_nodes, (0..256).collect::<Vec<_>>());
    assert_eq!(chain.end, DeviceGroupChainEnd::Unassigned);
    let devices = &mut model.runtime.ieds[0].access_points[0].logical_devices;
    devices.push(devices[100].clone());
    assert!(device_group_chain(&model, 0).is_err());
    assert_eq!(
        device_group_chain(&model, 101).unwrap().logical_nodes.len(),
        155
    );
}

#[test]
#[ignore = "requires OPENIEC61850_REX640_CID pointing to the external ZX2REX640A1.cid export"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn rex640_protection_measurements_from_original_cid() {
    let input = std::fs::read(std::env::var_os("OPENIEC61850_REX640_CID").unwrap()).unwrap();
    let model = openiec61850_scl::instance_model::generate(
        &input,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    check_voltage_reset_curves(&model, ["PHPTUV2", "PHPTOV2"], &[1, 2]);
    use openiec61850_scl::information_model::{
        DeviceGroupReference, InitialAttribute, device_group_reference,
    };
    let lln0 = |ld: &str| {
        model
            .logical_nodes
            .iter()
            .position(|n| n.name == "LLN0" && n.logical_device_inst == ld)
            .unwrap()
    };
    let parent = lln0("LD0");
    assert_eq!(
        device_group_reference(&model, parent).unwrap(),
        InitialAttribute::Absent
    );
    assert!(
        !device_group_chain(&model, parent)
            .unwrap()
            .has_resolved_parent()
    );
    for device in ["CTRL", "DR"] {
        let child = model
            .logical_nodes
            .iter()
            .position(|n| n.name != "LLN0" && n.logical_device_inst == device)
            .unwrap();
        assert_eq!(
            device_group_reference(&model, child).unwrap(),
            InitialAttribute::Assigned(DeviceGroupReference {
                reference: "@LD0",
                local_lln0: Some(parent)
            })
        );
        assert!(
            device_group_chain(&model, child)
                .unwrap()
                .has_resolved_parent()
        );
    }
    let mut edited = model.clone();
    let child = lln0("CTRL");
    let entry = |m: &mut openiec61850_scl::instance_model::InstanceModel,
                 owner: usize,
                 value: Option<&str>| {
        let setting = m.logical_nodes[owner]
            .data_objects
            .iter_mut()
            .find(|d| d.name == "GrRef")
            .unwrap()
            .overrides
            .iter_mut()
            .find(|a| a.path[0].name == "setSrcRef")
            .unwrap();
        if let Some(value) = value {
            setting.values[0].lexical = value.into();
        } else {
            setting.values.clear();
        }
    };
    use openiec61850_scl::information_model::{DeviceGroupChainEnd as End, device_group_chain};
    let dr = lln0("DR");
    let start = model
        .logical_nodes
        .iter()
        .position(|n| n.name != "LLN0" && n.logical_device_inst == "DR")
        .unwrap();
    entry(&mut edited, dr, Some("@CTRL"));
    let path = device_group_chain(&edited, start).unwrap();
    assert_eq!(path.logical_nodes, [dr, child, parent]);
    assert_eq!(path.end, End::Absent);
    for (reference, repeated) in [("@DR", dr), ("@CTRL", child)] {
        entry(&mut edited, child, Some(reference));
        let path = device_group_chain(&edited, start).unwrap();
        assert_eq!(path.logical_nodes, [dr, child]);
        assert_eq!(path.end, End::Cycle(repeated));
    }
    entry(&mut edited, child, Some("@Missing"));
    assert!(device_group_reference(&edited, child).is_err());
    assert!(device_group_chain(&edited, start).is_err());
    // Exercise both ends of the local LD instance name grammar with an actual target.
    let target_name = format!("0_{}", "a".repeat(62));
    let target_ref = format!("@{target_name}");
    for node in &mut edited.logical_nodes {
        if node.logical_device_inst == "LD0" {
            node.logical_device_inst.clone_from(&target_name);
        }
    }
    let device = edited.runtime.ieds[0].access_points[0]
        .logical_devices
        .iter_mut()
        .find(|ld| ld.inst == "LD0")
        .unwrap();
    device.inst.clone_from(&target_name);
    entry(&mut edited, child, Some(&target_ref));
    assert_eq!(
        device_group_chain(&edited, start).unwrap().logical_nodes,
        [dr, child, parent]
    );
    for reference in ["@_LD", "@", &format!("{target_ref}x"), "@LD0/LLN0"] {
        entry(&mut edited, child, Some(reference));
        assert_eq!(
            device_group_chain(&edited, start).unwrap().end,
            End::OtherReference(reference)
        );
    }
    entry(&mut edited, child, Some("OtherLD/LLN0"));
    assert_eq!(
        device_group_reference(&edited, child).unwrap(),
        InitialAttribute::Assigned(DeviceGroupReference {
            reference: "OtherLD/LLN0",
            local_lln0: None
        })
    );
    assert_eq!(
        device_group_chain(&edited, start).unwrap().end,
        End::OtherReference("OtherLD/LLN0")
    );
    entry(&mut edited, child, None);
    assert_eq!(
        device_group_reference(&edited, child).unwrap(),
        InitialAttribute::Unassigned
    );
    assert_eq!(
        device_group_chain(&edited, start).unwrap().end,
        End::Unassigned
    );
    check_frequency_mode_catalog(&model, "FRPTRC1", "OpModProHz");
    check_direction_catalogs(&model, &[("DEFHPTOC1", "PTOC")]);
    let recorder = model
        .logical_nodes
        .iter()
        .position(|node| node.name == "FLTRFRC1")
        .unwrap();
    check_recorder_catalogs(&model, recorder, 3, "ProFcn2", 5, Some("External"));
    let duration = openiec61850_scl::information_model::namespaced_node_scalar_measurement(
        &model,
        recorder,
        "RFRC",
        "StrDur",
        "REx615:2014",
        false,
    )
    .unwrap();
    assert_eq!(duration.measurement.magnitudes.magnitude.float, Some(100.0));
    assert!(duration.measurement.units.is_some());
    assert!(duration.scaling.is_none());
    let stamp = openiec61850_scl::information_model::namespaced_node_quality_time(
        &model,
        recorder,
        "RFRC",
        "StrDur",
        "REx615:2014",
    )
    .unwrap();
    assert_eq!((stamp.quality_bits, stamp.timestamp), (None, None));
    assert!(
        openiec61850_scl::information_model::namespaced_node_scalar_measurement(
            &model, recorder, "RFRC", "StrDur", "other", false
        )
        .is_err()
    );

    use openiec61850_scl::information_model::{voltage_unbalance_record, voltage_variation_record};
    let index = |name: &str| {
        model
            .logical_nodes
            .iter()
            .position(|ln| ln.name == name)
            .unwrap()
    };
    use openiec61850_scl::information_model::{
        SwitchgearCharacteristic::*, switchgear_characteristic, switchgear_operation_count,
    };
    let breaker = index("CBXCBR1");
    use openiec61850_scl::information_model::integer_extension_with_units;
    let pulse = |group| {
        integer_extension_with_units(
            &model,
            index("CBCSWI1"),
            "CSWI",
            "ItlPlsTm",
            "ABBIED600:2014",
            group,
        )
    };
    let shared = pulse(None).unwrap();
    assert_eq!(
        (
            shared.setting.value,
            shared.setting.minimum,
            shared.setting.maximum,
            shared.setting.step_size
        ),
        (None, Some(1), Some(10), Some(1))
    );
    assert_eq!(shared.units.unwrap().unit.unwrap().label, "s");
    assert!(pulse(Some(core::num::NonZeroU32::MIN)).is_err());
    let capability =
        switchgear_characteristic(&model, breaker, BreakerOperatingCapability).unwrap();
    assert_eq!(capability.selected, None);
    assert_eq!(capability.catalog.values.len(), 7);
    assert_eq!(capability.catalog.values[6].ordinal, 7);
    assert_eq!(capability.catalog.values[6].value, "more");
    assert_eq!(switchgear_operation_count(&model, breaker).unwrap(), None);
    use openiec61850_scl::information_model::{
        InitialAttribute::{Absent, Unassigned},
        SwitchgearControlState, switchgear_control_state,
    };
    let initial_state = SwitchgearControlState {
        local: Unassigned,
        opening_blocked: Unassigned,
        closing_blocked: Unassigned,
        updates_blocked: Absent,
    };
    assert_eq!(
        switchgear_control_state(&model, breaker).unwrap(),
        initial_state
    );
    for name in ["P3SDXSWI1", "P3SDXSWI2", "P3SEXSWI1", "P3SEXSWI2"] {
        for field in [SwitchType, SwitchOperatingCapability] {
            let status = switchgear_characteristic(&model, index(name), field).unwrap();
            assert_eq!(status.catalog.values.len(), 4);
            assert_eq!(status.selected, None);
        }
        assert_eq!(
            switchgear_operation_count(&model, index(name)).unwrap(),
            None
        );
        assert_eq!(
            switchgear_control_state(&model, index(name)).unwrap(),
            initial_state
        );
    }
    use openiec61850_scl::information_model::{
        ChannelTraffic, channel_rate_limit, enum_extension_catalog,
    };
    use openiec61850_scl::information_model::{fault_recorder_enum_setting, scalar_measurement};
    let ns = "REx615:2014";
    use openiec61850_scl::information_model::{
        namespaced_node_analogue_setting, namespaced_node_boolean_setting,
        namespaced_node_integer_setting,
    };
    for (name, expected) in [
        ("BayNam", Some("REX640")),
        ("DevRev", Some("1")),
        ("CfgNam", None),
    ] {
        assert_eq!(
            openiec61850_scl::information_model::namespaced_node_string_setting(
                &model,
                index("LINF1"),
                "LINF",
                name,
                ns,
                core::num::NonZeroU32::MIN
            )
            .unwrap(),
            expected
        );
    }
    let device = index("LDEV1");
    for object in ["WrmStrDet", "DevWrnSt", "DevFailSt", "WrmStrCmd"] {
        assert_eq!(
            openiec61850_scl::information_model::namespaced_node_boolean_status(
                &model, device, "LDEV", object, ns
            )
            .unwrap(),
            None
        );
    }
    let group = core::num::NonZeroU32::MIN;
    let level =
        namespaced_node_integer_setting(&model, device, "LDEV", "DigVLev", ns, group).unwrap();
    assert_eq!(
        (level.value, level.minimum, level.maximum, level.step_size),
        (Some(86), Some(16), Some(176), Some(2))
    );
    let saturation =
        namespaced_node_analogue_setting(&model, device, "LDEV", "ACrvSatPt", ns, group).unwrap();
    assert_eq!(
        (
            saturation.minimum.float,
            saturation.maximum.float,
            saturation.step_size.float
        ),
        (Some(10.0), Some(50.0), Some(1.0))
    );
    assert_eq!(
        namespaced_node_boolean_setting(&model, device, "LDEV", "HzAdpEna", ns, group).unwrap(),
        Some(false)
    );
    assert!(
        namespaced_node_integer_setting(&model, device, "LDEV", "DigVLev", "other", group).is_err()
    );
    for channel in ["RCHLCCH1", "SCHLCCH1", "SCHLCCH2", "SCHLCCH3"] {
        let node = index(channel);
        for traffic in [
            ChannelTraffic::Goose,
            ChannelTraffic::SampledValues,
            ChannelTraffic::Unicast,
            ChannelTraffic::Default,
        ] {
            let profile = channel_rate_limit(&model, node, traffic, ns).unwrap();
            assert_eq!((profile.count, profile.alarm), (None, None));
            if traffic == ChannelTraffic::Unicast {
                assert!(profile.bandwidth.is_none());
            } else {
                let bandwidth = profile.bandwidth.unwrap();
                assert_eq!(
                    (
                        bandwidth.minimum.float,
                        bandwidth.maximum.float,
                        bandwidth.step_size.float
                    ),
                    (Some(0.512), Some(90.0), Some(0.016))
                );
            }
        }
        let filter = enum_extension_catalog(&model, node, "LCCH", "FilMod", ns).unwrap();
        assert_eq!(filter.catalog.values[3].value, "GOOSE and SMV");
    }
    assert!(channel_rate_limit(&model, index("RCHLCCH1"), ChannelTraffic::Goose, "wrong").is_err());
    assert!(channel_rate_limit(&model, index("HMILCCH1"), ChannelTraffic::Goose, ns).is_err());
    use openiec61850_scl::information_model::{
        boolean_extension_indication, scalar_measurement_extension, string_extension_indication,
    };
    use openiec61850_scl::information_model::{clock_synchronization, peer_delay};
    use openiec61850_scl::information_model::{
        namespaced_node_string_status, string_extension_setting,
    };
    let port = index("SCHLCCH6");
    let port_name = |ns| string_extension_indication(&model, port, "LCCH", "PrtNam1", ns);
    assert_eq!(port_name("REx615:2014").unwrap(), Some("SFP not inserted"));
    assert!(port_name("ABBIED600:2014").is_err());
    for (name, unit, multiplier) in [
        ("PrtTmp1", "°C", None),
        ("PrtVol1", "V", None),
        ("BiasAmp1", "A", Some("m")),
        ("MeasTxPwr1", "W", Some("m")),
        ("MeasRxPwr1", "W", Some("m")),
    ] {
        let measurement =
            scalar_measurement_extension(&model, port, "LCCH", name, "REx615:2014", false).unwrap();
        let units = measurement.units.unwrap();
        assert_eq!(units.unit.unwrap().label, unit);
        assert_eq!(units.multiplier.map(|value| value.label), multiplier);
        assert_eq!(measurement.magnitudes.magnitude.float, None);
    }
    for name in [
        "XCVRDetSt1",
        "RxPwrAlm1",
        "TxPwrAlm1",
        "PrtVolAlm1",
        "PrtTmpAlm1",
    ] {
        assert_eq!(
            boolean_extension_indication(&model, port, "LCCH", name, "REx615:2014").unwrap(),
            None
        );
    }
    for name in ["HwId", "TestStaId"] {
        assert_eq!(
            string_extension_indication(&model, index("SGLINF1"), "LINF", name, "ABBIED600:2014")
                .unwrap(),
            None
        );
    }
    let clock_settings =
        |object, ns| string_extension_setting(&model, index("GNRLLTIM1"), "LTIM", object, ns);
    assert_eq!(
        clock_settings("TmSys", "ABBIED600:2014").unwrap(),
        Some("09:17:34")
    );
    assert_eq!(
        clock_settings("DateSys", "ABBIED600:2014").unwrap(),
        Some("2010-03-20 ")
    );
    assert!(clock_settings("TmSys", "other").is_err());
    let client =
        |object, ns| namespaced_node_string_status(&model, index("MMSLPRT1"), "LPRT", object, ns);
    for object in ["CliIP1", "CliIP2", "CliIP3", "CliIP4", "CliIP5"] {
        assert_eq!(client(object, "REx615:2014").unwrap(), None);
    }
    assert!(client("CliIP6", "REx615:2014").is_err());
    assert!(client("CliIP1", "wrong").is_err());
    let clock = index("GNRLLTMS1");
    let status = clock_synchronization(&model, clock).unwrap();
    assert_eq!(status.accuracy, None);
    assert!(status.synchronization.selected.is_none());
    assert!(status.source_type.selected.is_none());
    let sync = &status.synchronization.catalog.values[1];
    assert_eq!((sync.ordinal, sync.value.as_str()), (2, "LocalAreaClock"));
    let ptp = &status.source_type.catalog.values[2];
    assert_eq!((ptp.ordinal, ptp.value.as_str()), (3, "PTP"));
    for port in ["SCH1LTTP1", "SCH1LTTP2", "SCH1LTTP3"] {
        let delay = peer_delay(&model, index(port)).unwrap();
        assert_eq!(delay.initial_ns, None);
        assert_eq!(delay.limit_ns.value, Some(100));
        assert_eq!(
            (delay.limit_ns.minimum, delay.limit_ns.maximum),
            (Some(10), Some(1000))
        );
    }
    assert!(peer_delay(&model, clock).is_err());
    assert!(clock_synchronization(&model, index("SCH1LTTP1")).is_err());
    let recorder = index("FLTRFRC1");
    for (object, first_ordinal) in [("TrgSet", 0), ("AMeasMod", 1)] {
        let setting = fault_recorder_enum_setting(&model, recorder, object).unwrap();
        assert_eq!(setting.catalog.values.len(), 3);
        assert_eq!(setting.catalog.values[0].ordinal, first_ordinal);
        assert!(setting.selected.is_none());
        assert!(fault_recorder_enum_setting(&model, index("FLTRFRC2"), object).is_err());
    }
    for name in ["FLTRFRC1", "FLTRFRC2", "FLTRFRC3"] {
        assert!(scalar_measurement(&model, index(name), "HzRteChg", false).is_ok());
    }
    let node = index("QVV1RQRC1");
    let record = voltage_variation_record(&model, node, "ABBIED600:2014").unwrap();
    assert_eq!(record.event_type.catalog.values.len(), 8);
    let event = record.event_type.selected.unwrap();
    assert_eq!((event.ordinal, event.label), (6, "Dip + Int"));
    assert_eq!(
        record.duration.map(|v| v.float),
        [Some(2.74), Some(2.735), Some(54.445)]
    );
    assert!(voltage_variation_record(&model, node, "wrong").is_err());
    let node = index("QVU1RQRC2");
    let record = voltage_unbalance_record(&model, node, "ABBIED600:2014").unwrap();
    assert_eq!(
        (record.maximum.float, record.duration.float),
        (Some(2.95), Some(3.0))
    );
    assert!(voltage_variation_record(&model, node, "ABBIED600:2014").is_err());
    use openiec61850_scl::information_model::{
        RecorderChannel, disturbance_recorder, recorder_channel,
    };
    let recorder = disturbance_recorder(&model, index("RDRE1")).unwrap();
    assert_eq!(recorder.periodic_trigger.maximum, Some(604_800));
    assert_eq!(recorder.exclusion_time.maximum, Some(1_000_000));
    assert_eq!(
        recorder
            .recording_mode
            .catalog
            .entry("Overwrite existing values")
            .unwrap()
            .ordinal,
        1
    );
    let RecorderChannel::Analog { storage, .. } =
        recorder_channel(&model, index("A1RADR1"), "ABBIED600:2014").unwrap()
    else {
        panic!("analog channel")
    };
    assert_eq!(storage.catalog.entry("Waveform").unwrap().ordinal, 0);
    let RecorderChannel::Binary { level_mode, .. } =
        recorder_channel(&model, index("B1RBDR1"), "ABBIED600:2014").unwrap()
    else {
        panic!("binary channel")
    };
    assert_eq!(level_mode.selected.unwrap().ordinal, 4);
    assert!(recorder_channel(&model, index("B1RBDR1"), "wrong").is_err());
    assert!(disturbance_recorder(&model, index("A1RADR1")).is_err());
    use openiec61850_scl::information_model::sequence_supervision;
    for (node, object, other) in [("CSMSQI1", "SeqA", "SeqV"), ("VSMSQI1", "SeqV", "SeqA")] {
        let node = index(node);
        let result = sequence_supervision(&model, node, object, "ABBIED600:2014").unwrap();
        assert_eq!(result.positive_low.alarm, None);
        for part in [result.positive, result.negative, result.zero] {
            assert_eq!(part.high.warning, None);
            for delay in [part.on_delay, part.off_delay] {
                assert_eq!(
                    (delay.minimum, delay.maximum, delay.step_size),
                    (Some(0), Some(1_800_000), Some(100))
                );
            }
        }
        assert!(sequence_supervision(&model, node, other, "ABBIED600:2014").is_err());
        assert!(sequence_supervision(&model, node, object, "unknown").is_err());
    }
    check_energy_channels(&model, "ABBIED600:2014", 64);
    check_operating_time_monitor(&model, "REx615:2014", Some("ABBIED600:2014"));
    check_load_profile(&model, "REx615:2014", Some(17), 0);
    check_recorder_storage(&model, "ABBIED600:2014", Some(50));
    check_protection_measurements(&model, "ABBIED600:2014");
    use openiec61850_scl::information_model::energy_pulse_configuration;
    let meter = index("PEMMTR1");
    let cfg = energy_pulse_configuration(&model, meter, "ABBIED600:2014").unwrap();
    for duration in [cfg.on, cfg.off] {
        assert_eq!(duration.units.unwrap().unit.unwrap().label, "s");
        assert_eq!(duration.setting.value.float, None);
        assert_eq!(
            (
                duration.setting.minimum.float,
                duration.setting.maximum.float,
                duration.setting.step_size.float
            ),
            (Some(0.05), Some(60.0), Some(0.001))
        );
    }
    assert_eq!(
        (cfg.quantity.minimum, cfg.quantity.maximum),
        (Some(1), Some(10_000_000))
    );
    assert_eq!(
        (
            cfg.demand_active,
            cfg.demand_reactive,
            cfg.supply_active,
            cfg.supply_reactive
        ),
        (None, None, None, None)
    );
    assert!(energy_pulse_configuration(&model, meter, "other").is_err());
    // Exercise each indication independently with the same original declarations.
    let phase_node = index("DPHHRDIR1");
    let mut model = model;
    for (name, position) in [
        ("DmdWhPls", 0),
        ("DmdVArhPls", 1),
        ("SupWhPls", 2),
        ("SupVArhPls", 3),
    ] {
        let set_status = |model: &mut openiec61850_scl::instance_model::InstanceModel, values| {
            let object = model.logical_nodes[meter]
                .data_objects
                .iter_mut()
                .find(|o| o.name == name)
                .unwrap();
            object
                .overrides
                .iter_mut()
                .find(|a| a.path.len() == 1 && a.path[0].name == "stVal")
                .unwrap()
                .values = values;
        };
        set_status(
            &mut model,
            vec![openiec61850_scl::instance_model::InstanceValue {
                setting_group: None,
                lexical: "false".into(),
            }],
        );
        let cfg = energy_pulse_configuration(&model, meter, "ABBIED600:2014").unwrap();
        let mut expected = [None; 4];
        expected[position] = Some(false);
        assert_eq!(
            [
                cfg.demand_active,
                cfg.demand_reactive,
                cfg.supply_active,
                cfg.supply_reactive
            ],
            expected
        );
        set_status(&mut model, Vec::new());
    }
    for (name, value) in [
        ("OpChrAngPhsA", "-12"),
        ("OpChrAngPhsB", "0"),
        ("OpChrAngPhsC", "3.5"),
    ] {
        let doi = model.logical_nodes[phase_node]
            .data_objects
            .iter_mut()
            .find(|d| d.name == name)
            .unwrap();
        let mag = doi
            .overrides
            .iter_mut()
            .find(|attr| {
                matches!(attr.path.as_slice(),
            [mag, f] if mag.name == "mag" && f.name == "f")
            })
            .unwrap();
        mag.values
            .push(openiec61850_scl::instance_model::InstanceValue {
                setting_group: None,
                lexical: value.into(),
            });
    }
    let angles = openiec61850_scl::information_model::directional_phase_angles(
        &model,
        phase_node,
        "ABBIED600:2014",
    )
    .unwrap();
    assert_eq!(
        angles.map(|a| a.magnitudes.magnitude.float),
        [Some(-12.0), Some(0.0), Some(3.5)]
    );
    use openiec61850_scl::information_model::{IndicationError, voltage_unbalance_measurements};
    let qvub = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "VSQVUB2")
        .unwrap();
    let qvvr = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "PH1QVVR1")
        .unwrap();
    for (node, name, path, value) in [
        (qvub, "MaxVVa", &["mag", "f"][..], "12"),
        (qvub, "PctUnbVal", &["mag", "f"], "7"),
        (qvub, "VUnb3sAv", &["mag", "f"], "0"),
        (qvub, "VUnb10mAv", &["mag", "f"], "2.5"),
        (qvvr, "VVa", &["mag", "f"], "0"),
        (qvvr, "VVaTm", &["mag", "f"], "0.75"),
        (qvvr, "APreVa", &["mag", "f"], "4.5"),
        (qvvr, "VVaTyp", &["stVal"], "Interruption"),
        (qvvr, "DipInstCnt", &["stVal"], "0"),
        (qvvr, "SwlInstCnt", &["stVal"], "15"),
    ] {
        let doi = model.logical_nodes[node]
            .data_objects
            .iter_mut()
            .find(|d| d.name == name)
            .unwrap();
        let attr = doi
            .overrides
            .iter_mut()
            .find(|a| {
                a.path
                    .iter()
                    .map(|p| p.name.as_str())
                    .eq(path.iter().copied())
            })
            .unwrap();
        attr.values
            .push(openiec61850_scl::instance_model::InstanceValue {
                setting_group: None,
                lexical: value.into(),
            });
    }
    let event = openiec61850_scl::information_model::voltage_variation_measurements(
        &model,
        qvvr,
        "ABBIED600:2014",
    )
    .unwrap();
    let counters = openiec61850_scl::information_model::voltage_variation_counters(
        &model,
        qvvr,
        "ABBIED600:2014",
    )
    .unwrap();
    assert_eq!(
        (
            counters.dip.instantaneous,
            counters.swell.instantaneous,
            counters.interruption.momentary
        ),
        (Some(0), Some(15), None)
    );
    let kind = event.event_type.selected.unwrap();
    assert_eq!((kind.label, kind.ordinal), ("Interruption", 4));
    assert_eq!(
        [event.variation, event.duration, event.preceding_current]
            .map(|m| m.magnitudes.magnitude.float),
        [Some(0.0), Some(0.75), Some(4.5)]
    );
    let observed = voltage_unbalance_measurements(&model, qvub, "ABBIED600:2014").unwrap();
    assert_eq!(
        [
            observed.maximum,
            observed.percentile,
            observed.three_second_mean,
            observed.ten_minute_mean
        ]
        .map(|mv| mv.magnitudes.magnitude.float),
        [Some(12.0), Some(7.0), Some(0.0), Some(2.5)]
    );
    let ty = model
        .types
        .logical_node_types
        .iter()
        .position(|t| t.id == model.logical_nodes[qvub].type_id)
        .unwrap();
    let declarations = &mut model.types.logical_node_types[ty].data_objects;
    let mut alias = declarations
        .iter()
        .find(|d| d.name == "VUnb3sAv")
        .unwrap()
        .clone();
    alias.name = "VUnb3sMn".into();
    declarations.push(alias);
    assert_eq!(
        voltage_unbalance_measurements(&model, qvub, "ABBIED600:2014"),
        Err(IndicationError::Object)
    );
    model.types.logical_node_types[ty]
        .data_objects
        .retain(|d| !matches!(d.name.as_str(), "VUnb3sAv" | "VUnb3sMn"));
    assert_eq!(
        voltage_unbalance_measurements(&model, qvub, "ABBIED600:2014"),
        Err(IndicationError::Object)
    );
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::format_push_string,
    reason = "Bounded field or fixture width. Bounded signed range. Format generated text in complete fragments"
)]
fn sequence_supervision_keeps_limits_and_delays_with_their_component() {
    use openiec61850_scl::information_model::sequence_supervision;
    let mut objects = String::new();
    let mut overrides = String::new();
    for name in [
        "APsHiWrn",
        "APsHiAlm",
        "APsLoWrn",
        "APsLoAlm",
        "ANgHiWrn",
        "ANgHiAlm",
        "AZroHiWrn",
        "AZroHiAlm",
    ] {
        objects.push_str(&format!(r#"<DO name="{name}" type="status"/>"#));
    }
    for (i, name) in [
        "PsOnTmms",
        "PsOffTmms",
        "NgOnTmms",
        "NgOffTmms",
        "ZroOnTmms",
        "ZroOffTmms",
    ]
    .iter()
    .enumerate()
    {
        objects.push_str(&format!(r#"<DO name="{name}" type="delay"/>"#));
        overrides.push_str(&format!(
            r#"<DOI name="{name}"><DAI name="setVal"><Val>{i}</Val></DAI></DOI>"#
        ));
    }
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", &format!(r#"</LN0><LN lnClass="MSQI" inst="1" lnType="seq">{overrides}<DOI name="APsLoWrn"><DAI name="stVal"><Val>false</Val></DAI></DOI><DOI name="ANgHiAlm"><DAI name="stVal"><Val>true</Val></DAI></DOI></LN>"#))
        .replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="seq" lnClass="MSQI"><DO name="SeqA" type="quantity"/>{objects}</LNodeType>
<DOType id="quantity" cdc="SEQ"><DA name="d" fc="DC" bType="VisString255"/></DOType>
<DOType id="status" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType>
<DOType id="delay" cdc="ING"><DA name="setVal" fc="SP" bType="INT32"/><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType></DataTypeTemplates>"#));
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let supervision = sequence_supervision(&model, 1, "SeqA", "local").unwrap();
    assert_eq!(supervision.positive_low.warning, Some(false));
    assert_eq!(supervision.negative.high.alarm, Some(true));
    assert_eq!(supervision.zero.high.alarm, None);
    for (i, part) in [supervision.positive, supervision.negative, supervision.zero]
        .iter()
        .enumerate()
    {
        assert_eq!(
            (part.on_delay.value, part.off_delay.value),
            (Some(2 * i as i32), Some(2 * i as i32 + 1))
        );
    }
}

fn check_recorder_catalogs(
    model: &openiec61850_scl::instance_model::InstanceModel,
    index: usize,
    measurement_choices: usize,
    function: &str,
    function_choices: usize,
    assigned: Option<&str>,
) {
    use openiec61850_scl::information_model::{declared_enum_catalog, fault_recorder_enum_setting};
    let read = |object| declared_enum_catalog(model, index, "RFRC", object).unwrap();
    for (object, choices) in [("TrgSet", 3), ("AMeasMod", measurement_choices)] {
        let setting = read(object);
        assert_eq!(
            setting,
            fault_recorder_enum_setting(model, index, object).unwrap()
        );
        assert_eq!(setting.catalog.values.len(), choices);
        assert_eq!(setting.selected, None);
    }
    assert_eq!(read("Mod").selected.unwrap().label, "on");
    let status = read(function);
    assert_eq!(status.catalog.values.len(), function_choices);
    assert_eq!(status.selected.map(|entry| entry.label), assigned);
    assert!(declared_enum_catalog(model, index, "MMXU", "Mod").is_err());
}

fn check_frequency_mode_catalog(
    model: &openiec61850_scl::instance_model::InstanceModel,
    node: &str,
    object: &str,
) {
    let index = model
        .logical_nodes
        .iter()
        .position(|ln| ln.name == node)
        .unwrap();
    let setting = openiec61850_scl::information_model::declared_grouped_enum_setting(
        model,
        index,
        "PTRC",
        object,
        core::num::NonZeroU32::MIN,
    )
    .unwrap();
    assert_eq!(setting.catalog.values.len(), 10);
    let last = setting.catalog.values.last().unwrap();
    assert_eq!((last.ordinal, last.value.as_str()), (10, "Freq< OR Freq>"));
}

fn check_direction_catalogs(
    model: &openiec61850_scl::instance_model::InstanceModel,
    nodes: &[(&str, &str)],
) {
    use openiec61850_scl::information_model::declared_grouped_enum_setting;
    for &(name, class) in nodes {
        let index = model
            .logical_nodes
            .iter()
            .position(|node| node.name == name)
            .unwrap();
        let read = |class| {
            declared_grouped_enum_setting(model, index, class, "DirMod", core::num::NonZeroU32::MIN)
        };
        let setting = read(class).unwrap();
        assert_eq!(setting.selected, None);
        assert!(
            setting
                .catalog
                .values
                .iter()
                .map(|v| (v.ordinal, v.value.as_str()))
                .eq([(1, "NonDirectional"), (2, "Forward"), (3, "Reverse")])
        );
        assert!(read("MMXU").is_err());
    }
}

fn check_voltage_reset_curves(
    model: &openiec61850_scl::instance_model::InstanceModel,
    names: [&str; 2],
    ordinals: &[i32],
) {
    for name in names {
        let index = model
            .logical_nodes
            .iter()
            .position(|node| node.name == name)
            .unwrap();
        let setting = openiec61850_scl::information_model::protection_reset_curve(
            model,
            index,
            core::num::NonZeroU32::MIN,
        )
        .unwrap();
        assert!(setting.selected.is_none());
        assert!(
            setting
                .catalog
                .values
                .iter()
                .map(|v| v.ordinal)
                .eq(ordinals.iter().copied())
        );
    }
}

#[test]
fn overcurrent_curve_resolves_each_groups_own_literal() {
    use openiec61850_scl::information_model::{
        grouped_enum_extension_catalog, overcurrent_enum_setting,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="PTOC" inst="1" lnType="Protection"><DOI name="TypRsCrv"><DAI name="setVal"><Val sGroup="1">Delayed</Val><Val sGroup="2">Immediate</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Protection" lnClass="PTOC"><DO name="TypRsCrv" type="Curve"/></LNodeType><DOType id="Curve" cdc="ENG"><DA name="setVal" fc="SE" bType="Enum" type="CurveEnum"/><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType><EnumType id="CurveEnum"><EnumVal ord="-4">Immediate</EnumVal><EnumVal ord="12">Delayed</EnumVal></EnumType></DataTypeTemplates>"#);
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (group, expected) in [(1, Some(12)), (2, Some(-4)), (3, None)] {
        let setting = overcurrent_enum_setting(
            &model,
            1,
            "TypRsCrv",
            core::num::NonZeroU32::new(group).unwrap(),
        )
        .unwrap();
        let extension = grouped_enum_extension_catalog(
            &model,
            1,
            "PTOC",
            "TypRsCrv",
            "local",
            core::num::NonZeroU32::new(group).unwrap(),
        )
        .unwrap();
        assert_eq!(extension, setting);
        assert_eq!(
            openiec61850_scl::information_model::protection_reset_curve(
                &model,
                1,
                core::num::NonZeroU32::new(group).unwrap(),
            )
            .unwrap(),
            setting
        );
        assert_eq!(setting.selected.map(|entry| entry.ordinal), expected);
    }
}

#[test]
fn node_owned_string_settings_preserve_group_and_whitespace() {
    use openiec61850_scl::information_model::{
        IndicationError as E, namespaced_node_string_setting as read,
    };
    let base = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" inst="1" lnType="Settings"><DOI name="Label"><DAI name="setVal"><Val sGroup="1">  room 1 </Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Settings" lnClass="GGIO"><DO name="NamPlt" type="Plate"/><DO name="Label" type="Label"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>site</Val></DA></DOType>
            <DOType id="Label" cdc="VSG"><DA name="setVal" fc="SG" bType="VisString255"><Val sGroup="1">fallback</Val><Val sGroup="2"> group 2 </Val></DA></DOType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    for xml in [base.clone(), base.replace(r#"fc="SG""#, r#"fc="SE""#)] {
        let model = parse(&xml);
        for (group, expected) in [(1, Some("  room 1 ")), (2, Some(" group 2 ")), (3, None)] {
            assert_eq!(
                read(
                    &model,
                    1,
                    "GGIO",
                    "Label",
                    "site",
                    core::num::NonZeroU32::new(group).unwrap()
                )
                .unwrap(),
                expected
            );
        }
        assert_eq!(
            read(
                &model,
                1,
                "GGIO",
                "Label",
                "other",
                core::num::NonZeroU32::MIN
            ),
            Err(E::Attribute("lnNs"))
        );
    }
    let model = parse(&base.replace(
        r#"<DA name="setVal""#,
        r#"<DA name="dataNs" fc="EX" bType="VisString255"/><DA name="setVal""#,
    ));
    assert_eq!(
        read(
            &model,
            1,
            "GGIO",
            "Label",
            "site",
            core::num::NonZeroU32::MIN
        ),
        Err(E::Attribute("dataNs"))
    );
}

#[test]
fn boolean_substitution_and_blocking_resolve_independently() {
    use openiec61850_scl::information_model::{
        IndicationError, InitialAttribute, SubstituteValue, initial_blocking, initial_substitution,
    };
    let fields = r#"<DA name="subEna" fc="SV" bType="BOOLEAN"><Val>true</Val></DA>
        <DA name="subVal" fc="SV" bType="BOOLEAN"><Val>false</Val></DA>
        <DA name="subQ" fc="SV" bType="Quality"><Val>0000000000000</Val></DA>
        <DA name="subID" fc="SV" bType="VisString64"><Val> site </Val></DA>"#;
    let base = include_str!("fixtures/v1/ed2_1.cid").replace(
        "</DOType>",
        &format!(
            r#"{fields}<DA name="blkEna" fc="BL" bType="BOOLEAN"><Val>false</Val></DA></DOType>"#
        ),
    );
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let assigned = parse(&base.replace(
        "</LN0>",
        r#"<DOI name="Mod"><DAI name="subVal"><Val>true</Val></DAI></DOI></LN0>"#,
    ));
    let sub = initial_substitution(&assigned, 0, "Mod").unwrap().unwrap();
    assert_eq!(sub.value, SubstituteValue::SinglePoint(Some(true)));
    assert_eq!(
        (sub.enabled, sub.quality_bits, sub.identifier),
        (Some(true), Some("0000000000000"), Some(" site "))
    );
    assert_eq!(
        initial_blocking(&assigned, 0, "Mod").unwrap(),
        InitialAttribute::Assigned(false)
    );
    let absent = parse(&base.replace(fields, ""));
    assert_eq!(initial_substitution(&absent, 0, "Mod").unwrap(), None);
    assert_eq!(
        initial_blocking(&absent, 0, "Mod").unwrap(),
        InitialAttribute::Assigned(false)
    );
    let mut damaged = parse(&base);
    let object_type = damaged
        .types
        .data_object_types
        .iter_mut()
        .find(|ty| ty.id == "sps")
        .unwrap();
    let id = object_type
        .members
        .iter_mut()
        .find_map(|member| match member {
            openiec61850_scl::type_model::DataObjectMember::Attribute(a) if a.name == "subID" => {
                Some(a)
            }
            _ => None,
        })
        .unwrap();
    id.initial_values[0].lexical = "x".repeat(65);
    assert_eq!(
        initial_substitution(&damaged, 0, "Mod"),
        Err(IndicationError::Attribute("subID"))
    );
    let partial = parse(&base.replace(r#"name="subQ""#, r#"name="OtherQuality""#));
    assert_eq!(
        initial_substitution(&partial, 0, "Mod"),
        Err(IndicationError::Presence("subQ"))
    );
}

#[test]
fn node_owned_quality_and_time_resolve_independently() {
    use openiec61850_scl::information_model::namespaced_node_quality_time as read;
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" inst="1" lnType="Local"><DOI name="Reading"><DAI name="t"><Val>1970-01-01T00:00:01.5Z</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Local" lnClass="GGIO"><DO name="NamPlt" type="Plate"/><DO name="Reading" type="ReadingType"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>device</Val></DA></DOType>
            <DOType id="ReadingType" cdc="SPS"><DA name="q" fc="ST" bType="Quality"><Val>1010101010101</Val></DA>
            <DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    for xml in [
        source.clone(),
        source
            .replace("cdc=\"SPS\"", "cdc=\"MV\"")
            .replace("fc=\"ST\"", "fc=\"MX\""),
    ] {
        let model = parse(&xml);
        let stamp = read(&model, 1, "GGIO", "Reading", "device").unwrap();
        assert_eq!(stamp.quality_bits, Some("1010101010101"));
        assert_eq!(stamp.timestamp, Some([0, 0, 0, 1, 128, 0, 0, 0]));
        assert!(read(&model, 1, "GGIO", "Reading", "other").is_err());
    }
    let mixed = parse(&source.replace(r#"name="t" fc="ST""#, r#"name="t" fc="MX""#));
    assert!(read(&mixed, 1, "GGIO", "Reading", "device").is_err());
}

#[test]
fn node_owned_single_and_double_points_read_the_selected_status() {
    use openiec61850_scl::information_model::{
        IndicationError as E, SwitchPosition, namespaced_node_boolean_status as single,
        namespaced_node_double_point_status as double,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" inst="1" lnType="Points"><DOI name="Position"><DAI name="stVal"><Val>10</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Points" lnClass="GGIO"><DO name="NamPlt" type="Plate"/><DO name="Flag" type="Single"/><DO name="Position" type="Double"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>site</Val></DA></DOType>
            <DOType id="Single" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"><Val>false</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
            <DOType id="Double" cdc="DPS"><DA name="stVal" fc="ST" bType="Dbpos"><Val>01</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    for (s, d) in [("SPS", "DPS"), ("SPC", "DPC")] {
        let xml = source
            .replace("cdc=\"SPS\"", &format!("cdc=\"{s}\""))
            .replace("cdc=\"DPS\"", &format!("cdc=\"{d}\""));
        let model = openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(single(&model, 1, "GGIO", "Flag", "site"), Ok(Some(false)));
        assert_eq!(
            double(&model, 1, "GGIO", "Position", "site"),
            Ok(Some(SwitchPosition::On))
        );
        assert_eq!(
            single(&model, 1, "GGIO", "Position", "site"),
            Err(E::ObjectType)
        );
        assert_eq!(
            double(&model, 1, "GGIO", "Position", "other"),
            Err(E::Attribute("lnNs"))
        );
    }
}

#[test]
fn node_owned_enum_catalogs_follow_namespace_and_group() {
    use openiec61850_scl::information_model::{
        IndicationError as E, grouped_namespaced_node_enum_catalog as grouped,
        namespaced_node_enum_catalog as status,
    };
    let base = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" inst="1" lnType="Local">
            <DOI name="NamPlt"><DAI name="lnNs"><Val>device</Val></DAI></DOI>
            <DOI name="Range"><DAI name="setVal"><Val sGroup="1">Wide</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Local" lnClass="GGIO">
            <DO name="NamPlt" type="Plate"/><DO name="Range" type="Setting"/><DO name="Mode" type="Control"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>template</Val></DA></DOType>
            <DOType id="Setting" cdc="ENG"><DA name="setVal" fc="SG" bType="Enum" type="Modes"><Val sGroup="1">Narrow</Val><Val sGroup="2">Narrow</Val></DA></DOType>
            <DOType id="Control" cdc="ENC"><DA name="stVal" fc="ST" bType="Enum" type="Modes"><Val>Wide</Val></DA>
            <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
            <EnumType id="Modes"><EnumVal ord="-2">Narrow</EnumVal><EnumVal ord="9">Wide</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    for (cdc, fc) in [("ENG", "SG"), ("ENG", "SE"), ("ING", "SG"), ("ING", "SE")] {
        let model = parse(
            &base
                .replace("cdc=\"ENG\"", &format!("cdc=\"{cdc}\""))
                .replace("fc=\"SG\"", &format!("fc=\"{fc}\"")),
        );
        for (number, expected) in [(1, Some(9)), (2, Some(-2)), (3, None)] {
            let group = core::num::NonZeroU32::new(number).unwrap();
            let result = grouped(&model, 1, "GGIO", "Range", "device", group).unwrap();
            assert_eq!(result.catalog.id, "Modes");
            assert_eq!(result.selected.map(|entry| entry.ordinal), expected);
            assert_eq!(
                grouped(&model, 1, "GGIO", "Range", "template", group),
                Err(E::Attribute("lnNs"))
            );
        }
        assert_eq!(
            status(&model, 1, "GGIO", "Mode", "device")
                .unwrap()
                .selected
                .unwrap()
                .ordinal,
            9
        );
    }
    let model = parse(&base.replace(
        r#"<DA name="setVal""#,
        r#"<DA name="dataNs" fc="EX" bType="VisString255"/><DA name="setVal""#,
    ));
    assert_eq!(
        grouped(
            &model,
            1,
            "GGIO",
            "Range",
            "device",
            core::num::NonZeroU32::MIN
        ),
        Err(E::Attribute("dataNs"))
    );
}

#[test]
fn boolean_extension_preserves_group_defaults_overrides_and_absence() {
    use openiec61850_scl::information_model::boolean_extension_setting;
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" inst="1" lnType="Inputs"><DOI name="Invert"><DAI name="setVal"><Val sGroup="1">0</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Inputs" lnClass="GGIO"><DO name="Invert" type="Switch"/></LNodeType><DOType id="Switch" cdc="SPG"><DA name="setVal" fc="SE" bType="BOOLEAN"><Val sGroup="1">true</Val><Val sGroup="2">1</Val></DA><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType></DataTypeTemplates>"#);
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (group, expected) in [(1, Some(false)), (2, Some(true)), (3, None)] {
        assert_eq!(
            boolean_extension_setting(
                &model,
                1,
                "GGIO",
                "Invert",
                "local",
                core::num::NonZeroU32::new(group).unwrap()
            )
            .unwrap(),
            expected
        );
    }
}

#[test]
fn grouped_integer_limits_apply_to_the_requested_group() {
    use openiec61850_scl::information_model::{IndicationError, grouped_integer_extension};
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="QVVR" inst="1" lnType="Voltage"><DOI name="Delay"><DAI name="setVal"><Val sGroup="1">30</Val><Val sGroup="2">101</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="Voltage" lnClass="QVVR"><DO name="Delay" type="Timer"/></LNodeType><DOType id="Timer" cdc="ING"><DA name="setVal" fc="SE" bType="INT32"><Val sGroup="1">20</Val><Val sGroup="3">40</Val></DA><DA name="maxVal" fc="CF" bType="INT32"><Val>100</Val></DA><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType></DataTypeTemplates>"#);
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let read = |n| {
        grouped_integer_extension(
            &model,
            1,
            "QVVR",
            "Delay",
            "local",
            core::num::NonZeroU32::new(n).unwrap(),
        )
        .map(|setting| setting.value)
    };
    assert_eq!(read(1), Ok(Some(30)));
    assert_eq!(read(2), Err(IndicationError::Attribute("setVal")));
    assert_eq!(read(3), Ok(Some(40)));
    assert_eq!(read(4), Ok(None));
}

#[test]
fn boolean_status_keeps_template_default_and_instance_override_distinct() {
    use openiec61850_scl::information_model::boolean_extension_indication;
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="QVUB" inst="1" lnType="U"/><LN lnClass="QVUB" inst="2" lnType="U"><DOI name="Event"><DAI name="stVal"><Val>0</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="U" lnClass="QVUB"><DO name="Event" type="Flag"/></LNodeType><DOType id="Flag" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"><Val>1</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType></DataTypeTemplates>"#);
    let model = openiec61850_scl::instance_model::generate(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    for (node, expected) in [(1, true), (2, false)] {
        assert_eq!(
            boolean_extension_indication(&model, node, "QVUB", "Event", "local"),
            Ok(Some(expected))
        );
    }
}

#[test]
fn calendar_fields_resolve_independent_defaults_and_overrides() {
    use openiec61850_scl::information_model::{IndicationError, calendar_extension_setting};
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="QVUB" inst="1" lnType="U"><DOI name="Start"><SDI name="setCal"><DAI name="day"><Val>27</Val></DAI></SDI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="U" lnClass="QVUB"><DO name="Start" type="Timer"/></LNodeType><DOType id="Timer" cdc="TSG"><DA name="setCal" fc="SP" bType="Struct" type="Cal"/><DA name="dataNs" fc="EX" bType="VisString255"><Val>local</Val></DA></DOType><DAType id="Cal"><BDA name="occ" bType="INT16U"><Val>2026</Val></BDA><BDA name="day" bType="INT8U"><Val>1</Val></BDA><BDA name="month" bType="Enum" type="Months"><Val>Nov</Val></BDA></DAType><EnumType id="Months"><EnumVal ord="11">Nov</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    let cal = calendar_extension_setting(&model, 1, "QVUB", "Start", "local").unwrap();
    assert_eq!(
        (cal.occurrence, cal.day, cal.hour),
        (Some(2026), Some(27), None)
    );
    assert_eq!(cal.month.unwrap().ordinal, 11);
    let malformed = parse(&source.replace(
        r#"name="day" bType="INT8U""#,
        r#"name="day" bType="INT16U""#,
    ));
    assert_eq!(
        calendar_extension_setting(&malformed, 1, "QVUB", "Start", "local"),
        Err(IndicationError::Attribute("day"))
    );
}

#[test]
fn corporate_scalar_measurements_preserve_scaling_and_per_instance_deadbands() {
    use openiec61850_scl::information_model::{
        IndicationError as E, sto_scalar_measurement as read,
    };
    for (class, name) in [
        ("AREA", "Vol"),
        ("AREA", "Amp"),
        ("AREA", "P"),
        ("AREA", "Q"),
        ("ASPF", "DrnLev"),
        ("ASPF", "DchPrs"),
        ("ASPF", "WtrLev1"),
        ("ASPF", "WtrLev2"),
        ("ASPF", "OilLev"),
        ("PPHC", "ManSig"),
        ("SCTR", "UnbVal"),
        ("SVTR", "UnbVal"),
    ] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"/>
                <LN lnClass="{class}" inst="2" lnType="P"><DOI name="{name}"><SDI name="mag"><DAI name="i"><Val>0</Val></DAI></SDI>
                <DAI name="db"><Val>7</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Measured"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Measured" cdc="MV"><DA name="mag" fc="MX" bType="Struct" type="Number"/>
                <DA name="sVC" fc="CF" bType="Struct" type="Scale"/><DA name="db" fc="CF" bType="INT32U"/>
                <DA name="dbRef" fc="CF" bType="FLOAT32"><Val>3.5</Val></DA>
                <DA name="q" fc="MX" bType="Quality"/><DA name="t" fc="MX" bType="Timestamp"/></DOType>
                <DAType id="Number"><BDA name="i" bType="INT32"><Val>12</Val></BDA><BDA name="f" bType="FLOAT32"><Val>1.5</Val></BDA></DAType>
                <DAType id="Scale"><BDA name="scaleFactor" bType="FLOAT32"><Val>0.125</Val></BDA><BDA name="offset" bType="FLOAT32"/></DAType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        for (index, integer, db) in [(1, 12, None), (2, 0, Some(7))] {
            let value = read(&model, index, name, false).unwrap().unwrap();
            let magnitude = value.measurement.magnitudes.magnitude;
            assert_eq!(
                (magnitude.integer, magnitude.float),
                (Some(integer), Some(1.5))
            );
            assert_eq!(value.deadbands.db, db);
            assert_eq!(value.references.db_ref, Some(3.5));
            assert_eq!(value.scaling.unwrap().scale_factor, Some(0.125));
            assert!(value.range.is_none());
        }
        let missing = parse(&xml.replace(&format!(r#"name="{name}""#), r#"name="Other""#));
        match name {
            "DrnLev" => assert_eq!(read(&missing, 1, name, false), Err(E::Presence("DrnLev"))),
            "ManSig" => assert_eq!(read(&missing, 1, name, false), Err(E::Presence("ManSig"))),
            _ => assert_eq!(read(&missing, 1, name, false), Ok(None)),
        }
    }
}

#[test]
fn corporate_single_point_controls_use_status_values_from_the_selected_node() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, sto_control_state as read,
    };
    for (class, name, required) in [
        ("ASPF", "OpCtl", true),
        ("CFPS", "BlkFF", true),
        ("CFPS", "RelFF", true),
        ("CFPS", "AutoEna", true),
        ("CFPS", "OpFF", true),
        ("PSPL", "ManACtrl", true),
        ("RRER", "ManRes", false),
        ("RTPC", "CmdDirMod", false),
    ] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"/>
                <LN lnClass="{class}" inst="2" lnType="P"><DOI name="{name}"><DAI name="stVal"><Val>0</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Control"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Control" cdc="SPC"><DA name="stVal" fc="ST" bType="BOOLEAN"><Val>true</Val></DA>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        assert_eq!(read(&model, 1, name), Ok(Assigned(true)));
        assert_eq!(read(&model, 2, name), Ok(Assigned(false)));
        let missing = parse(&xml.replace(name, "OtherControl"));
        assert_eq!(
            read(&missing, 1, name),
            if required {
                Err(E::Presence(name))
            } else {
                Ok(Absent)
            }
        );
        let unset = parse(&xml.replace("<Val>true</Val>", ""));
        assert_eq!(read(&unset, 1, name), Ok(Unassigned));
        let wrong = parse(&xml.replace(r#"cdc="SPC""#, r#"cdc="SPS""#));
        assert_eq!(read(&wrong, 1, name), Err(E::ObjectType));
    }
}

#[test]
fn corporate_enum_status_resolves_pump_modes_and_signal_levels() {
    use openiec61850_scl::information_model::{IndicationError as E, sto_enum_status as read};
    for (class, name, cdc, required) in [
        ("ASPF", "PMP1Beh", "ENS", false),
        ("ASPF", "PMP2Beh", "ENS", false),
        ("ASPF", "PMP1Mod", "ENC", true),
        ("ASPF", "PMP2Mod", "ENC", true),
        ("PSPL", "TxSigLev", "ENS", true),
        ("PSPL", "SigLev1", "ENS", true),
        ("PSPL", "SigLev2", "ENS", false),
        ("PSPL", "Health", "ENS", false),
        ("ISTX", "TxSigLev", "ENS", false),
        ("ISRX", "ErProb", "ENS", false),
        ("ISRX", "RxSigLev", "ENS", false),
        ("ISRX", "LoopTest", "ENS", false),
        ("SOCC", "CirSupr", "ENS", false),
        ("IHND", "KeyMod", "ENC", false),
        ("ILED", "LedMod", "ENC", false),
        ("IHND", "LedSt", "ENS", false),
        ("ILED", "LedSt23", "ENS", false),
        ("ASPF", "Health", "ENS", true),
        ("RDIS", "Mod", "ENC", true),
        ("PCRC", "Beh", "ENS", true),
    ] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"/>
                <LN lnClass="{class}" inst="2" lnType="P"><DOI name="{name}"><DAI name="stVal"><Val> selected </Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="State"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="State" cdc="{cdc}"><DA name="stVal" fc="ST" bType="Enum" type="Labels"/>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
                <EnumType id="Labels"><EnumVal ord="23">selected</EnumVal></EnumType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        let first = read(&model, 1, name).unwrap().unwrap();
        assert!(first.selected.is_none());
        assert_eq!(first.catalog.values.len(), 1);
        assert_eq!(
            read(&model, 2, name)
                .unwrap()
                .unwrap()
                .selected
                .unwrap()
                .ordinal,
            23
        );
        let missing = parse(&xml.replace(&format!(r#"name="{name}""#), r#"name="UnusedState""#));
        assert_eq!(
            read(&missing, 1, name),
            if required {
                Err(E::Presence(name))
            } else {
                Ok(None)
            }
        );
        if matches!(class, "ISTX" | "ISRX" | "PSPL") {
            use openiec61850_scl::information_model::{
                ChannelEquipment, sto_enum_status_with_equipment,
            };
            for (equipment, needed) in [
                (
                    ChannelEquipment::OpticalOrDigital { transceiver: false },
                    name == "ErProb",
                ),
                (
                    ChannelEquipment::HighFrequency { transceiver: true },
                    matches!(name, "TxSigLev" | "RxSigLev" | "LoopTest"),
                ),
            ] {
                let required_here = if class == "PSPL" { required } else { needed };
                assert_eq!(
                    sto_enum_status_with_equipment(&missing, 1, name, equipment),
                    if required_here {
                        Err(E::Presence(name))
                    } else {
                        Ok(None)
                    }
                );
            }
        }
        let wrong_cdc = if cdc == "ENS" { "ENC" } else { "ENS" };
        let wrong =
            parse(&xml.replace(&format!(r#"cdc="{cdc}""#), &format!(r#"cdc="{wrong_cdc}""#)));
        assert_eq!(read(&wrong, 1, name), Err(E::ObjectType));
    }
}

#[test]
fn corporate_counter_presence_and_initial_values_follow_the_node_class() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, sto_counter,
    };
    for (class, mandatory) in [
        ("ABTS", false),
        ("ANSR", false),
        ("AREA", true),
        ("PALC", true),
        ("PDHF", false),
        ("PCRC", true),
        ("PPHC", false),
        ("PSOF", false),
        ("PZRC", true),
        ("RAGS", true),
        ("RDIS", false),
        ("RDSC", false),
        ("SCTR", false),
        ("SVTR", false),
        ("ASPF", false),
    ] {
        let (name, cdc) = if class == "ASPF" {
            ("OpTmh", "INS")
        } else {
            ("OpCntRs", "INC")
        };
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"/>
                <LN lnClass="{class}" inst="2" lnType="P"><DOI name="{name}"><DAI name="stVal"><Val>0</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Count"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Count" cdc="{cdc}"><DA name="stVal" fc="ST" bType="INT32"/>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        assert_eq!(sto_counter(&model, 1, name), Ok(Unassigned));
        assert_eq!(sto_counter(&model, 2, name), Ok(Assigned(0)));
        let missing = parse(&xml.replace(name, "Other"));
        assert_eq!(
            sto_counter(&missing, 1, name),
            if mandatory {
                Err(E::Presence("OpCntRs"))
            } else {
                Ok(Absent)
            }
        );
        let other_cdc = if cdc == "INC" { "INS" } else { "INC" };
        let wrong =
            parse(&xml.replace(&format!(r#"cdc="{cdc}""#), &format!(r#"cdc="{other_cdc}""#)));
        assert_eq!(sto_counter(&wrong, 1, name), Err(E::ObjectType));
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn corporate_modes_and_switches_keep_group_and_catalog_identity() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, sto_activation_mode, sto_boolean_setting,
    };
    let first = core::num::NonZeroU32::MIN;
    let second = core::num::NonZeroU32::new(2).unwrap();
    for (class, name, cdc, basic, value) in [
        (
            "PSOF",
            "EnaMod",
            "ENG",
            r#"bType="Enum" type="Labels""#,
            "external",
        ),
        (
            "PSOF",
            "OpMod",
            "ENG",
            r#"bType="Enum" type="Labels""#,
            "external",
        ),
        (
            "RVTR",
            "SpPhs",
            "ENG",
            r#"bType="Enum" type="Labels""#,
            "external",
        ),
        ("AREA", "PaDschEna", "SPG", r#"bType="BOOLEAN""#, "false"),
        ("RDIS", "dI2S", "SPG", r#"bType="BOOLEAN""#, "false"),
        ("RDIS", "dI2F", "SPG", r#"bType="BOOLEAN""#, "false"),
        ("RDIS", "dI1S", "SPG", r#"bType="BOOLEAN""#, "false"),
        ("SCTR", "EnaBlk", "SPG", r#"bType="BOOLEAN""#, "false"),
        ("SVTR", "EnaBlk", "SPG", r#"bType="BOOLEAN""#, "false"),
    ] {
        for fc in ["SP", "SG", "SE"] {
            let group = if fc == "SP" { "" } else { r#" sGroup="2""# };
            let xml = include_str!("fixtures/v1/ed2_1.cid")
                .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"><DOI name="{name}"><DAI name="setVal"><Val{group}>{value}</Val></DAI></DOI></LN>"#))
                .replace("</DataTypeTemplates>", &format!(r#"
                    <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Setting"/></LNodeType>
                    <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                    <DOType id="Setting" cdc="{cdc}"><DA name="setVal" fc="{fc}" {basic}/></DOType>
                    <EnumType id="Labels"><EnumVal ord="17">external</EnumVal></EnumType></DataTypeTemplates>"#));
            let parse = |xml: &str| {
                openiec61850_scl::instance_model::generate(
                    xml.as_bytes(),
                    DocumentKind::Cid,
                    CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                )
                .unwrap()
            };
            let model = parse(&xml);
            let missing = parse(&xml.replace(name, "OtherSetting"));
            if class == "RVTR" {
                use openiec61850_scl::information_model::sto_special_phase;
                let phase = sto_special_phase(&model, 1, first).unwrap();
                assert_eq!(phase.selected.is_some(), fc == "SP");
                assert_eq!(phase.catalog.values.len(), 1);
                assert_eq!(
                    sto_special_phase(&model, 1, second)
                        .unwrap()
                        .selected
                        .unwrap()
                        .ordinal,
                    17
                );
                assert_eq!(
                    sto_special_phase(&missing, 1, second),
                    Err(E::Presence("SpPhs"))
                );
                assert_eq!(sto_special_phase(&model, 0, second), Err(E::LogicalNode));
                let foreign = parse(&xml.replace("RU61850:2017/A", "other"));
                assert_eq!(
                    sto_special_phase(&foreign, 1, second),
                    Err(E::Attribute("lnNs"))
                );
            } else if cdc == "ENG" {
                let mode = |group| {
                    sto_activation_mode(&model, 1, name, group)
                        .unwrap()
                        .unwrap()
                };
                assert_eq!(mode(first).selected.is_some(), fc == "SP");
                assert_eq!(mode(first).catalog.values.len(), 1);
                assert_eq!(mode(second).selected.unwrap().ordinal, 17);
                assert_eq!(sto_activation_mode(&missing, 1, name, second), Ok(None));
                assert_eq!(
                    sto_boolean_setting(&model, 1, "PaDschEna", first),
                    Err(E::LogicalNode)
                );
            } else {
                assert_eq!(
                    sto_boolean_setting(&model, 1, name, first),
                    Ok(if fc == "SP" {
                        Assigned(false)
                    } else {
                        Unassigned
                    })
                );
                assert_eq!(
                    sto_boolean_setting(&model, 1, name, second),
                    Ok(Assigned(false))
                );
                assert_eq!(sto_boolean_setting(&missing, 1, name, second), Ok(Absent));
            }
        }
    }
}

#[test]
fn corporate_asg_reads_both_representations_and_checks_the_selected_group() {
    use openiec61850_scl::information_model::{IndicationError as E, sto_analogue_setting};
    let first = core::num::NonZeroU32::MIN;
    let second = core::num::NonZeroU32::new(2).unwrap();
    for (class, name) in [
        ("ABTS", "BlkResValV"),
        ("ANSR", "BlkValV"),
        ("AREA", "Qval"),
        ("ASPF", "StrVal"),
        ("CFPS", "StrVal"),
        ("PCRC", "StrVal"),
        ("PZRC", "BlkVal"),
        ("RAGS", "StrVal"),
        ("PALC", "StrValT"),
        ("PDHF", "dI2OpVal"),
        ("PPHC", "kVal"),
        ("PSOF", "SetA"),
        ("RDIS", "FstEnbTS"),
        ("RVTR", "MinValV"),
        ("SCTR", "UnbAlmLev"),
        ("SVTR", "UnbBlkLev"),
    ] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P">
                <DOI name="{name}"><SDI name="setMag"><DAI name="f"><Val sGroup="2">2.5</Val></DAI></SDI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Setting"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Setting" cdc="ASG"><DA name="setMag" fc="SG" bType="Struct" type="Value"/>
                <DA name="maxVal" fc="CF" bType="Struct" type="Maximum"/></DOType>
                <DAType id="Value"><BDA name="i" bType="INT32"><Val sGroup="1">10</Val><Val sGroup="2">20</Val></BDA>
                <BDA name="f" bType="FLOAT32"><Val sGroup="1">1.5</Val></BDA></DAType>
                <DAType id="Maximum"><BDA name="i" bType="INT32"><Val>20</Val></BDA>
                <BDA name="f" bType="FLOAT32"><Val>2.5</Val></BDA></DAType></DataTypeTemplates>"#));
        let read = |xml: &str, group| {
            let model = openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            sto_analogue_setting(&model, 1, name, group)
        };
        for (group, i, f) in [(first, 10, 1.5), (second, 20, 2.5)] {
            let setting = read(&xml, group).unwrap().unwrap();
            assert_eq!(
                (setting.value.integer, setting.value.float),
                (Some(i), Some(f))
            );
            assert_eq!(
                (setting.maximum.integer, setting.maximum.float),
                (Some(20), Some(2.5))
            );
        }
        let absent = read(&xml.replace(name, "Other"), second);
        if matches!(class, "ABTS" | "RVTR") {
            assert_eq!(absent, Err(E::Object));
        } else {
            assert_eq!(absent, Ok(None));
        }
        assert_eq!(
            read(&xml.replace(">2.5</Val></BDA>", ">2.4</Val></BDA>"), second),
            Err(E::Attribute("setMag"))
        );
    }
}

#[test]
fn corporate_timers_select_setting_groups_and_preserve_shared_limits() {
    use openiec61850_scl::information_model::{IndicationError as E, sto_timer_setting};
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let first = core::num::NonZeroU32::MIN;
    let second = core::num::NonZeroU32::new(2).unwrap();
    for (class, name, fc) in [
        ("AREA", "OpDlTmms", "SP"),
        ("ASPF", "RsDlTmms", "SP"),
        ("CFPS", "OpDlTmms", "SG"),
        ("PALC", "StrDlTmms", "SE"),
        ("PDHF", "OpDlTmms", "SG"),
        ("PCRC", "RsDlTmms", "SE"),
        ("PPHC", "RsDlTmms", "SG"),
        ("PZRC", "OpDlTmms", "SE"),
        ("RDSC", "OpDlTmms", "SG"),
        ("PSOF", "EnaTmms", "SP"),
        ("RDIS", "SlwEnbT", "SE"),
    ] {
        let (defaults, selected) = if fc == "SP" {
            ("<Val>10</Val>", "<Val>30</Val>")
        } else {
            (
                r#"<Val sGroup="1">10</Val><Val sGroup="2">20</Val>"#,
                r#"<Val sGroup="2">30</Val>"#,
            )
        };
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"><DOI name="{name}"><DAI name="setVal">{selected}</DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Timer"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Timer" cdc="ING"><DA name="setVal" fc="{fc}" bType="INT32">{defaults}</DA>
                <DA name="minVal" fc="CF" bType="INT32"><Val>0</Val></DA><DA name="maxVal" fc="CF" bType="INT32"><Val>30</Val></DA>
                <DA name="stepSize" fc="CF" bType="INT32U"><Val>5</Val></DA></DOType></DataTypeTemplates>"#));
        let model = parse(&xml);
        let read = |model: &openiec61850_scl::instance_model::InstanceModel, group| {
            sto_timer_setting(model, 1, name, group)
        };
        assert_eq!(
            read(&model, first).unwrap().unwrap().value,
            Some(if fc == "SP" { 30 } else { 10 })
        );
        let timer = read(&model, second).unwrap().unwrap();
        assert_eq!(
            (timer.value, timer.minimum, timer.maximum, timer.step_size),
            (Some(30), Some(0), Some(30), Some(5))
        );
        assert_eq!(
            read(
                &parse(&xml.replace("<Val>30</Val></DA>", "<Val>29</Val></DA>")),
                second
            ),
            Err(E::Attribute("setVal"))
        );
        let missing = parse(&xml.replace(name, "OtherTimer"));
        if class == "RDSC" {
            assert_eq!(read(&missing, first), Err(E::Presence("OpDlTmms")));
            assert_eq!(
                sto_timer_setting(&model, 1, "RsDlTmms", first),
                Err(E::LogicalNode)
            );
        } else {
            assert_eq!(read(&missing, first), Ok(None));
        }
    }
}

#[test]
fn relay_status_separates_case_sensitive_commands_and_restraints() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, sto_relay_indication as read,
    };
    let source = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="RRER" inst="1" lnType="Restraint"/>
            <LN lnClass="RTPC" inst="1" lnType="Command"><DOI name="SrecAcc"><DAI name="stVal"><Val>false</Val></DAI></DOI></LN>
            <LN lnClass="RTPC" inst="2" lnType="Command"><DOI name="SRecAcc"><DAI name="stVal"><Val>true</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"
            <LNodeType id="Restraint" lnClass="RRER"><DO name="NamPlt" type="Plate"/><DO name="ExRes" type="Status"/><DO name="ManRes" type="Control"/></LNodeType>
            <LNodeType id="Command" lnClass="RTPC"><DO name="NamPlt" type="Plate"/><DO name="SrecAcc" type="Status"/><DO name="SRecAcc" type="Status"/><DO name="CmdDirMod" type="Control"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
            <DOType id="Status" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
            <DOType id="Control" cdc="SPC"><DA name="stVal" fc="ST" bType="BOOLEAN"><Val>true</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&source);
    assert_eq!(read(&model, 1, "ClsFlRes"), Ok(Absent));
    assert_eq!(read(&model, 1, "ExRes"), Ok(Unassigned));
    assert_eq!(read(&model, 1, "ManRes"), Ok(Assigned(true)));
    assert_eq!(read(&model, 2, "CmdDirMod"), Ok(Assigned(true)));
    assert_eq!(read(&model, 2, "SrecAcc"), Ok(Assigned(false)));
    assert_eq!(read(&model, 2, "SRecAcc"), Ok(Unassigned));
    assert_eq!(read(&model, 3, "SRecAcc"), Ok(Assigned(true)));
    assert_eq!(read(&model, 3, "SrecAcc"), Ok(Unassigned));
    assert_eq!(read(&model, 3, "SRECACC"), Err(E::Object));
    assert_eq!(read(&model, 3, "ExRes"), Err(E::LogicalNode));
    assert_eq!(
        read(
            &parse(&source.replace(r#"cdc="SPC""#, r#"cdc="SPS""#)),
            2,
            "CmdDirMod"
        ),
        Err(E::ObjectType)
    );
    assert_eq!(
        read(
            &parse(&source.replace("RU61850:2017/A", "other")),
            1,
            "ExRes"
        ),
        Err(E::Attribute("lnNs"))
    );
}

#[test]
fn fire_automation_reads_binary_signals_from_the_selected_instance() {
    use openiec61850_scl::information_model::{
        IndicationError, InitialAttribute::*, ProtectionComponent, sto_switching_indications,
    };
    let operations = [
        "PMPStr1",
        "DrnPMPStop",
        "JocPMPStr",
        "WtrPMPStop2",
        "VlvOpCls1",
        "VlvOpOpn2",
        "ShVlvOpCls",
        "CoolStop",
        "PMPStr",
        "PMPStop",
    ];
    let statuses = [
        "LocKey",
        "Loc",
        "DchLoPrsAlm",
        "WtrLevHi2",
        "DrnLevLo",
        "OilLevHi",
    ];
    let declaration = |name: &str, ty: &str| format!(r#"<DO name="{name}" type="{ty}"/>"#);
    let objects: String = operations
        .iter()
        .map(|s| declaration(s, "Operation"))
        .chain(statuses.iter().map(|s| declaration(s, "Flag")))
        .collect();
    for class in ["ASPF", "CFPS"] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Plant"/>
                <LN lnClass="{class}" inst="2" lnType="Plant"><DOI name="VlvOpOpn2"><DAI name="general"><Val>false</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="Plant" lnClass="{class}"><DO name="NamPlt" type="Plate"/>{objects}</LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Operation" cdc="ACT"><DA name="general" fc="ST" bType="BOOLEAN"><Val>true</Val></DA>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
                <DOType id="Flag" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&xml);
        for (index, active) in [(1, true), (2, false)] {
            let result =
                sto_switching_indications(&model, index, ProtectionComponent::General).unwrap();
            assert_eq!(result.operations["VlvOpOpn2"], Assigned(active));
            let snapshot = openiec61850_scl::information_model::sto_protection_snapshot(
                &model,
                index,
                "VlvOpOpn2",
            )
            .unwrap()
            .unwrap();
            assert_eq!(snapshot.signals.general.active, Some(active));
            assert!(snapshot.signals.phases.iter().all(Option::is_none));
            assert_eq!(snapshot.quality_time.timestamp, None);
            assert_eq!(result.operations.contains_key("PMPStr1"), class == "ASPF");
            assert_eq!(result.operations.contains_key("PMPStr"), class == "CFPS");
            if class == "ASPF" {
                for name in statuses {
                    assert_eq!(result.status[name], Unassigned);
                }
            } else {
                assert!(result.status.is_empty());
            }
        }
        let (required, ty) = if class == "ASPF" {
            (["LocKey", "Loc"], "Flag")
        } else {
            (["ShVlvOpCls", "VlvOpCls1"], "Operation")
        };
        for name in required {
            let missing = parse(&xml.replace(&declaration(name, ty), ""));
            assert_eq!(
                sto_switching_indications(&missing, 1, ProtectionComponent::General),
                Err(IndicationError::Presence(name))
            );
        }
    }
}

#[test]
fn switching_indications_apply_class_specific_presence_and_phase_selection() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, ProtectionComponent as C,
        sto_switching_indications,
    };
    for (class, mandatory) in [
        ("ABTS", Some("OpClsQC")),
        ("ANSR", Some("OpOpnQC")),
        ("AREA", None),
    ] {
        let operation = mandatory.unwrap_or("CRConn");
        let flag = if mandatory.is_some() {
            "EnaBlk"
        } else {
            "FrcdUnkd"
        };
        let declaration = format!(r#"<DO name="{operation}" type="Act"/>"#);
        let flag_decl = format!(r#"<DO name="{flag}" type="Flag"/>"#);
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Auto"><DOI name="{operation}"><DAI name="phsB"><Val>false</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="Auto" lnClass="{class}"><DO name="NamPlt" type="Plate"/>{declaration}{flag_decl}</LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Act" cdc="ACT"><DA name="general" fc="ST" bType="BOOLEAN"/><DA name="phsB" fc="ST" bType="BOOLEAN"><Val>true</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType>
                <DOType id="Flag" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"><Val>true</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#));
        let read = |xml: &str, part| {
            let model = openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            sto_switching_indications(&model, 1, part)
        };
        for (part, expected) in [
            (C::General, Unassigned),
            (C::PhaseA, Absent),
            (C::PhaseB, Assigned(false)),
        ] {
            let result = read(&xml, part).unwrap();
            assert_eq!(result.operations.len(), 1);
            assert_eq!(result.operations[operation], expected);
            assert_eq!(result.status[flag], Assigned(true));
        }
        let model = openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let snapshot =
            |name| openiec61850_scl::information_model::sto_protection_snapshot(&model, 1, name);
        let selected = snapshot(operation).unwrap().unwrap();
        assert_eq!(selected.signals.general.active, None);
        assert_eq!(
            selected.signals.phases[1].as_ref().unwrap().active,
            Some(false)
        );
        assert!(selected.signals.phases[0].is_none());
        assert_eq!(snapshot(flag), Err(E::Object));
        assert_eq!(
            snapshot(if class == "AREA" {
                "CRDisconn"
            } else {
                "OpClsQ2"
            }),
            Ok(None)
        );
        let without_flag = read(&xml.replace(&flag_decl, ""), C::General);
        if let Some(required) = mandatory {
            assert_eq!(without_flag, Err(E::Presence("EnaBlk")));
            let other = if class == "ABTS" {
                "OpOpnQC"
            } else {
                "OpClsQC"
            };
            assert_eq!(
                read(&xml.replace(required, other), C::General),
                Err(E::Presence(required))
            );
        } else {
            assert!(without_flag.unwrap().status.is_empty());
            assert!(
                read(&xml.replace(operation, "OpClsQC"), C::General)
                    .unwrap()
                    .operations
                    .is_empty()
            );
        }
        assert_eq!(
            read(&xml.replace(r#"cdc="ACT""#, r#"cdc="ACD""#), C::General),
            Err(E::ObjectType)
        );
    }
}

#[test]
#[allow(
    clippy::format_collect,
    clippy::too_many_lines,
    reason = "Collect formatted text fragments. Keep the ordered steps together"
)]
fn corporate_object_profiles_check_the_whole_object_set() {
    use openiec61850_scl::information_model::{
        IndicationError as E, validate_sto_protection_objects as validate,
    };
    for registered in openiec61850_scl::information_model::FSK_STO_309_2020_LOGICAL_NODE_CLASSES {
        let class = registered.name;
        let mut rows = vec![
            ("Beh", "ENS", true),
            ("Health", "ENS", class != "PSPL"),
            ("Mod", "ENC", true),
        ];
        match class {
            "ISTX" => rows.extend([
                ("AutoBlk", "SPS", true),
                ("CmdTx1", "SPS", true),
                ("TxOp", "SPS", true),
                ("TxSigLev", "ENS", false),
            ]),
            "ISRX" => rows.extend([
                ("AutoBlk", "SPS", true),
                ("CmdRx1", "SPS", true),
                ("RxOp", "SPS", true),
                ("ChAlarm", "SPS", true),
                ("ErProb", "ENS", false),
                ("RxSigLev", "ENS", false),
                ("LoopTest", "ENS", false),
            ]),
            "ABTS" => rows.extend([
                ("EnaBlk", "SPS", true),
                ("OpOpnQC", "ACT", false),
                ("OpClsQC", "ACT", true),
                ("OpOpnQ1", "ACT", false),
                ("OpClsQ1", "ACT", false),
                ("OpOpnQ2", "ACT", false),
                ("OpClsQ2", "ACT", false),
                ("OpCntRs", "INC", false),
                ("BlkResValV", "ASG", true),
                ("BlkObjValV", "ASG", true),
            ]),
            "ANSR" => rows.extend([
                ("EnaBlk", "SPS", true),
                ("OpOpnQC", "ACT", true),
                ("OpClsQC", "ACT", false),
                ("OpOpnQ1", "ACT", false),
                ("OpClsQ1", "ACT", false),
                ("OpOpnQ2", "ACT", false),
                ("OpClsQ2", "ACT", false),
                ("OpCntRs", "INC", false),
                ("BlkValV", "ASG", false),
            ]),
            "AREA" => rows.extend([
                ("ShROpCls", "ACT", false),
                ("ShROpOpn", "ACT", false),
                ("SphRecRel", "SPS", false),
                ("CRConn", "ACT", false),
                ("CRDisconn", "ACT", false),
                ("CWOpCls", "ACT", false),
                ("CWOpOpn", "ACT", false),
                ("FrcdLd", "SPS", false),
                ("FrcdUnkd", "SPS", false),
                ("Vol", "MV", false),
                ("Amp", "MV", false),
                ("P", "MV", false),
                ("Q", "MV", false),
                ("OpCntRs", "INC", true),
                ("VolVal", "ASG", false),
                ("CurVal", "ASG", false),
                ("Pval", "ASG", false),
                ("Qval", "ASG", false),
                ("OpDlTmms", "ING", false),
                ("RsDlTmms", "ING", false),
                ("DropoutVal", "ASG", false),
                ("PaDschEna", "SPG", false),
            ]),
            "ASPF" => rows.extend([
                ("OpTmh", "INS", false),
                ("LocKey", "SPS", true),
                ("Loc", "SPS", true),
                ("PMPStr1", "ACT", false),
                ("PMPStop1", "ACT", false),
                ("PMPStr2", "ACT", false),
                ("PMPStop2", "ACT", false),
                ("DrnPMPStr", "ACT", false),
                ("DrnPMPStop", "ACT", false),
                ("JocPMPStr", "ACT", false),
                ("JocPMPStop", "ACT", false),
                ("WtrPMPStr1", "ACT", false),
                ("WtrPMPStop1", "ACT", false),
                ("WtrPMPStr2", "ACT", false),
                ("WtrPMPStop2", "ACT", false),
                ("VlvOpCls1", "ACT", false),
                ("VlvOpOpn1", "ACT", false),
                ("VlvOpCls2", "ACT", false),
                ("VlvOpOpn2", "ACT", false),
                ("DchLoPrs", "SPS", false),
                ("DchLoPrsAlm", "SPS", false),
                ("WtrPrs", "SPS", false),
                ("PMP1Beh", "ENS", false),
                ("PMP2Beh", "ENS", false),
                ("WtrLevLoAlm1", "SPS", false),
                ("WtrLevLoAlm2", "SPS", false),
                ("WtrLevLo1", "SPS", false),
                ("WtrLevLo2", "SPS", false),
                ("WtrLevHiAlm1", "SPS", false),
                ("WtrLevHiAlm2", "SPS", false),
                ("WtrLevHi1", "SPS", false),
                ("WtrLevHi2", "SPS", false),
                ("DrnLevHiAlm", "SPS", false),
                ("DrnLevHi", "SPS", false),
                ("DrnLevLo", "SPS", false),
                ("OilLevHiAlm", "SPS", false),
                ("OilLevHi", "SPS", false),
                ("OilLevLo", "SPS", false),
                ("DrnLev", "MV", true),
                ("DchPrs", "MV", false),
                ("WtrLev1", "MV", false),
                ("WtrLev2", "MV", false),
                ("OilLev", "MV", false),
                ("PMP1Mod", "ENC", true),
                ("PMP2Mod", "ENC", true),
                ("OpCtl", "SPC", true),
                ("OpDlTmms", "ING", false),
                ("RsDlTmms", "ING", false),
                ("StrVal", "ASG", false),
            ]),
            "CFPS" => rows.extend([
                ("CoolStop", "ACT", false),
                ("ShVlvOpCls", "ACT", true),
                ("VlvOpCls1", "ACT", true),
                ("VlvOpOpn1", "ACT", false),
                ("VlvOpCls2", "ACT", false),
                ("VlvOpOpn2", "ACT", false),
                ("PMPStr", "ACT", false),
                ("PMPStop", "ACT", false),
                ("BlkFF", "SPC", true),
                ("RelFF", "SPC", true),
                ("AutoEna", "SPC", true),
                ("OpFF", "SPC", true),
                ("OpDlTmms", "ING", false),
                ("RsDlTmms", "ING", false),
                ("StrVal", "ASG", false),
            ]),
            "PSPL" => {
                for name in [
                    "ACtrl",
                    "Str",
                    "Stp",
                    "Man",
                    "TXsign",
                    "ACtrlAlm1",
                    "LoSnr1",
                    "RxOp",
                    "RXsign",
                    "ChAlarm1",
                    "ChAlarm2",
                    "ACtrlBtn",
                    "StrBtn",
                    "CStrBtn",
                    "ACntlDis",
                    "StrIn",
                    "FstStrIn",
                    "PRDisOut",
                ] {
                    rows.push((name, "SPS", true));
                }
                rows.extend([
                    ("ACtrlAlm2", "SPS", false),
                    ("LoSnr2", "SPS", false),
                    ("TxSigLev", "ENS", true),
                    ("SigLev1", "ENS", true),
                    ("SigLev2", "ENS", false),
                    ("ManACtrl", "SPC", true),
                ]);
            }
            "RTPC" => {
                for name in [
                    "InTr",
                    "TphIntr",
                    "SrecAcc",
                    "DisAcc",
                    "NeuOCAcc",
                    "SRecAcc",
                    "Bnc",
                    "LinOpOpn",
                    "LinOpCls",
                    "DLinOpOpn",
                    "PTranOpOpn",
                    "PTranOpCls",
                    "DPTranOpOpn",
                    "GTUnitOpOpn",
                    "BusBayOpOpn",
                    "PowOp",
                    "LoadOpOpn",
                    "LoadOpCls",
                    "GenOpOpn",
                    "GenOpCls",
                    "AutoSUnLd",
                    "TurbDSloadOp",
                    "TurbDloadOp",
                    "ShReaOpCls",
                    "ShReaOpOpn",
                    "GrSepOp",
                    "UndHzSepOp",
                    "LinRepFix",
                    "OvrVolTr",
                ] {
                    rows.push((name, "SPS", false));
                }
                rows.push(("CmdDirMod", "SPC", false));
            }
            "IDOR" => rows.push(("Dopn", "SPS", true)),
            "IHND" => rows.extend([
                ("KeySt", "SPS", false),
                ("KeyMod", "ENC", false),
                ("LedSt12", "ENS", false),
            ]),
            "ILED" => rows.extend([("LedSt", "ENS", true), ("LedMod", "ENC", false)]),
            "SEEQ" => rows.push(("ExtEqAlm", "SPS", true)),
            "SOCC" => rows.extend([
                ("CirSupr", "ENS", false),
                ("CirSt", "SPS", false),
                ("SwApSupr", "SPS", false),
                ("OCAlm", "SPS", false),
                ("OpnCirAlm", "SPS", false),
            ]),
            "SCTR" | "SVTR" => {
                rows.extend([
                    ("UnbVal", "MV", false),
                    ("UnbBlkLev", "ASG", false),
                    ("UnbAlmLev", "ASG", false),
                    ("BlkDlTmms", "ING", false),
                    ("AlmDlTmms", "ING", false),
                    ("EnaBlk", "SPG", false),
                    ("OpCntRs", "INC", false),
                    ("BlkOp", "SPS", false),
                    ("Alm", "SPS", class == "SVTR"),
                ]);
                rows.push(if class == "SCTR" {
                    ("SatDet", "ACT", false)
                } else {
                    ("FuFail", "SPS", false)
                });
            }
            "RRER" => rows.extend([
                ("ClsFlRes", "SPS", false),
                ("TrFlRes", "SPS", false),
                ("TstRes", "SPS", false),
                ("ExRes", "SPS", false),
                ("ManRes", "SPC", false),
            ]),
            "RVTR" => rows.extend([
                ("Str", "ACD", true),
                ("Op", "ACT", true),
                ("SpPhs", "ENG", true),
                ("ValI2", "ASG", true),
                ("ValU2", "ASG", true),
                ("MinValV", "ASG", true),
                ("DUVal", "ASG", true),
            ]),
            "RAGS" => rows.extend([
                ("Str", "ACD", false),
                ("Op", "ACT", false),
                ("OpCntRs", "INC", true),
                ("StrVal", "ASG", false),
            ]),
            _ => {
                rows.push(("Str", "ACD", class != "PSOF"));
                rows.push(("OpCntRs", "INC", matches!(class, "PALC" | "PCRC" | "PZRC")));
                if class != "RDIS" {
                    rows.push(("Op", "ACT", true));
                }
            }
        }
        if matches!(class, "PCRC" | "PZRC" | "RDSC" | "PALC") {
            rows.push(("OpDlTmms", "ING", class == "RDSC"));
        }
        if matches!(class, "PCRC" | "PZRC" | "PALC") {
            rows.push(("RsDlTmms", "ING", false));
        }
        if matches!(class, "PCRC" | "PZRC") {
            rows.push(("StrVal", "ASG", false));
        }
        if class == "PALC" {
            rows.extend([
                ("StrValC", "ASG", false),
                ("StrValT", "ASG", false),
                ("StrDlTmms", "ING", false),
            ]);
        }
        if matches!(class, "PDHF" | "PPHC") {
            rows.extend([
                ("dI1Blk", "SPS", true),
                ("I2Blk", "SPS", true),
                ("dI2Blk", "SPS", true),
                ("dI1Op", "ACT", true),
                ("I2Op", "ACT", true),
                ("dI2Op", "ACT", true),
                ("U2Op", "ACT", true),
                ("RsDlTmms", "ING", false),
                ("OpDlTmms", "ING", false),
            ]);
            for name in [
                "I2BlkVal",
                "I2OpVal",
                "ILBlkVal",
                "ILOpVal",
                "dI2BlkVal",
                "dI2OpVal",
                "dI1BlkVal",
                "XopVal",
                "RopVal",
                "AngVal",
                "Rval",
                "RangVal",
                "kVal",
                "AngBlkVal",
            ] {
                rows.push((name, "ASG", false));
            }
            if class == "PDHF" {
                rows.extend([
                    ("U2Blk", "SPS", true),
                    ("I2StrT", "ACD", true),
                    ("I2OpT", "ACT", true),
                ]);
            } else {
                rows.extend([
                    ("I0Blk", "SPS", true),
                    ("ILBlk", "SPS", true),
                    ("Zop", "ACT", true),
                    ("I0Op", "ACT", true),
                    ("ILOp", "ACT", true),
                    ("PhsCmpr", "ACT", true),
                    ("ManSig", "MV", true),
                    ("DifCurFltr", "WYE", true),
                ]);
            }
        }
        if class == "PSOF" {
            rows.extend([
                ("OpAccEx", "SPS", false),
                ("BlkRec", "SPS", false),
                ("OpMod", "ENG", false),
                ("EnaMod", "ENG", false),
                ("EnaTmms", "ING", false),
                ("SetA", "ASG", false),
                ("SetPhV", "ASG", false),
                ("BlkValA", "ASG", false),
                ("BlkValPhV", "ASG", false),
            ]);
        }
        if class == "RDIS" {
            rows.extend([
                ("RelZnS", "SPS", true),
                ("RelZnF", "SPS", true),
                ("dI1S", "SPG", false),
                ("dI2S", "SPG", false),
                ("dI2F", "SPG", false),
                ("SlwEnbT", "ING", false),
                ("dI1F", "ASG", false),
                ("FstEnbTS", "ASG", false),
                ("FstEnbTF", "ASG", false),
            ]);
        }
        if class == "PZRC" {
            rows.extend([("BlkV", "SPS", false), ("BlkVal", "ASG", false)]);
        }
        let declaration = |name, cdc| format!(r#"<DO name="{name}" type="T{cdc}"/>"#);
        let objects: String = rows.iter().map(|&(n, c, _)| declaration(n, c)).collect();
        let types: String = [
            "ENS", "ENC", "ACD", "ACT", "INC", "ING", "ASG", "SPS", "ENG", "SPG", "MV", "WYE",
            "SPC", "INS",
        ]
        .iter()
        .map(|c| format!(r#"<DOType id="T{c}" cdc="{c}"/>"#))
        .collect();
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Profile"/>
                <LN lnClass="{class}" inst="2" lnType="Profile"><DOI name="NamPlt"><DAI name="lnNs"><Val>other</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="Profile" lnClass="{class}">
                <DO name="NamPlt" type="Plate"/>{objects}<DO name="Extra" type="TSPS"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>{types}</DataTypeTemplates>"#));
        let read = |xml: &str, node| {
            let model = openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let specialized = if matches!(class, "IDOR" | "IHND" | "ILED") {
                openiec61850_scl::information_model::validate_sto_panel_objects(&model, node)
            } else if matches!(class, "ISTX" | "ISRX") {
                openiec61850_scl::information_model::validate_sto_channel_objects(
                    &model,
                    node,
                    openiec61850_scl::information_model::ChannelEquipment::Unspecified,
                )
            } else if matches!(class, "ABTS" | "ANSR" | "AREA" | "ASPF" | "CFPS") {
                openiec61850_scl::information_model::validate_sto_automation_objects(&model, node)
            } else if matches!(class, "SEEQ" | "SCTR" | "SOCC" | "SVTR") {
                openiec61850_scl::information_model::validate_sto_supervision_objects(&model, node)
            } else {
                validate(&model, node)
            };
            use openiec61850_scl::information_model::{ChannelEquipment, validate_sto_objects};
            assert_eq!(
                validate_sto_objects(&model, node, ChannelEquipment::Unspecified),
                specialized
            );
            specialized
        };
        assert_eq!(read(&xml, 1), Ok(()));
        assert_eq!(read(&xml, 2), Err(E::Attribute("lnNs")));
        use openiec61850_scl::information_model::{ChannelEquipment, sto_enum_catalogs};
        let mut catalog_xml =
            xml.replace("type=\"TSPS\"/></LNodeType>", "type=\"TENS\"/></LNodeType>");
        for cdc in ["ENS", "ENC", "ENG"] {
            let fields = if cdc == "ENG" {
                r#"<DA name="setVal" fc="SG" bType="Enum" type="Labels"><Val sGroup="2">active</Val></DA>"#
            } else {
                r#"<DA name="stVal" fc="ST" bType="Enum" type="Labels"><Val>idle</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/>"#
            };
            catalog_xml = catalog_xml.replace(
                &format!(r#"<DOType id="T{cdc}" cdc="{cdc}"/>"#),
                &format!(r#"<DOType id="T{cdc}" cdc="{cdc}">{fields}</DOType>"#),
            );
        }
        catalog_xml = catalog_xml.replace("</DataTypeTemplates>",
            r#"<EnumType id="Labels"><EnumVal ord="-2">idle</EnumVal><EnumVal ord="17">active</EnumVal></EnumType></DataTypeTemplates>"#);
        let model = openiec61850_scl::instance_model::generate(
            catalog_xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        for group in [1, 2] {
            let result = sto_enum_catalogs(
                &model,
                1,
                ChannelEquipment::Unspecified,
                core::num::NonZeroU32::new(group).unwrap(),
            )
            .unwrap();
            let mut expected_count = 0;
            for &(name, cdc, _) in &rows {
                if matches!(cdc, "ENS" | "ENC" | "ENG") {
                    expected_count += 1;
                    let entry = &result[name];
                    assert_eq!(entry.catalog.values.len(), 2);
                    let expected = if cdc == "ENG" {
                        (group == 2).then_some(17)
                    } else {
                        Some(-2)
                    };
                    assert_eq!(
                        entry.selected.as_ref().map(|v| v.ordinal),
                        expected,
                        "{class}.{name}"
                    );
                }
            }
            assert_eq!(result.len(), expected_count, "{class}");
        }
        if class == "ILED" {
            let numbered = xml.replace("LedSt", "LedSt7");
            assert_eq!(read(&numbered, 1), Ok(()));
            assert_eq!(
                read(&xml.replace("LedSt", "LedStExtra"), 1),
                Err(E::Presence("LedSt"))
            );
        }
        if class == "PDHF" {
            assert!(matches!(
                read(&xml.replace("PDHF", "PPHC"), 1),
                Err(E::Presence(_))
            ));
        } else if class == "PPHC" {
            assert!(matches!(
                read(&xml.replace("PPHC", "PDHF"), 1),
                Err(E::Presence(_))
            ));
        }
        for (name, cdc, required) in rows {
            let object = declaration(name, cdc);
            assert_eq!(
                read(&xml.replace(&object, ""), 1),
                if required {
                    Err(E::Presence(name))
                } else {
                    Ok(())
                },
                "{class}.{name}"
            );
            let wrong = declaration(name, if cdc == "ENS" { "ENC" } else { "ENS" });
            assert_eq!(
                read(&xml.replace(&object, &wrong), 1),
                Err(E::ObjectType),
                "{class}.{name}"
            );
        }
    }
}

#[test]
fn protection_status_keeps_pspl_and_pzrc_profiles_separate() {
    use openiec61850_scl::information_model::{
        IndicationError as E, InitialAttribute::*, ProtectionComponent, sto_protection_signal,
        sto_protection_status as read,
    };
    let parse = |xml: &str| {
        openiec61850_scl::instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    for (class, name, mandatory) in [
        ("PDHF", "U2Blk", true),
        ("PPHC", "I0Blk", true),
        ("PSOF", "BlkRec", false),
        ("PSPL", "Str", true),
        ("PSPL", "ACtrlAlm2", false),
        ("PSPL", "ChAlarm2", true),
        ("PZRC", "BlkV", false),
        ("RDIS", "RelZnF", true),
    ] {
        let xml = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="P"/>
                <LN lnClass="{class}" inst="2" lnType="P"><DOI name="{name}"><DAI name="stVal"><Val>0</Val></DAI></DOI></LN>"#))
            .replace("</DataTypeTemplates>", &format!(r#"<LNodeType id="P" lnClass="{class}"><DO name="NamPlt" type="Plate"/><DO name="{name}" type="Status"/></LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Status" cdc="SPS"><DA name="stVal" fc="ST" bType="BOOLEAN"/>
                <DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#));
        let model = parse(&xml);
        assert_eq!(read(&model, 1, name), Ok(Unassigned));
        assert_eq!(read(&model, 2, name), Ok(Assigned(false)));
        let missing = parse(&xml.replace(&format!(r#"name="{name}""#), r#"name="Other""#));
        assert_eq!(
            read(&missing, 1, name),
            if mandatory {
                Err(E::Presence(name))
            } else {
                Ok(Absent)
            }
        );
        if class == "PSPL" {
            assert_eq!(read(&model, 1, "BlkV"), Err(E::Object));
            assert_eq!(
                sto_protection_signal(&model, 1, "Str", ProtectionComponent::General),
                Err(E::LogicalNode)
            );
        } else if class == "PZRC" {
            assert_eq!(read(&model, 1, "Str"), Err(E::Object));
        }
    }
}

#[test]
#[allow(clippy::format_collect, reason = "Collect formatted text fragments")]
fn corporate_protection_objects_are_selected_by_class_and_cdc() {
    use openiec61850_scl::information_model::{
        IndicationError, ProtectionComponent, sto_protection_signal,
    };
    let objects = [
        "Str", "Op", "I2StrT", "I2OpT", "dI1Op", "dI2Op", "I2Op", "U2Op", "Zop", "I0Op", "ILOp",
        "PhsCmpr",
    ];
    let declarations: String = objects
        .iter()
        .map(|&name| {
            let ty = if matches!(name, "Str" | "I2StrT") {
                "Start"
            } else {
                "Trip"
            };
            format!(r#"<DO name="{name}" type="{ty}"/>"#)
        })
        .collect();
    for class in [
        "PALC", "PCRC", "PDHF", "PPHC", "PSOF", "PZRC", "RAGS", "RDIS", "RDSC",
    ] {
        let source = include_str!("fixtures/v1/ed2_1.cid")
            .replace("</LN0>", &format!(r#"</LN0><LN lnClass="{class}" inst="1" lnType="Protection"/>"#))
            .replace("</DataTypeTemplates>", &format!(r#"
                <LNodeType id="Protection" lnClass="{class}"><DO name="NamPlt" type="Plate"/>{declarations}</LNodeType>
                <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
                <DOType id="Start" cdc="ACD"><DA name="general" bType="BOOLEAN" fc="ST"/>
                <DA name="dirGeneral" bType="Enum" type="Directions" fc="ST"><Val>forward</Val></DA>
                <DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
                <DOType id="Trip" cdc="ACT"><DA name="general" bType="BOOLEAN" fc="ST"><Val>true</Val></DA>
                <DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
                <EnumType id="Directions"><EnumVal ord="4">forward</EnumVal></EnumType></DataTypeTemplates>"#));
        let parse = |xml: &str| {
            openiec61850_scl::instance_model::generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap()
        };
        let model = parse(&source);
        for name in objects {
            let allowed = match name {
                "Str" => true,
                "Op" => class != "RDIS",
                "I2StrT" | "I2OpT" => class == "PDHF",
                "Zop" | "I0Op" | "ILOp" | "PhsCmpr" => class == "PPHC",
                _ => matches!(class, "PPHC" | "PDHF"),
            };
            let result = sto_protection_signal(&model, 1, name, ProtectionComponent::General);
            if !allowed {
                assert_eq!(result, Err(IndicationError::LogicalNode), "{class}.{name}");
                continue;
            }
            let signal = result.unwrap().unwrap();
            let snapshot =
                openiec61850_scl::information_model::sto_protection_signals(&model, 1, name)
                    .unwrap()
                    .unwrap();
            assert_eq!(snapshot.general, signal);
            assert_eq!(snapshot.phases, [None, None, None]);
            assert!(snapshot.neutral.is_none());
            if matches!(name, "Str" | "I2StrT") {
                assert_eq!(signal.direction.unwrap().selected.unwrap().ordinal, 4);
                assert_eq!(signal.active, None);
            } else {
                assert_eq!(signal.active, Some(true));
                assert!(signal.direction.is_none());
            }
        }
        let wrong =
            parse(&source.replace(r#"name="Str" type="Start""#, r#"name="Str" type="Trip""#));
        assert_eq!(
            sto_protection_signal(&wrong, 1, "Str", ProtectionComponent::General),
            Err(IndicationError::ObjectType)
        );
    }
}

#[test]
fn protection_snapshot_preserves_optional_components_and_unassigned_directions() {
    use openiec61850_scl::information_model::{IndicationError, sto_protection_signals};
    let xml = include_str!("fixtures/v1/protection-signals.cid");
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(xml);
    let state = sto_protection_signals(&model, 1, "Str").unwrap().unwrap();
    assert!(state.phases[0].is_none() && state.phases[1].is_none());
    let phase_c = state.phases[2].as_ref().unwrap();
    assert_eq!(phase_c.active, Some(false));
    assert_eq!(
        phase_c
            .direction
            .as_ref()
            .unwrap()
            .selected
            .as_ref()
            .unwrap()
            .ordinal,
        -2
    );
    let neutral = state.neutral.unwrap();
    assert_eq!(neutral.active, None);
    let direction = neutral.direction.unwrap();
    assert!(direction.selected.is_none());
    assert_eq!(direction.catalog.values.len(), 2);
    assert_eq!(sto_protection_signals(&model, 1, "Op"), Ok(None));
    let required = parse(&xml.replace("RAGS", "PALC"));
    assert_eq!(
        sto_protection_signals(&required, 1, "Op"),
        Err(IndicationError::Object)
    );
    let bad_pair = parse(&xml.replace("dirNeut", "otherDirection"));
    assert_eq!(
        sto_protection_signals(&bad_pair, 1, "Str"),
        Err(IndicationError::Presence("dirNeut"))
    );
}

#[test]
#[allow(clippy::similar_names, reason = "Names follow the protocol fields")]
fn protection_snapshot_resolves_shared_quality_and_time_per_instance() {
    use openiec61850_scl::information_model::{
        InitialQualityTime, protection_snapshot, sto_protection_snapshot,
    };
    let xml = include_str!("fixtures/v1/protection-signals.cid");
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(xml);
    let corporate = sto_protection_snapshot(&model, 1, "Str").unwrap().unwrap();
    assert_eq!(
        corporate.quality_time,
        InitialQualityTime {
            quality_bits: Some("0010000000011"),
            timestamp: Some([0, 0, 0, 1, 128, 0, 0, 0]),
        }
    );
    assert_eq!(sto_protection_snapshot(&model, 1, "Op"), Ok(None));
    let stage = parse(&xml.replace("RAGS", "PTOC"));
    assert_eq!(protection_snapshot(&stage, 1, "Str").unwrap(), corporate);

    let trip: String = xml
        .lines()
        .filter(|line| !line.contains("name=\"dir"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("RAGS", "PTRC")
        .replace("\"Str\"", "\"Tr\"")
        .replace("cdc=\"ACD\"", "cdc=\"ACT\"")
        .replace("<Val>0010000000011</Val>", "");
    let model = parse(&trip);
    let state = protection_snapshot(&model, 1, "Tr").unwrap();
    assert!(state.signals.general.direction.is_none());
    assert_eq!(state.quality_time.quality_bits, None);
    assert_eq!(
        state.quality_time.timestamp,
        corporate.quality_time.timestamp
    );
    let model = parse(&trip.replace("1970-01-01T00:00:01.5Z", "1970-01-01T00:00:00Z"));
    assert_eq!(
        protection_snapshot(&model, 1, "Tr")
            .unwrap()
            .quality_time
            .timestamp,
        Some([0; 8])
    );
}

#[test]
fn protection_phase_reads_instance_flag_and_direction_default() {
    use openiec61850_scl::information_model::{
        IndicationError, ProtectionComponent, protection_signal,
    };
    let source=include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>",r#"</LN0><LN lnClass="PTOC" inst="1" lnType="P"><DOI name="Str"><DAI name="phsC"><Val>false</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>",r#"<LNodeType id="P" lnClass="PTOC"><DO name="Str" type="Start"/></LNodeType><DOType id="Start" cdc="ACD"><DA name="general" fc="ST" bType="BOOLEAN"/><DA name="dirGeneral" fc="ST" bType="Enum" type="Dir"/><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/><DA name="phsC" fc="ST" bType="BOOLEAN"><Val>true</Val></DA><DA name="dirPhsC" fc="ST" bType="Enum" type="Dir"><Val>local</Val></DA></DOType><EnumType id="Dir"><EnumVal ord="9">local</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let m = parse(&source);
    let signal = protection_signal(&m, 1, "Str", ProtectionComponent::PhaseC)
        .unwrap()
        .unwrap();
    assert_eq!(signal.active, Some(false));
    assert_eq!(signal.direction.unwrap().selected.unwrap().ordinal, 9);
    use openiec61850_scl::information_model::sto_protection_signal;
    let rvtr = source.replace("PTOC", "RVTR")
        .replace(r#"<DO name="Str" type="Start"/>"#, r#"<DO name="NamPlt" type="Plate"/><DO name="Str" type="Start"/><DO name="Op" type="Operate"/>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
        <DOType id="Operate" cdc="ACT"><DA name="general" fc="ST" bType="BOOLEAN"><Val>true</Val></DA><DA name="q" fc="ST" bType="Quality"/><DA name="t" fc="ST" bType="Timestamp"/></DOType></DataTypeTemplates>"#);
    let model = parse(&rvtr);
    let start = sto_protection_signal(&model, 1, "Str", ProtectionComponent::PhaseC)
        .unwrap()
        .unwrap();
    assert_eq!(start.active, Some(false));
    assert_eq!(start.direction.unwrap().selected.unwrap().ordinal, 9);
    for (xml, object) in [
        (rvtr.clone(), "Op"),
        (
            rvtr.replace("RVTR", "SCTR")
                .replace(r#"name="Op""#, r#"name="SatDet""#),
            "SatDet",
        ),
    ] {
        let model = parse(&xml);
        let signal = sto_protection_signal(&model, 1, object, ProtectionComponent::General)
            .unwrap()
            .unwrap();
        assert_eq!(signal.active, Some(true));
        assert!(signal.direction.is_none());
        assert_eq!(
            sto_protection_signal(&model, 1, object, ProtectionComponent::PhaseA),
            Ok(None)
        );
        let wrong = parse(&xml.replace("RU61850:2017/A", "other"));
        assert_eq!(
            sto_protection_signal(&wrong, 1, object, ProtectionComponent::General),
            Err(IndicationError::Attribute("lnNs"))
        );
    }
    let missing = parse(&source.replace("dirPhsC", "other"));
    assert_eq!(
        protection_signal(&missing, 1, "Str", ProtectionComponent::PhaseC),
        Err(IndicationError::Presence("dirPhsC"))
    );
}

#[test]
fn tracking_uses_declared_enum_and_analogue_command_values() {
    use openiec61850_scl::information_model::{
        IndicationError, tracked_command_analogue, tracked_command_enum,
    };
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="LTRK" inst="1" lnType="tracking">
        <DOI name="Mode"><DAI name="ctlVal"><Val>reverse</Val></DAI></DOI>
        <DOI name="Power"><SDI name="ctlVal"><DAI name="f"><Val>-2.25</Val></DAI></SDI></DOI>
        </LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="tracking" lnClass="LTRK">
        <DO name="Mode" type="enumCommand"/><DO name="Other" type="enumCommand"/>
        <DO name="Power" type="analogueCommand"/><DO name="Limit" type="analogueCommand"/></LNodeType>
        <DOType id="enumCommand" cdc="CTS"><DA name="ctlVal" fc="SR" bType="Enum" type="direction"><Val>forward</Val></DA></DOType>
        <EnumType id="direction"><EnumVal ord="17">forward</EnumVal><EnumVal ord="-5">reverse</EnumVal></EnumType>
        <DOType id="analogueCommand" cdc="CTS"><DA name="ctlVal" fc="SR" bType="Struct" type="commandMagnitude"/></DOType>
        <DAType id="commandMagnitude"><BDA name="i" bType="INT32"><Val>12</Val></BDA><BDA name="f" bType="FLOAT32"/></DAType>
        </DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    for (name, ordinal) in [("Mode", -5), ("Other", 17)] {
        let value = tracked_command_enum(&model, 1, name).unwrap();
        assert_eq!(value.catalog.id, "direction");
        assert_eq!(value.selected.unwrap().ordinal, ordinal);
    }
    for (name, float) in [("Power", Some(-2.25)), ("Limit", None)] {
        let value = tracked_command_analogue(&model, 1, name).unwrap();
        assert_eq!((value.integer, value.float), (Some(12), float));
    }
    assert_eq!(
        tracked_command_enum(&model, 1, "Power"),
        Err(IndicationError::Attribute("ctlVal"))
    );
    assert_eq!(
        tracked_command_analogue(&model, 1, "Mode"),
        Err(IndicationError::Attribute("ctlVal"))
    );
    let wrong = parse(&xml.replace("fc=\"SR\"", "fc=\"CF\""));
    assert!(tracked_command_enum(&wrong, 1, "Mode").is_err());
    assert!(tracked_command_analogue(&wrong, 1, "Power").is_err());
}

#[test]
fn tracking_catalogs_resolve_each_assignment_from_its_own_catalog() {
    use openiec61850_scl::information_model::{IndicationError, tracking_catalogs};

    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"</LN0><LN lnClass="LTRK" inst="1" lnType="tracking"><DOI name="Events"><DAI name="serviceType"><Val>finish</Val></DAI></DOI></LN>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="tracking" lnClass="LTRK"><DO name="Events" type="tracked"/></LNodeType>
        <DOType id="tracked" cdc="CTS"><DA name="serviceType" fc="SR" bType="Enum" type="action"><Val>start</Val></DA>
        <DA name="errorCode" fc="SR" bType="Enum" type="result"><Val>finish</Val></DA></DOType>
        <EnumType id="action"><EnumVal ord="1">start</EnumVal><EnumVal ord="4">finish</EnumVal></EnumType>
        <EnumType id="result"><EnumVal ord="9">finish</EnumVal></EnumType></DataTypeTemplates>"#);
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let catalogs = tracking_catalogs(&model, 1, "Events").unwrap();
    assert_eq!(catalogs.service_type.selected.unwrap().ordinal, 4);
    assert_eq!(catalogs.error_code.selected.unwrap().ordinal, 9);
    assert_eq!(
        tracking_catalogs(&model, 0, "Mod"),
        Err(IndicationError::LogicalNode)
    );
    let command = xml.replace(r#"<DA name="errorCode""#, r#"<DA name="ctlNum" fc="SR" bType="INT8U"><Val>255</Val></DA>
        <DA name="T" fc="SR" bType="Timestamp"><Val>1970-01-01T00:00:01Z</Val></DA>
        <DA name="Test" fc="SR" bType="BOOLEAN"><Val>false</Val></DA>
        <DA name="Check" fc="SR" bType="Check"><Val>01</Val></DA>
        <DA name="respAddCause" fc="SR" bType="Enum" type="result"><Val>finish</Val></DA><DA name="errorCode""#)
        .replace(r#"<DAI name="serviceType""#, r#"<DAI name="Test"><Val>true</Val></DAI><DAI name="serviceType""#);
    use openiec61850_scl::information_model::tracked_command_response;
    let model = parse(&command);
    let response = tracked_command_response(&model, 1, "Events").unwrap();
    assert_eq!(response.control_number, Some(255));
    assert_eq!(response.command_time, Some([0, 0, 0, 1, 0, 0, 0, 0]));
    assert_eq!(
        (response.test, response.check_bits),
        (Some(true), Some("01"))
    );
    assert_eq!(response.additional_cause.selected.unwrap().ordinal, 9);
    use openiec61850_scl::information_model::{TrackedCommandValue as V, tracked_command_value};
    assert_eq!(
        tracked_command_value(&model, 1, "Events"),
        Err(IndicationError::Presence("ctlVal"))
    );
    for (basic, default, assigned, expected) in [
        ("BOOLEAN", "false", "1", V::Boolean(Some(true))),
        ("INT32", "7", "-2147483648", V::Integer(Some(i32::MIN))),
        ("Tcmd", "00", "higher", V::TapCommand(Some("10"))),
    ] {
        let xml = command.replace(r#"<DA name="ctlNum""#, &format!(r#"<DA name="ctlVal" fc="SR" bType="{basic}"><Val>{default}</Val></DA><DA name="ctlNum""#))
            .replace(r#"<DAI name="Test""#, &format!(r#"<DAI name="ctlVal"><Val>{assigned}</Val></DAI><DAI name="Test""#));
        assert_eq!(
            tracked_command_value(&parse(&xml), 1, "Events"),
            Ok(expected)
        );
    }
    use openiec61850_scl::information_model::initial_tracked_service;
    let service = command.replace(
        r#"<DA name="ctlNum""#,
        r#"<DA name="t" fc="SR" bType="Timestamp"><Val>1970-01-01T00:00:02Z</Val></DA>
        <DA name="originatorID" fc="SR" bType="Octet64"><Val>AAE=</Val></DA>
        <DA name="objRef" fc="SR" bType="ObjRef"><Val> LD0/LLN0.Mod </Val></DA><DA name="ctlNum""#,
    );
    let model = parse(&service);
    let record = initial_tracked_service(&model, 1, "Events").unwrap();
    assert_eq!(record.object_reference, Some("LD0/LLN0.Mod"));
    assert_eq!(record.originator_id.as_deref(), Some([0, 1].as_slice()));
    assert_eq!(record.timestamp, Some([0, 0, 0, 2, 0, 0, 0, 0]));
    assert_eq!(record.catalogs.service_type.selected.unwrap().ordinal, 4);
    let empty = parse(&service.replace(
        r#"<DAI name="Test""#,
        r#"<DAI name="originatorID"><Val></Val></DAI><DAI name="Test""#,
    ));
    assert_eq!(
        initial_tracked_service(&empty, 1, "Events")
            .unwrap()
            .originator_id,
        Some(vec![])
    );
    let wrong_fc = parse(&command.replace(r#"name="Check" fc="SR""#, r#"name="Check" fc="ST""#));
    assert_eq!(
        tracked_command_response(&wrong_fc, 1, "Events"),
        Err(IndicationError::Attribute("Check"))
    );
    let wrong_fc =
        parse(&xml.replace(r#"name="errorCode" fc="SR""#, r#"name="errorCode" fc="ST""#));
    assert_eq!(
        tracking_catalogs(&wrong_fc, 1, "Events"),
        Err(IndicationError::Attribute("errorCode"))
    );
}

#[cfg(feature = "nsd")]
#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn upstream_ltrk_objects_expose_unassigned_service_and_error_catalogs() {
    use openiec61850_scl::information_model::tracking_catalogs;
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml =
        std::fs::read(examples.join("server_example_service_tracking/simpleIO_ltrk_tests.icd"))
            .unwrap();
    use openiec61850_scl::engineering::{EngineeringDocument, EngineeringWork};
    use openiec61850_scl::nsd::{NsdPresenceRequirement, NsdServiceFact, service_fact_requirement};
    let graph = EngineeringDocument::parse(
        &xml,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        Default::default(),
    )
    .unwrap();
    let scopes = graph
        .server_service_scopes_at(
            "simpleIO",
            "accessPoint1",
            &mut EngineeringWork::new(100_000, &mut || false),
        )
        .unwrap()
        .unwrap();
    let ied = scopes.ied.unwrap();
    assert!(scopes.access_point.is_none());
    assert_eq!(
        service_fact_requirement("MOoperTm", None, |fact| ied
            .nsd_service_fact(&graph, fact)
            .unwrap()),
        Some(NsdPresenceRequirement::Required)
    );
    assert_eq!(
        ied.nsd_service_fact(&graph, NsdServiceFact::GroupedSetting)
            .unwrap(),
        None
    );
    let model = openiec61850_scl::instance_model::generate(
        &xml,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "LTRK1")
        .unwrap();
    use openiec61850_scl::information_model::{IndicationError, tracked_command_response};
    for object in ["SpcTrk", "DpcTrk", "IncTrk", "BscTrk"] {
        let response = tracked_command_response(&model, node, object).unwrap();
        assert_eq!(
            (
                response.control_number,
                response.command_time,
                response.test,
                response.check_bits
            ),
            (None, None, None, None)
        );
        assert_eq!(response.additional_cause.selected, None);
        assert_eq!(
            response
                .additional_cause
                .catalog
                .entry("Select-failed")
                .unwrap()
                .ordinal,
            3
        );
    }
    use openiec61850_scl::information_model::{TrackedCommandValue as V, tracked_command_value};
    for (object, expected) in [
        ("SpcTrk", V::Boolean(None)),
        ("DpcTrk", V::Boolean(None)),
        ("IncTrk", V::Integer(None)),
        ("BscTrk", V::TapCommand(None)),
    ] {
        assert_eq!(tracked_command_value(&model, node, object), Ok(expected));
    }
    assert_eq!(
        tracked_command_response(&model, node, "BrcbTrk"),
        Err(IndicationError::ObjectType)
    );
    for object in [
        "SpcTrk", "DpcTrk", "IncTrk", "BscTrk", "UrcbTrk", "BrcbTrk", "GocbTrk", "SgcbTrk",
        "LocbTrk",
    ] {
        let record =
            openiec61850_scl::information_model::initial_tracked_service(&model, node, object)
                .unwrap();
        assert_eq!(
            (
                record.object_reference,
                record.originator_id,
                record.timestamp
            ),
            (None, None, None)
        );
        let catalogs = tracking_catalogs(&model, node, object).unwrap();
        assert_eq!(
            catalogs
                .service_type
                .catalog
                .entry("Associate")
                .unwrap()
                .ordinal,
            1
        );
        assert_eq!(
            catalogs
                .error_code
                .catalog
                .entry("access-violation")
                .unwrap()
                .ordinal,
            3
        );
        assert_eq!(
            (catalogs.service_type.selected, catalogs.error_code.selected),
            (None, None)
        );
    }
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn upstream_ltrk_report_settings_and_buffer_recovery_fields() {
    use openiec61850_scl::information_model::{
        IndicationError, TrackedReportMode as Mode, tracked_report,
    };
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml = std::fs::read_to_string(
        examples.join("server_example_service_tracking/simpleIO_ltrk_tests.icd"),
    )
    .unwrap();
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "LTRK1")
        .unwrap();
    assert_eq!(
        tracked_report(&model, node, "UrcbTrk").unwrap().mode,
        Mode::Unbuffered {
            reserved: None,
            sequence_number: None
        }
    );
    assert_eq!(
        tracked_report(&model, node, "BrcbTrk").unwrap().mode,
        Mode::Buffered {
            sequence_number: None,
            purge_buffer: None,
            entry_id: None,
            time_of_entry: None,
            reservation_time: None,
        }
    );
    assert_eq!(
        tracked_report(&model, node, "SpcTrk"),
        Err(IndicationError::ObjectType)
    );
    let common = r#"<DAI name="rptID"><Val> line A </Val></DAI><DAI name="rptEna"><Val>true</Val></DAI>
        <DAI name="datSet"><Val> LD0/LLN0.events </Val></DAI><DAI name="confRev"><Val>4294967295</Val></DAI>
        <DAI name="optFlds"><Val>0100010001</Val></DAI><DAI name="bufTm"><Val>15</Val></DAI>
        <DAI name="trgOps"><Val>010001</Val></DAI><DAI name="intgPd"><Val>600</Val></DAI><DAI name="gi"><Val>false</Val></DAI>"#;
    let assigned = xml.replace(r#"lnType="myLTRK"/>"#, &format!(r#"lnType="myLTRK">
        <DOI name="UrcbTrk">{common}<DAI name="sqNum"><Val>255</Val></DAI><DAI name="resv"><Val>false</Val></DAI></DOI>
        <DOI name="BrcbTrk">{common}<DAI name="sqNum"><Val>65535</Val></DAI><DAI name="resvTms"><Val>-1</Val></DAI>
        <DAI name="purgeBuf"><Val>true</Val></DAI><DAI name="entryID"><Val>AAECAwQFBgc=</Val></DAI>
        <DAI name="timeOfEntry"><Val>1984-01-02T00:00:00.001Z</Val></DAI></DOI></LN>"#));
    let model = parse(&assigned);
    for (object, expected) in [
        (
            "UrcbTrk",
            Mode::Unbuffered {
                reserved: Some(false),
                sequence_number: Some(255),
            },
        ),
        (
            "BrcbTrk",
            Mode::Buffered {
                sequence_number: Some(65535),
                purge_buffer: Some(true),
                entry_id: Some([0, 1, 2, 3, 4, 5, 6, 7]),
                time_of_entry: Some([0, 0, 0, 1, 0, 1]),
                reservation_time: Some(-1),
            },
        ),
    ] {
        let report = tracked_report(&model, node, object).unwrap();
        assert_eq!(report.mode, expected);
        assert_eq!(
            (report.report_id, report.data_set),
            (Some(" line A "), Some("LD0/LLN0.events"))
        );
        assert_eq!(
            (report.enabled, report.general_interrogation),
            (Some(true), Some(false))
        );
        assert_eq!(
            (
                report.configuration_revision,
                report.buffer_time,
                report.integrity_period
            ),
            (Some(u32::MAX), Some(15), Some(600))
        );
        assert_eq!(
            (report.optional_fields, report.trigger_options),
            (Some("0100010001"), Some("010001"))
        );
    }
    let wrong_width = parse(&xml.replace(
        r#"name="sqNum" bType="INT8U""#,
        r#"name="sqNum" bType="INT16U""#,
    ));
    assert_eq!(
        tracked_report(&wrong_width, node, "UrcbTrk"),
        Err(IndicationError::Attribute("sqNum"))
    );
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
fn upstream_ltrk_log_and_setting_group_initial_values() {
    use openiec61850_scl::information_model::{
        IndicationError, TrackedLog, TrackedSettingGroup, tracked_log, tracked_setting_group,
    };
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml = std::fs::read_to_string(
        examples.join("server_example_service_tracking/simpleIO_ltrk_tests.icd"),
    )
    .unwrap();
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "LTRK1")
        .unwrap();
    assert_eq!(
        tracked_log(&model, node, "LocbTrk").unwrap(),
        TrackedLog {
            enabled: None,
            data_set: None,
            buffer_time: None,
            trigger_options: None,
            integrity_period: None,
            log_reference: None,
        }
    );
    assert_eq!(
        tracked_setting_group(&model, node, "SgcbTrk").unwrap(),
        TrackedSettingGroup {
            group_count: None,
            active_group: None,
            edit_group: None,
            confirm_edit: None,
            last_activation: None,
            reservation_time: None,
        }
    );
    assert_eq!(
        tracked_log(&model, node, "SgcbTrk"),
        Err(IndicationError::ObjectType)
    );
    let assigned = xml.replace(r#"name="logEna" bType="BOOLEAN" fc="SR" desc=""/>"#, r#"name="logEna" bType="BOOLEAN" fc="SR"><Val>false</Val></DA>"#)
        .replace(r#"lnType="myLTRK"/>"#, r#"lnType="myLTRK"><DOI name="LocbTrk">
        <DAI name="datSet"><Val> LD0/LLN0.events </Val></DAI><DAI name="logRef"><Val>LD0/LLN0.log</Val></DAI>
        <DAI name="bufTm"><Val>0</Val></DAI><DAI name="intgPd"><Val>4294967295</Val></DAI><DAI name="trgOps"><Val>010101</Val></DAI>
        </DOI><DOI name="SgcbTrk"><DAI name="numOfSG"><Val>255</Val></DAI><DAI name="actSG"><Val>9</Val></DAI>
        <DAI name="editSG"><Val>0</Val></DAI><DAI name="cnfEdit"><Val>true</Val></DAI>
        <DAI name="lActTm"><Val>1970-01-01T00:00:01.5Z</Val></DAI><DAI name="resvTms"><Val>65535</Val></DAI></DOI></LN>"#);
    let model = parse(&assigned);
    assert_eq!(
        tracked_log(&model, node, "LocbTrk").unwrap(),
        TrackedLog {
            enabled: Some(false),
            data_set: Some("LD0/LLN0.events"),
            log_reference: Some("LD0/LLN0.log"),
            buffer_time: Some(0),
            integrity_period: Some(u32::MAX),
            trigger_options: Some("010101"),
        }
    );
    assert_eq!(
        tracked_setting_group(&model, node, "SgcbTrk").unwrap(),
        TrackedSettingGroup {
            group_count: Some(255),
            active_group: Some(9),
            edit_group: Some(0),
            confirm_edit: Some(true),
            last_activation: Some([0, 0, 0, 1, 128, 0, 0, 0]),
            reservation_time: Some(65535),
        }
    );
    let wrong = parse(&xml.replace(
        r#"name="resvTms" bType="INT16U""#,
        r#"name="resvTms" bType="INT16""#,
    ));
    assert_eq!(
        tracked_setting_group(&wrong, node, "SgcbTrk"),
        Err(IndicationError::Attribute("resvTms"))
    );
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
fn upstream_ltrk_goose_initial_fields_and_destination_declaration() {
    use openiec61850_scl::information_model::{IndicationError, tracked_goose};
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml = std::fs::read_to_string(
        examples.join("server_example_service_tracking/simpleIO_ltrk_tests.icd"),
    )
    .unwrap();
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "LTRK1")
        .unwrap();
    let actual = tracked_goose(&model, node, "GocbTrk").unwrap();
    assert_eq!(
        (
            actual.enabled,
            actual.goose_id,
            actual.data_set,
            actual.configuration_revision,
            actual.needs_commissioning
        ),
        (None, None, None, None, None)
    );
    assert_eq!(actual.destination_declaration.basic_type, "PhyComAddr");
    assert_eq!(
        tracked_goose(&model, node, "SgcbTrk"),
        Err(IndicationError::ObjectType)
    );
    let assigned = xml.replace(r#"name="goID" bType="VisString129" fc="SR" desc=""/>"#,
            r#"name="goID" bType="VisString129" fc="SR"><Val> line A </Val></DA>"#)
        .replace(r#"lnType="myLTRK"/>"#, r#"lnType="myLTRK"><DOI name="GocbTrk">
        <DAI name="goEna"><Val>true</Val></DAI><DAI name="ndsCom"><Val>false</Val></DAI>
        <DAI name="datSet"><Val> LD0/LLN0.events </Val></DAI><DAI name="confRev"><Val>4294967295</Val></DAI>
        </DOI></LN>"#);
    let model = parse(&assigned);
    let actual = tracked_goose(&model, node, "GocbTrk").unwrap();
    assert_eq!(
        (
            actual.enabled,
            actual.goose_id,
            actual.data_set,
            actual.configuration_revision,
            actual.needs_commissioning
        ),
        (
            Some(true),
            Some(" line A "),
            Some("LD0/LLN0.events"),
            Some(u32::MAX),
            Some(false)
        )
    );
    let wrong = parse(&xml.replace(
        r#"name="dstAddress" bType="PhyComAddr""#,
        r#"name="dstAddress" bType="ObjRef""#,
    ));
    assert_eq!(
        tracked_goose(&wrong, node, "GocbTrk"),
        Err(IndicationError::Attribute("dstAddress"))
    );
}

#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned upstream examples directory"]
fn upstream_cts_command_origin_resolves_nested_catalog_and_identifier() {
    use openiec61850_scl::information_model::{
        IndicationError, initial_tracked_service, tracked_command_origin,
    };
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml = std::fs::read_to_string(
        examples.join("server_example_service_tracking/simpleIO_ltrk_tests.icd"),
    )
    .unwrap();
    let parse = |s: &str| {
        openiec61850_scl::instance_model::generate(
            s.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let model = parse(&xml);
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "LTRK1")
        .unwrap();
    for name in ["SpcTrk", "DpcTrk", "IncTrk", "BscTrk"] {
        let origin = tracked_command_origin(&model, node, name).unwrap();
        assert_eq!(
            origin
                .category
                .catalog
                .entry("maintenance")
                .unwrap()
                .ordinal,
            7
        );
        assert_eq!((origin.category.selected, origin.identifier), (None, None));
    }
    let assigned = xml.replace(r#"name="orCat" type="OrCat" bType="Enum"/>"#, r#"name="orCat" type="OrCat" bType="Enum"><Val>maintenance</Val></BDA>"#)
        .replace(r#"name="orIdent" bType="Octet64"/>"#, r#"name="orIdent" bType="Octet64"><Val>AQ==</Val></BDA>"#)
        .replace(r#"lnType="myLTRK"/>"#, r#"lnType="myLTRK"><DOI name="SpcTrk"><DAI name="originatorID"><Val>Ag==</Val></DAI>
            <SDI name="origin"><DAI name="orCat"><Val>station-control</Val></DAI><DAI name="orIdent"><Val></Val></DAI></SDI></DOI></LN>"#);
    let model = parse(&assigned);
    let origin = tracked_command_origin(&model, node, "SpcTrk").unwrap();
    assert_eq!(origin.category.selected.unwrap().ordinal, 2);
    assert_eq!(origin.identifier, Some(vec![]));
    assert_eq!(
        initial_tracked_service(&model, node, "SpcTrk")
            .unwrap()
            .originator_id,
        Some(vec![2])
    );
    let other = tracked_command_origin(&model, node, "DpcTrk").unwrap();
    assert_eq!(other.category.selected.unwrap().ordinal, 7);
    assert_eq!(other.identifier, Some(vec![1]));
    let wrong = parse(&xml.replace(
        r#"name="orIdent" bType="Octet64""#,
        r#"name="orIdent" bType="VisString64""#,
    ));
    assert_eq!(
        tracked_command_origin(&wrong, node, "SpcTrk"),
        Err(IndicationError::Attribute("orIdent"))
    );
}

#[test]
#[allow(
    clippy::format_push_string,
    reason = "Format generated text in complete fragments"
)]
fn repeated_instance_enum_values_use_their_declared_catalog() {
    use openiec61850_scl::instance_model::{self, InstanceErrorKind};
    let mut fields = String::new();
    let mut overrides = String::new();
    for i in 0..128 {
        let (catalog, label) = if i % 2 == 0 {
            ("left", "a")
        } else {
            ("right", "b")
        };
        fields.push_str(&format!(
            r#"<DA name="field{i}" fc="ST" bType="Enum" type="{catalog}"/>"#
        ));
        overrides.push_str(&format!(
            r#"<DAI name="field{i}"><Val> {label} </Val></DAI>"#
        ));
    }
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</DOType>", &format!("{fields}</DOType>"))
        .replace(
            "</LN0>",
            &format!(r#"<DOI name="Mod">{overrides}</DOI></LN0>"#),
        )
        .replace(
            "</DataTypeTemplates>",
            r#"<EnumType id="left"><EnumVal ord="0">a</EnumVal></EnumType>
            <EnumType id="right"><EnumVal ord="0">b</EnumVal></EnumType></DataTypeTemplates>"#,
        );
    let parse = |xml: &str| {
        instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
    };
    let instances = parse(&xml).unwrap();
    let values = &instances.logical_nodes[0].data_objects[0].overrides;
    assert_eq!(values.len(), 128);
    assert_eq!(values[127].values[0].lexical, "b");
    let foreign = xml.replace(r#"name="field127"><Val> b "#, r#"name="field127"><Val> a "#);
    assert!(matches!(
        parse(&foreign).unwrap_err().kind,
        InstanceErrorKind::InvalidValue(_)
    ));
}

#[test]
fn instance_class_must_match_template_even_without_overrides() {
    use openiec61850_scl::instance_model::{self, InstanceErrorKind};
    let source = include_str!("fixtures/v1/ed2_1.cid");
    let tag = r#"<LN prefix="GGIO" lnClass="XCBR" inst="1" lnType="breaker"/>"#;
    let source = source.replace("</LN0>", &format!("</LN0>{tag}"))
        .replace("</DataTypeTemplates>", r#"<LNodeType id="breaker" lnClass="XCBR"><DO name="Status" type="sps"/></LNodeType></DataTypeTemplates>"#);
    let parse = |xml: &str| {
        instance_model::generate(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
    };
    assert!(parse(&source).is_ok());
    for (id, instance, template, tag_start) in [
        ("breaker", "XCBR", "GGIO", tag),
        (
            "ln0",
            "LLN0",
            "GGIO",
            r#"<LN0 lnClass="LLN0" inst="" lnType="ln0">"#,
        ),
    ] {
        let invalid = source.replace(
            &format!(r#"<LNodeType id="{id}" lnClass="{instance}""#),
            &format!(r#"<LNodeType id="{id}" lnClass="{template}""#),
        );
        let error = parse(&invalid).unwrap_err();
        let InstanceErrorKind::Runtime(runtime) = error.kind else {
            panic!("expected runtime error")
        };
        assert_eq!(
            runtime.kind,
            openiec61850_scl::runtime::RuntimeErrorKind::LNodeClassMismatch {
                id: id.into(),
                instance: instance.into(),
                template: template.into(),
            }
        );
        let start = invalid.find(tag_start).unwrap();
        let value = tag_start.find("lnType=").unwrap() + 8;
        assert_eq!(error.span.start, start + value);
        assert_eq!(&invalid[error.span.start..error.span.end], id);
    }
}
