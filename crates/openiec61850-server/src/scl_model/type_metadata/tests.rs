use super::*;
use crate::fixed_model::FixedMmsModel;
use crate::scl_model::{SclServerSelection, fixed_model_from_instances};
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::data::Data;
use openiec61850_mms::variable_access::{
    AccessResult, AlternateAccess, AlternateAccessStep, ObjectName, ReadRequest, VariableAccess,
    VariableSpecification, WriteRequest, WriteResult, decode_read_response, decode_write_response,
    encode_read_request, encode_write_request,
    type_description::{self as codec, TypeComponent},
};
use openiec61850_scl::{
    instance_model::{InstanceLimits, InstanceModel, generate},
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::{DataObjectMember, TypeModelLimits},
    version::{CompatibilityPolicy, SclEdition},
};
const XML: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/fixtures/type_metadata.icd"
));
fn instances(input: &[u8]) -> InstanceModel {
    generate(
        input,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        InstanceLimits::default(),
    )
    .unwrap()
}
fn build(instances: &InstanceModel) -> Result<FixedMmsModel, SclModelError> {
    fixed_model_from_instances(
        instances,
        SclServerSelection {
            ied_name: "TypesIED",
            access_point_name: "AP1",
        },
        b"test",
        b"types",
        b"1",
        FixedModelLimits::default(),
    )
}
fn name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"TypesIEDLD0",
        item_id: item,
    }
}
fn query(model: &mut FixedMmsModel, item: &[u8]) -> TypeDescription {
    let mut request = Vec::new();
    codec::encode_request(1, name(item), TypeLimits::default(), &mut request).unwrap();
    codec::decode_response(&model.dispatch(&request).unwrap(), TypeLimits::default())
        .unwrap()
        .1
        .description
}
fn write(
    model: &mut FixedMmsModel,
    item: &[u8],
    selection: Option<AlternateAccess<'_>>,
    value: Data<'_>,
) -> WriteResult {
    let mut request = Vec::new();
    encode_write_request(
        2,
        &WriteRequest {
            variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
                name: name(item),
                alternate_access: selection,
            }]),
            values: vec![value],
        },
        &mut request,
    )
    .unwrap();
    decode_write_response(&model.dispatch(&request).unwrap())
        .unwrap()
        .1[0]
}
#[test]
fn nested_counts_keep_indices_in_owned_generated_and_mms_models() {
    use openiec61850_scl::{
        generator::{Language, generate_model_from_scl},
        instance_model::PathComponent,
    };
    let base = core::str::from_utf8(XML)
        .unwrap()
        .replace(r#"revision="A""#, r#"revision="B""#)
        .replace(r#"count="3""#, r#"count="width""#)
        .replace(
            "</DAType>",
            r#"<BDA name="width" bType="INT8U"><Val>3</Val></BDA></DAType>"#,
        );
    let first = r#"<SDI name="samples" ix="0"><DAI name="width"><Val>5</Val></DAI><DAI name="flags" ix="4"><Val>17</Val></DAI></SDI>"#;
    for (second, uniform) in [
        ("", false),
        (
            r#"<SDI name="samples" ix="+01"><DAI name="width"><Val>5</Val></DAI></SDI>"#,
            true,
        ),
    ] {
        let xml = base.replace(
            r#"lnType="N"/>"#,
            &format!(r#"lnType="N"><DOI name="Cfg">{first}{second}</DOI></LN0>"#),
        );
        let owned = instances(xml.as_bytes());
        let mut path = [
            PathComponent {
                name: "samples".into(),
                index: Some(0),
            },
            PathComponent {
                name: "flags".into(),
                index: Some(4),
            },
        ];
        assert_eq!(
            owned
                .effective_initial_value(0, "Cfg", &path, None)
                .unwrap(),
            Some("17")
        );
        path[0].index = Some(1);
        assert_eq!(
            owned.effective_initial_value(0, "Cfg", &path, None).is_ok(),
            uniform
        );
        for language in [Language::C, Language::Rust] {
            let output = generate_model_from_scl(
                xml.as_bytes(),
                DocumentKind::Icd,
                CompatibilityPolicy::Exact(SclEdition::Edition2_0),
                language,
                Default::default(),
                &mut || false,
            )
            .unwrap();
            assert!(
                output
                    .lines()
                    .any(|row| row.contains("ArrayCount") && row.contains("Cfg.samples[0].flags"))
            );
        }
        if uniform {
            let mut model = build(&owned).unwrap();
            let TypeDescription::Array { count: 2, element } =
                query(&mut model, b"LLN0$CF$Cfg$samples")
            else {
                panic!("samples")
            };
            let TypeDescription::Structure(fields) = *element else {
                panic!("sample")
            };
            assert!(matches!(
                fields[1].description,
                TypeDescription::Array { count: 5, .. }
            ));
        } else {
            assert!(
                matches!(build(&owned), Err(SclModelError::UnsupportedShape(detail))
                if detail == "samples[1]$flags has count 3, expected 5")
            );
        }
    }
}

#[test]
fn sdo_array_schema_identifies_the_nonuniform_element() {
    let base = core::str::from_utf8(XML)
        .unwrap()
        .replace(r#"revision="A""#, r#"revision="B""#)
        .replace(
            "</DOType>",
            r#"<SDO name="branch" count="2" type="Branch"/></DOType>"#,
        )
        .replace(
            "</DataTypeTemplates>",
            r#"<DOType id="Branch" cdc="ING"><SDO name="stage" count="2" type="Stage"/></DOType>
            <DOType id="Stage" cdc="ING"><DA name="width" bType="INT8U" fc="CF"><Val>2</Val></DA>
            <DA name="values" bType="INT32" fc="SG" count="width"/></DOType></DataTypeTemplates>"#,
        );
    let stage =
        |i| format!(r#"<SDI name="stage" ix="{i}"><DAI name="width"><Val>3</Val></DAI></SDI>"#);
    let branch = |i, stages: String| format!(r#"<SDI name="branch" ix="{i}">{stages}</SDI>"#);
    let both_stages = stage(0) + &stage(1);
    for (overrides, mismatch) in [
        (branch(0, stage(1)), Some("branch[0]$stage[1]")),
        (branch(1, both_stages.clone()), Some("branch[1]")),
        (
            branch(0, both_stages.clone()) + &branch(1, both_stages),
            None,
        ),
    ] {
        let source = base.replace(
            r#"lnType="N"/>"#,
            &format!(r#"lnType="N"><DOI name="Cfg">{overrides}</DOI></LN0>"#),
        );
        let built = build(&instances(source.as_bytes()));
        if let Some(path) = mismatch {
            assert!(matches!(built, Err(SclModelError::UnsupportedShape(detail))
                if detail == format!("nonuniform SDO array element at {path}")));
        } else {
            let mut model = built.unwrap();
            assert!(matches!(
                query(&mut model, b"LLN0$SG$Cfg$branch"),
                TypeDescription::Array { count: 2, .. }
            ));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn doi_array_sizes_reach_owned_values_generated_tables_and_mms_schemas() {
    use openiec61850_scl::{
        generator::{Language, generate_model_from_scl},
        instance_model::PathComponent,
    };
    let xml=core::str::from_utf8(XML).unwrap()
        .replace(r#"revision="A""#,r#"revision="B""#)
        .replace(r#"lnType="N"/>"#,r#"lnType="N"><DOI name="Cfg"><DAI name="size"><Val>4</Val></DAI><SDI name="samples" ix="3"><DAI name="level"><Val>17</Val></DAI></SDI></DOI></LN0>"#)
        .replace("</LNodeType>",r#"<DO name="Other" type="D"/></LNodeType>"#)
        .replace(r#"count="2""#,r#"count="size""#)
        .replace("</DOType>", r#"<DA name="states" fc="CF" bType="Enum" type="E" count="size"><Val>low</Val></DA>
            <SDO name="channels" type="Channel" count="size"/>
            <DA name="size" fc="CF" bType="INT8U"><Val>2</Val></DA></DOType>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="Channel" cdc="INS"><DA name="stVal" fc="ST" bType="INT16"><Val>9</Val></DA></DOType></DataTypeTemplates>"#)
        .replace("</DOI>", r#"<DAI name="states" ix="3"><Val>high</Val></DAI><SDI name="channels" ix="3"><DAI name="stVal"><Val>19</Val></DAI></SDI></DOI>"#);
    let owned = instances(xml.as_bytes());
    let path = [
        PathComponent {
            name: "samples".into(),
            index: Some(3),
        },
        PathComponent {
            name: "level".into(),
            index: None,
        },
    ];
    assert_eq!(
        owned
            .effective_initial_value(0, "Cfg", &path, None)
            .unwrap(),
        Some("17")
    );
    assert!(
        owned
            .effective_initial_value(0, "Other", &path, None)
            .is_err()
    );
    let mut model = build(&owned).unwrap();
    assert!(matches!(
        query(&mut model, b"LLN0$CF$Cfg$samples"),
        TypeDescription::Array { count: 4, .. }
    ));
    assert!(matches!(
        query(&mut model, b"LLN0$CF$Other$samples"),
        TypeDescription::Array { count: 2, .. }
    ));
    for (object, count) in [("Cfg", 4), ("Other", 2)] {
        let states = format!("LLN0$CF${object}$states");
        let channels = format!("LLN0$ST${object}$channels");
        for item in [&states, &channels] {
            assert!(matches!(query(&mut model, item.as_bytes()),
                TypeDescription::Array { count: n, .. } if n == count));
        }
        let mut request = Vec::new();
        encode_read_request(
            3,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![
                    name(states.as_bytes()),
                    name(channels.as_bytes()),
                ]),
            },
            &mut request,
        )
        .unwrap();
        let response = model.dispatch(&request).unwrap();
        let (_, read) = decode_read_response(&response).unwrap();
        let mut states = Vec::new();
        let mut channels = Vec::new();
        for index in 0..count {
            let path = [PathComponent {
                name: "states".into(),
                index: Some(index),
            }];
            let ordinal = owned.startup_enum(0, object, &path, None).unwrap().ordinal;
            assert_eq!(ordinal, if index == 3 { 200 } else { 1 });
            states.push(Data::Integer(i64::from(ordinal)));
            channels.push(Data::Structure(vec![Data::Integer(if index == 3 {
                19
            } else {
                9
            })]));
        }
        assert_eq!(
            read.results,
            [
                AccessResult::Success(Data::Array(states)),
                AccessResult::Success(Data::Array(channels))
            ]
        );
    }
    for language in [Language::C, Language::Rust] {
        let generated = generate_model_from_scl(
            xml.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            language,
            Default::default(),
            &mut || false,
        )
        .unwrap();
        let rows: Vec<_> = generated
            .lines()
            .filter(|line| line.contains(r#""ArrayCount""#))
            .collect();
        assert_eq!(rows.len(), 3);
        for member in ["Cfg.samples", "Cfg.states", "Cfg.channels"] {
            assert!(rows.iter().any(|line| line.contains(member)));
        }
    }
}

#[test]
fn sto_behaviour_catalog_matches_mms_schema_and_instance_readback() {
    use openiec61850_scl::information_model::sto_enum_status;
    let xml = core::str::from_utf8(XML).unwrap()
        .replace("</LDevice>", r#"<LN lnClass="PSPL" inst="1" lnType="P"/><LN lnClass="PSPL" inst="2" lnType="P"><DOI name="Beh"><DAI name="stVal"><Val>high</Val></DAI></DOI></LN></LDevice>"#)
        .replace("</DataTypeTemplates>", r#"<LNodeType id="P" lnClass="PSPL"><DO name="NamPlt" type="Plate"/><DO name="Beh" type="State"/></LNodeType>
            <DOType id="Plate" cdc="LPL"><DA name="lnNs" bType="VisString255" fc="EX"><Val>RU61850:2017/A</Val></DA></DOType>
            <DOType id="State" cdc="ENS"><DA name="stVal" bType="Enum" type="E" fc="ST"><Val>low</Val></DA><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType></DataTypeTemplates>"#);
    // Each numeric label spells the other entry's ordinal.
    let xml = xml
        .replace(r#"ord="1">low"#, r#"ord="-7">200"#)
        .replace(r#"ord="200">high"#, r#"ord="200">-7"#)
        .replace(">low</Val>", ">200</Val>")
        .replace(">high</Val>", ">-7</Val>");
    let configured = instances(xml.as_bytes());
    let mut model = build(&configured).unwrap();
    for (index, item, ordinal, label) in [
        (1, b"PSPL1$ST$Beh$stVal", -7, "200"),
        (2, b"PSPL2$ST$Beh$stVal", 200, "-7"),
    ] {
        let status = sto_enum_status(&configured, index, "Beh").unwrap().unwrap();
        assert_eq!(status.selected.unwrap().ordinal, ordinal);
        assert_eq!(query(&mut model, item), TypeDescription::Integer(16));
        let mut read = Vec::new();
        encode_read_request(
            3,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![name(item)]),
            },
            &mut read,
        )
        .unwrap();
        let response = model.dispatch(&read).unwrap();
        let (_, read) = decode_read_response(&response).unwrap();
        let [AccessResult::Success(Data::Integer(value))] = read.results.as_slice() else {
            panic!("expected an MMS integer for Beh.stVal");
        };
        assert_eq!(*value, i64::from(ordinal));
        let entry = status
            .catalog
            .entry_by_ordinal(i32::try_from(*value).unwrap())
            .unwrap();
        assert_eq!(entry.value, label);
        let catalog = configured
            .enum_catalog_at(
                index,
                "Beh",
                &[openiec61850_scl::instance_model::PathComponent {
                    name: "stVal".into(),
                    index: None,
                }],
            )
            .unwrap();
        assert_eq!(
            openiec61850_mms::ied::scl_values::enum_val_label(
                &catalog,
                openiec61850_mms::data::BorrowedData::Integer(*value)
            ),
            Some(label)
        );
        assert_eq!(status.catalog.entry(label), Some(entry));
        assert!(status.catalog.entry_by_ordinal(0).is_none());
    }
}

#[test]
fn scl_string_values_keep_their_declared_mms_tag_and_text() {
    use openiec61850_mms::data::BorrowedData;
    use openiec61850_mms::ied::scl_values::{parse_string_val, string_val_text};
    use openiec61850_mms::variable_access::{BorrowedAccessResult, decode_read_response_borrowed};
    let item = b"LLN0$CF$Cfg$string";
    let mut request = Vec::new();
    encode_read_request(
        1,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(item)]),
        },
        &mut request,
    )
    .unwrap();
    let unicode = "🌍".repeat(255);
    for (kind, input, expected) in [
        ("VisString32", " A & B ", " A & B "),
        ("Unicode255", unicode.as_str(), unicode.as_str()),
        ("ObjRef", "\tLD0/LLN0.Mod.stVal ", "LD0/LLN0.Mod.stVal"),
        ("Currency", " EUR\n", "EUR"),
    ] {
        let source = core::str::from_utf8(XML).unwrap().replace(
            "</DOType>",
            &format!(r#"<DA name="string" bType="{kind}" fc="CF"/></DOType>"#),
        );
        let mut model = build(&instances(source.as_bytes())).unwrap();
        let value = parse_string_val(kind, input).unwrap();
        assert_eq!(write(&mut model, item, None, value), WriteResult::Success);
        let response = model.dispatch(&request).unwrap();
        let (_, results) = decode_read_response_borrowed(&response).unwrap();
        let Some(BorrowedAccessResult::Success(value)) = results.iter().next() else {
            panic!("missing {kind} read result");
        };
        assert_eq!(string_val_text(kind, value), Some(expected));
    }
    assert!(parse_string_val("Unicode255", &(unicode + "x")).is_none());
    assert!(parse_string_val("Currency", "eur").is_none());
    for (kind, value) in [
        ("ObjRef", BorrowedData::VisibleString(b" @LD0 ")),
        ("Unicode255", BorrowedData::VisibleString(b"x")),
        ("VisString32", BorrowedData::MmsString(b"x")),
        ("Unicode255", BorrowedData::MmsString(&[0xff])),
        ("Unicode255", BorrowedData::MmsString(b"x\0")),
    ] {
        assert_eq!(string_val_text(kind, value), None);
    }
}

#[cfg(feature = "std")]
#[test]
#[ignore = "requires OPENIEC61850_UPSTREAM_DGEN from the pinned upstream examples"]
fn upstream_domain_enum() {
    use openiec61850_mms::{data::BorrowedData, ied::scl_values::ScalarVal};
    use openiec61850_scl::instance_model::PathComponent;
    let xml = std::fs::read(std::env::var_os("OPENIEC61850_UPSTREAM_DGEN").unwrap()).unwrap();
    let model = generate(
        &xml,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let node = model
        .logical_nodes
        .iter()
        .position(|n| n.name == "DGEN1")
        .unwrap();
    let path = [PathComponent {
        name: "ctlModel".into(),
        index: None,
    }];
    let meanings = [
        ("status-only", "status"),
        ("direct-with-normal-security", "direct"),
        ("sbo-with-normal-security", "select"),
        ("direct-with-enhanced-security", "direct-confirmed"),
        ("sbo-with-enhanced-security", "select-confirmed"),
    ];
    let binding = ScalarVal::bind(&model, node, "Mod", &path)
        .unwrap()
        .interpret_enum("CtlModels", &meanings)
        .unwrap();
    assert!(
        binding.matches_schema(codec::BorrowedType::from_owned(&TypeDescription::Integer(
            8
        )))
    );
    for (index, (_, meaning)) in meanings.iter().enumerate() {
        let ordinal = i64::try_from(index).unwrap();
        assert_eq!(
            binding.decode(BorrowedData::Integer(ordinal)),
            Some(*meaning)
        );
        assert_eq!(binding.encode(meaning), Some(Data::Integer(ordinal)));
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn scalar_val_uses_the_selected_leaf_and_its_enum_catalog() {
    use openiec61850_mms::{data::BorrowedData, ied::scl_values::ScalarVal};
    use openiec61850_scl::instance_model::PathComponent;
    let source = core::str::from_utf8(XML).unwrap()
        .replace("</DAType>", r#"<BDA name="state" bType="Enum" type="Other"/></DAType>"#)
        .replace("</DataTypeTemplates>", r#"<EnumType id="Other"><EnumVal ord="-3">high</EnumVal><EnumVal ord="-9"/><EnumVal ord="5">17</EnumVal></EnumType></DataTypeTemplates>"#);
    let model = instances(source.as_bytes());
    let part = |name: &str, index| PathComponent {
        name: name.into(),
        index,
    };
    let bind = |path: &[PathComponent]| ScalarVal::bind(&model, 0, "Cfg", path);
    let nested = |name, index| [part("samples", Some(1)), part(name, index)];
    let mode = bind(&[part("mode", None)]).unwrap();
    let state = bind(&nested("state", None)).unwrap();
    let declaration = model
        .attribute_at(0, "Cfg", &nested("state", None))
        .unwrap();
    let template = ScalarVal::from_declaration(&model.types, declaration).unwrap();
    assert_eq!(template.parse("high", &mut []), Some(Data::Integer(-3)));
    assert_eq!(template.parse("17", &mut []), Some(Data::Integer(5)));
    assert_eq!(template.text(BorrowedData::Integer(-9), &mut []), Some(""));
    assert_eq!(template.parse("on", &mut []), None);
    let mut broken = model.types.clone();
    broken.enum_types.retain(|kind| kind.id != "Other");
    assert!(ScalarVal::from_declaration(&broken, declaration).is_err());
    let catalog = state.enum_catalog().unwrap();
    assert_eq!(catalog.declaration().id, "Other");
    let entries: Vec<_> = catalog
        .declaration()
        .values
        .iter()
        .map(|entry| (entry.ordinal, entry.label()))
        .collect();
    assert_eq!(entries, [(-3, "high"), (-9, ""), (5, "17")]);
    let meanings = [("17", 42), ("high", 7), ("", 0)];
    let interpret = |id: &str, choices: &[(&str, i32)]| {
        bind(&nested("state", None))
            .unwrap()
            .interpret_enum(id, choices)
    };
    let domain = interpret("Other", &meanings).unwrap();
    for (ordinal, meaning) in [(-3, 7), (-9, 0), (5, 42)] {
        assert_eq!(domain.decode(BorrowedData::Integer(ordinal)), Some(meaning));
        assert_eq!(domain.encode(meaning), Some(Data::Integer(ordinal)));
    }
    assert!(domain.decode(BorrowedData::Unsigned(5)).is_none());
    assert!(domain.decode(BorrowedData::Integer(i64::MAX)).is_none());
    assert!(domain.decode(BorrowedData::Integer(17)).is_none());
    assert!(domain.encode(17).is_none());
    assert!(interpret("wrong", &meanings).is_none());
    assert!(interpret("Other", &meanings[..2]).is_none());
    for invalid in [(" high ", 0), ("", 7), ("unknown", 0)] {
        assert!(interpret("Other", &[meanings[0], meanings[1], invalid]).is_none());
    }
    for (ordinal, label) in entries {
        assert_eq!(
            state.parse(label, &mut []),
            Some(Data::Integer(i64::from(ordinal)))
        );
        assert_eq!(
            state.text(BorrowedData::Integer(i64::from(ordinal)), &mut []),
            Some(label)
        );
    }
    use codec::BorrowedType;
    let mut server = build(&model).unwrap();
    let reported = query(&mut server, b"LLN0$CF$Cfg$mode");
    assert!(mode.matches_schema(BorrowedType::from_owned(&reported)));
    let fits = |leaf: &ScalarVal<'_>, schema: TypeDescription| {
        leaf.matches_schema(BorrowedType::from_owned(&schema))
    };
    assert!(!fits(&mode, TypeDescription::Integer(8)));
    assert!(fits(&state, TypeDescription::Integer(8)));
    assert!(fits(&mode, TypeDescription::Integer(32)));
    assert!(!fits(&state, TypeDescription::Unsigned(8)));
    assert!(!fits(&state, TypeDescription::Integer(64)));
    assert_eq!(mode.parse("high", &mut []), Some(Data::Integer(200)));
    assert_eq!(state.parse("high", &mut []), Some(Data::Integer(-3)));
    assert_eq!(state.text(BorrowedData::Integer(-3), &mut []), Some("high"));
    assert_eq!(mode.text(BorrowedData::Integer(-3), &mut []), None);
    let flags = bind(&nested("flags", Some(2))).unwrap();
    assert!(flags.enum_catalog().is_none());
    use openiec61850_mms::ied::DataSelection;
    let mapped = DataSelection::from_scl(&model, 0, "Cfg", &nested("flags", Some(2))).unwrap();
    assert_eq!(mapped.reference().domain(), "TypesIEDLD0");
    assert_eq!(mapped.reference().item(), "LLN0$CF$Cfg$samples");
    let spec = mapped.specification();
    assert_eq!(
        write(
            &mut server,
            mapped.reference().item().as_bytes(),
            spec.alternate_access,
            flags.parse("199", &mut []).unwrap()
        ),
        WriteResult::Success
    );
    let mut request = Vec::new();
    encode_read_request(
        1,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariableSpecifications(vec![mapped.specification()]),
        },
        &mut request,
    )
    .unwrap();
    let wire = server.dispatch(&request).unwrap();
    assert_eq!(
        decode_read_response(&wire).unwrap().1.results,
        [AccessResult::Success(Data::Unsigned(199))]
    );
    let explicit = instances(
        source
            .replace(r#"inst="LD0""#, r#"inst="LD0" ldName="GRID""#)
            .as_bytes(),
    );
    let flat = DataSelection::from_scl(&explicit, 0, "Cfg", &[part("mode", None)]).unwrap();
    assert_eq!(
        (flat.reference().domain(), flat.reference().item()),
        ("GRID", "LLN0$CF$Cfg$mode")
    );
    assert!(flat.specification().alternate_access.is_none());
    assert!(DataSelection::from_scl(&model, 0, "Cfg", &nested("flags", Some(3))).is_err());
    use openiec61850_mms::variable_access::{BorrowedAccessPath, BorrowedAlternateAccess};
    let array = query(&mut server, b"LLN0$CF$Cfg$samples");
    let root = BorrowedType::from_owned(&array);
    let schema = mapped
        .selected_schema(root, TypeLimits::default(), Default::default())
        .unwrap()
        .unwrap();
    assert!(flags.matches_schema(schema));
    let nested_enum = DataSelection::from_scl(&model, 0, "Cfg", &nested("state", None)).unwrap();
    let enum_schema = nested_enum
        .selected_schema(root, TypeLimits::default(), Default::default())
        .unwrap()
        .unwrap();
    assert!(state.matches_schema(enum_schema));
    // The MMS integer schema covers 17, but this Enum assigns the label "17" to 5.
    assert!(enum_schema.accepts_value(BorrowedData::Integer(17)));
    assert_eq!(state.text(BorrowedData::Integer(17), &mut []), None);
    let spec = nested_enum.specification();
    assert_eq!(
        write(
            &mut server,
            nested_enum.reference().item().as_bytes(),
            spec.alternate_access,
            Data::Integer(17)
        ),
        WriteResult::Failure(11)
    );
    let at = |index, field: &'static [u8], last| {
        let path = [
            AlternateAccessStep::Index(index),
            AlternateAccessStep::Component(field),
            last,
        ];
        root.selected_node(
            Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&path),
            )),
            TypeLimits::default(),
            Default::default(),
        )
        .unwrap()
    };
    let selected = at(1, b"flags", AlternateAccessStep::Index(2)).unwrap();
    assert!(flags.matches_schema(selected));
    assert!(!state.matches_schema(selected));
    assert!(at(2, b"flags", AlternateAccessStep::Index(0)).is_none());
    assert!(at(0, b"missing", AlternateAccessStep::Index(0)).is_none());
    assert!(at(0, b"flags", AlternateAccessStep::Index(3)).is_none());
    assert!(at(0, b"flags", AlternateAccessStep::AllElements).is_none());
    assert_eq!(
        root.selected_node(None, TypeLimits::default(), Default::default())
            .unwrap(),
        Some(root)
    );
    assert!(fits(&flags, TypeDescription::Unsigned(8)));
    assert!(!fits(&flags, TypeDescription::Integer(8)));
    assert_eq!(flags.parse("255", &mut []), Some(Data::Unsigned(255)));
    assert!(flags.parse("256", &mut []).is_none());
    let label = bind(&nested("label", None)).unwrap();
    assert!(fits(&label, TypeDescription::VisibleString(-64)));
    assert!(!fits(&label, TypeDescription::MmsString(-64)));
    assert_eq!(
        label.text(BorrowedData::VisibleString(b" x "), &mut []),
        Some(" x ")
    );
    assert!(bind(&nested("flags", Some(3))).is_err());
    assert!(bind(&nested("flags", None)).is_err());
    assert!(bind(&[part("samples", Some(1))]).is_err());
    assert!(bind(&[part("samples", Some(2)), part("state", None)]).is_err());
}

#[test]
fn special_val_text_from_mms_read_round_trips_through_server_initialization() {
    use openiec61850_mms::ied::scl_values::{parse_special_val, write_special_val};
    use openiec61850_mms::variable_access::{BorrowedAccessResult, decode_read_response_borrowed};
    let mut request = Vec::new();
    encode_read_request(
        1,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(b"LLN0$CF$Cfg$special")]),
        },
        &mut request,
    )
    .unwrap();
    for (kind, input, expected) in [
        (
            "Timestamp",
            "1970-01-01T01:00:00.000000059604644775390625+01:00",
            "1970-01-01T00:00:00.000000059604644775390625Z",
        ),
        (
            "EntryTime",
            "1984-01-02T01:00:00.001999+01:00",
            "1984-01-02T00:00:00.001Z",
        ),
        ("EntryID", "AP8B AgMEBQY=", "AP8BAgMEBQY="),
        ("Octet64", " AP8= ", "AP8="),
        ("Dbpos", "on", "10"),
        ("Quality", "1010101010101", "1010101010101"),
        ("FLOAT32", "-0.000", "-0e0"),
        ("FLOAT32", "1.40129846e-45", "1e-45"),
        ("FLOAT32", "3.4028235e38", "3.4028235e38"),
        ("FLOAT64", "-4.9406564584124654e-324", "-5e-324"),
        (
            "FLOAT64",
            "1.7976931348623157e308",
            "1.7976931348623157e308",
        ),
    ] {
        let read = |token: &str| {
            let source = core::str::from_utf8(XML).unwrap().replace(
                "</DOType>",
                &format!(
                    r#"<DA name="special" bType="{kind}" fc="CF"><Val>{token}</Val></DA></DOType>"#
                ),
            );
            build(&instances(source.as_bytes()))
                .unwrap()
                .dispatch(&request)
                .unwrap()
        };
        let wire = read(input);
        let (_, values) = decode_read_response_borrowed(&wire).unwrap();
        let Some(BorrowedAccessResult::Success(value)) = values.iter().next() else {
            panic!("missing {kind} read result");
        };
        let mut buffer = [0xab; 88];
        assert_eq!(
            write_special_val(kind, value, &mut buffer[..expected.len() - 1]),
            None
        );
        assert_eq!(buffer, [0xab; 88]);
        let text = write_special_val(kind, value, &mut buffer).unwrap();
        assert_eq!(text, expected);
        assert_eq!(read(text), wire);
        let source = core::str::from_utf8(XML).unwrap().replace(
            "</DOType>",
            &format!(r#"<DA name="special" bType="{kind}" fc="CF"/></DOType>"#),
        );
        let mut model = build(&instances(source.as_bytes())).unwrap();
        let mut storage = [0xab; 64];
        assert!(parse_special_val(kind, input, &mut storage[..0]).is_none());
        assert!(parse_special_val(kind, "?", &mut storage).is_none());
        assert_eq!(storage, [0xab; 64]);
        let value = parse_special_val(kind, input, &mut storage).unwrap();
        assert_eq!(
            write(&mut model, b"LLN0$CF$Cfg$special", None, value),
            WriteResult::Success
        );
        assert_eq!(model.dispatch(&request).unwrap(), wire);
    }
    use openiec61850_mms::data::BorrowedData;
    let mut buffer = [0xab; 32];
    for (kind, bytes) in [
        ("FLOAT32", &[8, 0x7f, 0x80, 0, 0][..]),
        ("FLOAT64", &[11, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0]),
        ("FLOAT32", &[11, 0, 0, 0, 0]),
        ("FLOAT64", &[11, 0, 0, 0, 0]),
    ] {
        assert_eq!(
            write_special_val(kind, BorrowedData::FloatingPoint(bytes), &mut buffer),
            None
        );
    }
    assert_eq!(buffer, [0xab; 32]);
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn enum_read_and_schema_follow_initial_selection_and_catalog_extrema() {
    let xml = core::str::from_utf8(XML).unwrap();
    let item = b"LLN0$CF$Cfg$mode";
    let mut read = Vec::new();
    encode_read_request(
        3,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(item)]),
        },
        &mut read,
    )
    .unwrap();
    for (first, second, width) in [
        (-128, 127, 8),
        (-129, 0, 16),
        (0, 128, 16),
        (-32768, 32767, 16),
        (-32769, 0, 32),
        (0, 32768, 32),
        (i32::MAX, i32::MIN, 32),
    ] {
        let catalog = xml
            .replace(r#"ord="1">low"#, &format!(r#"ord="{first}">low"#))
            .replace(r#"ord="200">high"#, &format!(r#"ord="{second}">"#));
        for (assignment, instance, expected, label) in [
            ("", None, first, "low"),
            ("<Val/>", None, second, ""),
            ("<Val> low </Val>", None, first, "low"),
            ("<Val>low</Val>", Some("<Val/>"), second, ""),
            ("<Val/>", Some("<Val>low</Val>"), first, "low"),
        ] {
            let mut source = catalog.replace("<Val>low</Val>", assignment);
            if let Some(value) = instance {
                source = source.replace(
                    r#"lnType="N"/>"#,
                    &format!(
                        r#"lnType="N"><DOI name="Cfg"><DAI name="mode">{value}</DAI></DOI></LN0>"#
                    ),
                );
            }
            let instances = instances(source.as_bytes());
            let path = [openiec61850_scl::instance_model::PathComponent {
                name: "mode".into(),
                index: None,
            }];
            let startup = instances.startup_enum(0, "Cfg", &path, None).unwrap();
            assert_eq!(startup.ordinal, expected);
            assert_eq!(startup.label(), label);
            let engineering = instances
                .effective_initial_enum(0, "Cfg", &path, None)
                .unwrap();
            assert_eq!(
                engineering.selected,
                (!assignment.is_empty()).then_some(startup)
            );
            let mut model = build(&instances).unwrap();
            assert_eq!(query(&mut model, item), TypeDescription::Integer(width));
            let wire = model.dispatch(&read).unwrap();
            let catalog = instances.enum_catalog_at(0, "Cfg", &path).unwrap();
            use openiec61850_mms::data::BorrowedData;
            use openiec61850_mms::ied::scl_values::enum_val_label;
            use openiec61850_mms::variable_access::{
                BorrowedAccessResult, decode_read_response_borrowed,
            };
            let (_, results) = decode_read_response_borrowed(&wire).unwrap();
            let Some(BorrowedAccessResult::Success(value)) = results.iter().next() else {
                panic!("missing Enum read result");
            };
            assert_eq!(enum_val_label(&catalog, value), Some(label));
            assert_eq!(catalog.entry(label).unwrap().ordinal, expected);
            let other = if expected == first { "" } else { "low" };
            use openiec61850_mms::ied::scl_values::parse_enum_val;
            assert!(parse_enum_val(&catalog, "unknown").is_none());
            for invalid in [
                BorrowedData::Integer(17),
                BorrowedData::Integer(i64::MAX),
                BorrowedData::Unsigned(0),
            ] {
                assert_eq!(enum_val_label(&catalog, invalid), None);
            }
            assert_eq!(
                decode_read_response(&wire).unwrap().1.results,
                [AccessResult::Success(Data::Integer(i64::from(expected)))]
            );
            assert_eq!(
                write(
                    &mut model,
                    item,
                    None,
                    parse_enum_val(&catalog, other).unwrap()
                ),
                WriteResult::Success
            );
            let changed = model.dispatch(&read).unwrap();
            let (_, results) = decode_read_response_borrowed(&changed).unwrap();
            let Some(BorrowedAccessResult::Success(value)) = results.iter().next() else {
                panic!("missing Enum after write");
            };
            assert_eq!(enum_val_label(&catalog, value), Some(other));
        }
    }
}
#[test]
fn visible_status_and_setting_survive_scl_import_and_mms_read() {
    let source = core::str::from_utf8(XML).unwrap()
        .replace(r#"lnType="N"/>"#, r#"lnType="N"><DOI name="Port"><DAI name="stVal"><Val>SFP &amp; link</Val></DAI></DOI><DOI name="Clock"><DAI name="setVal"><Val> 12:30 </Val></DAI></DOI></LN0>"#)
        .replace("</LNodeType>", r#"<DO name="Port" type="status"/><DO name="Clock" type="setting"/><DO name="Empty" type="status"/></LNodeType>"#)
        .replace("</DataTypeTemplates>", r#"
          <DOType id="status" cdc="VSS">
            <DA name="stVal" bType="VisString255" fc="ST"/>
            <DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/>
          </DOType>
          <DOType id="setting" cdc="VSG"><DA name="setVal" bType="VisString255" fc="SP"><Val>default</Val></DA></DOType>
          </DataTypeTemplates>"#);
    let mut model = build(&instances(source.as_bytes())).unwrap();
    let port = b"LLN0$ST$Port$stVal".as_slice();
    let clock = b"LLN0$SP$Clock$setVal".as_slice();
    let empty = b"LLN0$ST$Empty$stVal".as_slice();
    let mut request = Vec::new();
    encode_read_request(
        3,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(port), name(clock), name(empty)]),
        },
        &mut request,
    )
    .unwrap();
    for item in [port, clock, empty] {
        assert_eq!(
            query(&mut model, item),
            TypeDescription::VisibleString(-255)
        );
    }
    let check = |model: &mut FixedMmsModel, setting: &[u8]| {
        let response = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&response).unwrap().1.results,
            [
                AccessResult::Success(Data::VisibleString(b"SFP & link")),
                AccessResult::Success(Data::VisibleString(setting)),
                AccessResult::Success(Data::VisibleString(b"")),
            ]
        );
    };
    check(&mut model, b" 12:30 ");
    let maximum = [b'x'; 255];
    assert_eq!(
        write(&mut model, clock, None, Data::VisibleString(&maximum)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, clock, None, Data::VisibleString(&[b'x'; 256])),
        WriteResult::Failure(7)
    );
    check(&mut model, &maximum);
}

#[test]
fn boolean_val_writes_preserve_false_and_reject_integer_tags() {
    use openiec61850_mms::data::BorrowedData;
    use openiec61850_mms::ied::scl_values::{parse_special_val, write_special_val};
    let source = core::str::from_utf8(XML).unwrap().replace(
        r#"bType="INT16" fc="CF"><Val>3</Val>"#,
        r#"bType="BOOLEAN" fc="CF"><Val>1</Val>"#,
    );
    let mut model = build(&instances(source.as_bytes())).unwrap();
    let item = b"LLN0$CF$Cfg$number";
    let mut request = Vec::new();
    encode_read_request(
        1,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(item)]),
        },
        &mut request,
    )
    .unwrap();
    for (text, expected) in [
        ("0", false),
        ("true", true),
        ("false", false),
        (" 1 ", true),
    ] {
        let value = parse_special_val("BOOLEAN", text, &mut []).unwrap();
        assert_eq!(write(&mut model, item, None, value), WriteResult::Success);
        let reply = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&reply).unwrap().1.results,
            [AccessResult::Success(Data::Boolean(expected))]
        );
        assert_eq!(
            write_special_val("BOOLEAN", BorrowedData::Boolean(expected), &mut [0; 5]),
            Some(if expected { "true" } else { "false" })
        );
    }
    assert!(parse_special_val("BOOLEAN", "2", &mut []).is_none());
    assert_eq!(
        write_special_val("BOOLEAN", BorrowedData::Unsigned(1), &mut [0; 5]),
        None
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn scl_integer_widths_preserve_boundaries_on_mms_read_and_write() {
    use openiec61850_mms::ied::scl_values::{parse_discrete_val, write_special_val};
    use openiec61850_mms::variable_access::{BorrowedAccessResult, decode_read_response_borrowed};
    let item = b"LLN0$CF$Cfg$number";
    let mut request = Vec::new();
    encode_read_request(
        3,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(item)]),
        },
        &mut request,
    )
    .unwrap();
    for (basic, width, signed) in [
        ("INT8", 8, true),
        ("INT16", 16, true),
        ("INT24", 24, true),
        ("INT32", 32, true),
        ("INT64", 64, true),
        ("INT8U", 8, false),
        ("INT16U", 16, false),
        ("INT24U", 24, false),
        ("INT32U", 32, false),
    ] {
        let (min, max) = if signed {
            let bound = 1_i128 << (width - 1);
            (-bound, bound - 1)
        } else {
            (0, (1_i128 << width) - 1)
        };
        let source = core::str::from_utf8(XML).unwrap().replace(
            r#"bType="INT16" fc="CF"><Val>3</Val>"#,
            &format!(r#"bType="{basic}" fc="CF"><Val> {min} </Val>"#),
        );
        let mut model = build(&instances(source.as_bytes())).unwrap();
        let kind = if signed {
            TypeDescription::Integer(width)
        } else {
            TypeDescription::Unsigned(width)
        };
        assert_eq!(query(&mut model, item), kind, "{basic}");
        let data = |value: i128| {
            if signed {
                Data::Integer(i64::try_from(value).unwrap())
            } else {
                Data::Unsigned(u64::try_from(value).unwrap())
            }
        };
        let check = |model: &mut FixedMmsModel, expected| {
            let response = model.dispatch(&request).unwrap();
            let (_, results) = decode_read_response_borrowed(&response).unwrap();
            let Some(BorrowedAccessResult::Success(value)) = results.iter().next() else {
                panic!("missing {basic}");
            };
            let spelling = format!("{expected}");
            let mut output = [0xab; 20];
            assert_eq!(
                write_special_val(basic, value, &mut output[..spelling.len() - 1]),
                None
            );
            assert_eq!(output, [0xab; 20]);
            assert_eq!(
                write_special_val(basic, value, &mut output),
                Some(spelling.as_str())
            );
            assert_eq!(
                decode_read_response(&response).unwrap().1.results,
                [AccessResult::Success(data(expected))],
                "{basic}"
            );
        };
        check(&mut model, min);
        assert_eq!(
            write(
                &mut model,
                item,
                None,
                parse_discrete_val(basic, &format!(" +{max} ")).unwrap()
            ),
            WriteResult::Success,
            "{basic}"
        );
        if width < 64 {
            assert_eq!(
                write(&mut model, item, None, data(max + 1)),
                WriteResult::Failure(7),
                "{basic}"
            );
            if signed {
                assert_eq!(
                    write(&mut model, item, None, data(min - 1)),
                    WriteResult::Failure(7),
                    "{basic}"
                );
            }
        }
        let wrong_sign = if signed {
            Data::Unsigned(0)
        } else {
            Data::Integer(-1)
        };
        assert_eq!(
            write(&mut model, item, None, wrong_sign),
            WriteResult::Failure(7),
            "{basic}"
        );
        check(&mut model, max);
        assert!(parse_discrete_val(basic, &format!("{}", max + 1)).is_none());
        assert!(parse_discrete_val(basic, &format!("{}", min - 1)).is_none());
    }
}

#[test]
fn unicode255_schema_preserves_utf8_across_mms_reads_and_writes() {
    let initial = "𐐀".repeat(255);
    let source = core::str::from_utf8(XML).unwrap().replace(
        r#"bType="VisString64" fc="CF"><Val>x</Val>"#,
        &format!(r#"bType="Unicode255" fc="CF"><Val>{initial}</Val>"#),
    );
    let mut model = build(&instances(source.as_bytes())).unwrap();
    let item = b"LLN0$CF$Cfg$text";
    assert_eq!(query(&mut model, item), TypeDescription::MmsString(-255));
    let mut request = Vec::new();
    encode_read_request(
        3,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![name(item)]),
        },
        &mut request,
    )
    .unwrap();
    let check = |model: &mut FixedMmsModel, text: &str| {
        let response = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&response).unwrap().1.results,
            [AccessResult::Success(Data::MmsString(text.as_bytes()))]
        );
    };
    check(&mut model, &initial);
    let replacement = format!(" {} ", "𐐁".repeat(253));
    assert_eq!(
        write(
            &mut model,
            item,
            None,
            Data::MmsString(replacement.as_bytes())
        ),
        WriteResult::Success
    );
    let overlong = format!("{replacement}a");
    for invalid in [overlong.as_bytes(), &[0xf0, 0x90, 0x80][..]] {
        assert_eq!(
            write(&mut model, item, None, Data::MmsString(invalid)),
            WriteResult::Failure(7)
        );
        check(&mut model, &replacement);
    }
}

#[test]
fn schemas_come_from_declarations_independently_of_initial_values() {
    let mut model = build(&instances(XML)).unwrap();
    let changed = String::from_utf8(XML.to_vec())
        .unwrap()
        .replace("<Val>3</Val>", "<Val>30000</Val>")
        .replace("<Val>x</Val>", "<Val>a longer string</Val>");
    let mut other = build(&instances(changed.as_bytes())).unwrap();
    for (item, kind) in [
        (
            b"LLN0$CF$Cfg$number".as_slice(),
            TypeDescription::Integer(16),
        ),
        (b"LLN0$CF$Cfg$text", TypeDescription::VisibleString(-64)),
        // The inactive ordinal 200, not the current ordinal 1, requires 16 bits.
        (b"LLN0$CF$Cfg$mode", TypeDescription::Integer(16)),
    ] {
        assert_eq!(query(&mut model, item), kind);
        assert_eq!(query(&mut other, item), kind);
    }
    let expected = TypeDescription::Array {
        count: 2,
        element: Box::new(TypeDescription::Structure(vec![
            TypeComponent {
                name: Some(b"level".to_vec()),
                description: TypeDescription::Integer(16),
            },
            TypeComponent {
                name: Some(b"flags".to_vec()),
                description: TypeDescription::Array {
                    count: 3,
                    element: Box::new(TypeDescription::Unsigned(8)),
                },
            },
            TypeComponent {
                name: Some(b"label".to_vec()),
                description: TypeDescription::VisibleString(-64),
            },
        ])),
    };
    assert_eq!(query(&mut model, b"LLN0$CF$Cfg$samples"), expected);
}
#[test]
fn generated_schemas_constrain_scalar_string_and_nested_selected_writes() {
    let mut model = build(&instances(XML)).unwrap();
    let scalar = b"LLN0$CF$Cfg$number";
    assert_eq!(
        write(&mut model, scalar, None, Data::Integer(32767)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, scalar, None, Data::Integer(32768)),
        WriteResult::Failure(7)
    );
    assert_eq!(query(&mut model, scalar), TypeDescription::Integer(16));
    let text = b"LLN0$CF$Cfg$text";
    assert_eq!(
        write(&mut model, text, None, Data::VisibleString(&[b'a'; 64])),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, text, None, Data::VisibleString(&[b'b'; 65])),
        WriteResult::Failure(7)
    );
    let item = b"LLN0$CF$Cfg$samples";
    let before = query(&mut model, item);
    for (value, outcome) in [(255, WriteResult::Success), (256, WriteResult::Failure(7))] {
        assert_eq!(
            write(
                &mut model,
                item,
                Some(AlternateAccess::Path(vec![
                    AlternateAccessStep::Index(1),
                    AlternateAccessStep::Component(b"flags"),
                    AlternateAccessStep::Index(2),
                ])),
                Data::Unsigned(value)
            ),
            outcome
        );
    }
    assert_eq!(query(&mut model, item), before);
    let mut request = Vec::new();
    encode_read_request(
        3,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
                name: name(item),
                alternate_access: Some(AlternateAccess::Path(vec![
                    AlternateAccessStep::Index(1),
                    AlternateAccessStep::Component(b"flags"),
                    AlternateAccessStep::Index(2),
                ])),
            }]),
        },
        &mut request,
    )
    .unwrap();
    assert_eq!(
        decode_read_response(&model.dispatch(&request).unwrap())
            .unwrap()
            .1
            .results,
        [AccessResult::Success(Data::Unsigned(255))]
    );
}
#[test]
fn invalid_initial_values_and_excessive_type_trees_fail_before_model_publication() {
    let mut instances = instances(XML);
    let DataObjectMember::Attribute(attribute) =
        &mut instances.types.data_object_types[0].members[0]
    else {
        panic!("attribute")
    };
    attribute.initial_values[0].lexical = "40000".to_owned();
    assert!(build(&instances).is_err());
    attribute_reset(&mut instances);
    // Public model mutations must not cause unbounded DAType recursion.
    let attribute = &mut instances.types.data_attribute_types[0].attributes[0];
    attribute.basic_type = "Struct".to_owned();
    attribute.type_id = Some("A".to_owned());
    assert!(build(&instances).is_err());
    let mut large = instances.types.clone();
    let mut scalar = large.data_attribute_types[0].attributes[1].clone();
    scalar.count = 0;
    large.data_attribute_types[0].attributes = (0..1024)
        .map(|index| {
            let mut value = scalar.clone();
            value.name = format!("f{index}");
            value
        })
        .collect();
    let DataObjectMember::Attribute(root) = &large.data_object_types[0].members[3] else {
        panic!("root")
    };
    let mut path = vec![openiec61850_scl::instance_model::PathComponent {
        name: root.name.clone(),
        index: None,
    }];
    assert!(
        describe(
            &large,
            root,
            None,
            &mut path.clone(),
            FixedModelLimits::default()
        )
        .is_err()
    );
    assert!(
        describe(
            &instances.types,
            root,
            None,
            &mut path,
            FixedModelLimits {
                max_identifier_length: 2,
                ..FixedModelLimits::default()
            }
        )
        .is_err()
    );
}
fn attribute_reset(instances: &mut InstanceModel) {
    let DataObjectMember::Attribute(attribute) =
        &mut instances.types.data_object_types[0].members[0]
    else {
        panic!("attribute")
    };
    attribute.initial_values[0].lexical = "3".to_owned();
}
mod floats;
mod octets;
