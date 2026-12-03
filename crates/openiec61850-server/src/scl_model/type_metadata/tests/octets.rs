use super::*;
const OCTETS: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/fixtures/octet_values.icd"
));
fn assert_read(model: &mut FixedMmsModel, item: &[u8], expected: Data<'_>) {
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
    assert_eq!(
        decode_read_response(&model.dispatch(&request).unwrap())
            .unwrap()
            .1
            .results,
        [AccessResult::Success(expected)]
    );
}
#[test]
fn octet64_values_metadata_defaults_and_instance_precedence() {
    let mut model = build(&instances(OCTETS)).unwrap();
    let boundary: Vec<u8> = (0..64).collect();
    for (item, value) in [
        (b"LLN0$CF$Cfg$blob".as_slice(), &[0, 1, 255, 128][..]),
        (b"LLN0$CF$Cfg$empty".as_slice(), &[][..]),
        (b"LLN0$CF$Cfg$explicitEmpty".as_slice(), &[][..]),
        (b"LLN0$CF$Cfg$limit".as_slice(), boundary.as_slice()),
    ] {
        assert_eq!(query(&mut model, item), TypeDescription::OctetString(-64));
        assert_read(&mut model, item, Data::OctetString(value));
    }
    assert_eq!(
        query(&mut model, b"LLN0$CF$Cfg$samples"),
        TypeDescription::Array {
            count: 2,
            element: Box::new(TypeDescription::Structure(vec![
                TypeComponent {
                    name: Some(b"payload".to_vec()),
                    description: TypeDescription::OctetString(-64)
                },
                TypeComponent {
                    name: Some(b"marker".to_vec()),
                    description: TypeDescription::Integer(8)
                },
            ])),
        }
    );
    assert_read(
        &mut model,
        b"LLN0$CF$Cfg$samples",
        Data::Array(vec![
            Data::Structure(vec![Data::OctetString(&[0]), Data::Integer(7)]),
            Data::Structure(vec![Data::OctetString(&[0]), Data::Integer(7)]),
        ]),
    );
}
#[test]
fn octet64_scalar_and_selected_writes_enforce_capacity_atomically() {
    let mut model = build(&instances(OCTETS)).unwrap();
    let item = b"LLN0$CF$Cfg$blob";
    for value in [&[][..], &[0xff; 64][..]] {
        assert_eq!(
            write(&mut model, item, None, Data::OctetString(value)),
            WriteResult::Success
        );
        assert_read(&mut model, item, Data::OctetString(value));
    }
    for wrong in [Data::OctetString(&[0; 65]), Data::VisibleString(b"test")] {
        assert_eq!(
            write(&mut model, item, None, wrong),
            WriteResult::Failure(7)
        );
        assert_read(&mut model, item, Data::OctetString(&[0xff; 64]));
    }
    assert_eq!(query(&mut model, item), TypeDescription::OctetString(-64));
    let item = b"LLN0$CF$Cfg$samples";
    let schema = query(&mut model, item);
    let selection = AlternateAccess::Path(vec![
        AlternateAccessStep::Index(1),
        AlternateAccessStep::Component(b"payload"),
    ]);
    assert_eq!(
        write(
            &mut model,
            item,
            Some(selection.clone()),
            Data::OctetString(&[0xa5; 64])
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            item,
            Some(selection),
            Data::OctetString(&[0; 65])
        ),
        WriteResult::Failure(7)
    );
    assert_read(
        &mut model,
        item,
        Data::Array(vec![
            Data::Structure(vec![Data::OctetString(&[0]), Data::Integer(7)]),
            Data::Structure(vec![Data::OctetString(&[0xa5; 64]), Data::Integer(7)]),
        ]),
    );
    assert_eq!(query(&mut model, item), schema);
}
#[test]
fn octet64_invalid_base64_is_rejected_in_templates_and_overrides() {
    let text = std::str::from_utf8(OCTETS).unwrap();
    for lexical in [
        "AB==".to_owned(),
        "AA-_".to_owned(),
        "AA==\u{a0}".to_owned(),
        "\u{2003}AA==".to_owned(),
        "A".repeat(87) + "=",
    ] {
        for target in ["<Val>AQ==</Val>", "<Val>AAH/gA==</Val>"] {
            let xml = text.replace(target, &format!("<Val>{lexical}</Val>"));
            assert!(
                generate(
                    xml.as_bytes(),
                    DocumentKind::Icd,
                    CompatibilityPolicy::Exact(SclEdition::Edition2_0),
                    RuntimeLimits::default(),
                    TypeModelLimits::default(),
                    InstanceLimits::default()
                )
                .is_err(),
                "{target} {lexical:?}"
            );
        }
    }
    let xml = text.replace("<Val>AAH/gA==</Val>", "<Val> A A H /\tg A =\r\n= </Val>");
    let mut model = build(&instances(xml.as_bytes())).unwrap();
    assert_read(
        &mut model,
        b"LLN0$CF$Cfg$blob",
        Data::OctetString(&[0, 1, 255, 128]),
    );
}
#[test]
fn octet64_public_model_mutation_cannot_bypass_binary_validation() {
    let mut model = instances(OCTETS);
    let DataObjectMember::Attribute(attribute) = &mut model.types.data_object_types[0].members[3]
    else {
        panic!("limit");
    };
    attribute.initial_values[0].lexical = "AB==".to_owned();
    assert!(matches!(build(&model), Err(SclModelError::InvalidValue(_))));
    let mut model = instances(OCTETS);
    model.logical_nodes[0].data_objects[0].overrides[0].values[0].lexical = "AA==\u{a0}".to_owned();
    assert!(matches!(build(&model), Err(SclModelError::InvalidValue(_))));
}
