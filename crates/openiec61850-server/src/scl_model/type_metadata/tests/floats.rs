use super::*;
const FLOATS: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/fixtures/float_values.icd"
));
const SINGLE: &[u8] = &[8, 0x40, 0x60, 0, 0]; // 3.5, instance override.
const DOUBLE: &[u8] = &[11, 0xc0, 4, 0, 0, 0, 0, 0, 0]; // -2.5, template.
const NEG_ZERO: &[u8] = &[8, 0x80, 0, 0, 0];
const WIDE: &[u8] = &[11, 0x3f, 0xf4, 0, 0, 0, 0, 0, 0]; // 1.25.
fn float_type(width: u8, exponent: u8) -> TypeDescription {
    TypeDescription::FloatingPoint {
        format_width: width,
        exponent_width: exponent,
    }
}
fn read_wire(model: &mut FixedMmsModel, item: &[u8]) -> Vec<u8> {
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
    model.dispatch(&request).unwrap()
}
fn assert_read(model: &mut FixedMmsModel, item: &[u8], expected: Data<'_>) {
    let bytes = read_wire(model, item);
    assert_eq!(
        decode_read_response(&bytes).unwrap().1.results,
        [AccessResult::Success(expected)]
    );
}
#[test]
fn float_metadata_values_defaults_and_nested_structure_are_declaration_driven() {
    let mut model = build(&instances(FLOATS)).unwrap();
    for (item, width, exponent, bytes) in [
        (b"LLN0$CF$Cfg$single".as_slice(), 32, 8, SINGLE),
        (b"LLN0$CF$Cfg$double".as_slice(), 64, 11, DOUBLE),
        (b"LLN0$CF$Cfg$zero32".as_slice(), 32, 8, &[8, 0, 0, 0, 0]),
        (
            b"LLN0$CF$Cfg$zero64".as_slice(),
            64,
            11,
            &[11, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ] {
        assert_eq!(query(&mut model, item), float_type(width, exponent));
        assert_read(&mut model, item, Data::FloatingPoint(bytes));
    }
    assert_eq!(
        query(&mut model, b"LLN0$CF$Cfg$samples"),
        TypeDescription::Array {
            count: 2,
            element: Box::new(TypeDescription::Structure(vec![
                TypeComponent {
                    name: Some(b"f".to_vec()),
                    description: float_type(32, 8)
                },
                TypeComponent {
                    name: Some(b"wide".to_vec()),
                    description: float_type(64, 11)
                },
            ])),
        }
    );
    assert_read(
        &mut model,
        b"LLN0$CF$Cfg$samples",
        Data::Array(vec![
            Data::Structure(vec![
                Data::FloatingPoint(NEG_ZERO),
                Data::FloatingPoint(WIDE),
            ]),
            Data::Structure(vec![
                Data::FloatingPoint(NEG_ZERO),
                Data::FloatingPoint(WIDE),
            ]),
        ]),
    );
}
#[test]
fn float_writes_preserve_format_and_rejections_preserve_values() {
    let mut model = build(&instances(FLOATS)).unwrap();
    for (item, initial, width, exponent, valid, wrong_width) in [
        (
            b"LLN0$CF$Cfg$single".as_slice(),
            SINGLE,
            32,
            8,
            &[8, 0xc0, 0x90, 0, 0][..],
            DOUBLE,
        ),
        (
            b"LLN0$CF$Cfg$double".as_slice(),
            DOUBLE,
            64,
            11,
            &[11, 0xc0, 0x12, 0, 0, 0, 0, 0, 0][..],
            SINGLE,
        ),
    ] {
        assert_read(&mut model, item, Data::FloatingPoint(initial));
        assert_eq!(
            write(&mut model, item, None, Data::FloatingPoint(valid)),
            WriteResult::Success
        );
        let mut bad_exponent = valid.to_vec();
        bad_exponent[0] = 9;
        for wrong in [
            wrong_width,
            bad_exponent.as_slice(),
            &valid[..valid.len() - 1],
            &[],
        ] {
            assert_eq!(
                write(&mut model, item, None, Data::FloatingPoint(wrong)),
                WriteResult::Failure(7)
            );
            assert_read(&mut model, item, Data::FloatingPoint(valid));
        }
        assert_eq!(
            write(&mut model, item, None, Data::Integer(1)),
            WriteResult::Failure(7)
        );
        assert_eq!(query(&mut model, item), float_type(width, exponent));
    }
    // The wire schema constrains representation, not application-specific finite-only policy.
    for bytes in [&[8, 0x7f, 0x80, 0, 0][..], &[8, 0x7f, 0xc0, 0, 1][..]] {
        assert_eq!(
            write(
                &mut model,
                b"LLN0$CF$Cfg$single",
                None,
                Data::FloatingPoint(bytes)
            ),
            WriteResult::Success
        );
        assert_read(
            &mut model,
            b"LLN0$CF$Cfg$single",
            Data::FloatingPoint(bytes),
        );
    }
}
#[test]
fn selected_float_write_changes_only_the_selected_array_component() {
    let mut model = build(&instances(FLOATS)).unwrap();
    let item = b"LLN0$CF$Cfg$samples";
    let schema = query(&mut model, item);
    let path = AlternateAccess::Path(vec![
        AlternateAccessStep::Index(1),
        AlternateAccessStep::Component(b"f"),
    ]);
    assert_eq!(
        write(
            &mut model,
            item,
            Some(path.clone()),
            Data::FloatingPoint(SINGLE)
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, item, Some(path), Data::FloatingPoint(DOUBLE)),
        WriteResult::Failure(7)
    );
    assert_read(
        &mut model,
        item,
        Data::Array(vec![
            Data::Structure(vec![
                Data::FloatingPoint(NEG_ZERO),
                Data::FloatingPoint(WIDE),
            ]),
            Data::Structure(vec![Data::FloatingPoint(SINGLE), Data::FloatingPoint(WIDE)]),
        ]),
    );
    assert_eq!(query(&mut model, item), schema);
}
#[test]
fn decimal_initial_values_round_once_at_the_declared_precision() {
    // Exact halfway between 1 and its next representable neighbour, then
    // just above halfway. The latter would round down if parsed via f64 for f32.
    for (single, double, last_byte) in [
        (
            "1.000000059604644775390625",
            "1.00000000000000011102230246251565404236316680908203125",
            0,
        ),
        (
            "1.0000000596046447753906250001",
            "1.000000000000000111022302462515654042363166809082031250001",
            1,
        ),
    ] {
        let source = core::str::from_utf8(FLOATS)
            .unwrap()
            .replace("<Val>3.5</Val>", &format!("<Val>{single}</Val>"))
            .replace("<Val>-2.5</Val>", &format!("<Val>{double}</Val>"));
        let mut model = build(&instances(source.as_bytes())).unwrap();
        assert_read(
            &mut model,
            b"LLN0$CF$Cfg$single",
            Data::FloatingPoint(&[8, 0x3f, 0x80, 0, last_byte]),
        );
        assert_read(
            &mut model,
            b"LLN0$CF$Cfg$double",
            Data::FloatingPoint(&[11, 0x3f, 0xf0, 0, 0, 0, 0, 0, last_byte]),
        );
    }
}

#[test]
fn finite_lexical_edges_keep_exact_ieee_bits_and_overflow_is_rejected() {
    use crate::scl_model::materialized::MaterializedData;
    for (lexical, expected) in [
        ("-0.0", [8, 0x80, 0, 0, 0]),
        ("1.401298464324817e-45", [8, 0, 0, 0, 1]),
        ("3.4028234663852886e38", [8, 0x7f, 0x7f, 0xff, 0xff]),
        ("+1.25e0", [8, 0x3f, 0xa0, 0, 0]),
    ] {
        assert_eq!(
            MaterializedData::float32(lexical, "x").unwrap().as_data(),
            Data::FloatingPoint(&expected)
        );
    }
    for (lexical, expected) in [
        ("-0.0", [11, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        ("4.9406564584124654e-324", [11, 0, 0, 0, 0, 0, 0, 0, 1]),
        (
            "1.7976931348623157e308",
            [11, 0x7f, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ] {
        assert_eq!(
            MaterializedData::float64(lexical, "x").unwrap().as_data(),
            Data::FloatingPoint(&expected)
        );
    }
    for lexical in ["", "garbage", "NaN", "inf", "-inf", "1e999"] {
        assert!(MaterializedData::float32(lexical, "x").is_err());
        assert!(MaterializedData::float64(lexical, "x").is_err());
    }
    assert!(MaterializedData::float32("3.5e38", "x").is_err());
}
#[test]
fn publicly_mutated_nonfinite_initial_values_fail_before_publication() {
    for value in ["NaN", "inf", "-inf", "1e999", "garbage"] {
        let mut model = instances(FLOATS);
        let DataObjectMember::Attribute(attribute) =
            &mut model.types.data_object_types[0].members[1]
        else {
            panic!("double");
        };
        attribute.initial_values[0].lexical = value.to_owned();
        assert!(matches!(build(&model), Err(SclModelError::InvalidValue(_))));
    }
}
