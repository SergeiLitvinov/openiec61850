//! Single-result selection over model bytes and resolved caller/wire schemas.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};

fn member<'a>(
    name: ObjectName<'a>,
    selection: BorrowedAlternateAccess<'a>,
) -> BorrowedVariableSpecification<'a> {
    BorrowedVariableSpecification {
        name,
        alternate_access: Some(selection),
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture covers wire schema/definition lifetime, selected Read and explicitly unsupported selected Write"
)]
fn bound_wire_selection_reads_nested_component_and_array_index() {
    let integer = BorrowedTypeDescription::Integer(16);
    let array = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let components = [BorrowedTypeComponent {
        name: Some(b"samples"),
        description: BorrowedType::from_node(&array),
    }];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let mut schema_bytes = [0; 128];
    let schema_length = encode_type_into(
        BorrowedType::from_node(&structure),
        TypeLimits::default(),
        &mut schema_bytes,
    )
    .unwrap();
    let schema =
        decode_type_borrowed(&schema_bytes[..schema_length], TypeLimits::default()).unwrap();
    let samples = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let fields = [BorrowedData::Array(BorrowedDataValues::from_slice(
        &samples,
    ))];
    let mut bytes = [0x55; 64];
    let length = encode_data_into(
        BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
        &mut bytes,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        Some(schema),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let name = ObjectName::VmdSpecific(b"value");
    let mut rows = [CallerMmsVariable::new(name, value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let path = [
        AlternateAccessStep::Component(b"samples"),
        AlternateAccessStep::Index(1),
    ];
    let variables = [member(
        name,
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
    )];
    let list = ObjectName::AssociationSpecific(b"selected");
    let definition = BorrowedNamedVariableList {
        name: list,
        variables: BorrowedVariables::from_slice(&variables),
    };
    let mut rx = [0; 128];
    let length = encode_define_named_variable_list_request_into(
        7,
        definition,
        VariableAccessLimits::default(),
        &mut rx,
    )
    .unwrap();
    let (_, incoming) = decode_define_named_variable_list_request_borrowed(
        &rx[..length],
        VariableAccessLimits::default(),
    )
    .unwrap();
    let mut storage = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut storage)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry
        .define_bound(&model, incoming, Some(7), true)
        .unwrap();
    rx.fill(0x77);
    {
        let mut results = [BorrowedAccessResult::Failure(3); 2];
        assert_eq!(
            registry
                .read_named_into(&model, list, 7, &mut results)
                .unwrap(),
            1
        );
        assert_eq!(
            results,
            [
                BorrowedAccessResult::Success(BorrowedData::Integer(2)),
                BorrowedAccessResult::Failure(3)
            ]
        );
        let mut response = [0; 128];
        let length = encode_read_response_into(
            7,
            BorrowedAccessResults::from_slice(&results[..1]),
            &mut response,
        )
        .unwrap();
        let (_, decoded) = decode_read_response_borrowed(&response[..length]).unwrap();
        assert_eq!(decoded.iter().next(), Some(results[0]));
    }
    let replacement = [BorrowedData::Integer(9)];
    assert_eq!(
        registry.write_named_atomic(
            &mut model,
            list,
            7,
            BorrowedDataValues::from_slice(&replacement)
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::UnsupportedSelection(0)
        ))
    );
    let whole = [member(
        name,
        BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"samples")),
    )];
    let mut results = [BorrowedAccessResult::Failure(3)];
    model
        .read_into(BorrowedVariables::from_slice(&whole), &mut results)
        .unwrap();
    assert_eq!(
        results[0],
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &samples
        )))
    );
    let path = [
        AlternateAccessStep::Component(b"samples"),
        AlternateAccessStep::IndexRange {
            low_index: 1,
            number_of_elements: 1,
        },
    ];
    let selected = [member(
        name,
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
    )];
    model
        .read_into(BorrowedVariables::from_slice(&selected), &mut results)
        .unwrap();
    assert_eq!(
        results[0],
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &samples[1..]
        )))
    );
}
#[test]
fn named_component_requires_schema_and_reports_exact_failed_step() {
    let integer = BorrowedTypeDescription::Integer(16);
    let components = [BorrowedTypeComponent {
        name: Some(b"sample"),
        description: BorrowedType::from_node(&integer),
    }];
    let schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let fields = [BorrowedData::Integer(1)];
    let mut bytes = [[0x55; 32]; 2];
    let mut index = 0;
    let mut retained = bytes.each_mut().map(|bytes| {
        let typed = index == 0;
        index += 1;
        let length = encode_data_into(
            BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
            bytes,
        )
        .unwrap();
        let schema = if typed {
            Some(BorrowedType::from_node(&schema))
        } else {
            None
        };
        CallerMmsVariable::new(
            ObjectName::VmdSpecific(if typed { b"typed" } else { b"plain" }),
            CallerMmsValue::attach(
                bytes,
                length,
                schema,
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            true,
        )
    });
    let model = CallerMmsModel::attach(&mut retained, CallerMmsModelLimits::default()).unwrap();
    for (name, component, reason) in [
        (
            b"typed".as_slice(),
            b"missing".as_slice(),
            CallerMmsSelectionFailure::UnknownComponent,
        ),
        (
            b"plain".as_slice(),
            b"sample".as_slice(),
            CallerMmsSelectionFailure::MissingSchema,
        ),
    ] {
        let variables = [member(
            ObjectName::VmdSpecific(name),
            BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(component)),
        )];
        let mut results = [BorrowedAccessResult::Failure(3)];
        assert_eq!(
            model.read_into(BorrowedVariables::from_slice(&variables), &mut results),
            Err(CallerMmsModelError::Selection {
                index: 0,
                step: 0,
                reason
            })
        );
        assert_eq!(results, [BorrowedAccessResult::Failure(3)]);
    }
    let path = [
        AlternateAccessStep::Component(b"sample"),
        AlternateAccessStep::Index(0),
    ];
    let variables = [member(
        ObjectName::VmdSpecific(b"typed"),
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
    )];
    let mut results = [BorrowedAccessResult::Failure(3)];
    assert_eq!(
        model.read_into(BorrowedVariables::from_slice(&variables), &mut results),
        Err(CallerMmsModelError::Selection {
            index: 0,
            step: 1,
            reason: CallerMmsSelectionFailure::ExpectedArray
        })
    );
    assert_eq!(results, [BorrowedAccessResult::Failure(3)]);
}
#[test]
fn late_selection_failures_preserve_every_result_and_model_byte() {
    let samples = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let value = BorrowedData::Array(BorrowedDataValues::from_slice(&samples));
    let mut bytes = [0x55; 64];
    let length = encode_data_into(value, &mut bytes).unwrap();
    let original = bytes;
    let retained = CallerMmsValue::attach(
        &mut bytes,
        length,
        None,
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let name = ObjectName::VmdSpecific(b"value");
    let mut rows = [CallerMmsVariable::new(name, retained, true)];
    let model = CallerMmsModel::attach(
        &mut rows,
        CallerMmsModelLimits {
            max_alternate_access_depth: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let valid = member(
        name,
        BorrowedAlternateAccess::Selection(AlternateAccessStep::Index(0)),
    );
    for (selection, error) in [
        (
            AlternateAccessStep::Index(2),
            CallerMmsSelectionFailure::IndexOutOfBounds,
        ),
        (
            AlternateAccessStep::Index(u32::MAX),
            CallerMmsSelectionFailure::IndexOutOfBounds,
        ),
        (
            AlternateAccessStep::Component(b"samples"),
            CallerMmsSelectionFailure::ExpectedStructure,
        ),
    ] {
        let variables = [
            valid,
            member(name, BorrowedAlternateAccess::Selection(selection)),
        ];
        let mut results = [BorrowedAccessResult::Failure(3); 2];
        assert_eq!(
            model.read_into(BorrowedVariables::from_slice(&variables), &mut results),
            Err(CallerMmsModelError::Selection {
                index: 1,
                step: 0,
                reason: error
            })
        );
        assert_eq!(results, [BorrowedAccessResult::Failure(3); 2]);
    }
    let path = [AlternateAccessStep::Index(0), AlternateAccessStep::Index(0)];
    let variables = [member(
        name,
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
    )];
    let mut results = [BorrowedAccessResult::Failure(3)];
    assert!(matches!(
        model.read_into(BorrowedVariables::from_slice(&variables), &mut results),
        Err(CallerMmsModelError::Specification(_))
    ));
    assert_eq!(results, [BorrowedAccessResult::Failure(3)]);
    model
        .read_into(BorrowedVariables::from_slice(&[valid]), &mut results)
        .unwrap();
    assert_eq!(
        results[0],
        BorrowedAccessResult::Success(BorrowedData::Integer(1))
    );
    assert_eq!(model.get(name).unwrap().encoded(), &original[..length]);
}
