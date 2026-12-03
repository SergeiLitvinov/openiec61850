//! Staged range replacements, projected paths and late-failure atomicity.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};
const NAMES: [ObjectName<'static>; 2] =
    [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
fn fixture(test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let integer = BorrowedTypeDescription::Integer(16);
    let boolean = BorrowedTypeDescription::Boolean;
    let components = [
        BorrowedTypeComponent {
            name: Some(b"sample"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"marker"),
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let schema = BorrowedTypeDescription::Array {
        count: 3,
        element: BorrowedType::from_node(&structure),
    };
    let fields = [
        [BorrowedData::Integer(1), BorrowedData::Boolean(true)],
        [BorrowedData::Integer(2), BorrowedData::Boolean(false)],
        [BorrowedData::Integer(3), BorrowedData::Boolean(true)],
    ];
    let values = fields
        .each_ref()
        .map(|fields| BorrowedData::Structure(BorrowedDataValues::from_slice(fields)));
    let mut bytes = [[0x55; 64]; 2];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let length = encode_data_into(
            BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            bytes,
        )
        .unwrap();
        let value = CallerMmsValue::attach(
            bytes,
            length,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let row = CallerMmsVariable::new(NAMES[index], value, true);
        index += 1;
        row
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
    for name in NAMES {
        let BorrowedData::Array(values) = model.get(name).unwrap().value().unwrap() else {
            panic!()
        };
        for (value, marker) in values.iter().zip([true, false, true]) {
            let BorrowedData::Structure(fields) = value else {
                panic!()
            };
            assert_eq!(fields.iter().nth(1), Some(BorrowedData::Boolean(marker)));
        }
    }
}
fn members<'a>(steps: &'a [AlternateAccessStep<'a>]) -> [BorrowedVariableSpecification<'a>; 2] {
    NAMES.map(|name| BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(steps),
        )),
    })
}
fn samples(model: &CallerMmsModel<'_, '_, '_, '_>, name: ObjectName<'_>) -> [i64; 3] {
    let BorrowedData::Array(values) = model.get(name).unwrap().value().unwrap() else {
        panic!()
    };
    let mut result = [0; 3];
    for (target, value) in result.iter_mut().zip(values.iter()) {
        let BorrowedData::Structure(fields) = value else {
            panic!()
        };
        let BorrowedData::Integer(value) = fields.iter().next().unwrap() else {
            panic!()
        };
        *target = value;
    }
    result
}
#[test]
fn named_range_and_all_elements_write_preserve_array_size_and_unselected_siblings() {
    fixture(|model| {
        let range = [
            AlternateAccessStep::IndexRange {
                low_index: 1,
                number_of_elements: 2,
            },
            AlternateAccessStep::Component(b"sample"),
        ];
        let variables = members(&range);
        let mut storage = [0x55; 256];
        let mut slots = [CallerNamedListSlot::new(&mut storage)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let name = ObjectName::AssociationSpecific(b"ranges");
        registry
            .define_projected_bound(
                model,
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_slice(&variables),
                },
                Some(7),
                true,
                CallerMmsReadLimits::default(),
            )
            .unwrap();
        let (a, b) = (
            [BorrowedData::Integer(128), BorrowedData::Integer(129)],
            [BorrowedData::Integer(130), BorrowedData::Integer(131)],
        );
        let proposed = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&a)),
            BorrowedData::Array(BorrowedDataValues::from_slice(&b)),
        ];
        let mut bytes = [[0x55; 64]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        registry
            .write_named_selected_atomic(
                model,
                name,
                7,
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(samples(model, NAMES[0]), [1, 128, 129]);
        assert_eq!(samples(model, NAMES[1]), [1, 130, 131]);
        let all = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"sample"),
        ];
        let variables = members(&all);
        let all = [
            BorrowedData::Integer(10),
            BorrowedData::Integer(11),
            BorrowedData::Integer(12),
        ];
        let proposed = [BorrowedData::Array(BorrowedDataValues::from_slice(&all)); 2];
        model
            .write_selected_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
            )
            .unwrap();
        for name in NAMES {
            assert_eq!(samples(model, name), [10, 11, 12]);
        }
    });
}
#[test]
fn late_range_shape_count_and_schema_failures_leave_whole_batch_unchanged() {
    fixture(|model| {
        let path = [
            AlternateAccessStep::IndexRange {
                low_index: 1,
                number_of_elements: 2,
            },
            AlternateAccessStep::Component(b"sample"),
        ];
        let variables = members(&path);
        let valid = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let bad = [BorrowedData::Integer(128), BorrowedData::Boolean(true)];
        for second in [
            BorrowedData::Integer(1),
            BorrowedData::Array(BorrowedDataValues::from_slice(&valid[..1])),
            BorrowedData::Array(BorrowedDataValues::from_slice(&bad)),
        ] {
            let proposed = [
                BorrowedData::Array(BorrowedDataValues::from_slice(&valid)),
                second,
            ];
            let mut bytes = [[0x55; 64]; 2];
            let mut scratch = bytes
                .each_mut()
                .map(|bytes| CallerMmsWriteBuffer::new(bytes));
            let error = model
                .write_selected_atomic(
                    BorrowedVariables::from_slice(&variables),
                    BorrowedDataValues::from_slice(&proposed),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                )
                .unwrap_err();
            match second {
                BorrowedData::Integer(_) => assert_eq!(
                    error,
                    CallerMmsModelError::Selection {
                        index: 1,
                        step: 0,
                        reason: CallerMmsSelectionFailure::ExpectedArrayReplacement
                    }
                ),
                BorrowedData::Array(values) if values.len() == 1 => assert_eq!(
                    error,
                    CallerMmsModelError::ReplacementCount {
                        index: 1,
                        step: 0,
                        expected: 2,
                        actual: 1
                    }
                ),
                _ => assert!(matches!(error, CallerMmsModelError::Value { index: 1, .. })),
            }
            assert!(scratch[0].prepared().is_some());
            for name in NAMES {
                assert_eq!(samples(model, name), [1, 2, 3]);
            }
        }
    });
}
#[test]
fn nested_ranges_require_count_at_each_level_and_reject_late_inner_mismatch() {
    let integer = BorrowedTypeDescription::Integer(16);
    let inner = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&inner),
    };
    let source = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let values = [BorrowedData::Array(BorrowedDataValues::from_slice(&source)); 2];
    let mut bytes = [0x55; 64];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        &mut bytes,
    )
    .unwrap();
    let original = bytes;
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(NAMES[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let path = [
        AlternateAccessStep::AllElements,
        AlternateAccessStep::AllElements,
    ];
    let variables = members(&path);
    let replacements = [BorrowedData::Integer(8), BorrowedData::Integer(9)];
    let inner = [
        BorrowedData::Array(BorrowedDataValues::from_slice(&replacements)),
        BorrowedData::Array(BorrowedDataValues::from_slice(&replacements[..1])),
    ];
    let proposed = [BorrowedData::Array(BorrowedDataValues::from_slice(&inner))];
    let mut temporary = [0x55; 64];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut temporary)];
    assert_eq!(
        model.write_selected_atomic(
            BorrowedVariables::from_slice(&variables[..1]),
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch
        ),
        Err(CallerMmsModelError::ReplacementCount {
            index: 0,
            step: 1,
            expected: 2,
            actual: 1
        })
    );
    assert_eq!(model.get(NAMES[0]).unwrap().encoded(), &original[..length]);
    assert!(scratch[0].prepared().is_none());
    let inner = [BorrowedData::Array(BorrowedDataValues::from_slice(&replacements)); 2];
    let proposed = [BorrowedData::Array(BorrowedDataValues::from_slice(&inner))];
    model
        .write_selected_atomic(
            BorrowedVariables::from_slice(&variables[..1]),
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
        )
        .unwrap();
    assert_eq!(model.get(NAMES[0]).unwrap().value().unwrap(), proposed[0]);
}
