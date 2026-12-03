//! Terminal range views, exact shape and failure atomicity in caller models/lists.
use openiec61850_mms::{data::*, server::*, variable_access::*};
fn selected<'a>(
    name: ObjectName<'a>,
    step: AlternateAccessStep<'a>,
) -> BorrowedVariableSpecification<'a> {
    BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(step)),
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One retained named range fixture verifies shape and all late failures without recreating model storage"
)]
fn named_ranges_borrow_array_shape_and_preserve_late_failure_outputs() {
    let samples = [
        BorrowedData::Integer(1),
        BorrowedData::Integer(2),
        BorrowedData::Integer(3),
    ];
    let mut bytes = [0x55; 64];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&samples)),
        &mut bytes,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        None,
        DataLimits::default(),
        openiec61850_mms::variable_access::type_description::TypeLimits::default(),
    )
    .unwrap();
    let name = ObjectName::VmdSpecific(b"samples");
    let mut rows = [CallerMmsVariable::new(name, value, true)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let members = [
        selected(
            name,
            AlternateAccessStep::IndexRange {
                low_index: 1,
                number_of_elements: 2,
            },
        ),
        selected(name, AlternateAccessStep::AllElements),
    ];
    let mut storage = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut storage)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let list = ObjectName::AssociationSpecific(b"range");
    registry
        .define_bound(
            &model,
            BorrowedNamedVariableList {
                name: list,
                variables: BorrowedVariables::from_slice(&members),
            },
            Some(7),
            true,
        )
        .unwrap();
    let mut output = [BorrowedAccessResult::Failure(3); 3];
    assert_eq!(
        registry
            .read_named_into(&model, list, 7, &mut output)
            .unwrap(),
        2
    );
    assert_eq!(
        output,
        [
            BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
                &samples[1..]
            ))),
            BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
                &samples
            ))),
            BorrowedAccessResult::Failure(3)
        ]
    );
    let one = [selected(
        name,
        AlternateAccessStep::IndexRange {
            low_index: 2,
            number_of_elements: 1,
        },
    )];
    model
        .read_into(BorrowedVariables::from_slice(&one), &mut output)
        .unwrap();
    assert_eq!(
        output[0],
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &samples[2..]
        )))
    );
    for (low_index, number_of_elements) in [(3, 1), (2, 2), (u32::MAX, 2), (1, u32::MAX)] {
        let input = [
            members[0],
            selected(
                name,
                AlternateAccessStep::IndexRange {
                    low_index,
                    number_of_elements,
                },
            ),
        ];
        let mut output = [BorrowedAccessResult::Failure(3); 2];
        assert_eq!(
            model.read_into(BorrowedVariables::from_slice(&input), &mut output),
            Err(CallerMmsModelError::Selection {
                index: 1,
                step: 0,
                reason: CallerMmsSelectionFailure::RangeOutOfBounds
            })
        );
        assert_eq!(output, [BorrowedAccessResult::Failure(3); 2]);
    }
    let empty = [selected(
        name,
        AlternateAccessStep::IndexRange {
            low_index: 0,
            number_of_elements: 0,
        },
    )];
    let mut output = [BorrowedAccessResult::Failure(3)];
    assert!(matches!(
        model.read_into(BorrowedVariables::from_slice(&empty), &mut output),
        Err(CallerMmsModelError::Specification(_))
    ));
    assert_eq!(output, [BorrowedAccessResult::Failure(3)]);
    let path = [
        AlternateAccessStep::AllElements,
        AlternateAccessStep::Index(0),
    ];
    let input = [BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&path),
        )),
    }];
    assert_eq!(
        model.read_into(BorrowedVariables::from_slice(&input), &mut output),
        Err(CallerMmsModelError::UnsupportedSelection(0))
    );
    assert_eq!(output, [BorrowedAccessResult::Failure(3)]);
}
