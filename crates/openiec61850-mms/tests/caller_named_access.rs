//! Model-bound named-list access retains ordering, caller memory and explicit failure policy.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};
fn value(bytes: &mut [u8]) -> CallerMmsValue<'static, '_> {
    CallerMmsValue::attach(bytes, 3, None, DataLimits::default(), TypeLimits::default()).unwrap()
}
struct NamedPolicy {
    calls: [usize; 3],
    permit_list: bool,
    permit_batch: bool,
    deny_member: Option<usize>,
}
impl CallerMmsAccessPolicy for NamedPolicy {
    fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
        assert_eq!(self.calls, [0; 3]);
        assert_eq!(request.name, ObjectName::AssociationSpecific(b"set"));
        assert_eq!(request.association, 7);
        assert_eq!(request.owner, Some(7));
        assert_eq!(
            request.variables.iter().next().unwrap().name,
            ObjectName::VmdSpecific(b"b")
        );
        self.calls[0] += 1;
        self.permit_list
    }
    fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
        assert_eq!(self.calls, [1, 0, 0]);
        assert_eq!(request.variables.len(), 2);
        self.calls[1] += 1;
        self.permit_batch
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        assert_eq!(self.calls[..2], [1, 1]);
        assert_eq!(request.index, self.calls[2]);
        if request.operation == CallerMmsAccessOperation::Write {
            assert_eq!(request.proposed, request.candidate);
        }
        self.calls[2] += 1;
        self.deny_member != Some(request.index)
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one retained fixture proves visibility, denial ordering and publication invariants"
)]
fn named_authorization_preserves_visibility_order_and_atomic_publication() {
    let (mut a, mut b) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55]);
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), true),
        CallerMmsVariable::new(names[1], value(&mut b), true),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut storage = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut storage)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let name = ObjectName::AssociationSpecific(b"set");
    let members = [names[1], names[0]];
    registry
        .define_bound(
            &model,
            BorrowedNamedVariableList {
                name,
                variables: BorrowedVariables::from_names(&members),
            },
            Some(7),
            true,
        )
        .unwrap();
    let mut output = [0x55; 128];
    let mut policy = NamedPolicy {
        calls: [0; 3],
        permit_list: true,
        permit_batch: true,
        deny_member: None,
    };
    assert_eq!(
        registry.encode_named_read_response_authorized_into(
            &model,
            name,
            8,
            1,
            CallerMmsReadLimits::default(),
            &mut policy,
            &mut output,
        ),
        Err(CallerNamedListError::NotFound)
    );
    assert!(
        registry
            .encode_named_read_response_authorized_into(
                &model,
                name,
                7,
                1,
                CallerMmsReadLimits::default(),
                &mut policy,
                &mut output[..1],
            )
            .is_err()
    );
    assert_eq!(policy.calls, [0; 3]);
    assert_eq!(output, [0x55; 128]);
    assert_eq!(
        registry.encode_named_read_response_authorized_into(
            &model,
            name,
            7,
            1,
            CallerMmsReadLimits::default(),
            &mut CallerMmsDenyAll,
            &mut output,
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::AccessDenied { index: None }
        ))
    );
    assert_eq!(output, [0x55; 128]);
    for (permit_list, permit_batch, deny_member, expected_calls, index) in [
        (false, true, None, [1, 0, 0], None),
        (true, false, None, [1, 1, 0], None),
        (true, true, Some(1), [1, 1, 2], Some(1)),
    ] {
        policy = NamedPolicy {
            calls: [0; 3],
            permit_list,
            permit_batch,
            deny_member,
        };
        assert_eq!(
            registry.encode_named_read_response_authorized_into(
                &model,
                name,
                7,
                1,
                CallerMmsReadLimits::default(),
                &mut policy,
                &mut output,
            ),
            Err(CallerNamedListError::Model(
                CallerMmsModelError::AccessDenied { index }
            ))
        );
        assert_eq!(policy.calls, expected_calls);
        assert_eq!(output, [0x55; 128]);
    }
    let mut left = [0; 32];
    let mut right = [0; 32];
    let mut scratch = [
        CallerMmsWriteBuffer::new(&mut left),
        CallerMmsWriteBuffer::new(&mut right),
    ];
    let proposed = [BorrowedData::Integer(9), BorrowedData::Integer(8)];
    policy.calls = [0; 3];
    assert_eq!(
        registry.write_named_selected_authorized_atomic(
            &mut model,
            name,
            7,
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
            &mut policy,
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::AccessDenied { index: Some(1) }
        ))
    );
    assert_eq!(policy.calls, [1, 1, 2]);
    assert_eq!(
        model.get(names[0]).unwrap().value().unwrap(),
        BorrowedData::Integer(1)
    );
    assert_eq!(
        model.get(names[1]).unwrap().value().unwrap(),
        BorrowedData::Integer(2)
    );
    policy.calls = [0; 3];
    assert!(
        registry
            .write_named_selected_authorized_atomic(
                &mut model,
                name,
                7,
                BorrowedDataValues::from_slice(&proposed[..1]),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut policy,
            )
            .is_err()
    );
    assert_eq!(policy.calls, [0; 3]);
    policy.deny_member = None;
    registry
        .write_named_selected_authorized_atomic(
            &mut model,
            name,
            7,
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
            &mut policy,
        )
        .unwrap();
    assert_eq!(policy.calls, [1, 1, 2]);
    assert_eq!(
        model.get(names[0]).unwrap().value().unwrap(),
        BorrowedData::Integer(8)
    );
    assert_eq!(
        model.get(names[1]).unwrap().value().unwrap(),
        BorrowedData::Integer(9)
    );
    policy.calls = [0; 3];
    let length = registry
        .encode_named_read_response_authorized_into(
            &model,
            name,
            7,
            1,
            CallerMmsReadLimits::default(),
            &mut policy,
            &mut output,
        )
        .unwrap();
    assert_eq!(policy.calls, [1, 1, 2]);
    assert_eq!(&output[length..], &[0x55; 128][length..]);
    assert_eq!(
        registry
            .get(name, 7)
            .unwrap()
            .unwrap()
            .definition
            .variables
            .len(),
        2
    );
}
#[test]
fn bound_definition_named_read_write_and_result_lifetimes() {
    let (mut a, mut b) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55]);
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), true),
        CallerMmsVariable::new(names[1], value(&mut b), true),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let name = ObjectName::AssociationSpecific(b"set");
    let members = [names[1], names[0]];
    registry
        .define_bound(
            &model,
            BorrowedNamedVariableList {
                name,
                variables: BorrowedVariables::from_names(&members),
            },
            Some(7),
            true,
        )
        .unwrap();
    {
        let mut results = [BorrowedAccessResult::Failure(3); 3];
        assert_eq!(
            registry.read_named_into(&model, name, 8, &mut results),
            Err(CallerNamedListError::NotFound)
        );
        assert_eq!(results, [BorrowedAccessResult::Failure(3); 3]);
        assert_eq!(
            registry.read_named_into(&model, name, 7, &mut results[..1]),
            Err(CallerNamedListError::Model(
                CallerMmsModelError::ResultStorage { required: 2 }
            ))
        );
        assert_eq!(results, [BorrowedAccessResult::Failure(3); 3]);
        assert_eq!(
            registry
                .read_named_into(&model, name, 7, &mut results)
                .unwrap(),
            2
        );
        assert_eq!(
            results,
            [
                BorrowedAccessResult::Success(BorrowedData::Integer(2)),
                BorrowedAccessResult::Success(BorrowedData::Integer(1)),
                BorrowedAccessResult::Failure(3)
            ]
        );
    }
    let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
    registry
        .write_named_atomic(&mut model, name, 7, BorrowedDataValues::from_slice(&values))
        .unwrap();
    assert_eq!(
        model.get(names[0]).unwrap().value().unwrap(),
        BorrowedData::Integer(8)
    );
    assert_eq!(
        model.get(names[1]).unwrap().value().unwrap(),
        BorrowedData::Integer(7)
    );
    let mut results = [BorrowedAccessResult::Failure(3); 2];
    registry
        .read_named_into(&model, name, 7, &mut results)
        .unwrap();
    registry.remove(name, 7).unwrap();
    assert_eq!(
        results[0],
        BorrowedAccessResult::Success(BorrowedData::Integer(7))
    );
    assert_eq!(
        results[1],
        BorrowedAccessResult::Success(BorrowedData::Integer(8))
    );
}
#[test]
fn invalid_binding_and_late_read_failure_leave_outputs_unchanged() {
    let mut bytes = [0x85, 1, 1, 0x55];
    let name = ObjectName::VmdSpecific(b"a");
    let mut rows = [CallerMmsVariable::new(name, value(&mut bytes), false)];
    let model = CallerMmsModel::attach(
        &mut rows,
        CallerMmsModelLimits {
            max_read_items: 2,
            ..CallerMmsModelLimits::default()
        },
    )
    .unwrap();
    let mut storage = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut storage)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let missing = [name, ObjectName::VmdSpecific(b"missing")];
    let list = ObjectName::AssociationSpecific(b"set");
    assert!(matches!(
        registry.define_bound(
            &model,
            BorrowedNamedVariableList {
                name: list,
                variables: BorrowedVariables::from_names(&missing)
            },
            Some(7),
            true
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::UnknownObject(1)
        ))
    ));
    assert!(registry.is_empty());
    let mut output = [BorrowedAccessResult::Failure(3); 3];
    assert!(
        model
            .read_into(BorrowedVariables::from_names(&missing), &mut output)
            .is_err()
    );
    assert_eq!(output, [BorrowedAccessResult::Failure(3); 3]);
    let repeated = [name; 3];
    assert!(
        model
            .read_into(BorrowedVariables::from_names(&repeated), &mut output)
            .is_err()
    );
    assert_eq!(output, [BorrowedAccessResult::Failure(3); 3]);
    let variables = [BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::AllElements,
        )),
    }];
    assert_eq!(
        registry.define_bound(
            &model,
            BorrowedNamedVariableList {
                name: list,
                variables: BorrowedVariables::from_slice(&variables)
            },
            Some(7),
            true
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::Selection {
                index: 0,
                step: 0,
                reason: CallerMmsSelectionFailure::ExpectedArray
            }
        ))
    );
    assert!(registry.is_empty());
    assert_eq!(
        model.read_into(BorrowedVariables::from_slice(&variables), &mut output),
        Err(CallerMmsModelError::Selection {
            index: 0,
            step: 0,
            reason: CallerMmsSelectionFailure::ExpectedArray
        })
    );
    assert_eq!(output, [BorrowedAccessResult::Failure(3); 3]);
    let _ = registry.into_slots();
    let [slot] = slots;
    assert_eq!(slot.into_storage().0, &[0x55; 128]);
}
#[test]
fn named_write_count_duplicates_read_only_and_late_capacity_are_atomic() {
    let (mut a, mut b, mut c) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55], [0x85, 1, 3, 0x55]);
    let names = [
        ObjectName::VmdSpecific(b"a"),
        ObjectName::VmdSpecific(b"b"),
        ObjectName::VmdSpecific(b"c"),
    ];
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), true),
        CallerMmsVariable::new(names[1], value(&mut b), true),
        CallerMmsVariable::new(names[2], value(&mut c), false),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
    let two = BorrowedVariables::from_names(&names[..2]);
    assert_eq!(
        model.write_variables_atomic(two, BorrowedDataValues::from_slice(&values[..1])),
        Err(CallerMmsModelError::ValueCount {
            expected: 2,
            actual: 1
        })
    );
    let repeated = [names[0]; 2];
    assert_eq!(
        model.write_variables_atomic(
            BorrowedVariables::from_names(&repeated),
            BorrowedDataValues::from_slice(&values)
        ),
        Err(CallerMmsModelError::Duplicate {
            first: 0,
            second: 1
        })
    );
    let read_only = [names[0], names[2]];
    assert_eq!(
        model.write_variables_atomic(
            BorrowedVariables::from_names(&read_only),
            BorrowedDataValues::from_slice(&values)
        ),
        Err(CallerMmsModelError::ReadOnly(1))
    );
    let late = [
        BorrowedData::Integer(7),
        BorrowedData::OctetString(b"large"),
    ];
    assert!(
        model
            .write_variables_atomic(two, BorrowedDataValues::from_slice(&late))
            .is_err()
    );
    let late = [BorrowedData::Integer(7), BorrowedData::UtcTime(&[0; 7])];
    assert!(
        model
            .write_variables_atomic(two, BorrowedDataValues::from_slice(&late))
            .is_err()
    );
    for (index, name) in names.into_iter().enumerate() {
        assert_eq!(
            model.get(name).unwrap().encoded(),
            &[0x85, 1, u8::try_from(index + 1).unwrap()]
        );
    }
    let mut results = [BorrowedAccessResult::Failure(3); 2];
    model
        .read_into(BorrowedVariables::from_names(&repeated), &mut results)
        .unwrap();
    assert_eq!(
        results,
        [BorrowedAccessResult::Success(BorrowedData::Integer(1)); 2]
    );
}
