//! Retired generations and distinct original/staging capacity are commit preconditions.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original private generation metadata through retirement, migration and admission refusal"
)]
use super::*;
use crate::{
    data::DataLimits,
    server::*,
    variable_access::{BorrowedVariables, ObjectName},
};
#[test]
fn exhausted_replacement_and_removed_slot_reuse_never_wrap_or_partially_remove() {
    let mut value_bytes = [0x83, 1, 0];
    let value = CallerMmsValue::attach(
        &mut value_bytes,
        3,
        None,
        DataLimits::default(),
        crate::variable_access::type_description::TypeLimits::default(),
    )
    .unwrap();
    let member = ObjectName::VmdSpecific(b"x");
    let mut rows = [CallerMmsVariable::new(member, value, true)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut bytes = [0x55; 64];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(55).unwrap();
    let members = [member];
    let original = BorrowedNamedVariableList {
        name: ObjectName::VmdSpecific(b"a"),
        variables: BorrowedVariables::from_names(&members),
    };
    registry.define(original, None, false).unwrap();
    registry.slots[0].generation = u64::MAX;
    let expected = registry.identity(original.name, 0).unwrap();
    let mut scratch = [[0; 256]; 2];
    let mut work = scratch
        .each_mut()
        .map(|b| CallerNamedListUpdateSlot::new(b));
    let replacement = CallerNamedListUpdate::Replace {
        expected,
        association: 0,
        definition: original,
        owner: None,
        deletable: false,
    };
    assert!(matches!(
        registry.prepare_update_batch(
            &model,
            &[replacement],
            CallerMmsReadLimits::default(),
            2,
            &mut work
        ),
        Err(CallerNamedListBatchError::Generation { slot: 0 })
    ));
    let updates = [
        CallerNamedListUpdate::Remove {
            expected,
            association: 0,
        },
        CallerNamedListUpdate::Define {
            definition: original,
            owner: None,
            deletable: false,
        },
    ];
    assert!(
        registry
            .prepare_update_batch(
                &model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work
            )
            .is_err()
    );
    assert_eq!(registry.identity(original.name, 0).unwrap(), expected);
    let mut out = [Some(expected)];
    registry
        .prepare_update_batch(
            &model,
            &updates[..1],
            CallerMmsReadLimits::default(),
            2,
            &mut work,
        )
        .unwrap()
        .commit_into(&mut out)
        .unwrap();
    assert_eq!(out, [None]);
    assert!(registry.is_empty());
    assert_eq!(registry.slots[0].generation, u64::MAX);
    assert!(
        registry
            .prepare_update_batch(
                &model,
                &updates[1..],
                CallerMmsReadLimits::default(),
                2,
                &mut work
            )
            .is_err()
    );
}

#[test]
fn exhausted_original_migrates_to_fresh_slot_without_reusing_or_wrapping_old_identity() {
    let mut bytes = [0x83, 1, 0];
    let value = CallerMmsValue::attach(
        &mut bytes,
        3,
        None,
        DataLimits::default(),
        crate::variable_access::type_description::TypeLimits::default(),
    )
    .unwrap();
    let name = ObjectName::VmdSpecific(b"x");
    let mut rows = [CallerMmsVariable::new(name, value, true)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut bytes = [[0; 64]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(56).unwrap();
    let names = [name];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::VmdSpecific(b"set"),
        variables: BorrowedVariables::from_names(&names),
    };
    registry.define(definition, None, false).unwrap();
    registry.slots[0].generation = u64::MAX;
    let original = registry.identity(definition.name, 0).unwrap();
    let update = CallerNamedListUpdate::Replace {
        expected: original,
        association: 0,
        definition,
        owner: None,
        deletable: false,
    };
    let mut bytes = [0; 64];
    let mut work = [CallerNamedListUpdateSlot::new(&mut bytes)];
    let batch = registry
        .prepare_update_batch(
            &model,
            &[update],
            CallerMmsReadLimits::default(),
            1,
            &mut work,
        )
        .unwrap();
    let next = batch.identity_at(0).unwrap().unwrap();
    assert_eq!((next.slot, next.generation), (1, 1));
    let mut out = [None];
    batch.commit_into(&mut out).unwrap();
    assert_eq!(registry.identity(definition.name, 0).unwrap(), next);
    assert!(registry.bind(original, 0).is_err());
    assert_eq!(
        (registry.slots[0].length, registry.slots[0].generation),
        (0, u64::MAX)
    );
}
