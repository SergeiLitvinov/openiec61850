//! Caller-memory retained named definitions, ownership visibility and atomic quotas.
use openiec61850_mms::{server::*, variable_access::*};
#[path = "caller_named_lists/batch.rs"]
mod batch;
#[path = "caller_named_lists/identity.rs"]
mod identity;
#[path = "caller_named_lists/lcb_batch.rs"]
mod lcb_batch;
#[path = "caller_named_lists/producers.rs"]
mod producers;
#[path = "caller_named_lists/replacement.rs"]
mod replacement;
fn definition<'a>(
    name: ObjectName<'a>,
    members: &'a [ObjectName<'a>],
) -> BorrowedNamedVariableList<'a> {
    BorrowedNamedVariableList {
        name,
        variables: BorrowedVariables::from_names(members),
    }
}
#[test]
fn association_visibility_deletion_and_disconnect_keep_global_definitions() {
    let (mut a, mut b, mut c) = ([0x55; 128], [0x55; 128], [0x55; 128]);
    let mut slots = [
        CallerNamedListSlot::new(&mut a),
        CallerNamedListSlot::new(&mut b),
        CallerNamedListSlot::new(&mut c),
    ];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::VmdSpecific(b"x")];
    let aa = ObjectName::AssociationSpecific(b"set");
    let global = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"set",
    };
    registry
        .define(definition(global, &members), None, false)
        .unwrap();
    registry
        .define(definition(aa, &members), Some(0), true)
        .unwrap();
    registry
        .define(definition(aa, &members), Some(2), false)
        .unwrap();
    assert_eq!(registry.visible(0).map(Result::unwrap).count(), 2);
    assert_eq!(registry.visible(2).map(Result::unwrap).count(), 2);
    assert_eq!(registry.visible(99).map(Result::unwrap).count(), 1);
    assert_eq!(
        registry.define(definition(global, &members), Some(7), false),
        Err(CallerNamedListError::InvalidOwner)
    );
    assert_eq!(registry.len(), 3);
    assert_eq!(registry.total_members(), 3);
    assert!(!registry.is_empty());
    assert!(registry.get(global, 99).unwrap().is_some());
    assert_eq!(registry.get(aa, 0).unwrap().unwrap().owner, Some(0));
    assert_eq!(registry.get(aa, 2).unwrap().unwrap().owner, Some(2));
    assert!(registry.get(aa, 99).unwrap().is_none());
    assert_eq!(registry.remove(aa, 99), Err(CallerNamedListError::NotFound));
    assert_eq!(
        registry.remove(aa, 2),
        Err(CallerNamedListError::NotDeletable)
    );
    assert_eq!(
        registry.remove(global, 0),
        Err(CallerNamedListError::NotDeletable)
    );
    registry.remove(aa, 0).unwrap();
    assert!(registry.get(aa, 0).unwrap().is_none());
    assert!(registry.get(aa, 2).unwrap().is_some());
    assert_eq!(registry.clear_association(2), 1);
    assert_eq!(registry.clear_association(2), 0);
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.total_members(), 1);
    assert!(registry.get(global, 2).unwrap().is_some());
}
#[test]
fn retained_selection_is_independent_of_input_and_small_slots_are_skipped() {
    let (mut small, mut bytes) = ([0x55; 8], [0x55; 256]);
    let mut slots = [
        CallerNamedListSlot::new(&mut small),
        CallerNamedListSlot::new(&mut bytes),
    ];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let steps = [
        AlternateAccessStep::Component(b"mag"),
        AlternateAccessStep::Index(0),
    ];
    let variables = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"MMXU1$MX$A",
        },
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&steps),
        )),
    }];
    let expected = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"set"),
        variables: BorrowedVariables::from_slice(&variables),
    };
    let mut input = [0; 256];
    let length = encode_define_named_variable_list_request_into(
        123,
        expected,
        VariableAccessLimits::default(),
        &mut input,
    )
    .unwrap();
    let decoded = decode_define_named_variable_list_request_borrowed(
        &input[..length],
        VariableAccessLimits::default(),
    )
    .unwrap()
    .1;
    assert_eq!(registry.define(decoded, Some(7), true).unwrap(), 1);
    input.fill(0);
    let retained = registry.get(expected.name, 7).unwrap().unwrap();
    assert_eq!(retained.definition, expected);
    let mut output = [0; 256];
    let length = encode_get_named_variable_list_attributes_response_into(
        7,
        retained.attributes(),
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    let attributes = decode_get_named_variable_list_attributes_response_borrowed(
        &output[..length],
        VariableAccessLimits::default(),
    )
    .unwrap()
    .1;
    assert_eq!(attributes, retained.attributes());
    let _ = registry.into_slots();
    let [small, large] = slots;
    let (small, length) = small.into_storage();
    assert_eq!(length, 0);
    assert_eq!(small, &[0x55; 8]);
    let (bytes, length) = large.into_storage();
    assert!(length > 8);
    assert!(bytes[length..].iter().all(|byte| *byte == 0x55));
}
#[test]
fn failed_definitions_preserve_active_and_inactive_storage() {
    for case in 0..9 {
        let (mut a, mut b) = ([0x55; 128], [0x55; 128]);
        let capacity = if case == 8 { 8 } else { 128 };
        let mut slots = [
            CallerNamedListSlot::new(&mut a),
            CallerNamedListSlot::new(&mut b[..capacity]),
        ];
        let limits = CallerNamedListLimits {
            max_lists: if case == 3 { 1 } else { 4 },
            max_per_association: if case == 4 { 0 } else { 2 },
            max_total_members: if case == 5 { 1 } else { 8 },
            max_definition_bytes: if case == 6 { 32 } else { 256 },
            definitions: VariableAccessLimits {
                max_items: 1,
                ..VariableAccessLimits::default()
            },
        };
        let mut registry = CallerNamedListRegistry::attach(&mut slots, limits).unwrap();
        let members = [ObjectName::VmdSpecific(b"x")];
        let initial = ObjectName::VmdSpecific(b"s");
        registry
            .define(definition(initial, &members), None, true)
            .unwrap();
        let mut encoded = [0; 128];
        let initial_length = encode_define_named_variable_list_request_into(
            0,
            definition(initial, &members),
            limits.definitions,
            &mut encoded,
        )
        .unwrap();
        let aa = ObjectName::AssociationSpecific(if case == 6 {
            b"this_name_is_longer_than_the_byte_budget"
        } else {
            b"new"
        });
        let two = [ObjectName::VmdSpecific(b"x"), ObjectName::VmdSpecific(b"y")];
        let bad = [ObjectName::VmdSpecific(b"bad\n")];
        let (new, owner) = match case {
            0 => (definition(initial, &members), None),
            1 => (definition(aa, &members), None),
            2 => (definition(aa, &bad), Some(7)),
            7 => (definition(aa, &two), Some(7)),
            _ => (definition(aa, &members), Some(7)),
        };
        assert!(registry.define(new, owner, true).is_err());
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.total_members(), 1);
        assert_eq!(
            registry.get(initial, 0).unwrap().unwrap().definition,
            definition(initial, &members)
        );
        let _ = registry.into_slots();
        let [active, unused] = slots;
        let (bytes, length) = active.into_storage();
        assert_eq!(length, initial_length);
        assert_eq!(&bytes[..length], &encoded[..length]);
        assert!(bytes[length..].iter().all(|byte| *byte == 0x55));
        let (bytes, length) = unused.into_storage();
        assert_eq!(length, 0);
        assert!(bytes.iter().all(|byte| *byte == 0x55));
    }
}
#[test]
fn detach_reattach_and_failed_strict_attach_preserve_metadata() {
    let (mut a, mut b) = ([0x55; 128], [0x55; 128]);
    let mut slots = [
        CallerNamedListSlot::new(&mut a),
        CallerNamedListSlot::new(&mut b),
    ];
    let pointer = slots.as_ptr();
    let limits = CallerNamedListLimits::default();
    let mut registry = CallerNamedListRegistry::attach(&mut slots, limits).unwrap();
    let members = [ObjectName::VmdSpecific(b"x")];
    let name = ObjectName::AssociationSpecific(b"set");
    registry
        .define(definition(name, &members), Some(9), true)
        .unwrap();
    let recovered = registry.into_slots();
    let failure = CallerNamedListRegistry::attach(
        recovered,
        CallerNamedListLimits {
            max_total_members: 0,
            ..limits
        },
    )
    .unwrap_err();
    assert_eq!(
        failure.error(),
        &CallerNamedListError::Limit {
            resource: "total members",
            maximum: 0
        }
    );
    let (recovered, _) = failure.into_parts();
    assert_eq!(recovered.as_ptr(), pointer);
    let mut registry = CallerNamedListRegistry::attach(recovered, limits).unwrap();
    assert_eq!(
        registry.get(name, 9).unwrap().unwrap().definition,
        definition(name, &members)
    );
    assert_eq!(registry.get(name, 9).unwrap().unwrap().owner, Some(9));
    registry.remove(name, 9).unwrap();
    assert!(registry.is_empty());
    assert_eq!(registry.total_members(), 0);
    registry
        .define(definition(name, &members), Some(10), false)
        .unwrap();
    assert!(registry.get(name, 9).unwrap().is_none());
    assert!(!registry.get(name, 10).unwrap().unwrap().deletable);
}
