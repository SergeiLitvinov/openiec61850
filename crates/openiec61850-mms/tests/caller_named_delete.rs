//! Local deletion selection, counters and all-slot failure atomicity without alloc.
use openiec61850_mms::{server::*, variable_access::*};

fn request(scope: DeleteScope) -> BorrowedDeleteNamedVariableListRequest<'static> {
    BorrowedDeleteNamedVariableListRequest {
        scope,
        ..Default::default()
    }
}
fn counters(matched: u32, deleted: u32) -> DeleteNamedVariableListResponse {
    DeleteNamedVariableListResponse {
        number_matched: matched,
        number_deleted: deleted,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "All four Delete scopes share retained slots and verify their complete byte preservation"
)]
fn delete_scopes_preserve_owner_protected_lists_and_all_bytes() {
    let mut bytes = [[0x55; 128]; 6];
    let mut slots = bytes
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::VmdSpecific(b"value")];
    let names = [
        ObjectName::AssociationSpecific(b"set"),
        ObjectName::AssociationSpecific(b"set"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"a",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD1",
            item_id: b"a",
        },
        ObjectName::VmdSpecific(b"protected"),
        ObjectName::VmdSpecific(b"deletable"),
    ];
    for (index, name) in names.into_iter().enumerate() {
        registry
            .define(
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_names(&members),
                },
                match index {
                    0 => Some(7),
                    1 => Some(8),
                    _ => None,
                },
                index != 4,
            )
            .unwrap();
    }
    let targets = [
        names[4],
        names[5],
        names[5],
        ObjectName::VmdSpecific(b"missing"),
    ];
    let specific = BorrowedDeleteNamedVariableListRequest {
        names: BorrowedObjectNames::from_slice(&targets),
        ..Default::default()
    };
    assert_eq!(
        registry.preview_delete(specific, 7).unwrap(),
        counters(2, 1)
    );
    assert_eq!(registry.len(), 6);
    assert_eq!(registry.delete(specific, 7).unwrap(), counters(2, 1));
    assert_eq!(
        registry.delete(request(DeleteScope::Vmd), 7).unwrap(),
        counters(1, 0)
    );
    assert_eq!(
        registry
            .delete(request(DeleteScope::Association), 7)
            .unwrap(),
        counters(1, 1)
    );
    assert!(registry.get(names[0], 7).unwrap().is_none());
    assert!(registry.get(names[1], 8).unwrap().is_some());
    let domain = BorrowedDeleteNamedVariableListRequest {
        domain: Some(b"LD0"),
        ..request(DeleteScope::Domain)
    };
    assert_eq!(registry.delete(domain, 7).unwrap(), counters(1, 1));
    assert!(registry.get(names[3], 7).unwrap().is_some());
    assert_eq!(registry.delete(domain, 7).unwrap(), counters(0, 0));
    assert_eq!(registry.len(), 3);
    let registry =
        CallerNamedListRegistry::attach(registry.into_slots(), CallerNamedListLimits::default())
            .unwrap();
    assert_eq!(registry.total_members(), 3);
    let _ = registry.into_slots();
    for (index, slot) in slots.into_iter().enumerate() {
        let (bytes, used) = slot.into_storage();
        let mut expected = [0x55; 128];
        let length = encode_define_named_variable_list_request_into(
            0,
            BorrowedNamedVariableList {
                name: names[index],
                variables: BorrowedVariables::from_names(&members),
            },
            VariableAccessLimits::default(),
            &mut expected,
        )
        .unwrap();
        assert_eq!(bytes, &expected);
        assert_eq!(
            used,
            if matches!(index, 1 | 3 | 4) {
                length
            } else {
                0
            }
        );
    }
}
#[test]
fn invalid_late_names_combinations_and_quota_preserve_active_slots() {
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry = CallerNamedListRegistry::attach(
        &mut slots,
        CallerNamedListLimits {
            definitions: VariableAccessLimits {
                max_items: 2,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let name = ObjectName::VmdSpecific(b"set");
    let members = [ObjectName::VmdSpecific(b"value")];
    registry
        .define(
            BorrowedNamedVariableList {
                name,
                variables: BorrowedVariables::from_names(&members),
            },
            None,
            true,
        )
        .unwrap();
    let oversized = [b'x'; 257];
    let bad = [name, ObjectName::VmdSpecific(&oversized)];
    let too_many = [name; 3];
    let requests = [
        BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&bad),
            ..Default::default()
        },
        BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&too_many),
            ..Default::default()
        },
        request(DeleteScope::Domain),
        BorrowedDeleteNamedVariableListRequest {
            domain: Some(b"LD0"),
            ..Default::default()
        },
        BorrowedDeleteNamedVariableListRequest {
            scope: DeleteScope::Vmd,
            names: BorrowedObjectNames::from_slice(&members),
            domain: None,
        },
    ];
    for input in requests {
        assert!(registry.preview_delete(input, 7).is_err());
        assert!(registry.delete(input, 7).is_err());
        assert_eq!(registry.len(), 1);
        assert!(registry.get(name, 7).unwrap().is_some());
    }
    assert_eq!(
        registry.delete(request(DeleteScope::Specific), 7).unwrap(),
        counters(0, 0)
    );
    let _ = registry.into_slots();
    let [slot] = slots;
    let (bytes, used) = slot.into_storage();
    let mut expected = [0x55; 128];
    let length = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&members),
        },
        VariableAccessLimits::default(),
        &mut expected,
    )
    .unwrap();
    assert_eq!(used, length);
    assert_eq!(bytes, &expected);
}
