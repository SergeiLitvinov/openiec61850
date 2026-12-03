//! Caller-owned protected directories, exact byte budgets and whole-scan compatibility.
use openiec61850_mms::{server::*, services::*, variable_access::*};
#[derive(Default)]
struct Policy {
    requests: usize,
    entries: usize,
    permit: bool,
    hide_all: bool,
}
impl CallerNamedListDirectoryPolicy for Policy {
    fn authorize_directory(&mut self, _: CallerNamedListDirectoryRequest<'_>) -> bool {
        self.requests += 1;
        self.permit
    }
    fn authorize_directory_entry(&mut self, r: CallerNamedListDirectoryEntryAccess<'_>) -> bool {
        assert!(r.list.owner.is_none_or(|owner| owner == r.association));
        self.entries += 1;
        !self.hide_all
            && r.list.definition.name
                != ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"hidden",
                }
    }
}
fn add(registry: &mut CallerNamedListRegistry<'_, '_>, name: ObjectName<'_>, owner: Option<u64>) {
    let members = [ObjectName::VmdSpecific(b"x")];
    registry
        .define(
            BorrowedNamedVariableList {
                name,
                variables: BorrowedVariables::from_names(&members),
            },
            owner,
            true,
        )
        .unwrap();
}
fn request(scope: ObjectScope<'_>) -> CallerNamedListDirectoryRequest<'_> {
    CallerNamedListDirectoryRequest {
        invoke_id: 129,
        query: GetNameListRequest {
            object_class: ObjectClass::NamedVariableList,
            object_scope: scope,
            continue_after: None,
        },
        association: 7,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one retained registry verifies all three scopes, isolation, hidden names and complete scan consumption"
)]
fn scoped_owner_filtered_hidden_names_and_pagination_match_caller_scan() {
    let mut storage = [[0x55; 256]; 8];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    for name in [b"z".as_slice(), b"a", b"hidden"] {
        add(
            &mut registry,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: name,
            },
            None,
        );
    }
    add(
        &mut registry,
        ObjectName::DomainSpecific {
            domain_id: b"LD1",
            item_id: b"other",
        },
        None,
    );
    add(
        &mut registry,
        ObjectName::AssociationSpecific(b"shared"),
        Some(7),
    );
    add(
        &mut registry,
        ObjectName::AssociationSpecific(b"shared"),
        Some(8),
    );
    add(
        &mut registry,
        ObjectName::AssociationSpecific(b"foreign"),
        Some(8),
    );
    add(&mut registry, ObjectName::VmdSpecific(b"top"), None);
    let mut workspace = [0usize; 8];
    let mut policy = Policy {
        permit: true,
        ..Policy::default()
    };
    let limits = CallerNamedListDirectoryLimits {
        page: NameListLimits {
            max_identifiers: 1,
            ..NameListLimits::default()
        },
        ..CallerNamedListDirectoryLimits::default()
    };
    let mut output = [0x66; 256];
    let mut scan_slots = [CallerNameListSlot::EMPTY; 2];
    let mut scan_bytes = [0x77; 8];
    let mut scan = CallerNameListScan::new(
        ObjectClass::NamedVariableList,
        ObjectScope::DomainSpecific(b"LD0"),
        CallerNameListScanLimits {
            max_identifiers: 2,
            max_name_bytes: 8,
            ..CallerNameListScanLimits::default()
        },
        50,
        &mut scan_slots,
        &mut scan_bytes,
    )
    .unwrap();
    for id in [127, 128] {
        let query = scan.request(1).unwrap();
        let n = registry
            .encode_directory_response_authorized_into(
                CallerNamedListDirectoryRequest {
                    invoke_id: id,
                    query,
                    association: 7,
                },
                limits,
                &mut policy,
                &mut workspace,
                &mut output,
            )
            .unwrap();
        assert!(output[n..].iter().all(|byte| *byte == 0x66));
        scan.accept_response(id, 1, &output[..n]).unwrap();
        if id == 127 {
            registry
                .remove(
                    ObjectName::DomainSpecific {
                        domain_id: b"LD0",
                        item_id: b"a",
                    },
                    7,
                )
                .unwrap();
        }
        output.fill(0x66);
    }
    assert_eq!(scan.state(), CallerNameListScanState::Complete);
    assert_eq!(scan.identifier(0).unwrap(), b"a");
    assert_eq!(scan.identifier(1).unwrap(), b"z");
    for (scope, expected) in [
        (ObjectScope::VmdSpecific, b"top".as_slice()),
        (ObjectScope::AssociationSpecific, b"shared"),
        (ObjectScope::DomainSpecific(b"LD1"), b"other"),
    ] {
        let n = registry
            .encode_directory_response_authorized_into(
                request(scope),
                limits,
                &mut policy,
                &mut workspace,
                &mut output,
            )
            .unwrap();
        let (_, page) = decode_get_name_list_response_borrowed_with_limits(
            &output[..n],
            NameListLimits::default(),
        )
        .unwrap();
        assert_eq!(page.identifiers.iter().next(), Some(expected));
        assert_eq!(page.identifiers.len(), 1);
        assert!(!page.more_follows);
    }
    let n = registry
        .encode_directory_response_authorized_into(
            request(ObjectScope::DomainSpecific(b"missing")),
            limits,
            &mut policy,
            &mut workspace,
            &mut output,
        )
        .unwrap();
    let (_, page) =
        decode_get_name_list_response_borrowed_with_limits(&output[..n], NameListLimits::default())
            .unwrap();
    assert!(page.identifiers.is_empty());
    assert!(!page.more_follows);
    assert_eq!(registry.len(), 7);
}
#[test]
fn full_ber_budget_fits_largest_prefix_across_length_and_invoke_boundaries() {
    let mut storage = [[0x55; 256]; 3];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let names = [[b'a'; 120], [b'b'; 120], [b'c'; 120]];
    for name in &names {
        add(&mut registry, ObjectName::VmdSpecific(name), None);
    }
    let mut workspace = [0usize; 3];
    for id in [127, 128, u32::MAX] {
        for budget in [128, 140, 255, 256, 280, 512] {
            let mut policy = Policy {
                permit: true,
                ..Policy::default()
            };
            let mut r = request(ObjectScope::VmdSpecific);
            r.invoke_id = id;
            let mut output = [0x66; 512];
            let limits = CallerNamedListDirectoryLimits {
                max_response_bytes: budget,
                ..CallerNamedListDirectoryLimits::default()
            };
            match registry.encode_directory_response_authorized_into(
                r,
                limits,
                &mut policy,
                &mut workspace,
                &mut output,
            ) {
                Ok(n) => {
                    assert!(n <= budget);
                    assert!(output[n..].iter().all(|byte| *byte == 0x66));
                    let (_, page) = decode_get_name_list_response_borrowed_with_limits(
                        &output[..n],
                        NameListLimits::default(),
                    )
                    .unwrap();
                    let count = page.identifiers.len();
                    assert!(count > 0);
                    assert_eq!(page.more_follows, count < 3);
                    if count < 3 {
                        let mut trial = [0; 512];
                        let refs = names.each_ref().map(<[u8; 120]>::as_slice);
                        let next = encode_get_name_list_response_into(
                            id,
                            &refs[..=count],
                            count + 1 < 3,
                            &mut trial,
                        )
                        .unwrap();
                        assert!(next > budget);
                    }
                }
                Err(CallerNamedListDirectoryError::Service(
                    ServiceError::ResourceLimitExceeded { .. },
                )) => {
                    assert_eq!(output, [0x66; 512]);
                    let mut trial = [0; 512];
                    assert!(
                        encode_get_name_list_response_into(id, &[&names[0]], true, &mut trial)
                            .unwrap()
                            > budget
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert_eq!(registry.total_members(), 3);
}
#[test]
fn preflight_and_denial_preserve_output_registry_and_callback_order() {
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    add(&mut registry, ObjectName::VmdSpecific(b"abc"), None);
    let mut workspace = [0usize; 1];
    let mut output = [0x66; 128];
    let mut policy = Policy::default();
    let r = request(ObjectScope::VmdSpecific);
    let limits = CallerNamedListDirectoryLimits::default();
    assert!(matches!(
        registry.encode_directory_response_authorized_into(
            r,
            limits,
            &mut policy,
            &mut [],
            &mut output
        ),
        Err(CallerNamedListDirectoryError::Workspace { required: 1 })
    ));
    assert!(
        registry
            .encode_directory_response_authorized_into(
                r,
                limits,
                &mut policy,
                &mut workspace,
                &mut output[..1]
            )
            .is_err()
    );
    assert_eq!(policy.requests, 0);
    assert_eq!(
        registry.encode_directory_response_authorized_into(
            r,
            limits,
            &mut policy,
            &mut workspace,
            &mut output
        ),
        Err(CallerNamedListDirectoryError::AccessDenied)
    );
    assert_eq!(policy.requests, 1);
    assert_eq!(policy.entries, 0);
    assert_eq!(output, [0x66; 128]);
    policy.permit = true;
    policy.hide_all = true;
    let n = registry
        .encode_directory_response_authorized_into(
            r,
            limits,
            &mut policy,
            &mut workspace,
            &mut output,
        )
        .unwrap();
    let (_, page) =
        decode_get_name_list_response_borrowed_with_limits(&output[..n], NameListLimits::default())
            .unwrap();
    assert!(page.identifiers.is_empty());
    assert!(!page.more_follows);
    assert_eq!(policy.entries, 1);
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry
            .get(ObjectName::VmdSpecific(b"abc"), 7)
            .unwrap()
            .unwrap()
            .definition
            .variables
            .len(),
        1
    );
}

#[test]
fn comparison_budget_preserves_registry_and_index_scratch_reuses_mutated_slots() {
    let mut storage = [[0x55; 128]; 3];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    for name in [b"a".as_slice(), b"z", b"m"] {
        add(&mut registry, ObjectName::VmdSpecific(name), None);
    }
    let mut workspace = [usize::MAX; 3];
    let mut output = [0x66; 128];
    let mut policy = Policy {
        permit: true,
        ..Policy::default()
    };
    let tight = CallerNamedListDirectoryLimits {
        max_name_comparisons: 1,
        ..CallerNamedListDirectoryLimits::default()
    };
    assert!(matches!(
        registry.encode_directory_response_authorized_into(
            request(ObjectScope::VmdSpecific),
            tight,
            &mut policy,
            &mut workspace,
            &mut output
        ),
        Err(CallerNamedListDirectoryError::Service(
            ServiceError::ResourceLimitExceeded {
                resource: "caller directory comparisons",
                limit: 1
            }
        ))
    ));
    assert_eq!(output, [0x66; 128]);
    assert_eq!(registry.len(), 3);
    registry.remove(ObjectName::VmdSpecific(b"z"), 7).unwrap();
    add(&mut registry, ObjectName::VmdSpecific(b"b"), None);
    let n = registry
        .encode_directory_response_authorized_into(
            request(ObjectScope::VmdSpecific),
            CallerNamedListDirectoryLimits::default(),
            &mut policy,
            &mut workspace,
            &mut output,
        )
        .unwrap();
    let (_, page) =
        decode_get_name_list_response_borrowed_with_limits(&output[..n], NameListLimits::default())
            .unwrap();
    let mut names = page.identifiers.iter();
    assert_eq!(names.next(), Some(b"a".as_slice()));
    assert_eq!(names.next(), Some(b"b".as_slice()));
    assert_eq!(names.next(), Some(b"m".as_slice()));
    assert_eq!(names.next(), None);
    assert!(!page.more_follows);
}
