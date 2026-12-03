//! Protected definition admission and all-match deletion, with caller storage.
use openiec61850_mms::{server::*, variable_access::*};

#[derive(Default)]
struct Policy {
    attributes: usize,
    defines: usize,
    deletes: usize,
    matches: usize,
    permit: bool,
    deny_match: Option<usize>,
}
impl CallerNamedListManagementPolicy for Policy {
    fn authorize_attributes(&mut self, request: CallerNamedListAttributesAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        assert_eq!(request.list.owner, Some(7));
        assert!(request.encoded_size > 0);
        self.attributes += 1;
        self.permit
    }
    fn authorize_define(&mut self, request: CallerNamedListDefineAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        assert_eq!(request.owner, Some(7));
        assert_eq!(request.definition.variables.len(), 1);
        self.defines += 1;
        self.permit
    }
    fn authorize_delete(&mut self, request: CallerNamedListDeleteAccess<'_>) -> bool {
        assert_eq!(request.association, 7);
        assert_eq!(self.matches, 0);
        self.deletes += 1;
        self.permit
    }
    fn authorize_delete_match(&mut self, request: CallerNamedListDeleteMatch<'_>) -> bool {
        assert_eq!(request.index, self.matches);
        assert_eq!(request.association, 7);
        assert_eq!(request.list.deletable, request.index == 0);
        self.matches += 1;
        self.deny_match != Some(request.index)
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one retained selection fixture checks preflight, denied disclosure and exact allowed wire output"
)]
fn attribute_permission_preflights_visibility_limits_and_capacity_before_disclosure() {
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let variables = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"array",
        },
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(2),
        )),
    }];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"set"),
        variables: BorrowedVariables::from_slice(&variables),
    };
    registry.define(definition, Some(7), false).unwrap();
    let mut policy = Policy::default();
    let mut output = [0x66; 128];
    let limits = VariableAccessLimits::default();
    assert_eq!(
        registry.encode_attributes_response_authorized_into(
            129,
            definition.name,
            8,
            limits,
            &mut policy,
            &mut output
        ),
        Err(CallerNamedListError::NotFound)
    );
    assert!(
        registry
            .encode_attributes_response_authorized_into(
                129,
                definition.name,
                7,
                limits,
                &mut policy,
                &mut output[..1]
            )
            .is_err()
    );
    let tight = VariableAccessLimits {
        max_items: 0,
        ..limits
    };
    assert!(
        registry
            .encode_attributes_response_authorized_into(
                129,
                definition.name,
                7,
                tight,
                &mut policy,
                &mut output
            )
            .is_err()
    );
    assert_eq!(policy.attributes, 0);
    assert_eq!(output, [0x66; 128]);
    assert_eq!(
        registry.encode_attributes_response_authorized_into(
            129,
            definition.name,
            7,
            limits,
            &mut CallerNamedListManagementDenyAll,
            &mut output
        ),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    assert_eq!(
        registry.encode_attributes_response_authorized_into(
            129,
            definition.name,
            7,
            limits,
            &mut policy,
            &mut output
        ),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    assert_eq!(policy.attributes, 1);
    assert_eq!(output, [0x66; 128]);
    policy.permit = true;
    let length = registry
        .encode_attributes_response_authorized_into(
            129,
            definition.name,
            7,
            limits,
            &mut policy,
            &mut output,
        )
        .unwrap();
    assert_eq!(policy.attributes, 2);
    let mut expected = [0x66; 128];
    assert_eq!(
        encode_get_named_variable_list_attributes_response_into(
            129,
            registry
                .get(definition.name, 7)
                .unwrap()
                .unwrap()
                .attributes(),
            limits,
            &mut expected
        )
        .unwrap(),
        length
    );
    assert_eq!(output, expected);
    let (id, attributes) =
        decode_get_named_variable_list_attributes_response_borrowed(&output[..length], limits)
            .unwrap();
    assert_eq!(id, 129);
    assert!(!attributes.deletable);
    assert_eq!(attributes.variables.iter().next(), Some(variables[0]));
    assert_eq!(registry.len(), 1);
}
#[test]
fn projected_bound_define_checks_model_before_policy_and_empty_delete_requires_permission() {
    use openiec61850_mms::data::DataLimits;
    use openiec61850_mms::variable_access::type_description::TypeLimits;
    let mut value_bytes = [0x85, 1, 1];
    let value = CallerMmsValue::attach(
        &mut value_bytes,
        3,
        None,
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let member = ObjectName::VmdSpecific(b"value");
    let mut rows = [CallerMmsVariable::new(member, value, false)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let missing = [ObjectName::VmdSpecific(b"missing")];
    let mut definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"set"),
        variables: BorrowedVariables::from_names(&missing),
    };
    let mut policy = Policy::default();
    assert_eq!(
        registry.define_projected_bound_authorized(
            &model,
            definition,
            7,
            Some(7),
            true,
            CallerMmsReadLimits::default(),
            &mut policy,
        ),
        Err(CallerNamedListError::Model(
            CallerMmsModelError::UnknownObject(0)
        ))
    );
    assert_eq!(policy.defines, 0);
    let members = [member];
    definition.variables = BorrowedVariables::from_names(&members);
    assert_eq!(
        registry.define_projected_bound_authorized(
            &model,
            definition,
            7,
            Some(7),
            true,
            CallerMmsReadLimits::default(),
            &mut policy,
        ),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    assert!(registry.is_empty());
    let request = BorrowedDeleteNamedVariableListRequest::default();
    assert_eq!(
        registry.delete_authorized(request, 7, &mut CallerNamedListManagementDenyAll),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    policy.permit = true;
    assert_eq!(
        registry.delete_authorized(request, 7, &mut policy).unwrap(),
        DeleteNamedVariableListResponse {
            number_matched: 0,
            number_deleted: 0
        }
    );
    assert_eq!(policy.matches, 0);
    registry
        .define_projected_bound_authorized(
            &model,
            definition,
            7,
            Some(7),
            true,
            CallerMmsReadLimits::default(),
            &mut policy,
        )
        .unwrap();
    assert_eq!(policy.defines, 2);
}
#[test]
fn define_permission_follows_full_owner_storage_and_duplicate_preflight() {
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::VmdSpecific(b"value")];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"set"),
        variables: BorrowedVariables::from_names(&members),
    };
    let mut policy = Policy::default();
    assert_eq!(
        registry.define_authorized(definition, 7, Some(8), true, &mut policy),
        Err(CallerNamedListError::InvalidOwner)
    );
    assert_eq!(policy.defines, 0);
    assert_eq!(
        registry.define_authorized(definition, 7, Some(7), true, &mut policy),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    assert_eq!(policy.defines, 1);
    assert!(registry.is_empty());
    let _ = registry.into_slots();
    let [slot] = slots;
    let (bytes, length) = slot.into_storage();
    assert_eq!(length, 0);
    assert_eq!(bytes, &[0x55; 128]);
    let mut slots = [CallerNamedListSlot::new(bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    policy.permit = true;
    registry
        .define_authorized(definition, 7, Some(7), true, &mut policy)
        .unwrap();
    assert_eq!(policy.defines, 2);
    assert_eq!(
        registry.define_authorized(definition, 7, Some(7), true, &mut policy),
        Err(CallerNamedListError::AlreadyExists)
    );
    assert_eq!(policy.defines, 2);
    assert!(registry.get(definition.name, 8).unwrap().is_none());
    let another = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"another"),
        ..definition
    };
    assert!(matches!(
        registry.define_authorized(another, 7, Some(7), true, &mut policy),
        Err(CallerNamedListError::Storage { .. })
    ));
    assert_eq!(policy.defines, 2);
    let mut short = [0x55; 1];
    let mut short_slots = [CallerNamedListSlot::new(&mut short)];
    let mut short_registry =
        CallerNamedListRegistry::attach(&mut short_slots, CallerNamedListLimits::default())
            .unwrap();
    assert!(matches!(
        short_registry.define_authorized(definition, 7, Some(7), true, &mut policy),
        Err(CallerNamedListError::Storage { .. })
    ));
    assert_eq!(policy.defines, 2);
}
#[test]
fn delete_denial_is_atomic_across_duplicate_hidden_and_protected_matches() {
    let mut bytes = [[0x55; 128]; 3];
    let mut expected = bytes;
    let mut slots = bytes
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let names = [
        ObjectName::AssociationSpecific(b"set"),
        ObjectName::VmdSpecific(b"protected"),
        ObjectName::AssociationSpecific(b"set"),
    ];
    let members = [ObjectName::VmdSpecific(b"value")];
    for (index, name) in names.into_iter().enumerate() {
        let definition = BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&members),
        };
        registry
            .define(
                definition,
                match index {
                    0 => Some(7),
                    2 => Some(8),
                    _ => None,
                },
                index != 1,
            )
            .unwrap();
        encode_define_named_variable_list_request_into(
            0,
            definition,
            VariableAccessLimits::default(),
            &mut expected[index],
        )
        .unwrap();
    }
    let targets = [
        names[0],
        names[0],
        names[1],
        ObjectName::VmdSpecific(b"missing"),
    ];
    let request = BorrowedDeleteNamedVariableListRequest {
        names: BorrowedObjectNames::from_slice(&targets),
        ..Default::default()
    };
    let mut policy = Policy::default();
    assert_eq!(
        registry.delete_authorized(request, 7, &mut policy),
        Err(CallerNamedListError::AccessDenied { index: None })
    );
    assert_eq!((policy.deletes, policy.matches), (1, 0));
    assert_eq!(registry.len(), 3);
    policy.permit = true;
    policy.deny_match = Some(1);
    assert_eq!(
        registry.delete_authorized(request, 7, &mut policy),
        Err(CallerNamedListError::AccessDenied { index: Some(1) })
    );
    assert_eq!((policy.deletes, policy.matches), (2, 2));
    assert_eq!(registry.len(), 3);
    assert!(registry.get(names[0], 7).unwrap().is_some());
    policy.matches = 0;
    let invalid = BorrowedDeleteNamedVariableListRequest {
        scope: DeleteScope::Domain,
        ..Default::default()
    };
    assert!(registry.delete_authorized(invalid, 7, &mut policy).is_err());
    assert_eq!((policy.deletes, policy.matches), (2, 0));
    policy.deny_match = None;
    assert_eq!(
        registry.delete_authorized(request, 7, &mut policy).unwrap(),
        DeleteNamedVariableListResponse {
            number_matched: 2,
            number_deleted: 1
        }
    );
    assert_eq!((policy.deletes, policy.matches), (3, 2));
    assert!(registry.get(names[0], 7).unwrap().is_none());
    assert!(registry.get(names[2], 8).unwrap().is_some());
    assert!(registry.get(names[1], 7).unwrap().is_some());
    let _ = registry.into_slots();
    for (slot, expected) in slots.into_iter().zip(expected) {
        assert_eq!(slot.into_storage().0, &expected);
    }
}
