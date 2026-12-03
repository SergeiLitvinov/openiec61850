//! Nonwrapping definition lifetimes, caller namespaces and retained member provenance.
use super::*;
#[test]
fn projected_registration_returns_original_identity_after_one_atomic_commit() {
    use openiec61850_mms::data::DataLimits;
    use openiec61850_mms::variable_access::type_description::TypeLimits;
    let mut value = [0x83, 1, 0];
    let value = CallerMmsValue::attach(
        &mut value,
        3,
        None,
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(
        ObjectName::VmdSpecific(b"x"),
        value,
        true,
    )];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut bytes = [0; 256];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::VmdSpecific(b"x")];
    let list = definition(ObjectName::AssociationSpecific(b"set"), &members);
    let limits = CallerMmsReadLimits::default();
    assert_eq!(
        registry.define_projected_bound_identity(&model, list, Some(7), true, limits),
        Err(CallerNamedListBindingError::Namespace)
    );
    registry.enable_bindings(75).unwrap();
    assert!(
        registry
            .define_projected_bound_identity(&model, list, None, true, limits)
            .is_err()
    );
    assert!(registry.is_empty());
    let identity = registry
        .define_projected_bound_identity(&model, list, Some(7), true, limits)
        .unwrap();
    assert_eq!(
        (identity.namespace, identity.slot, identity.generation),
        (75, 0, 1)
    );
    assert_eq!(registry.identity(list.name, 7).unwrap(), identity);
    assert!(registry.bind(identity, 8).is_err());
    assert!(
        registry
            .define_projected_bound_identity(&model, list, Some(7), true, limits)
            .is_err()
    );
    assert_eq!(registry.identity(list.name, 7).unwrap(), identity);
    registry.remove(list.name, 7).unwrap();
    let replacement = registry
        .define_projected_bound_identity(&model, list, Some(7), true, limits)
        .unwrap();
    assert_eq!(replacement.generation, 2);
    assert!(registry.bind(identity, 7).is_err());
}
#[test]
fn definition_identity_survives_reattachment_but_never_revives_after_same_name_reuse() {
    let mut bytes = [[0; 256]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let name = ObjectName::AssociationSpecific(b"set");
    let members = [ObjectName::VmdSpecific(b"b"), ObjectName::VmdSpecific(b"a")];
    registry
        .define(definition(name, &members), Some(0), true)
        .unwrap();
    assert_eq!(
        registry.identity(name, 0),
        Err(CallerNamedListBindingError::Namespace)
    );
    assert!(registry.enable_bindings(0).is_err());
    registry.enable_bindings(41).unwrap();
    registry.enable_bindings(41).unwrap();
    assert!(registry.enable_bindings(42).is_err());
    let original = registry.identity(name, 0).unwrap();
    assert_eq!(original.generation, 1);
    assert!(matches!(
        registry.bind(original, 1),
        Err(CallerNamedListBindingError::Registry(
            CallerNamedListError::NotFound
        ))
    ));
    // A failed duplicate Define must preserve the original version.
    assert!(
        registry
            .define(definition(name, &members), Some(0), true)
            .is_err()
    );
    assert_eq!(registry.identity(name, 0).unwrap(), original);
    {
        let dataset = registry.bind(original, 0).unwrap();
        let sentinel = CallerMmsSnapshotMember {
            index: 77,
            variable: BorrowedVariableSpecification {
                name: ObjectName::VmdSpecific(b"sentinel"),
                alternate_access: None,
            },
            reference: Some("unchanged"),
        };
        let mut workspace = [sentinel; 3];
        assert_eq!(
            dataset.snapshot_members_into(&mut workspace[..1]),
            Err(CallerNamedListBindingError::Workspace { required: 2 })
        );
        assert_eq!(workspace[0].index, 77);
        assert_eq!(dataset.snapshot_members_into(&mut workspace).unwrap(), 2);
        assert_eq!(workspace[0].variable.name, members[0]);
        assert_eq!(workspace[1].variable.name, members[1]);
        assert_eq!(workspace[2].index, 77);
    }
    let slots = registry.into_slots();
    let mut registry =
        CallerNamedListRegistry::attach(slots, CallerNamedListLimits::default()).unwrap();
    assert!(matches!(
        registry.bind(original, 0),
        Err(CallerNamedListBindingError::Namespace)
    ));
    registry.enable_bindings(41).unwrap();
    assert_eq!(registry.bind(original, 0).unwrap().identity(), original);
    assert_eq!(registry.clear_association(0), 1);
    assert!(matches!(
        registry.bind(original, 0),
        Err(CallerNamedListBindingError::Stale)
    ));
    registry
        .define(definition(name, &members), Some(0), true)
        .unwrap();
    let replacement = registry.identity(name, 0).unwrap();
    assert_eq!(replacement.slot, original.slot);
    assert_eq!(replacement.generation, 2);
    assert!(matches!(
        registry.bind(original, 0),
        Err(CallerNamedListBindingError::Stale)
    ));
    let mut wrong = replacement;
    wrong.namespace = 42;
    assert!(matches!(
        registry.bind(wrong, 0),
        Err(CallerNamedListBindingError::Stale)
    ));
    wrong = replacement;
    wrong.slot = usize::MAX;
    assert!(matches!(
        registry.bind(wrong, 0),
        Err(CallerNamedListBindingError::Stale)
    ));
    registry.remove(name, 0).unwrap();
    registry
        .define(definition(name, &members), Some(0), true)
        .unwrap();
    assert_eq!(registry.identity(name, 0).unwrap().generation, 3);
    assert!(matches!(
        registry.bind(replacement, 0),
        Err(CallerNamedListBindingError::Stale)
    ));
}
#[test]
fn control_reference_validation_preserves_exact_scope_and_complete_member_bound() {
    let mut bytes = [[0; 256]; 3];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(9).unwrap();
    let members = [ObjectName::VmdSpecific(b"a")];
    for (name, reference) in [
        (
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$set",
            },
            "LD/LLN0$set",
        ),
        (ObjectName::AssociationSpecific(b"set"), "@set"),
        (ObjectName::VmdSpecific(b"set"), "set"),
    ] {
        let owner = matches!(name, ObjectName::AssociationSpecific(_)).then_some(7);
        registry
            .define(definition(name, &members), owner, true)
            .unwrap();
        let identity = registry.identity(name, 7).unwrap();
        let dataset = registry.bind(identity, 7).unwrap();
        assert_eq!(
            registry
                .bind_mapped_reference(reference, 7)
                .unwrap()
                .identity(),
            identity
        );
        assert_eq!(dataset.validate_mapped_reference(reference, 1), Ok(()));
        assert_eq!(
            dataset.validate_mapped_reference(reference, 2),
            Err(CallerNamedListBindingError::Members {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(
            dataset.validate_mapped_reference("LD/LLN0.set", 1),
            Err(CallerNamedListBindingError::Reference)
        );
        assert_eq!(
            dataset.validate_mapped_reference("other", 1),
            Err(CallerNamedListBindingError::Reference)
        );
    }
    assert!(registry.bind_mapped_reference("@set", 8).is_err());
    assert_eq!(
        registry
            .bind_mapped_reference("set", 8)
            .unwrap()
            .list()
            .definition
            .name,
        ObjectName::VmdSpecific(b"set")
    );
    assert!(registry.bind_mapped_reference("LD/LLN0.set", 7).is_err());
    for reference in ["", "@", "LD/", "/set"] {
        assert!(matches!(
            registry.bind_mapped_reference(reference, 7),
            Err(CallerNamedListBindingError::Reference)
        ));
    }
    let name = ObjectName::AssociationSpecific(b"set");
    let previous = registry
        .bind_mapped_reference("@set", 7)
        .unwrap()
        .identity();
    registry.remove(name, 7).unwrap();
    registry
        .define(definition(name, &members), Some(7), true)
        .unwrap();
    assert!(matches!(
        registry.bind(previous, 7),
        Err(CallerNamedListBindingError::Stale)
    ));
    assert_ne!(
        registry
            .bind_mapped_reference("@set", 7)
            .unwrap()
            .identity(),
        previous
    );
}
