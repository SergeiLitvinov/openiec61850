//! Final-state name swaps, storage reuse, scope quotas and all-or-nothing publication.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original versions, staged views, late refusals and committed scopes in one lifecycle fixture"
)]
use super::*;
use openiec61850_mms::data::DataLimits;
use openiec61850_mms::variable_access::type_description::TypeLimits;
pub(super) fn model(run: impl FnOnce(&CallerMmsModel<'_, '_, '_, '_>)) {
    let mut x = [0x83, 1, 0];
    let mut y = [0x83, 1, 0xff];
    let mut rows = [
        CallerMmsVariable::new(ObjectName::VmdSpecific(b"x"), value(&mut x), true),
        CallerMmsVariable::new(ObjectName::VmdSpecific(b"y"), value(&mut y), true),
    ];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    run(&model);
}
fn value(bytes: &mut [u8]) -> CallerMmsValue<'static, '_> {
    CallerMmsValue::attach(bytes, 3, None, DataLimits::default(), TypeLimits::default()).unwrap()
}
fn install(
    registry: &mut CallerNamedListRegistry<'_, '_>,
    name: ObjectName<'_>,
    member: ObjectName<'_>,
    owner: Option<u64>,
) -> CallerNamedListIdentity {
    registry
        .define(definition(name, &[member]), owner, false)
        .unwrap();
    registry.identity(name, owner.unwrap_or(0)).unwrap()
}
fn replacement<'a>(
    expected: CallerNamedListIdentity,
    name: ObjectName<'a>,
    members: &'a [ObjectName<'a>],
) -> CallerNamedListUpdate<'a> {
    CallerNamedListUpdate::Replace {
        expected,
        association: 0,
        definition: definition(name, members),
        owner: None,
        deletable: false,
    }
}
const SENTINEL: Option<CallerNamedListIdentity> = Some(CallerNamedListIdentity {
    namespace: 999,
    slot: 999,
    generation: 999,
});

#[test]
fn final_name_swap_drop_and_short_output_preserve_original_versions_then_commit_copies() {
    model(|model| {
        let mut bytes = [[0xa5; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_lists: 2,
                max_total_members: 2,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(71).unwrap();
        let a = ObjectName::VmdSpecific(b"a");
        let b = ObjectName::VmdSpecific(b"b");
        let x = [ObjectName::VmdSpecific(b"x")];
        let y = [ObjectName::VmdSpecific(b"y")];
        let old_a = install(&mut registry, a, x[0], None);
        let old_b = install(&mut registry, b, y[0], None);
        let updates = [replacement(old_a, b, &x), replacement(old_b, a, &y)];
        let mut stage = [[0x55; 256]; 2];
        let mut work = stage.each_mut().map(|b| CallerNamedListUpdateSlot::new(b));
        {
            let batch = registry
                .prepare_update_batch(
                    model,
                    &updates,
                    CallerMmsReadLimits::default(),
                    2,
                    &mut work,
                )
                .unwrap();
            assert_eq!(
                batch
                    .bind_original(old_a, 0)
                    .unwrap()
                    .list()
                    .definition
                    .name,
                a
            );
            assert!(batch.bind_final(old_a, 0).is_err());
            let new = batch.identity_at(0).unwrap().unwrap();
            assert_eq!(batch.bind_final(new, 0).unwrap().list().definition.name, b);
            // Dropping all prepared final views and then the transaction changes no live owner.
        }
        assert_eq!(registry.identity(a, 0).unwrap(), old_a);
        assert_eq!(registry.identity(b, 0).unwrap(), old_b);
        let batch = registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        let mut out = [SENTINEL; 3];
        assert_eq!(
            batch.commit_into(&mut out[..1]),
            Err(CallerNamedListBatchError::Workspace { required: 2 })
        );
        assert_eq!(out, [SENTINEL; 3]);
        assert_eq!(registry.identity(a, 0).unwrap(), old_a);
        let batch = registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        assert_eq!(batch.commit_into(&mut out).unwrap(), 2);
        assert_eq!(out[2], SENTINEL);
        let new_a = out[1].unwrap();
        let new_b = out[0].unwrap();
        assert_eq!(
            (new_a.slot, new_a.generation, new_b.slot, new_b.generation),
            (old_b.slot, 2, old_a.slot, 2)
        );
        assert_eq!(registry.identity(a, 0).unwrap(), new_a);
        assert_eq!(registry.identity(b, 0).unwrap(), new_b);
        assert_eq!(
            registry
                .get(a, 0)
                .unwrap()
                .unwrap()
                .definition
                .variables
                .iter()
                .next()
                .unwrap()
                .name,
            y[0]
        );
        assert!(registry.bind(old_a, 0).is_err());
        assert!(registry.bind(old_b, 0).is_err());
        assert_eq!(
            registry.remove(a, 0),
            Err(CallerNamedListError::NotDeletable)
        );
    });
}

#[test]
fn final_quota_and_removed_slot_reuse_do_not_require_intermediate_spare_capacity() {
    model(|model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_lists: 2,
                max_total_members: 2,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(72).unwrap();
        let a = ObjectName::VmdSpecific(b"a");
        let b = ObjectName::VmdSpecific(b"b");
        let c = ObjectName::VmdSpecific(b"c");
        let members = [ObjectName::VmdSpecific(b"x")];
        let old_a = install(&mut registry, a, members[0], None);
        let old_b = install(&mut registry, b, members[0], None);
        let updates = [
            CallerNamedListUpdate::Define {
                definition: definition(c, &members),
                owner: None,
                deletable: false,
            },
            CallerNamedListUpdate::Remove {
                expected: old_b,
                association: 0,
            },
        ];
        let mut stage = [[0; 256]; 2];
        let mut work = stage.each_mut().map(|b| CallerNamedListUpdateSlot::new(b));
        let batch = registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        let proposed = batch.identity_at(0).unwrap().unwrap();
        assert_eq!((proposed.slot, proposed.generation), (old_b.slot, 2));
        let mut out = [SENTINEL; 2];
        batch.commit_into(&mut out).unwrap();
        assert_eq!(out, [Some(proposed), None]);
        assert_eq!(registry.identity(a, 0).unwrap(), old_a);
        assert!(registry.get(b, 0).unwrap().is_none());
        assert_eq!(registry.identity(c, 0).unwrap(), proposed);
        assert!(registry.bind(old_b, 0).is_err());
    });
}

#[test]
fn late_member_duplicate_target_duplicate_final_and_stale_inputs_never_partially_commit() {
    model(|model| {
        let mut bytes = [[0x33; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(73).unwrap();
        let a = ObjectName::VmdSpecific(b"a");
        let b = ObjectName::VmdSpecific(b"b");
        let members = [ObjectName::VmdSpecific(b"x")];
        let absent = [ObjectName::VmdSpecific(b"missing")];
        let old_a = install(&mut registry, a, members[0], None);
        let old_b = install(&mut registry, b, members[0], None);
        let mut work_bytes = [[0x55; 256]; 2];
        let mut work = work_bytes
            .each_mut()
            .map(|b| CallerNamedListUpdateSlot::new(b));
        for updates in [
            [
                replacement(old_a, a, &members),
                replacement(old_b, b, &absent),
            ],
            [
                replacement(old_a, a, &members),
                replacement(old_a, b, &members),
            ],
            [
                replacement(old_a, a, &members),
                replacement(old_b, a, &members),
            ],
            [
                replacement(old_a, a, &members),
                replacement(
                    CallerNamedListIdentity {
                        generation: 999,
                        ..old_b
                    },
                    b,
                    &members,
                ),
            ],
        ] {
            assert!(
                registry
                    .prepare_update_batch(
                        model,
                        &updates,
                        CallerMmsReadLimits::default(),
                        2,
                        &mut work
                    )
                    .is_err()
            );
            assert_eq!(registry.identity(a, 0).unwrap(), old_a);
            assert_eq!(registry.identity(b, 0).unwrap(), old_b);
            assert_eq!((registry.len(), registry.total_members()), (2, 2));
        }
        let updates = [
            replacement(old_a, a, &members),
            replacement(old_b, b, &members),
        ];
        assert!(
            registry
                .prepare_update_batch(
                    model,
                    &updates,
                    CallerMmsReadLimits::default(),
                    1,
                    &mut work
                )
                .is_err()
        );
        assert!(
            registry
                .prepare_update_batch(
                    model,
                    &updates,
                    CallerMmsReadLimits::default(),
                    2,
                    &mut work[..1]
                )
                .is_err()
        );
        let mut out = [None; 2];
        registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap()
            .commit_into(&mut out)
            .unwrap();
        assert_eq!(out[0].unwrap().generation, 2);
        assert_eq!(out[1].unwrap().generation, 2);
    });
}

#[test]
fn final_per_association_quotas_and_visibility_use_resulting_ownership() {
    model(|model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_per_association: 1,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(74).unwrap();
        let a = ObjectName::AssociationSpecific(b"a");
        let b = ObjectName::AssociationSpecific(b"b");
        let members = [ObjectName::VmdSpecific(b"x")];
        let original = install(&mut registry, a, members[0], Some(7));
        let other = install(&mut registry, b, members[0], Some(8));
        let mut storage = [[0; 256]; 2];
        let mut work = storage
            .each_mut()
            .map(|b| CallerNamedListUpdateSlot::new(b));
        let transfer = CallerNamedListUpdate::Replace {
            expected: other,
            association: 8,
            definition: definition(b, &members),
            owner: Some(7),
            deletable: false,
        };
        assert!(
            registry
                .prepare_update_batch(
                    model,
                    &[transfer],
                    CallerMmsReadLimits::default(),
                    2,
                    &mut work
                )
                .is_err()
        );
        assert_eq!(registry.identity(b, 8).unwrap(), other);
        let updates = [
            transfer,
            CallerNamedListUpdate::Replace {
                expected: original,
                association: 7,
                definition: definition(a, &members),
                owner: Some(8),
                deletable: false,
            },
        ];
        let batch = registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        let transferred = batch.identity_at(0).unwrap().unwrap();
        assert!(batch.bind_final(transferred, 8).is_err());
        assert!(batch.bind_final(transferred, 7).is_ok());
        let mut out = [None; 2];
        batch.commit_into(&mut out).unwrap();
        assert!(registry.get(b, 8).unwrap().is_none());
        assert_eq!(registry.identity(b, 7).unwrap(), transferred);
        assert!(registry.bind(other, 8).is_err());
    });
}

#[test]
fn unchanged_unbound_lists_are_not_admitted_as_final_process_datasets() {
    model(|model| {
        let mut bytes = [0; 256];
        let mut slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(75).unwrap();
        let name = ObjectName::VmdSpecific(b"set");
        let original = install(
            &mut registry,
            name,
            ObjectName::VmdSpecific(b"not-a-model-row"),
            None,
        );
        {
            let mut workspace = [];
            let batch = registry
                .prepare_update_batch(
                    model,
                    &[],
                    CallerMmsReadLimits::default(),
                    1,
                    &mut workspace,
                )
                .unwrap();
            assert!(batch.bind_original(original, 0).is_ok());
            assert!(batch.bind_final(original, 0).is_err());
        }
        let members = [ObjectName::VmdSpecific(b"x")];
        let update = replacement(original, name, &members);
        let mut bytes = [0; 256];
        let mut workspace = [CallerNamedListUpdateSlot::new(&mut bytes)];
        let batch = registry
            .prepare_update_batch(
                model,
                &[update],
                CallerMmsReadLimits::default(),
                1,
                &mut workspace,
            )
            .unwrap();
        let next = batch.identity_at(0).unwrap().unwrap();
        assert!(batch.bind_final(next, 0).is_ok());
        let mut out = [None];
        batch.commit_into(&mut out).unwrap();
        assert_eq!(out, [Some(next)]);
    });
}

#[test]
fn placement_handles_small_first_requests_and_growing_replacements_across_original_capacities() {
    model(|model| {
        let mut large = [0; 256];
        let mut small = [0; 64];
        let mut slots = [
            CallerNamedListSlot::new(&mut large),
            CallerNamedListSlot::new(&mut small),
        ];
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_lists: 2,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(76).unwrap();
        let members = [ObjectName::VmdSpecific(b"x")];
        let long = ObjectName::VmdSpecific(
            b"a-long-definition-name-that-needs-more-than-the-small-slot-capacity",
        );
        let a = ObjectName::VmdSpecific(b"a");
        let updates = [
            CallerNamedListUpdate::Define {
                definition: definition(a, &members),
                owner: None,
                deletable: false,
            },
            CallerNamedListUpdate::Define {
                definition: definition(long, &members),
                owner: None,
                deletable: false,
            },
        ];
        let mut bytes = [[0; 256]; 2];
        let mut work = bytes.each_mut().map(|b| CallerNamedListUpdateSlot::new(b));
        let batch = registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        let mut out = [None; 2];
        batch.commit_into(&mut out).unwrap();
        assert_eq!((out[0].unwrap().slot, out[1].unwrap().slot), (1, 0));
        let old_small = out[0].unwrap();
        let old_large = out[1].unwrap();
        // Large storage must become available to the growing original small definition.
        let replacements = [
            replacement(old_large, ObjectName::VmdSpecific(b"short"), &members),
            replacement(old_small, long, &members),
        ];
        let batch = registry
            .prepare_update_batch(
                model,
                &replacements,
                CallerMmsReadLimits::default(),
                2,
                &mut work,
            )
            .unwrap();
        batch.commit_into(&mut out).unwrap();
        assert_eq!((out[0].unwrap().slot, out[1].unwrap().slot), (1, 0));
        assert_eq!(
            (out[0].unwrap().generation, out[1].unwrap().generation),
            (2, 2)
        );
        assert!(registry.bind(old_small, 0).is_err());
        assert!(registry.bind(old_large, 0).is_err());
    });
}
