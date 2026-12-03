//! SGCB engineering uses current runtime state, never a fresh startup approximation.
use super::*;
#[path = "reengineering/declarations.rs"]
mod declarations;
#[allow(
    dead_code,
    reason = "Shared connected-stack fixture also supplies helpers for other lifecycle tests"
)]
mod transport {
    include!("../support/borrowed_mms.rs");
    pub(super) fn connected(test: impl FnOnce(&mut BorrowedMmsRunner<'_, '_>)) {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        test(&mut right);
    }
}
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
fn models(
    test: impl FnOnce(
        &mut [CallerMmsModel<'_, '_, '_, '_>; 3],
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    ),
) {
    models_profile(false, 6, test);
}
fn models_profile(
    renamed: bool,
    a_attributes: usize,
    test: impl FnOnce(
        &mut [CallerMmsModel<'_, '_, '_, '_>; 3],
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    ),
) {
    let next_seeds = process_seeds().map(|seed| {
        if renamed {
            declarations::rename_seed(seed)
        } else {
            seed
        }
    });
    models_seeds(&next_seeds, a_attributes, test);
}
fn models_seeds(
    next_seeds: &[CallerMmsVariableSeed<'static>; 19],
    a_attributes: usize,
    test: impl FnOnce(
        &mut [CallerMmsModel<'_, '_, '_, '_>; 3],
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    ),
) {
    let seeds = process_seeds();
    let mut bytes = [[[0; 64]; 19]; 3];
    let mut position = 0;
    let [mut first_rows, mut second_rows, mut third_rows] = bytes.each_mut().map(|memory| {
        let seeds = if position == 0 { &seeds } else { next_seeds };
        position += 1;
        initialize_caller_model(
            seeds,
            memory.each_mut().map(<[u8; 64]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap()
    });
    let mut models = [
        CallerMmsModel::attach(&mut first_rows, CallerMmsModelLimits::default()).unwrap(),
        CallerMmsModel::attach(&mut second_rows, CallerMmsModelLimits::default()).unwrap(),
        CallerMmsModel::attach(&mut third_rows, CallerMmsModelLimits::default()).unwrap(),
    ];
    models[0].enable_versioning(601).unwrap();
    let attributes_a = attributes(b"A");
    let attributes_b = attributes(b"B");
    let a = CallerSettingGroupSeed {
        bindings: &PAIRS_A,
        attributes: &attributes_a[..a_attributes],
        groups: &VALUES_A,
        working: &VALUES_A[..1],
        active_group: 1,
    };
    let b = CallerSettingGroupSeed {
        bindings: &PAIRS_B,
        attributes: &attributes_b,
        groups: &VALUES_B,
        working: &VALUES_B[..2],
        active_group: 1,
    };
    let (mut a_bytes, mut b_bytes) = ([[0; 32]; 3], [[0; 32]; 8]);
    let mut a_values = a
        .initialize_storage(
            a_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
    let mut b_values = b
        .initialize_storage(
            b_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
    let mut first = a
        .install_storage(
            &models[0],
            &mut a_values,
            TypeLimits::default(),
            CallerSettingGroupLimits::default(),
        )
        .unwrap();
    let mut second = b
        .install_storage(
            &models[0],
            &mut b_values,
            TypeLimits::default(),
            CallerSettingGroupLimits::default(),
        )
        .unwrap();
    test(&mut models, &mut first, &mut second);
}
#[test]
fn singleton_retains_confirmed_groups_and_activation_but_refuses_startup_image_rollback() {
    transport::connected(|runner| {
        models(|models, first, _| {
            let [live, bad, good] = models;
            first.core_mut().select_edit(OWNER, 2, 1).unwrap();
            first.core_mut().write(OWNER, 0, &[0x85, 1, 42], 2).unwrap();
            first.core_mut().confirm_edit(OWNER, 3).unwrap();
            let calls = Cell::new(0);
            let mut handler = |_: u16, _: CallerSettingValues<'_, '_, '_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let utc = [2, 3, 4, 5, 6, 7, 8, 0x60];
            first
                .activate_in_model::<3, _>(live, 2, 5, utc, TypeLimits::default(), &mut handler)
                .unwrap();
            assert_eq!(calls.get(), 1);
            let original = first.model_version();
            assert_eq!(
                first.rebind_drained(live, &[], 1, TypeLimits::default()),
                Err(CallerSettingBindingError::EngineeringSources)
            );
            let lease = runner.engineering_lease().unwrap();
            live.publish_drained(bad, &[lease], &[], 1).unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                first.rebind_drained(live, &[lease], 1, TypeLimits::default()),
                Err(CallerSettingBindingError::ProcessImage)
            );
            assert_eq!(first.model_version(), original);
            assert_eq!(
                first.core().committed(2).unwrap().value(0).unwrap(),
                BorrowedData::Integer(42)
            );
            assert_eq!(first.core().state().active_group(), 2);
            assert_eq!(first.activation_time(), utc);
            good.update_process_atomic(&[
                CallerMmsWrite {
                    name: SG_A,
                    value: BorrowedData::Integer(42),
                },
                CallerMmsWrite {
                    name: attribute(b"A", CallerSettingAttribute::Active),
                    value: BorrowedData::Unsigned(2),
                },
                CallerMmsWrite {
                    name: attribute(b"A", CallerSettingAttribute::LastActivation),
                    value: BorrowedData::UtcTime(&utc),
                },
            ])
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            let current = live.publish_drained(good, &[lease], &[], 1).unwrap();
            let lease = runner.engineering_lease().unwrap();
            first
                .rebind_drained(live, &[lease], 1, TypeLimits::default())
                .unwrap();
            assert_eq!(first.model_version(), Some(current));
            assert_eq!(current.generation, 3);
            assert_eq!(first.core().state().last_activation_time(), 5);
            assert_eq!(first.activation_time(), utc);
            assert_eq!(calls.get(), 1);
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                first.rebind_drained(bad, &[lease], 1, TypeLimits::default()),
                Err(CallerSettingBindingError::ModelIdentity)
            );
        });
    });
}
#[test]
fn heterogeneous_group_late_refusal_preserves_each_old_binding_then_rebinds_all() {
    transport::connected(|runner| {
        models(|models, first, second| {
            let [live, bad, good] = models;
            let original = first.model_version();
            bad.update_process_atomic(&[CallerMmsWrite {
                name: SG_B,
                value: BorrowedData::Integer(99),
            }])
            .unwrap();
            let devices = [Device::default(), Device::default()];
            let mut h_a = Handler {
                device: &devices[0],
                members: 1,
            };
            let mut h_b = Handler {
                device: &devices[1],
                members: 2,
            };
            let (mut act_a, mut act_b) =
                (CallerSettingModelActivation, CallerSettingModelActivation);
            {
                let mut ep_a = CallerSettingEndpoint::<3, _, _>::new(first, &mut h_a, &mut act_a);
                let mut ep_b = CallerSettingEndpoint::<4, _, _>::new(second, &mut h_b, &mut act_b);
                let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut ep_b];
                let mut group = CallerMmsSettingServiceGroup::new(
                    live,
                    &mut endpoints,
                    CallerSettingServiceGroupLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap();
                let lease = runner.engineering_lease().unwrap();
                live.publish_drained(bad, &[lease], &[], 1).unwrap();
                let lease = runner.engineering_lease().unwrap();
                assert!(matches!(
                    group.rebind_drained(live, &[lease], 1, TypeLimits::default()),
                    Err(CallerSettingServiceGroupError::Endpoint {
                        index: 1,
                        error: CallerSettingServiceError::Binding(
                            CallerSettingBindingError::ProcessImage
                        )
                    })
                ));
                assert_eq!(group.model_version(), original);
                // The separately retained original model still matches EVERY endpoint after refusal.
                let lease = runner.engineering_lease().unwrap();
                group
                    .rebind_drained(bad, &[lease], 1, TypeLimits::default())
                    .unwrap();
                let lease = runner.engineering_lease().unwrap();
                let current = live.publish_drained(good, &[lease], &[], 1).unwrap();
                let lease = runner.engineering_lease().unwrap();
                group
                    .rebind_drained(live, &[lease], 1, TypeLimits::default())
                    .unwrap();
                assert_eq!(group.model_version(), Some(current));
            }
            assert_eq!(first.model_version(), live.version());
            assert_eq!(second.model_version(), live.version());
            assert!(devices.iter().all(|device| device.calls.get() == 0));
            assert_eq!(
                first.core().committed(2).unwrap().value(0).unwrap(),
                BorrowedData::Integer(20)
            );
            assert_eq!(
                second.core().committed(3).unwrap().value(1).unwrap(),
                BorrowedData::Boolean(false)
            );
        });
    });
}
#[test]
fn expired_private_authority_requires_explicit_expiry_and_cannot_revive_after_rebind() {
    transport::connected(|runner| {
        fixture(|model, first, _| {
            first.core_mut().select_edit(OWNER, 1, 1).unwrap();
            first.core_mut().write(OWNER, 0, &[0x85, 1, 77], 2).unwrap();
            let deadline = first.core().current_edit(2).unwrap().deadline;
            assert!(first.core().current_edit(deadline).is_none());
            assert!(first.core().state().has_edit());
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                first.rebind_drained(model, &[lease], 1, TypeLimits::default()),
                Err(CallerSettingBindingError::EditActive)
            );
            let declaration = first.declaration();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                first.reengineer_drained(model, declaration, &[lease], 1, TypeLimits::default()),
                Err(CallerSettingBindingError::EditActive)
            );
            assert!(first.core_mut().expire(deadline));
            let lease = runner.engineering_lease().unwrap();
            first
                .rebind_drained(model, &[lease], 1, TypeLimits::default())
                .unwrap();
            assert_eq!(first.core().read_edit(OWNER, 0, deadline), None);
            first
                .core_mut()
                .select_edit(OWNER, 2, deadline + 1)
                .unwrap();
            assert_eq!(
                first.core().read_edit(OWNER, 0, deadline + 1),
                Some(VALUES_A[1].encoded_value)
            );
        });
    });
}

#[test]
fn readonly_metadata_conflicts_refuse_even_when_all_registered_schemas_match() {
    transport::connected(|runner| {
        fixture(|model, first, _| {
            let initial_utc = [0, 0, 0, 0, 0, 0, 0, 0x60];
            let changed_utc = [1, 2, 3, 4, 5, 6, 7, 0x60];
            for (role, proposed, original) in [
                (
                    CallerSettingAttribute::Number,
                    BorrowedData::Unsigned(3),
                    BorrowedData::Unsigned(2),
                ),
                (
                    CallerSettingAttribute::Active,
                    BorrowedData::Unsigned(2),
                    BorrowedData::Unsigned(1),
                ),
                (
                    CallerSettingAttribute::Edit,
                    BorrowedData::Unsigned(1),
                    BorrowedData::Unsigned(0),
                ),
                (
                    CallerSettingAttribute::Confirm,
                    BorrowedData::Boolean(true),
                    BorrowedData::Boolean(false),
                ),
                (
                    CallerSettingAttribute::LastActivation,
                    BorrowedData::UtcTime(&changed_utc),
                    BorrowedData::UtcTime(&initial_utc),
                ),
                (
                    CallerSettingAttribute::Reservation,
                    BorrowedData::Unsigned(1),
                    BorrowedData::Unsigned(0),
                ),
            ] {
                let name = attribute(b"A", role);
                model
                    .update_process_atomic(&[CallerMmsWrite {
                        name,
                        value: proposed,
                    }])
                    .unwrap();
                let lease = runner.engineering_lease().unwrap();
                assert_eq!(
                    first.rebind_drained(model, &[lease], 1, TypeLimits::default()),
                    Err(CallerSettingBindingError::ProcessImage)
                );
                assert_eq!(model.get(name).unwrap().value().unwrap(), proposed);
                assert_eq!(first.core().state().active_group(), 1);
                model
                    .update_process_atomic(&[CallerMmsWrite {
                        name,
                        value: original,
                    }])
                    .unwrap();
            }
            let lease = runner.engineering_lease().unwrap();
            first
                .rebind_drained(model, &[lease], 1, TypeLimits::default())
                .unwrap();
        });
    });
}

#[test]
fn group_retained_private_edit_survives_refusal_until_explicit_original_expiry() {
    transport::connected(|runner| {
        fixture(|model, first, second| {
            second.core_mut().select_edit(OWNER, 2, 1).unwrap();
            second
                .core_mut()
                .write(OWNER, 0, &[0x85, 1, 55], 2)
                .unwrap();
            let edit = second.core().current_edit(2).unwrap();
            grouped(model, first, second, |group, model, devices, _| {
                let lease = runner.engineering_lease().unwrap();
                assert!(matches!(
                    group.rebind_drained(model, &[lease], 1, TypeLimits::default()),
                    Err(CallerSettingServiceGroupError::Endpoint {
                        index: 1,
                        error: CallerSettingServiceError::Binding(
                            CallerSettingBindingError::EditActive
                        )
                    })
                ));
                assert_eq!(group.expire(edit.deadline - 1), 0);
                let lease = runner.engineering_lease().unwrap();
                assert!(
                    group
                        .rebind_drained(model, &[lease], 1, TypeLimits::default())
                        .is_err()
                );
                assert_eq!(group.expire(edit.deadline), 1);
                let lease = runner.engineering_lease().unwrap();
                group
                    .rebind_drained(model, &[lease], 1, TypeLimits::default())
                    .unwrap();
                assert!(devices.iter().all(|device| device.calls.get() == 0));
            });
            assert!(!second.core().state().has_edit());
            assert_eq!(
                second.core().committed(2).unwrap().value(0).unwrap(),
                BorrowedData::Integer(101)
            );
        });
    });
}
