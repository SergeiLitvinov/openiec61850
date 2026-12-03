//! Actual row publication and both retained service families share one commit boundary.
use super::*;
use openiec61850_mms::{caller_ied::rcb::TriggerOptions, server::setting_group::*};
const SG: ObjectName<'static> = name(b"LLN0$SG$S$v");

#[test]
fn detached_services_hold_publication_until_edit_release() {
    reengineering::transport::connected(|runner| {
        fixture(|models, controls, settings| {
            let [live, candidate, _] = models;
            let version = live.version();
            settings.core_mut().select_edit(OWNER, 2, 1).unwrap();
            for editing in [true, false] {
                let consumers = [
                    CallerMmsModelConsumer::Detached(&controls[0]),
                    CallerMmsModelConsumer::Detached(settings),
                ];
                let lease = runner.engineering_lease().unwrap();
                let result = live.publish_drained(candidate, &[lease], &consumers, 2);
                if editing {
                    assert_eq!(
                        result,
                        Err(CallerMmsModelPublicationError::Consumer { index: 1 })
                    );
                    assert_eq!(live.version(), version);
                    assert_eq!(candidate.version(), None);
                    assert!(settings.core_mut().disconnect(OWNER));
                } else {
                    assert_eq!(
                        Some(result.unwrap().generation),
                        version.map(|v| v.generation + 1)
                    );
                    assert_eq!(controls[0].model_version(), version);
                    assert_eq!(settings.model_version(), version);
                }
            }
        });
    });
}
const SE: ObjectName<'static> = name(b"LLN0$SE$S$v");
const NUM: ObjectName<'static> = name(b"LLN0$SP$SGCB$NumOfSG");
const ACT: ObjectName<'static> = name(b"LLN0$SP$SGCB$ActSG");
const EDIT: ObjectName<'static> = name(b"LLN0$SP$SGCB$EditSG");
const CONFIRM: ObjectName<'static> = name(b"LLN0$SP$SGCB$CnfEdit");
const TIME_NAME: ObjectName<'static> = name(b"LLN0$SP$SGCB$LActTm");
const INT16: &[u8] = &[0x85, 1, 16];
const UINT8: &[u8] = &[0x86, 1, 8];
const BOOL: &[u8] = &[0x83, 0];
const UTC: &[u8] = &[0x91, 0];
const ATTRIBUTES: [CallerSettingAttributeSeed<'static>; 5] = [
    CallerSettingAttributeSeed {
        role: CallerSettingAttribute::Number,
        name: NUM,
        encoded_type: UINT8,
    },
    CallerSettingAttributeSeed {
        role: CallerSettingAttribute::Active,
        name: ACT,
        encoded_type: UINT8,
    },
    CallerSettingAttributeSeed {
        role: CallerSettingAttribute::Edit,
        name: EDIT,
        encoded_type: UINT8,
    },
    CallerSettingAttributeSeed {
        role: CallerSettingAttribute::Confirm,
        name: CONFIRM,
        encoded_type: BOOL,
    },
    CallerSettingAttributeSeed {
        role: CallerSettingAttribute::LastActivation,
        name: TIME_NAME,
        encoded_type: UTC,
    },
];
const BINDINGS: [CallerSettingBinding<'static>; 1] = [CallerSettingBinding {
    committed: SG,
    editable: SE,
    encoded_type: INT16,
}];
const GROUPS: [CallerMmsValueSeed<'static>; 2] = [
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 10],
        encoded_type: INT16,
    },
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 20],
        encoded_type: INT16,
    },
];
pub(super) fn fixture(
    test: impl FnOnce(
        &mut [CallerMmsModel<'_, '_, '_, '_>; 3],
        &mut [CallerMmsControlService<'static, '_>; 2],
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    ),
) {
    let settings = [
        (SG, &[0x85, 1, 10][..], INT16),
        (SE, &[0x85, 1, 10][..], INT16),
        (NUM, &[0x86, 1, 2][..], UINT8),
        (ACT, &[0x86, 1, 1][..], UINT8),
        (EDIT, &[0x86, 1, 0][..], UINT8),
        (CONFIRM, &[0x83, 1, 0][..], BOOL),
        (TIME_NAME, &[0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0x60][..], UTC),
    ]
    .map(
        |(name, encoded_value, encoded_type)| CallerMmsVariableSeed {
            name,
            encoded_value,
            encoded_type,
            writable: false,
        },
    );
    let (mut co_bytes, mut sg_bytes) = ([[[0; 256]; 4]; 3], [[[0; 64]; 7]; 3]);
    let mut row_sets = co_bytes
        .each_mut()
        .into_iter()
        .zip(sg_bytes.each_mut())
        .map(|(co, sg)| {
            let controls = reengineering::rows(co, 1);
            let settings = initialize_caller_model(
                &settings,
                sg.each_mut().map(<[u8; 64]>::as_mut_slice),
                CallerMmsInitializationLimits::default(),
            )
            .unwrap();
            let mut rows = controls.into_iter().chain(settings);
            core::array::from_fn::<_, 11, _>(|_| rows.next().unwrap())
        });
    let [mut one, mut two, mut three] =
        core::array::from_fn::<_, 3, _>(|_| row_sets.next().unwrap());
    let mut models = [
        CallerMmsModel::attach(&mut one, CallerMmsModelLimits::default()).unwrap(),
        CallerMmsModel::attach(&mut two, CallerMmsModelLimits::default()).unwrap(),
        CallerMmsModel::attach(&mut three, CallerMmsModelLimits::default()).unwrap(),
    ];
    models[0].enable_versioning(701).unwrap();
    let (mut first, mut second) = ([[0; 512]; 5], [[0; 512]; 5]);
    let mut controls = [
        reengineering::direct(0, &models[0], &mut first),
        reengineering::direct(1, &models[0], &mut second),
    ];
    let seed = CallerSettingGroupSeed {
        bindings: &BINDINGS,
        attributes: &ATTRIBUTES,
        groups: &GROUPS,
        working: &GROUPS[..1],
        active_group: 1,
    };
    let mut value_bytes = [[0; 32]; 3];
    let mut values = seed
        .initialize_storage(
            value_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
    let mut settings = seed
        .install_storage(
            &models[0],
            &mut values,
            TypeLimits::default(),
            CallerSettingGroupLimits::default(),
        )
        .unwrap();
    test(&mut models, &mut controls, &mut settings);
}

#[test]
fn model_and_both_service_families_publish_together_and_continue_original_operations() {
    reengineering::transport::connected(|runner| {
        fixture(|models, endpoints, settings| {
            let [live, candidate, _] = models;
            let mut handler =
                |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
            let mut activation = CallerSettingModelActivation;
            {
                let mut controls =
                    CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default())
                        .unwrap();
                let mut endpoint =
                    CallerSettingEndpoint::<3, _, _>::new(settings, &mut handler, &mut activation);
                let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
                let mut group = CallerMmsSettingServiceGroup::new(
                    live,
                    &mut table,
                    CallerSettingServiceGroupLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap();
                let lease = runner.engineering_lease().unwrap();
                let version = publish_caller_model_services_drained(
                    live,
                    candidate,
                    &mut controls,
                    &mut group,
                    &[lease],
                    &[],
                    1,
                    TypeLimits::default(),
                )
                .unwrap();
                assert_eq!(version.generation, 2);
                assert_eq!(live.version(), Some(version));
                assert_eq!(group.model_version(), Some(version));
                assert!(
                    (0..2).all(|i| controls.control(i).unwrap().model_version() == Some(version))
                );
            }
            let calls = Cell::new(0);
            let mut handler = |_: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let (mut bytes, mut output) = ([0; 256], [0; 512]);
            let n = command(&mut bytes, true, 1, 0, 0);
            dispatch(
                &mut endpoints[0],
                live,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut output,
            )
            .unwrap();
            assert_eq!(calls.get(), 1);
            let mut handler = |_: u16, _: CallerSettingValues<'_, '_, '_>| Ok::<(), u16>(());
            settings
                .activate_in_model::<3, _>(live, 2, 2, [1; 8], TypeLimits::default(), &mut handler)
                .unwrap();
            assert_eq!(
                live.get(SG).unwrap().value().unwrap(),
                BorrowedData::Integer(20)
            );
            assert_eq!(
                candidate.get(SG).unwrap().value().unwrap(),
                BorrowedData::Integer(10)
            );
            assert_eq!(candidate.version().unwrap().generation, 1);
        });
    });
}

#[test]
fn late_setting_or_consumer_refusal_preserves_both_models_and_every_binding_before_retry() {
    reengineering::transport::connected(|runner| {
        fixture(|models, endpoints, settings| {
            let [live, candidate, _] = models;
            let original = live.version();
            candidate
                .update_process_atomic(&[CallerMmsWrite {
                    name: SG,
                    value: BorrowedData::Integer(99),
                }])
                .unwrap();
            let mut handler =
                |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
            let mut activation = CallerSettingModelActivation;
            let mut controls =
                CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default()).unwrap();
            let mut endpoint =
                CallerSettingEndpoint::<3, _, _>::new(settings, &mut handler, &mut activation);
            let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
            let mut group = CallerMmsSettingServiceGroup::new(
                live,
                &mut table,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default(),
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                publish_caller_model_services_drained(
                    live,
                    candidate,
                    &mut controls,
                    &mut group,
                    &[lease],
                    &[],
                    1,
                    TypeLimits::default()
                ),
                Err(CallerMmsModelServicesError::Settings(
                    CallerSettingServiceGroupError::Endpoint {
                        index: 0,
                        error: CallerSettingServiceError::Binding(
                            CallerSettingBindingError::ProcessImage
                        )
                    }
                ))
            ));
            assert_eq!(live.version(), original);
            assert_eq!(candidate.version(), None);
            assert_eq!(
                candidate.get(SG).unwrap().value().unwrap(),
                BorrowedData::Integer(99)
            );
            assert_eq!(group.model_version(), original);
            assert!((0..2).all(|i| controls.control(i).unwrap().model_version() == original));
            candidate
                .update_process_atomic(&[CallerMmsWrite {
                    name: SG,
                    value: BorrowedData::Integer(10),
                }])
                .unwrap();
            let mut log = CallerMmsLogControl::new(1, TriggerOptions::from_wire(0).unwrap());
            log.configure_batch(0, &[CallerMmsLogCommand::Enable(true)], 1)
                .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                publish_caller_model_services_drained(
                    live,
                    candidate,
                    &mut controls,
                    &mut group,
                    &[lease],
                    &[CallerMmsModelConsumer::Log(&log)],
                    1,
                    TypeLimits::default()
                ),
                Err(CallerMmsModelServicesError::Publication(
                    CallerMmsModelPublicationError::Consumer { index: 0 }
                ))
            ));
            assert_eq!(live.version(), original);
            assert_eq!(candidate.version(), None);
            assert!((0..2).all(|i| controls.control(i).unwrap().model_version() == original));
            assert_eq!(group.model_version(), original);
            log.configure_batch(1, &[CallerMmsLogCommand::Enable(false)], 1)
                .unwrap();
            let lease = runner.engineering_lease().unwrap();
            let current = publish_caller_model_services_drained(
                live,
                candidate,
                &mut controls,
                &mut group,
                &[lease],
                &[CallerMmsModelConsumer::Log(&log)],
                1,
                TypeLimits::default(),
            )
            .unwrap();
            assert_eq!(current.generation, 2);
            assert_eq!(group.model_version(), Some(current));
        });
    });
}

#[test]
fn late_control_schema_refusal_never_publishes_candidate_or_advances_settings() {
    reengineering::transport::connected(|runner| {
        fixture(|models, endpoints, settings| {
            let [live, candidate, _] = models;
            candidate
                .update_process_atomic(&[CallerMmsWrite {
                    name: name(b"CSWI2$CF$Pos$ctlModel"),
                    value: BorrowedData::Integer(3),
                }])
                .unwrap();
            let original = live.version();
            let mut handler =
                |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
            let mut activation = CallerSettingModelActivation;
            let mut controls =
                CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default()).unwrap();
            let mut endpoint =
                CallerSettingEndpoint::<3, _, _>::new(settings, &mut handler, &mut activation);
            let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
            let mut group = CallerMmsSettingServiceGroup::new(
                live,
                &mut table,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default(),
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                publish_caller_model_services_drained(
                    live,
                    candidate,
                    &mut controls,
                    &mut group,
                    &[lease],
                    &[],
                    1,
                    TypeLimits::default()
                ),
                Err(CallerMmsModelServicesError::Control(
                    ControlServiceError::Schema
                ))
            ));
            assert_eq!(live.version(), original);
            assert_eq!(candidate.version(), None);
            assert_eq!(group.model_version(), original);
            assert!((0..2).all(|i| controls.control(i).unwrap().model_version() == original));
        });
    });
}

#[test]
fn joint_rebind_of_an_already_published_model_has_the_same_all_or_nothing_boundary() {
    reengineering::transport::connected(|runner| {
        fixture(|models, endpoints, settings| {
            let [live, bad, good] = models;
            let original = live.version();
            bad.update_process_atomic(&[CallerMmsWrite {
                name: SG,
                value: BorrowedData::Integer(99),
            }])
            .unwrap();
            let mut handler =
                |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
            let mut activation = CallerSettingModelActivation;
            let mut controls =
                CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default()).unwrap();
            let mut endpoint =
                CallerSettingEndpoint::<3, _, _>::new(settings, &mut handler, &mut activation);
            let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
            let mut group = CallerMmsSettingServiceGroup::new(
                live,
                &mut table,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default(),
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            live.publish_drained(bad, &[lease], &[], 1).unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                rebind_caller_model_services_drained(
                    live,
                    &mut controls,
                    &mut group,
                    &[lease],
                    1,
                    TypeLimits::default()
                ),
                Err(CallerMmsModelServicesError::Settings(_))
            ));
            assert_eq!(group.model_version(), original);
            assert!((0..2).all(|i| controls.control(i).unwrap().model_version() == original));
            let lease = runner.engineering_lease().unwrap();
            let current = live.publish_drained(good, &[lease], &[], 1).unwrap();
            let lease = runner.engineering_lease().unwrap();
            rebind_caller_model_services_drained(
                live,
                &mut controls,
                &mut group,
                &[lease],
                1,
                TypeLimits::default(),
            )
            .unwrap();
            assert_eq!(group.model_version(), Some(current));
            assert!((0..2).all(|i| controls.control(i).unwrap().model_version() == Some(current)));
            assert_eq!(current.generation, 3);
        });
    });
}

#[test]
fn retained_edit_and_missing_sources_refuse_joint_publication_without_retiring_authority() {
    reengineering::transport::connected(|runner| {
        fixture(|models, endpoints, settings| {
            let [live, candidate, _] = models;
            let original = live.version();
            settings.core_mut().select_edit(OWNER, 2, 1).unwrap();
            settings
                .core_mut()
                .write(OWNER, 0, &[0x85, 1, 55], 2)
                .unwrap();
            let deadline = settings.core().current_edit(2).unwrap().deadline;
            let mut handler =
                |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
            let mut activation = CallerSettingModelActivation;
            let mut controls =
                CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default()).unwrap();
            {
                let mut endpoint =
                    CallerSettingEndpoint::<3, _, _>::new(settings, &mut handler, &mut activation);
                let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
                let mut group = CallerMmsSettingServiceGroup::new(
                    live,
                    &mut table,
                    CallerSettingServiceGroupLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap();
                assert!(matches!(
                    publish_caller_model_services_drained(
                        live,
                        candidate,
                        &mut controls,
                        &mut group,
                        &[],
                        &[],
                        1,
                        TypeLimits::default()
                    ),
                    Err(CallerMmsModelServicesError::Sources)
                ));
                let lease = runner.engineering_lease().unwrap();
                assert!(matches!(
                    publish_caller_model_services_drained(
                        live,
                        candidate,
                        &mut controls,
                        &mut group,
                        &[lease],
                        &[],
                        1,
                        TypeLimits::default()
                    ),
                    Err(CallerMmsModelServicesError::Settings(
                        CallerSettingServiceGroupError::Endpoint {
                            error: CallerSettingServiceError::Binding(
                                CallerSettingBindingError::EditActive
                            ),
                            ..
                        }
                    ))
                ));
                assert_eq!(group.model_version(), original);
                assert_eq!(live.version(), original);
                assert_eq!(candidate.version(), None);
                assert_eq!(group.expire(deadline - 1), 0);
            }
            assert_eq!(
                settings.core().read_edit(OWNER, 0, 2),
                Some(&[0x85, 1, 55][..])
            );
            assert_eq!(settings.core().current_edit(2).unwrap().deadline, deadline);
        });
    });
}

#[test]
fn individually_valid_families_cannot_jointly_claim_the_same_ctlmodel_attribute() {
    reengineering::transport::connected(|runner| {
        let (mut oper_bytes, mut mode_bytes) = ([0; 256], [0x85, 1, 1]);
        let n = command(&mut oper_bytes, false, 0, 0, 0);
        let co = [
            CallerMmsVariable::new(
                OPER,
                CallerMmsValue::attach(
                    &mut oper_bytes,
                    n,
                    Some(BorrowedType::from_node(&SCHEMA)),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                false,
            ),
            CallerMmsVariable::new(
                MODEL,
                CallerMmsValue::attach(
                    &mut mode_bytes,
                    3,
                    Some(BorrowedType::from_node(&INTEGER)),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                false,
            ),
        ];
        let int8 = &[0x85, 1, 8][..];
        let seeds = [
            (SE, &[0x85, 1, 1][..], int8),
            (NUM, &[0x86, 1, 2][..], UINT8),
            (ACT, &[0x86, 1, 1][..], UINT8),
            (EDIT, &[0x86, 1, 0][..], UINT8),
            (CONFIRM, &[0x83, 1, 0][..], BOOL),
            (TIME_NAME, &[0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0x60][..], UTC),
        ]
        .map(
            |(name, encoded_value, encoded_type)| CallerMmsVariableSeed {
                name,
                encoded_value,
                encoded_type,
                writable: false,
            },
        );
        let mut bytes = [[0; 64]; 6];
        let sg = initialize_caller_model(
            &seeds,
            bytes.each_mut().map(<[u8; 64]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
        let mut entries = co.into_iter().chain(sg);
        let mut rows = core::array::from_fn::<_, 8, _>(|_| entries.next().unwrap());
        let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let bindings = [CallerSettingBinding {
            committed: MODEL,
            editable: SE,
            encoded_type: int8,
        }];
        let values = [
            CallerMmsValueSeed {
                encoded_value: &[0x85, 1, 1],
                encoded_type: int8,
            },
            CallerMmsValueSeed {
                encoded_value: &[0x85, 1, 2],
                encoded_type: int8,
            },
        ];
        let seed = CallerSettingGroupSeed {
            bindings: &bindings,
            attributes: &ATTRIBUTES,
            groups: &values,
            working: &values[..1],
            active_group: 1,
        };
        let mut memory = [[0; 32]; 3];
        let mut storage = seed
            .initialize_storage(
                memory.each_mut().map(<[u8; 32]>::as_mut_slice),
                CallerMmsInitializationLimits::default(),
            )
            .unwrap();
        let mut setting = seed
            .install_storage(
                &model,
                &mut storage,
                TypeLimits::default(),
                CallerSettingGroupLimits::default(),
            )
            .unwrap();
        let mut control_memory = [[0; 512]; 5];
        let mut endpoints = [reengineering::direct(0, &model, &mut control_memory)];
        let mut controls =
            CallerMmsControlGroup::new(&model, &mut endpoints, ControlGroupLimits::default())
                .unwrap();
        let mut handler =
            |_: u16, _: CallerSettingValues<'_, '_, '_>| panic!("engineering must not actuate");
        let mut activation = CallerSettingModelActivation;
        let mut endpoint =
            CallerSettingEndpoint::<3, _, _>::new(&mut setting, &mut handler, &mut activation);
        let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
        let mut settings = CallerMmsSettingServiceGroup::new(
            &model,
            &mut endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let lease = runner.engineering_lease().unwrap();
        assert!(matches!(
            rebind_caller_model_services_drained(
                &model,
                &mut controls,
                &mut settings,
                &[lease],
                1,
                TypeLimits::default()
            ),
            Err(CallerMmsModelServicesError::Overlap {
                endpoint: 0,
                name: 0
            })
        ));
        assert_eq!(
            model.get(MODEL).unwrap().value().unwrap(),
            BorrowedData::Integer(1)
        );
    });
}
