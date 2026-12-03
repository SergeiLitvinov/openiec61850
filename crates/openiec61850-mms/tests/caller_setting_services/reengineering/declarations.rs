//! Retained SGCB state and real wire routing across explicit heterogeneous declaration changes.
use super::*;
const SG_C: ObjectName<'static> = name(b"C", b"LLN0$SG$S$v");
const SE_C: ObjectName<'static> = name(b"C", b"LLN0$SE$S$v");
const SG_D: ObjectName<'static> = name(b"D", b"LLN0$SG$S$v");
const PAIR_C: [CallerSettingBinding<'static>; 1] = [CallerSettingBinding {
    committed: SG_C,
    editable: SE_C,
    encoded_type: INT,
}];
const PAIRS_D: [CallerSettingBinding<'static>; 2] = [
    CallerSettingBinding {
        committed: SG_D,
        editable: name(b"D", b"LLN0$SE$S$v"),
        encoded_type: INT,
    },
    CallerSettingBinding {
        committed: name(b"D", b"LLN0$SG$S$flag"),
        editable: name(b"D", b"LLN0$SE$S$flag"),
        encoded_type: BOOL,
    },
];
const fn meta(domain: &'static [u8], i: usize) -> CallerSettingAttributeSeed<'static> {
    CallerSettingAttributeSeed {
        role: ROLES[i],
        name: name(domain, ITEMS[i]),
        encoded_type: match i {
            3 => BOOL,
            4 => UTC,
            _ => UINT,
        },
    }
}
const fn metas(domain: &'static [u8]) -> [CallerSettingAttributeSeed<'static>; 6] {
    [
        meta(domain, 0),
        meta(domain, 1),
        meta(domain, 2),
        meta(domain, 3),
        meta(domain, 4),
        meta(domain, 5),
    ]
}
const ATTR_C: [CallerSettingAttributeSeed<'static>; 6] = metas(b"C");
const ATTR_D: [CallerSettingAttributeSeed<'static>; 6] = metas(b"D");
const ATTR_A: [CallerSettingAttributeSeed<'static>; 6] = metas(b"A");
const DECL_C: CallerSettingGroupDeclaration<'static> = CallerSettingGroupDeclaration {
    bindings: &PAIR_C,
    attributes: &ATTR_C,
};
const DECL_D: CallerSettingGroupDeclaration<'static> = CallerSettingGroupDeclaration {
    bindings: &PAIRS_D,
    attributes: &ATTR_D,
};
pub(super) fn rename_seed(
    mut seed: CallerMmsVariableSeed<'static>,
) -> CallerMmsVariableSeed<'static> {
    if let ObjectName::DomainSpecific { domain_id, item_id } = seed.name {
        seed.name = name(if domain_id == b"A" { b"C" } else { b"D" }, item_id);
    }
    seed
}
fn read_value(
    group: &mut CallerMmsSettingServiceGroup<'_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    target: ObjectName<'_>,
    expected: BorrowedData<'_>,
) {
    dispatch(|d| {
        let mut output = [0; 512];
        let size = group
            .handle_mms(model, None, read(1, &[target]), d, &mut output)
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_read_response_borrowed(&output[..size])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![BorrowedAccessResult::Success(expected)]
        );
    });
}
#[test]
fn heterogeneous_declarations_publish_current_images_atomically_and_keep_original_wire_lifecycle() {
    transport::connected(|runner| {
        models_profile(true, 6, |models, first, second| {
            let [live, candidate, _] = models;
            let devices = [Device::default(), Device::default()];
            let mut a = Handler {
                device: &devices[0],
                members: 1,
            };
            let mut b = Handler {
                device: &devices[1],
                members: 2,
            };
            let utc = [2, 3, 4, 5, 6, 7, 8, 0x60];
            first.core_mut().select_edit(OWNER, 2, 1).unwrap();
            first.core_mut().write(OWNER, 0, &[0x85, 1, 42], 2).unwrap();
            first.core_mut().confirm_edit(OWNER, 3).unwrap();
            first
                .activate_in_model::<3, _>(live, 2, 5, utc, TypeLimits::default(), &mut a)
                .unwrap();
            let (mut aa, mut ba) = (CallerSettingModelActivation, CallerSettingModelActivation);
            {
                let mut ep_a = CallerSettingEndpoint::<3, _, _>::new(first, &mut a, &mut aa)
                    .with_declaration(DECL_C);
                let mut ep_b = CallerSettingEndpoint::<4, _, _>::new(second, &mut b, &mut ba)
                    .with_declaration(DECL_D);
                let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut ep_b];
                let mut group = CallerMmsSettingServiceGroup::new(
                    live,
                    &mut endpoints,
                    CallerSettingServiceGroupLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap();
                let mut control_table = [];
                let mut controls =
                    openiec61850_mms::server::control_service::CallerMmsControlGroup::new(
                        live,
                        &mut control_table,
                        openiec61850_mms::server::control_service::ControlGroupLimits::default(),
                    )
                    .unwrap();
                let mut definitions = [0; 512];
                let mut slots = [CallerNamedListSlot::new(&mut definitions)];
                let mut registry =
                    CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                        .unwrap();
                registry.enable_bindings(602).unwrap();
                let triggers =
                    openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x40).unwrap();
                let mut active = CallerMmsLogControl::new(1, triggers);
                active.configure(0, true, triggers).unwrap();
                for phase in 0..4 {
                    if phase == 1 {
                        candidate
                            .update_process_atomic(&[
                                CallerMmsWrite {
                                    name: SG_C,
                                    value: BorrowedData::Integer(42),
                                },
                                CallerMmsWrite {
                                    name: attribute(b"C", CallerSettingAttribute::Active),
                                    value: BorrowedData::Unsigned(2),
                                },
                                CallerMmsWrite {
                                    name: attribute(b"C", CallerSettingAttribute::LastActivation),
                                    value: BorrowedData::UtcTime(&utc),
                                },
                                CallerMmsWrite {
                                    name: SG_D,
                                    value: BorrowedData::Integer(99),
                                },
                            ])
                            .unwrap();
                    } else if phase == 2 {
                        candidate
                            .update_process_atomic(&[CallerMmsWrite {
                                name: SG_D,
                                value: BorrowedData::Integer(100),
                            }])
                            .unwrap();
                    }
                    let consumer = [CallerMmsModelConsumer::Log(&active)];
                    let consumers = if phase == 2 { &consumer[..] } else { &[] };
                    let lease = runner.engineering_lease().unwrap();
                    let result = publish_caller_model_declarations_drained(
                        live,
                        candidate,
                        &mut controls,
                        None,
                        &mut group,
                        &mut registry,
                        &[],
                        &mut [],
                        &mut [],
                        &mut [],
                        &mut [],
                        CallerMmsProducerReconfigurationWorkspace {
                            logs: &mut [],
                            reports: &mut [],
                            identities: &mut [],
                        },
                        &[lease],
                        consumers,
                        CallerMmsModelProducerEngineering {
                            now: 6,
                            maximum_owners: 4,
                            projection: CallerMmsReadLimits::default(),
                            types: TypeLimits::default(),
                        },
                    );
                    if phase == 3 {
                        assert_eq!(result.unwrap().version.generation, 2);
                    } else {
                        if phase < 2 {
                            assert!(matches!(result, Err(CallerMmsModelProducerError::Services(
                                CallerMmsModelServicesError::Settings(CallerSettingServiceGroupError::Endpoint {
                                    index, error: CallerSettingServiceError::Binding(CallerSettingBindingError::ProcessImage)
                                }))) if index == phase));
                        } else {
                            assert!(matches!(
                                result,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Publication(
                                        CallerMmsModelPublicationError::Consumer { index: 0 }
                                    )
                                ))
                            ));
                        }
                        assert_eq!(live.version().unwrap().generation, 1);
                        assert_eq!(candidate.version(), None);
                        assert_eq!(group.model_version().unwrap().generation, 1);
                        read_value(&mut group, live, SG_A, BorrowedData::Integer(42));
                    }
                    assert_eq!((devices[0].calls.get(), devices[1].calls.get()), (1, 0));
                }
                read_value(&mut group, live, SG_C, BorrowedData::Integer(42));
                read_value(
                    &mut group,
                    live,
                    attribute(b"C", CallerSettingAttribute::Active),
                    BorrowedData::Unsigned(2),
                );
                dispatch(|d| {
                    let mut output = [0; 512];
                    assert_eq!(
                        group
                            .handle_mms(live, None, read(2, &[SG_A]), d, &mut output)
                            .unwrap(),
                        None
                    );
                    d.context.now = 10;
                    for (id, now, names, values) in [
                        (
                            3,
                            10,
                            vec![attribute(b"C", CallerSettingAttribute::Edit)],
                            vec![BorrowedData::Unsigned(1)],
                        ),
                        (4, 11, vec![SE_C], vec![BorrowedData::Integer(88)]),
                        (
                            5,
                            12,
                            vec![attribute(b"C", CallerSettingAttribute::Confirm)],
                            vec![BorrowedData::Boolean(true)],
                        ),
                        (
                            6,
                            13,
                            vec![attribute(b"C", CallerSettingAttribute::Active)],
                            vec![BorrowedData::Unsigned(1)],
                        ),
                        (
                            7,
                            14,
                            vec![attribute(b"D", CallerSettingAttribute::Active)],
                            vec![BorrowedData::Unsigned(3)],
                        ),
                    ] {
                        d.context.now = now;
                        let size = group
                            .handle_mms(live, None, write(id, &names, &values), d, &mut output)
                            .unwrap()
                            .unwrap();
                        assert_eq!(outcomes(&output[..size]), vec![WriteResult::Success]);
                    }
                });
                read_value(&mut group, live, SG_C, BorrowedData::Integer(88));
                read_value(&mut group, live, SG_D, BorrowedData::Integer(102));
                assert_eq!((devices[0].calls.get(), devices[1].calls.get()), (2, 1));
                let lease = runner.engineering_lease().unwrap();
                group
                    .reengineer_drained(live, &[lease], 1, TypeLimits::default())
                    .unwrap();
            }
            assert_eq!(first.declaration().bindings[0].committed, SG_C);
            assert_eq!(
                first.core().committed(2).unwrap().value(0).unwrap(),
                BorrowedData::Integer(42)
            );
            assert_eq!(
                second.core().committed(2).unwrap().value(1).unwrap(),
                BorrowedData::Boolean(true)
            );
            assert_eq!(second.core().state().active_group(), 3);
        });
    });
}
#[test]
fn staged_declarations_refuse_final_ownership_overlap_and_name_quota_without_changing_sources() {
    transport::connected(|runner| {
        models_profile(true, 6, |models, first, second| {
            const CONFLICT: [CallerSettingAttributeSeed<'static>; 6] = [
                ATTR_D[0], ATTR_D[1], ATTR_D[2], ATTR_C[3], ATTR_D[4], ATTR_D[5],
            ];
            let [live, candidate, _] = models;
            let devices = [Device::default(), Device::default()];
            let (mut a, mut b) = (
                Handler {
                    device: &devices[0],
                    members: 1,
                },
                Handler {
                    device: &devices[1],
                    members: 2,
                },
            );
            let (mut aa, mut ba) = (CallerSettingModelActivation, CallerSettingModelActivation);
            let mut ep_a = CallerSettingEndpoint::<3, _, _>::new(first, &mut a, &mut aa)
                .with_declaration(DECL_C);
            let mut ep_b = CallerSettingEndpoint::<4, _, _>::new(second, &mut b, &mut ba)
                .with_declaration(CallerSettingGroupDeclaration {
                    attributes: &CONFLICT,
                    ..DECL_D
                });
            let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut ep_b];
            let mut settings = CallerMmsSettingServiceGroup::new(
                live,
                &mut endpoints,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default(),
            )
            .unwrap();
            let mut controls = [];
            let mut controls =
                openiec61850_mms::server::control_service::CallerMmsControlGroup::new(
                    live,
                    &mut controls,
                    openiec61850_mms::server::control_service::ControlGroupLimits::default(),
                )
                .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                publish_caller_model_service_declarations_drained(
                    live,
                    candidate,
                    &mut controls,
                    None,
                    &mut settings,
                    &[lease],
                    &[],
                    4,
                    TypeLimits::default()
                ),
                Err(CallerMmsModelServicesError::Settings(
                    CallerSettingServiceGroupError::Overlap {
                        first: 0,
                        second: 1
                    }
                ))
            ));
            assert_eq!(live.version().unwrap().generation, 1);
            read_value(&mut settings, live, SG_A, BorrowedData::Integer(10));
        });
        models_profile(false, 5, |models, first, second| {
            let [live, _, _] = models;
            let devices = [Device::default(), Device::default()];
            let (mut a, mut b) = (
                Handler {
                    device: &devices[0],
                    members: 1,
                },
                Handler {
                    device: &devices[1],
                    members: 2,
                },
            );
            let (mut aa, mut ba) = (CallerSettingModelActivation, CallerSettingModelActivation);
            let mut ep_a = CallerSettingEndpoint::<3, _, _>::new(first, &mut a, &mut aa)
                .with_declaration(CallerSettingGroupDeclaration {
                    bindings: &PAIRS_A,
                    attributes: &ATTR_A,
                });
            let mut ep_b = CallerSettingEndpoint::<4, _, _>::new(second, &mut b, &mut ba);
            let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut ep_b];
            let mut settings = CallerMmsSettingServiceGroup::new(
                live,
                &mut endpoints,
                CallerSettingServiceGroupLimits {
                    maximum_endpoints: 2,
                    maximum_names: 19,
                },
                TypeLimits::default(),
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert!(matches!(
                settings.reengineer_drained(live, &[lease], 1, TypeLimits::default()),
                Err(CallerSettingServiceGroupError::Limits)
            ));
            read_value(&mut settings, live, SG_A, BorrowedData::Integer(10));
        });
    });
}
#[test]
fn declaration_schema_changes_refuse_even_when_current_value_bytes_fit_both_integer_types() {
    transport::connected(|runner| {
        const INT32: &[u8] = &[0x85, 1, 32];
        const PAIR: [CallerSettingBinding<'static>; 1] = [CallerSettingBinding {
            encoded_type: INT32,
            ..PAIR_C[0]
        }];
        let seeds = process_seeds().map(|seed| {
            let mut seed = rename_seed(seed);
            if seed.name == SG_C || seed.name == SE_C {
                seed.encoded_type = INT32;
            }
            seed
        });
        models_seeds(&seeds, 6, |models, first, _| {
            let [live, candidate, _] = models;
            let lease = runner.engineering_lease().unwrap();
            live.publish_drained(candidate, &[lease], &[], 1).unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                first.reengineer_drained(
                    live,
                    CallerSettingGroupDeclaration {
                        bindings: &PAIR,
                        attributes: &ATTR_C
                    },
                    &[lease],
                    1,
                    TypeLimits::default()
                ),
                Err(CallerSettingBindingError::Configuration)
            );
            assert_eq!(first.declaration().bindings[0].committed, SG_A);
            assert_eq!(
                first.core().committed(2).unwrap().value(0).unwrap(),
                BorrowedData::Integer(20)
            );
        });
    });
}
