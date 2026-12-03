//! Explicit final routing, whole-table refusal and original endpoint replay continuity.
use super::*;
const NO_FAILURES: [(usize, ControlServiceError); 0] = [];
fn binding(index: usize) -> ControlBinding<'static> {
    ControlBinding {
        oper: OPERS[index],
        model: MODELS[index],
        sbo: None,
        sbow: None,
        cancel: None,
        selection_token: b"",
        oper_reference: if index == 0 {
            "LD0/CSWI1$CO$Pos$Oper"
        } else {
            "LD0/CSWI2$CO$Pos$Oper"
        },
    }
}
fn send(
    group: &mut CallerMmsControlGroup<'_, 'static, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    oper: ObjectName<'static>,
    number: u8,
    now: u64,
    count: &Cell<usize>,
) -> Vec<(usize, ControlServiceError)> {
    let mut encoded = [0; 256];
    let n = command(&mut encoded, true, number, 0, 0);
    let value = decode_data_borrowed_with_limits(&encoded[..n], DataLimits::default()).unwrap();
    let mut policy = groups::GroupPolicy {
        denied: None,
        calls: 0,
    };
    let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
        count.set(count.get() + 1);
        Ok::<(), u16>(())
    };
    let mut failures = Vec::new();
    groups::dispatch_group(
        group,
        model,
        groups::write(&[oper], &[value]),
        OWNER,
        now,
        &mut policy,
        &mut handler,
        &mut failures,
        &mut [0; 512],
    )
    .unwrap();
    failures
}
#[test]
fn complete_binding_swap_preserves_original_replay_and_refuses_late_schema_or_duplicate_names() {
    transport::connected(|runner| {
        let mut bytes = [[0; 256]; 4];
        let mut rows = rows(&mut bytes, 1);
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let original = model.enable_versioning(507).unwrap();
        let (mut one, mut two) = ([[0; 512]; 5], [[0; 512]; 5]);
        let mut endpoints = [direct(0, &model, &mut one), direct(1, &model, &mut two)];
        let lease = runner.engineering_lease().unwrap();
        endpoints[0]
            .reengineer_drained(&model, binding(1), &[lease], 1)
            .unwrap();
        assert_eq!(endpoints[0].oper_name(), OPERS[1]);
        let lease = runner.engineering_lease().unwrap();
        endpoints[0]
            .reengineer_drained(&model, binding(0), &[lease], 1)
            .unwrap();
        let mut group =
            CallerMmsControlGroup::new(&model, &mut endpoints, ControlGroupLimits::default())
                .unwrap();
        let count = Cell::new(0);
        assert_eq!(
            send(&mut group, &mut model, OPER, 7, 1, &count),
            NO_FAILURES
        );
        let mut proposed = [binding(1), binding(0)];
        for failure in 0..3 {
            match failure {
                0 => proposed[1] = proposed[0],
                1 => {
                    proposed[1] = ControlBinding {
                        oper_reference: "LD0/wrong",
                        ..binding(0)
                    }
                }
                _ => proposed[1] = binding(0),
            }
            let lease = runner.engineering_lease().unwrap();
            let input = if failure == 2 {
                &proposed[..1]
            } else {
                &proposed
            };
            assert!(
                group
                    .reengineer_drained(&model, input, &[lease], 1)
                    .is_err()
            );
            assert_eq!(group.control(0).unwrap().oper_name(), OPER);
            assert_eq!(group.control(1).unwrap().oper_name(), OPERS[1]);
            assert_eq!(count.get(), 1);
        }
        proposed[1] = binding(0);
        assert_eq!(
            group.reengineer_drained(&model, &proposed, &[], 1),
            Err(ControlServiceError::EngineeringSources)
        );
        let lease = runner.engineering_lease().unwrap();
        group
            .reengineer_drained(&model, &proposed, &[lease], 1)
            .unwrap();
        assert_eq!(group.control(0).unwrap().oper_name(), OPERS[1]);
        assert_eq!(group.control(1).unwrap().oper_name(), OPERS[0]);
        assert_eq!(group.control(0).unwrap().model_version(), Some(original));
        assert!(matches!(
            send(&mut group, &mut model, OPERS[1], 7, 2, &count).as_slice(),
            [(
                0,
                ControlServiceError::Control(ControlError::DuplicateControlNumber(7))
            )]
        ));
        let token = group.information_next(OWNER, 2).unwrap().token;
        group.acknowledge_information(token).unwrap();
        assert_eq!(count.get(), 1);
        assert_eq!(
            send(&mut group, &mut model, OPER, 7, 2, &count),
            NO_FAILURES
        );
        assert_eq!(
            send(&mut group, &mut model, OPERS[1], 8, 3, &count),
            NO_FAILURES
        );
        assert_eq!(count.get(), 3);
    });
}
#[test]
fn producer_publication_moves_control_domains_atomically_and_preserves_original_replay() {
    use openiec61850_mms::server::setting_group::{
        CallerMmsSettingServiceGroup, CallerSettingServiceGroupLimits,
    };
    const NEXT_OPER: [ObjectName<'static>; 2] = [
        ObjectName::DomainSpecific {
            domain_id: b"NEW",
            item_id: b"CSWI1$CO$Pos$Oper",
        },
        ObjectName::DomainSpecific {
            domain_id: b"NEW",
            item_id: b"CSWI2$CO$Pos$Oper",
        },
    ];
    const NEXT_MODEL: [ObjectName<'static>; 2] = [
        ObjectName::DomainSpecific {
            domain_id: b"NEW",
            item_id: b"CSWI1$CF$Pos$ctlModel",
        },
        ObjectName::DomainSpecific {
            domain_id: b"NEW",
            item_id: b"CSWI2$CF$Pos$ctlModel",
        },
    ];
    transport::connected(|runner| {
        let (mut a, mut b) = ([[0; 256]; 4], [[0; 256]; 4]);
        let (mut old_rows, mut next_rows) = (
            rows(&mut a, 1),
            rows_named(&mut b, 1, NEXT_OPER, NEXT_MODEL),
        );
        let mut model =
            CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut next_rows, CallerMmsModelLimits::default()).unwrap();
        let old = model.enable_versioning(508).unwrap();
        let (mut one, mut two) = ([[0; 512]; 5], [[0; 512]; 5]);
        let mut endpoints = [direct(0, &model, &mut one), direct(1, &model, &mut two)];
        let mut controls =
            CallerMmsControlGroup::new(&model, &mut endpoints, ControlGroupLimits::default())
                .unwrap();
        let mut empty = [];
        let mut settings = CallerMmsSettingServiceGroup::new(
            &model,
            &mut empty,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let mut definitions = [0; 512];
        let mut slots = [CallerNamedListSlot::new(&mut definitions)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(908).unwrap();
        let count = Cell::new(0);
        assert_eq!(
            send(&mut controls, &mut model, OPER, 9, 1, &count),
            NO_FAILURES
        );
        let mut proposed = core::array::from_fn::<_, 2, _>(|index| ControlBinding {
            oper: NEXT_OPER[index],
            model: NEXT_MODEL[index],
            oper_reference: if index == 0 {
                "NEW/CSWI1$CO$Pos$Oper"
            } else {
                "NEW/CSWI2$CO$Pos$Oper"
            },
            ..binding(index)
        });
        let mut active = CallerMmsLogControl::new(
            1,
            openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x40).unwrap(),
        );
        active.configure(0, true, active.triggers()).unwrap();
        for phase in 0..3 {
            proposed[1].oper_reference = if phase == 0 {
                "NEW/bad"
            } else {
                "NEW/CSWI2$CO$Pos$Oper"
            };
            let lease = runner.engineering_lease().unwrap();
            let consumers = [CallerMmsModelConsumer::Log(&active)];
            let consumers = if phase == 1 { &consumers[..] } else { &[] };
            let result = publish_caller_model_producers_control_bindings_drained(
                &mut model,
                &mut candidate,
                &mut controls,
                &proposed,
                &mut settings,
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
                    now: 2,
                    maximum_owners: 4,
                    projection: CallerMmsReadLimits::default(),
                    types: TypeLimits::default(),
                },
            );
            if phase == 2 {
                assert_eq!(result.unwrap().version.generation, 2);
            } else {
                if phase == 0 {
                    assert!(
                        matches!(
                            &result,
                            Err(CallerMmsModelProducerError::Services(
                                CallerMmsModelServicesError::Control(ControlServiceError::Schema)
                            ))
                        ),
                        "unexpected refusal: {result:?}"
                    );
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
                assert_eq!(model.version(), Some(old));
                assert_eq!(candidate.version(), None);
                assert_eq!(controls.control(0).unwrap().oper_name(), OPER);
                assert_eq!(controls.control(1).unwrap().model_version(), Some(old));
            }
            assert_eq!(count.get(), 1);
        }
        assert!(model.get(OPER).is_none());
        assert!(model.get(NEXT_OPER[0]).is_some());
        assert_eq!(controls.control(0).unwrap().oper_name(), NEXT_OPER[0]);
        assert_eq!(
            controls.control(1).unwrap().model_version(),
            model.version()
        );
        assert!(matches!(
            send(&mut controls, &mut model, NEXT_OPER[0], 9, 3, &count).as_slice(),
            [(
                0,
                ControlServiceError::Control(ControlError::DuplicateControlNumber(9))
            )]
        ));
        let token = controls.information_next(OWNER, 2).unwrap().token;
        controls.acknowledge_information(token).unwrap();
        assert_eq!(
            send(&mut controls, &mut model, NEXT_OPER[0], 10, 4, &count),
            NO_FAILURES
        );
        assert_eq!(count.get(), 2);
    });
}
