//! Mixed SGCB/data services retain one model, original member positions and full reply admission.
use super::*;
const SPARE: ObjectName<'static> = name(b"LLN0$ST$spare");
fn selected(name: ObjectName<'_>) -> BorrowedVariableSpecification<'_> {
    BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"v"),
        )),
    }
}
#[derive(Default)]
struct Access {
    batch: usize,
    lists: usize,
    members: usize,
    indices: [usize; 16],
    counts: [usize; 16],
    denied: Option<usize>,
    deny_batch: bool,
    deny_list: bool,
}
impl CallerMmsAccessPolicy for Access {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        self.lists += 1;
        !self.deny_list
    }
    fn authorize_batch(&mut self, a: CallerMmsAccessBatch<'_>) -> bool {
        self.counts[self.batch] = a.variables.len();
        self.batch += 1;
        if let Some(values) = a.values {
            assert_eq!(values.len(), a.variables.len());
        }
        !self.deny_batch
    }
    fn authorize_member(&mut self, a: CallerMmsAccessRequest<'_>) -> bool {
        self.indices[self.members] = a.index;
        self.members += 1;
        assert!(matches!(a.current, BorrowedData::Structure(_)));
        assert_eq!(
            a.candidate.is_some(),
            a.operation == CallerMmsAccessOperation::Write
        );
        self.denied != Some(a.index)
    }
}
impl CallerNamedListManagementPolicy for Access {}

fn local<P: CallerMmsAccessPolicy>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    policy: &mut P,
    association: u64,
    definitions: &[BorrowedNamedVariableList<'_>],
    limits: CallerMmsDataServiceLimits,
    test: impl FnOnce(&mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>),
) {
    let mut memory = [[0; 1024]; 3];
    let mut slots = memory.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(1).unwrap();
    for &definition in definitions {
        registry
            .define_projected_bound_identity(
                model,
                definition,
                matches!(definition.name, ObjectName::AssociationSpecific(_)).then_some(OWNER.id),
                false,
                CallerMmsReadLimits::default(),
            )
            .unwrap();
    }
    let mut bytes = [[0; 512]; 16];
    let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    let mut services = CallerMmsLocalDataServices::new(
        model,
        &mut registry,
        association,
        policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut scratch,
            write_results: &mut results,
        },
        limits,
    )
    .unwrap();
    test(&mut services);
}
fn results(bytes: &[u8]) -> std::vec::Vec<WriteResult> {
    decode_write_response_borrowed(bytes)
        .unwrap()
        .1
        .iter()
        .collect()
}

#[test]
fn mixed_selected_write_confirms_activates_and_preserves_earlier_effects() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            let mut policy = Access::default();
            local(
                model,
                &mut policy,
                OWNER.id,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let members = [
                        selected(SPARE),
                        scalar(NAMES[4]),
                        selected(SE),
                        scalar(NAMES[5]),
                        scalar(NAMES[3]),
                        selected(SPARE),
                    ];
                    let proposed = [
                        BorrowedData::Integer(41),
                        BorrowedData::Unsigned(2),
                        BorrowedData::Integer(55),
                        BorrowedData::Boolean(true),
                        BorrowedData::Unsigned(2),
                        BorrowedData::Boolean(true),
                    ];
                    let mut output = [0xa5; 1024];
                    let mut calls = 0;
                    let mut activation =
                        |r: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                         m: &mut CallerMmsModel<'_, '_, '_, '_>,
                         request: CallerSettingActivationRequest,
                         limits: &CallerSettingServiceLimits,
                         h: &mut Actuator| {
                            calls += 1;
                            assert_eq!(request.index, 4);
                            r.activate_in_model::<3, _>(
                                m,
                                request.group,
                                request.context.now,
                                request.context.activation_utc,
                                limits.types,
                                h,
                            )
                        };
                    let used = services
                        .handle_setting_data::<3, _, _, _>(
                            runtime,
                            write(77, &members, &proposed),
                            d,
                            &mut activation,
                            &mut output,
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        results(&output[..used]),
                        [
                            WriteResult::Success,
                            WriteResult::Success,
                            WriteResult::Success,
                            WriteResult::Success,
                            WriteResult::Success,
                            WriteResult::Failure(7)
                        ]
                    );
                    assert_eq!(calls, 1);
                    assert_eq!(d.handler.last, 55);
                    let BorrowedData::Structure(fields) =
                        services.model().get(SPARE).unwrap().value().unwrap()
                    else {
                        panic!("parent")
                    };
                    assert_eq!(fields.iter().next(), Some(BorrowedData::Integer(41)));
                    let BorrowedData::Array(samples) = fields.iter().nth(1).unwrap() else {
                        panic!("array")
                    };
                    assert_eq!(
                        samples.iter().collect::<std::vec::Vec<_>>(),
                        [
                            BorrowedData::Unsigned(1),
                            BorrowedData::Unsigned(2),
                            BorrowedData::Unsigned(3)
                        ]
                    );
                },
            );
            assert_eq!(policy.batch, 1);
            assert_eq!(policy.counts[0], 6);
            assert_eq!(&policy.indices[..policy.members], &[0]);
            assert_eq!(d.policy.members, 4);
            assert_eq!(runtime.core().state().active_group(), 2);
        });
    });
}

#[test]
fn mixed_read_stages_private_values_and_preserves_output_on_late_denial() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            runtime.core_mut().select_edit(OWNER, 2, 0).unwrap();
            let mut policy = Access {
                denied: Some(2),
                ..Default::default()
            };
            local(
                model,
                &mut policy,
                OWNER.id,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let members = [selected(SG), selected(SE), selected(SPARE)];
                    let mut output = [0xa5; 1024];
                    assert!(matches!(
                        services.handle_setting_data::<3, _, _, _>(
                            runtime,
                            read(1, &members),
                            d,
                            &mut CallerSettingModelActivation,
                            &mut output
                        ),
                        Err(CallerSettingServiceError::Denied)
                    ));
                    assert_eq!(output, [0xa5; 1024]);
                },
            );
            assert_eq!(&policy.indices[..policy.members], &[2]);
            assert_eq!(policy.counts[0], 3);
        });
    });
}

#[test]
fn mixed_short_reply_and_both_aggregate_policies_precede_mutation() {
    for mode in 0..4 {
        fixture(false, 300_000, |runtime, model| {
            dispatch(|d| {
                let mut policy = Access {
                    deny_batch: mode == 1,
                    ..Default::default()
                };
                if mode == 2 {
                    d.policy.allow = false;
                }
                local(
                    model,
                    &mut policy,
                    OWNER.id,
                    &[],
                    CallerMmsDataServiceLimits::default(),
                    |services| {
                        let members = [scalar(NAMES[4]), selected(SPARE)];
                        let proposed = [BorrowedData::Unsigned(2), BorrowedData::Integer(41)];
                        let mut output = [0xa5; 128];
                        let out = if mode == 0 {
                            &mut output[..1]
                        } else {
                            &mut output[..]
                        };
                        if mode == 3 {
                            d.context.association.id = 8;
                        }
                        assert!(
                            services
                                .handle_setting_data::<3, _, _, _>(
                                    runtime,
                                    write(1, &members, &proposed),
                                    d,
                                    &mut CallerSettingModelActivation,
                                    out
                                )
                                .is_err()
                        );
                        assert_eq!(output, [0xa5; 128]);
                        assert_eq!(runtime.core().current_edit(0), None);
                    },
                );
                assert_eq!(policy.members, 0);
                if mode == 0 || mode == 3 {
                    assert_eq!(policy.batch, 0);
                    assert_eq!(d.policy.batch, 0);
                }
            });
        });
    }
}

#[test]
fn original_member_denial_does_not_cancel_prior_setting_selection() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            let mut policy = Access {
                denied: Some(1),
                ..Default::default()
            };
            local(
                model,
                &mut policy,
                OWNER.id,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let members = [scalar(NAMES[4]), selected(SPARE), selected(SE)];
                    let proposed = [
                        BorrowedData::Unsigned(2),
                        BorrowedData::Integer(41),
                        BorrowedData::Integer(55),
                    ];
                    let mut output = [0; 1024];
                    let used = services
                        .handle_setting_data::<3, _, _, _>(
                            runtime,
                            write(1, &members, &proposed),
                            d,
                            &mut CallerSettingModelActivation,
                            &mut output,
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        results(&output[..used]),
                        [
                            WriteResult::Success,
                            WriteResult::Failure(3),
                            WriteResult::Success
                        ]
                    );
                    assert_eq!(runtime.core().current_edit(0).unwrap().group, 2);
                    let members = [selected(SPARE), selected(SE), scalar(NAMES[3])];
                    let used = services
                        .handle_setting_data::<3, _, _, _>(
                            runtime,
                            read(2, &members),
                            d,
                            &mut CallerSettingModelActivation,
                            &mut output,
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        decode_read_response_borrowed(&output[..used])
                            .unwrap()
                            .1
                            .iter()
                            .collect::<std::vec::Vec<_>>(),
                        [
                            BorrowedAccessResult::Success(BorrowedData::Integer(10)),
                            BorrowedAccessResult::Success(BorrowedData::Integer(55)),
                            BorrowedAccessResult::Success(BorrowedData::Unsigned(1))
                        ]
                    );
                },
            );
            assert_eq!(&policy.indices[..policy.members], &[1, 0]);
            assert_eq!(&policy.counts[..policy.batch], &[3, 3]);
        });
    });
}

#[test]
fn both_named_list_policies_and_original_scope_precede_mixed_commands() {
    for scope in 0..3 {
        for denial in 0..3 {
            fixture(false, 300_000, |runtime, model| {
                dispatch(|d| {
                    let list_names = [
                        ObjectName::AssociationSpecific(b"mixed"),
                        name(b"mixed"),
                        ObjectName::VmdSpecific(b"mixed"),
                    ];
                    let a = [selected(SPARE), scalar(NAMES[4])];
                    let b = [scalar(NAMES[4]), selected(SPARE)];
                    let definitions =
                        core::array::from_fn::<_, 3, _>(|i| BorrowedNamedVariableList {
                            name: list_names[i],
                            variables: BorrowedVariables::from_slice(if i == 1 { &b } else { &a }),
                        });
                    let mut policy = Access {
                        deny_list: denial == 1,
                        ..Default::default()
                    };
                    d.policy.allow_list = denial != 2;
                    local(
                        model,
                        &mut policy,
                        OWNER.id,
                        &definitions,
                        CallerMmsDataServiceLimits::default(),
                        |services| {
                            let proposed = if scope == 1 {
                                [BorrowedData::Unsigned(2), BorrowedData::Integer(41)]
                            } else {
                                [BorrowedData::Integer(41), BorrowedData::Unsigned(2)]
                            };
                            let request = BorrowedServerRequest {
                                invoke_id: 55,
                                value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                    variables: BorrowedVariableAccess::VariableListName(
                                        list_names[scope],
                                    ),
                                    values: BorrowedDataValues::from_slice(&proposed),
                                }),
                            };
                            let mut output = [0xa5; 1024];
                            let result = services.handle_setting_data::<3, _, _, _>(
                                runtime,
                                request,
                                d,
                                &mut CallerSettingModelActivation,
                                &mut output,
                            );
                            if denial != 0 {
                                assert!(matches!(result, Err(CallerSettingServiceError::Denied)));
                                assert_eq!(runtime.core().current_edit(0), None);
                                assert_eq!(output, [0xa5; 1024]);
                                return;
                            }
                            assert_eq!(
                                results(&output[..result.unwrap().unwrap()]),
                                [WriteResult::Success; 2]
                            );
                            let request = BorrowedServerRequest {
                                invoke_id: 56,
                                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                                    variables: BorrowedVariableAccess::VariableListName(
                                        list_names[scope],
                                    ),
                                    specification_with_result: true,
                                }),
                            };
                            let used = services
                                .handle_setting_data::<3, _, _, _>(
                                    runtime,
                                    request,
                                    d,
                                    &mut CallerSettingModelActivation,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                            let (_, response) = decode_read_response_with_specification_borrowed(
                                &output[..used],
                                VariableAccessLimits::default(),
                            )
                            .unwrap();
                            assert_eq!(
                                response.variables,
                                Some(BorrowedVariableAccess::VariableListName(list_names[scope]))
                            );
                            let expected = if scope == 1 {
                                [
                                    BorrowedAccessResult::Success(BorrowedData::Unsigned(2)),
                                    BorrowedAccessResult::Success(BorrowedData::Integer(41)),
                                ]
                            } else {
                                [
                                    BorrowedAccessResult::Success(BorrowedData::Integer(41)),
                                    BorrowedAccessResult::Success(BorrowedData::Unsigned(2)),
                                ]
                            };
                            assert_eq!(
                                response.results.iter().collect::<std::vec::Vec<_>>(),
                                expected
                            );
                        },
                    );
                    if denial == 0 {
                        assert_eq!(policy.lists, 2);
                        assert_eq!(d.policy.lists, 2);
                        assert_eq!(
                            &policy.indices[..policy.members],
                            &[usize::from(scope == 1); 2]
                        );
                    } else {
                        assert_eq!(policy.members, 0);
                        assert_eq!(d.policy.members, 0);
                    }
                });
            });
        }
    }
}

#[test]
fn scoped_fallback_keeps_atomic_writes_and_uses_intersected_limits() {
    for limited in [false, true] {
        fixture(false, 300_000, |runtime, model| {
            dispatch(|d| {
                let mut policy = Access::default();
                if limited {
                    d.limits.services.services.variables.max_items = 1;
                }
                local(
                    model,
                    &mut policy,
                    OWNER.id,
                    &[],
                    CallerMmsDataServiceLimits::default(),
                    |services| {
                        let members = [selected(SPARE), scalar(SPARE)];
                        let proposed = [BorrowedData::Integer(41), BorrowedData::Boolean(true)];
                        let mut output = [0xa5; 1024];
                        let mut activation = CallerSettingModelActivation;
                        assert!(
                            services
                                .handle_setting_data::<3, _, _, _>(
                                    runtime,
                                    write(1, &members, &proposed),
                                    d,
                                    &mut activation,
                                    &mut output
                                )
                                .unwrap()
                                .is_none()
                        );
                        let mut scoped = services.setting_data_service::<3, _, _, _>(
                            runtime,
                            d,
                            &mut activation,
                        );
                        assert!(
                            scoped
                                .handle_service(write(1, &members, &proposed), &mut output)
                                .is_err()
                        );
                        assert_eq!(output, [0xa5; 1024]);
                        drop(scoped);
                        let BorrowedData::Structure(fields) =
                            services.model().get(SPARE).unwrap().value().unwrap()
                        else {
                            panic!("parent")
                        };
                        assert_eq!(fields.iter().next(), Some(BorrowedData::Integer(10)));
                    },
                );
                assert_eq!(policy.batch, 0);
                assert_eq!(d.policy.batch, 0);
            });
        });
    }
}

#[test]
fn every_short_mixed_read_reply_fails_before_any_policy_or_output() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            let mut policy = Access::default();
            local(
                model,
                &mut policy,
                OWNER.id,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let members = [selected(SPARE), scalar(NAMES[3])];
                    let mut output = [0; 1024];
                    let required = services
                        .handle_setting_data::<3, _, _, _>(
                            runtime,
                            read(1, &members),
                            d,
                            &mut CallerSettingModelActivation,
                            &mut output,
                        )
                        .unwrap()
                        .unwrap();
                    for capacity in 0..required {
                        let calls = d.policy.members;
                        let mut short = [0xa5; 1024];
                        assert!(
                            services
                                .handle_setting_data::<3, _, _, _>(
                                    runtime,
                                    read(1, &members),
                                    d,
                                    &mut CallerSettingModelActivation,
                                    &mut short[..capacity]
                                )
                                .is_err()
                        );
                        assert_eq!(d.policy.members, calls);
                        assert_eq!(short, [0xa5; 1024]);
                    }
                },
            );
            assert_eq!(policy.batch, 1);
            assert_eq!(policy.members, 1);
        });
    });
}

#[test]
fn every_short_mixed_write_reply_precedes_selection_and_data_mutation() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            let mut policy = Access::default();
            local(
                model,
                &mut policy,
                OWNER.id,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let members = [scalar(NAMES[4]), selected(SPARE)];
                    let proposed = [BorrowedData::Unsigned(2), BorrowedData::Integer(41)];
                    let mut output = [0; 128];
                    let required = encode_write_response_into_with_limits(
                        1,
                        &[WriteResult::Failure(7); 2],
                        d.limits.services.services.variables,
                        &mut output,
                    )
                    .unwrap();
                    for capacity in 0..required {
                        let mut short = [0xa5; 128];
                        assert!(
                            services
                                .handle_setting_data::<3, _, _, _>(
                                    runtime,
                                    write(1, &members, &proposed),
                                    d,
                                    &mut CallerSettingModelActivation,
                                    &mut short[..capacity]
                                )
                                .is_err()
                        );
                        assert_eq!(runtime.core().current_edit(0), None);
                        assert_eq!(d.policy.batch, 0);
                        assert_eq!(short, [0xa5; 128]);
                    }
                },
            );
            assert_eq!(policy.batch, 0);
            assert_eq!(policy.members, 0);
        });
    });
}

#[test]
fn unbound_specialized_rows_never_bypass_through_permissive_ordinary_policy() {
    for item in [
        b"LLN0$SG$other".as_slice(),
        b"LLN0$SE$other",
        b"LLN0$CO$other",
        b"LLN0$RP$other",
        b"LLN0$BR$other",
        b"LLN0$LG$other",
    ] {
        let extra = name(item);
        fixture_extra(false, 300_000, true, false, extra, |runtime, model| {
            dispatch(|d| {
                let mut policy = Access::default();
                local(
                    model,
                    &mut policy,
                    OWNER.id,
                    &[],
                    CallerMmsDataServiceLimits::default(),
                    |services| {
                        let mut output = [0xa5; 1024];
                        let mixed = [scalar(NAMES[3]), selected(extra)];
                        assert!(matches!(
                            services.handle_setting_data::<3, _, _, _>(
                                runtime,
                                read(1, &mixed),
                                d,
                                &mut CallerSettingModelActivation,
                                &mut output
                            ),
                            Err(CallerSettingServiceError::Target)
                        ));
                        let only = [selected(extra)];
                        let mut activation = CallerSettingModelActivation;
                        let mut scoped = services.setting_data_service::<3, _, _, _>(
                            runtime,
                            d,
                            &mut activation,
                        );
                        assert!(matches!(
                            scoped.handle_service(read(1, &only), &mut output),
                            Err(CallerMmsSettingDataError::Setting(
                                CallerSettingServiceError::Target
                            ))
                        ));
                        drop(scoped);
                        assert_eq!(output, [0xa5; 1024]);
                        let members = [scalar(NAMES[4]), selected(extra)];
                        let proposed = [BorrowedData::Unsigned(2), BorrowedData::Integer(41)];
                        let used = services
                            .handle_setting_data::<3, _, _, _>(
                                runtime,
                                write(1, &members, &proposed),
                                d,
                                &mut activation,
                                &mut output,
                            )
                            .unwrap()
                            .unwrap();
                        assert_eq!(
                            results(&output[..used]),
                            [WriteResult::Success, WriteResult::Failure(10)]
                        );
                        let BorrowedData::Structure(fields) =
                            services.model().get(extra).unwrap().value().unwrap()
                        else {
                            panic!("parent")
                        };
                        assert_eq!(fields.iter().next(), Some(BorrowedData::Integer(10)));
                    },
                );
                assert_eq!(policy.members, 0);
                assert_eq!(policy.batch, 1);
            });
        });
    }
}

#[test]
fn scoped_ordinary_success_and_paired_data_quota_are_checked_before_callbacks() {
    for limited in [false, true] {
        fixture(false, 300_000, |runtime, model| {
            dispatch(|d| {
                if limited {
                    d.limits.services.services.variables.data.max_values = 1;
                    d.limits.read.data.max_values = 1;
                    d.limits.write.data.max_values = 1;
                }
                let mut policy = Access::default();
                local(
                    model,
                    &mut policy,
                    OWNER.id,
                    &[],
                    CallerMmsDataServiceLimits::default(),
                    |services| {
                        let mut bytes = [0; 128];
                        let length = encode(41, [1, 2, 3], &mut bytes);
                        let value = decode_data_borrowed_with_limits(
                            &bytes[..length],
                            DataLimits::default(),
                        )
                        .unwrap();
                        let members = [scalar(SPARE)];
                        let proposed = [value];
                        let mut output = [0xa5; 1024];
                        let mut activation = CallerSettingModelActivation;
                        let mut handler = services.setting_data_service::<3, _, _, _>(
                            runtime,
                            d,
                            &mut activation,
                        );
                        let result =
                            handler.handle_service(write(1, &members, &proposed), &mut output);
                        assert_eq!(result.is_ok(), !limited);
                        if limited {
                            assert_eq!(output, [0xa5; 1024]);
                        }
                        drop(handler);
                        let BorrowedData::Structure(fields) =
                            services.model().get(SPARE).unwrap().value().unwrap()
                        else {
                            panic!("structure")
                        };
                        assert_eq!(
                            fields.iter().next(),
                            Some(BorrowedData::Integer(if limited { 10 } else { 41 }))
                        );
                    },
                );
                assert_eq!(policy.members, usize::from(!limited));
                assert_eq!(d.policy.members, 0);
            });
        });
    }
}
