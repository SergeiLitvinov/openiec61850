//! Heterogeneous no-heap SGCBs share one model/registry but keep independent private state.
#![allow(
    clippy::too_many_lines,
    reason = "Complete engineering/resource admission and real MMS workflows"
)]
use core::cell::Cell;
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::{setting_group::*, *},
    variable_access::{type_description::TypeLimits, *},
};
const INT: &[u8] = &[0x85, 1, 16];
#[path = "caller_setting_services/producers.rs"]
mod producers;
#[path = "caller_setting_services/reengineering.rs"]
mod reengineering;
const BOOL: &[u8] = &[0x83, 0];
const UINT: &[u8] = &[0x86, 1, 8];
const UTC: &[u8] = &[0x91, 0];
const fn name(domain: &'static [u8], item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: domain,
        item_id: item,
    }
}
const SG_A: ObjectName<'static> = name(b"A", b"LLN0$SG$S$v");
const SE_A: ObjectName<'static> = name(b"A", b"LLN0$SE$S$v");
const SG_B: ObjectName<'static> = name(b"B", b"LLN0$SG$S$v");
const SE_B: ObjectName<'static> = name(b"B", b"LLN0$SE$S$v");
const SG_BOOL: ObjectName<'static> = name(b"B", b"LLN0$SG$S$flag");
const SE_BOOL: ObjectName<'static> = name(b"B", b"LLN0$SE$S$flag");
const INPUT: ObjectName<'static> = name(b"A", b"LLN0$ST$input");
const ROLES: [CallerSettingAttribute; 6] = [
    CallerSettingAttribute::Number,
    CallerSettingAttribute::Active,
    CallerSettingAttribute::Edit,
    CallerSettingAttribute::Confirm,
    CallerSettingAttribute::LastActivation,
    CallerSettingAttribute::Reservation,
];
const ITEMS: [&[u8]; 6] = [
    b"LLN0$SP$SGCB$NumOfSG",
    b"LLN0$SP$SGCB$ActSG",
    b"LLN0$SP$SGCB$EditSG",
    b"LLN0$SP$SGCB$CnfEdit",
    b"LLN0$SP$SGCB$LActTm",
    b"LLN0$SP$SGCB$ResvTms",
];
fn attribute(domain: &'static [u8], role: CallerSettingAttribute) -> ObjectName<'static> {
    name(
        domain,
        ITEMS[ROLES.iter().position(|r| *r == role).unwrap()],
    )
}
const PAIRS_A: [CallerSettingBinding<'static>; 1] = [CallerSettingBinding {
    committed: SG_A,
    editable: SE_A,
    encoded_type: INT,
}];
const PAIRS_B: [CallerSettingBinding<'static>; 2] = [
    CallerSettingBinding {
        committed: SG_B,
        editable: SE_B,
        encoded_type: INT,
    },
    CallerSettingBinding {
        committed: SG_BOOL,
        editable: SE_BOOL,
        encoded_type: BOOL,
    },
];
const fn value(
    encoded_value: &'static [u8],
    encoded_type: &'static [u8],
) -> CallerMmsValueSeed<'static> {
    CallerMmsValueSeed {
        encoded_value,
        encoded_type,
    }
}
const VALUES_A: [CallerMmsValueSeed<'static>; 2] =
    [value(&[0x85, 1, 10], INT), value(&[0x85, 1, 20], INT)];
const VALUES_B: [CallerMmsValueSeed<'static>; 6] = [
    value(&[0x85, 1, 100], INT),
    value(&[0x83, 1, 0], BOOL),
    value(&[0x85, 1, 101], INT),
    value(&[0x83, 1, 0xff], BOOL),
    value(&[0x85, 1, 102], INT),
    value(&[0x83, 1, 0], BOOL),
];
fn attributes(domain: &'static [u8]) -> [CallerSettingAttributeSeed<'static>; 6] {
    core::array::from_fn(|i| CallerSettingAttributeSeed {
        role: ROLES[i],
        name: name(domain, ITEMS[i]),
        encoded_type: match i {
            3 => BOOL,
            4 => UTC,
            _ => UINT,
        },
    })
}
fn process_seeds() -> [CallerMmsVariableSeed<'static>; 19] {
    let metadata = |domain: &'static [u8], i: usize| {
        let encoded_value = match i {
            0 if domain == b"A" => &[0x86, 1, 2][..],
            0 => &[0x86, 1, 3],
            1 => &[0x86, 1, 1],
            2 | 5 => &[0x86, 1, 0],
            3 => &[0x83, 1, 0],
            _ => &[0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0x60],
        };
        CallerMmsVariableSeed {
            name: name(domain, ITEMS[i]),
            encoded_value,
            encoded_type: match i {
                3 => BOOL,
                4 => UTC,
                _ => UINT,
            },
            writable: false,
        }
    };
    core::array::from_fn::<_, 19, _>(|i| match i {
        0 | 1 => CallerMmsVariableSeed {
            name: if i == 0 { SG_A } else { SE_A },
            encoded_value: VALUES_A[0].encoded_value,
            encoded_type: INT,
            writable: false,
        },
        2..=7 => metadata(b"A", i - 2),
        8..=11 => CallerMmsVariableSeed {
            name: [SG_B, SE_B, SG_BOOL, SE_BOOL][i - 8],
            encoded_value: VALUES_B[usize::from(i >= 10)].encoded_value,
            encoded_type: if i < 10 { INT } else { BOOL },
            writable: false,
        },
        12..=17 => metadata(b"B", i - 12),
        _ => CallerMmsVariableSeed {
            name: INPUT,
            encoded_value: &[0x83, 1, 0],
            encoded_type: BOOL,
            writable: true,
        },
    })
}
fn fixture(
    test: impl FnOnce(
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    ),
) {
    let attributes_a = attributes(b"A");
    let attributes_b = attributes(b"B");
    let a = CallerSettingGroupSeed {
        bindings: &PAIRS_A,
        attributes: &attributes_a,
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
    let seeds = process_seeds();
    let mut bytes = [[0; 64]; 19];
    let mut rows = initialize_caller_model(
        &seeds,
        bytes.each_mut().map(<[u8; 64]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut a_bytes = [[0; 32]; 3];
    let mut b_bytes = [[0; 32]; 8];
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
            &model,
            &mut a_values,
            TypeLimits::default(),
            CallerSettingGroupLimits {
                edit_timeout: 10_000,
                ..CallerSettingGroupLimits::default()
            },
        )
        .unwrap();
    let mut second = b
        .install_storage(
            &model,
            &mut b_values,
            TypeLimits::default(),
            CallerSettingGroupLimits {
                edit_timeout: 20_000,
                ..CallerSettingGroupLimits::default()
            },
        )
        .unwrap();
    test(&mut model, &mut first, &mut second);
}
#[derive(Default)]
struct Device {
    calls: Cell<usize>,
    reject: Cell<bool>,
}
struct Handler<'a> {
    device: &'a Device,
    members: usize,
}
impl CallerSettingGroupHandler for Handler<'_> {
    type Error = u16;
    fn activate(&mut self, _: u16, values: CallerSettingValues<'_, '_, '_>) -> Result<(), u16> {
        self.device.calls.set(self.device.calls.get() + 1);
        assert_eq!(values.len(), self.members);
        if self.device.reject.get() {
            Err(9)
        } else {
            Ok(())
        }
    }
}
fn grouped(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    first: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    second: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    test: impl FnOnce(
        &mut CallerMmsSettingServiceGroup<'_, '_>,
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &[Device; 2],
        &Cell<Option<usize>>,
    ),
) {
    grouped_profile(false, model, first, second, test);
}
fn grouped_profile(
    runtime_profile: bool,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    first: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    second: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    test: impl FnOnce(
        &mut CallerMmsSettingServiceGroup<'_, '_>,
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &[Device; 2],
        &Cell<Option<usize>>,
    ),
) {
    let devices = core::array::from_fn(|_| Device::default());
    let index = Cell::new(None);
    let mut first_handler = Handler {
        device: &devices[0],
        members: 1,
    };
    let mut second_handler = Handler {
        device: &devices[1],
        members: 2,
    };
    let mut first_strategy = CallerSettingModelActivation;
    let mut second_strategy = |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                               model: &mut CallerMmsModel<'_, '_, '_, '_>,
                               request: CallerSettingActivationRequest,
                               limits: &CallerSettingServiceLimits,
                               handler: &mut Handler<'_>| {
        index.set(Some(request.index));
        runtime.activate_in_model::<4, _>(
            model,
            request.group,
            request.context.now,
            request.context.activation_utc,
            limits.types,
            handler,
        )
    };
    if runtime_profile {
        let mut first_bytes = [[0; 256]; 3];
        let mut second_bytes = [[0; 256]; 4];
        let mut first_candidates = first_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut second_candidates = second_bytes
            .each_mut()
            .map(|b| CallerMmsWriteBuffer::new(b));
        let mut first_encoded = [0; 768];
        let mut second_encoded = [0; 1024];
        let mut first_strategy = CallerSettingCandidateActivation {
            candidates: &mut first_candidates,
            encoded_values: &mut first_encoded,
        };
        let mut second_strategy = |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                                   model: &mut CallerMmsModel<'_, '_, '_, '_>,
                                   request: CallerSettingActivationRequest,
                                   limits: &CallerSettingServiceLimits,
                                   handler: &mut Handler<'_>| {
            index.set(Some(request.index));
            runtime.activate_in_model_with_candidates(
                model,
                request.group,
                request.context.now,
                request.context.activation_utc,
                limits.types,
                limits.write,
                &mut second_candidates,
                &mut second_encoded,
                handler,
            )
        };
        let mut a =
            CallerSettingRuntimeEndpoint::new(first, &mut first_handler, &mut first_strategy);
        let mut b =
            CallerSettingRuntimeEndpoint::new(second, &mut second_handler, &mut second_strategy);
        let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut a, &mut b];
        let mut group = CallerMmsSettingServiceGroup::new(
            model,
            &mut endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        test(&mut group, model, &devices, &index);
    } else {
        let mut a =
            CallerSettingEndpoint::<3, _, _>::new(first, &mut first_handler, &mut first_strategy);
        let mut b = CallerSettingEndpoint::<4, _, _>::new(
            second,
            &mut second_handler,
            &mut second_strategy,
        );
        let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut a, &mut b];
        let mut group = CallerMmsSettingServiceGroup::new(
            model,
            &mut endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        test(&mut group, model, &devices, &index);
    }
}

struct Policy {
    deny: Option<usize>,
    deny_name: Option<ObjectName<'static>>,
    batch: usize,
    lists: usize,
    members: usize,
    indices: [usize; 64],
    allow: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            deny: None,
            deny_name: None,
            batch: 0,
            lists: 0,
            members: 0,
            indices: [0; 64],
            allow: true,
        }
    }
}
impl CallerSettingServicePolicy for Policy {
    fn authorize_parent(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
        self.allow
    }
    fn authorize_metadata(&mut self, _: CallerSettingServiceContext, n: ObjectName<'_>) -> bool {
        self.allow && self.deny_name != Some(n)
    }
    fn authorize_named_list(
        &mut self,
        _: CallerSettingServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.lists += 1;
        self.allow
    }
    fn authorize_batch(&mut self, _: CallerSettingServiceContext, _: bool, _: usize) -> bool {
        self.batch += 1;
        self.allow
    }
    fn authorize_member(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.indices[self.members] = a.index;
        self.members += 1;
        self.deny != Some(a.index) && self.deny_name != Some(a.variable.name)
    }
}
impl CallerMmsAccessPolicy for Policy {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        self.lists += 1;
        self.allow
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        self.batch += 1;
        self.allow
    }
    fn authorize_member(&mut self, a: CallerMmsAccessRequest<'_>) -> bool {
        self.indices[self.members] = a.index;
        self.members += 1;
        self.deny != Some(a.index) && self.deny_name != Some(a.variable.name)
    }
}
impl CallerNamedListManagementPolicy for Policy {}
fn dispatch(test: impl FnOnce(&mut CallerSettingGroupDispatch<'_, '_, Policy>)) {
    let mut owners = [None; 16];
    let mut targets = [CallerSettingTarget::Unknown; 16];
    let mut policy = Policy::default();
    let mut bytes = [[0; 256]; 16];
    let mut candidate_bytes = [[0; 256]; 16];
    let mut reads = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut candidates = candidate_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    let mut d = CallerSettingGroupDispatch {
        context: CallerSettingServiceContext {
            association: CallerMmsReportAssociation {
                id: 7,
                generation: 1,
            },
            now: 0,
            activation_utc: [1; 8],
        },
        policy: &mut policy,
        workspace: CallerSettingGroupWorkspace {
            owners: &mut owners,
            service: CallerSettingServiceWorkspace {
                targets: &mut targets,
                reads: &mut reads,
                candidates: &mut candidates,
                results: &mut results,
            },
        },
        limits: CallerSettingServiceLimits::default(),
        failures: CallerSettingFailureProfile {
            denied: 3,
            invalid: 7,
            unavailable: 10,
            application: 9,
        },
    };
    test(&mut d);
}
fn read<'a>(id: u32, names: &'a [ObjectName<'a>]) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: id,
        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
        }),
    }
}
fn write<'a>(
    id: u32,
    names: &'a [ObjectName<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: id,
        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        }),
    }
}
fn outcomes(bytes: &[u8]) -> std::vec::Vec<WriteResult> {
    decode_write_response_borrowed(bytes)
        .unwrap()
        .1
        .iter()
        .collect()
}
fn local(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    definitions: &[BorrowedNamedVariableList<'_>],
    policy: &mut Policy,
    test: impl FnOnce(&mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy>),
) {
    let mut bytes = [[0; 2048]; 6];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    lists.enable_bindings(1).unwrap();
    for &definition in definitions {
        lists
            .define_projected_bound_identity(
                model,
                definition,
                matches!(definition.name, ObjectName::AssociationSpecific(_)).then_some(7),
                false,
                CallerMmsReadLimits::default(),
            )
            .unwrap();
    }
    let mut scratch_bytes = [[0; 256]; 16];
    let mut scratch = scratch_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    let mut services = CallerMmsLocalDataServices::new(
        model,
        &mut lists,
        7,
        policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut scratch,
            write_results: &mut results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    test(&mut services);
}
fn commands() -> [ObjectName<'static>; 10] {
    [
        INPUT,
        attribute(b"A", CallerSettingAttribute::Edit),
        attribute(b"B", CallerSettingAttribute::Edit),
        SE_A,
        SE_B,
        SE_BOOL,
        attribute(b"A", CallerSettingAttribute::Confirm),
        attribute(b"B", CallerSettingAttribute::Confirm),
        attribute(b"A", CallerSettingAttribute::Active),
        attribute(b"B", CallerSettingAttribute::Active),
    ]
}
fn proposed() -> [BorrowedData<'static>; 10] {
    [
        BorrowedData::Boolean(true),
        BorrowedData::Unsigned(2),
        BorrowedData::Unsigned(3),
        BorrowedData::Integer(33),
        BorrowedData::Integer(44),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
        BorrowedData::Unsigned(2),
        BorrowedData::Unsigned(3),
    ]
}

#[test]
fn heterogeneous_group_routes_one_mixed_cycle_and_keeps_per_endpoint_publication() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(
                runtime_profile,
                model,
                a,
                b,
                |group, model, devices, index| {
                    dispatch(|d| {
                        assert_eq!(group.endpoint_count(), 2);
                        let mut ordinary = Policy::default();
                        local(model, &[], &mut ordinary, |services| {
                            let mut output = [0; 2048];
                            let names = commands();
                            let values = proposed();
                            let paired = services.setting_data_limits(d.limits).services;
                            let mut request = [0; 2048];
                            let used = encode_write_request_into(
                                1,
                                BorrowedWriteRequest {
                                    variables: BorrowedVariableAccess::ListOfVariables(
                                        BorrowedVariables::from_names(&names),
                                    ),
                                    values: BorrowedDataValues::from_slice(&values),
                                },
                                &mut request,
                            )
                            .unwrap();
                            {
                                let mut handler = services.setting_groups_service(group, d);
                                let mut adapter =
                                    CallerMmsServiceAdapter::new(&mut handler, paired);
                                let length =
                                    adapter.handle_pdu(&request[..used], &mut output).unwrap();
                                assert_eq!(outcomes(&output[..length]), [WriteResult::Success; 10]);
                            }
                            let names = [
                                SG_A,
                                SG_B,
                                SG_BOOL,
                                INPUT,
                                attribute(b"A", CallerSettingAttribute::Active),
                                attribute(b"B", CallerSettingAttribute::Active),
                            ];
                            let length = services
                                .handle_setting_groups(group, read(2, &names), d, &mut output)
                                .unwrap()
                                .unwrap();
                            assert_eq!(
                                decode_read_response_borrowed(&output[..length])
                                    .unwrap()
                                    .1
                                    .iter()
                                    .collect::<std::vec::Vec<_>>(),
                                [
                                    BorrowedAccessResult::Success(BorrowedData::Integer(33)),
                                    BorrowedAccessResult::Success(BorrowedData::Integer(44)),
                                    BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                                    BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                                    BorrowedAccessResult::Success(BorrowedData::Unsigned(2)),
                                    BorrowedAccessResult::Success(BorrowedData::Unsigned(3))
                                ]
                            );
                        });
                        assert_eq!(devices[0].calls.get(), 1);
                        assert_eq!(devices[1].calls.get(), 1);
                        assert_eq!(index.get(), Some(9));
                        assert_eq!(&ordinary.indices[..ordinary.members], &[0, 3]);
                    });
                },
            );
        });
    }
}

#[test]
fn model_version_change_refuses_original_settings_before_any_actuator_or_output() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |group, model, devices, _| {
                model.enable_versioning(123).unwrap();
                dispatch(|d| {
                    let mut output = [0xa5; 2048];
                    let names = [SG_A];
                    assert!(matches!(
                        group.handle_mms(model, None, read(1, &names), d, &mut output),
                        Err(CallerSettingServiceError::Binding(
                            CallerSettingBindingError::Configuration
                        ))
                    ));
                    assert_eq!(output, [0xa5; 2048]);
                    assert!(devices.iter().all(|device| device.calls.get() == 0));
                });
            });
        });
    }
}

#[test]
fn later_endpoint_actuator_refusal_preserves_prior_commits_and_allows_explicit_retry() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(
                runtime_profile,
                model,
                a,
                b,
                |group, model, devices, index| {
                    dispatch(|d| {
                        devices[1].reject.set(true);
                        let mut ordinary = Policy::default();
                        local(model, &[], &mut ordinary, |services| {
                            let mut output = [0; 2048];
                            let names = commands();
                            let values = proposed();
                            let used = services
                                .handle_setting_groups(
                                    group,
                                    write(1, &names, &values),
                                    d,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                            assert_eq!(
                                outcomes(&output[..used]).last(),
                                Some(&WriteResult::Failure(9))
                            );
                            assert_eq!(
                                services.model().get(SG_A).unwrap().value().unwrap(),
                                BorrowedData::Integer(33)
                            );
                            assert_eq!(
                                services.model().get(SG_B).unwrap().value().unwrap(),
                                BorrowedData::Integer(100)
                            );
                            devices[1].reject.set(false);
                            let used = services
                                .handle_setting_groups(
                                    group,
                                    write(
                                        2,
                                        &[attribute(b"B", CallerSettingAttribute::Active)],
                                        &[BorrowedData::Unsigned(3)],
                                    ),
                                    d,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                            assert_eq!(outcomes(&output[..used]), [WriteResult::Success]);
                            assert_eq!(
                                services.model().get(SG_B).unwrap().value().unwrap(),
                                BorrowedData::Integer(44)
                            );
                        });
                        assert_eq!(devices[0].calls.get(), 1);
                        assert_eq!(devices[1].calls.get(), 2);
                        assert_eq!(index.get(), Some(0));
                    });
                },
            );
        });
    }
}

#[test]
fn independent_owners_expiry_and_generation_teardown_do_not_cross_endpoints() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |group, model, devices, _| {
                dispatch(|d| {
                    let mut output = [0; 2048];
                    for (domain, id) in [(b"A".as_slice(), 7), (b"B".as_slice(), 8)] {
                        d.context.association.id = id;
                        group
                            .handle_mms(
                                model,
                                None,
                                write(
                                    1,
                                    &[attribute(domain, CallerSettingAttribute::Edit)],
                                    &[BorrowedData::Unsigned(2)],
                                ),
                                d,
                                &mut output,
                            )
                            .unwrap();
                    }
                    d.context.association.id = 7;
                    output.fill(0xa5);
                    assert!(
                        group
                            .handle_mms(model, None, read(2, &[SE_A, SE_B]), d, &mut output)
                            .is_err()
                    );
                    assert_eq!(output, [0xa5; 2048]);
                    let used = group
                        .handle_mms(
                            model,
                            None,
                            write(
                                3,
                                &[SE_A, SE_B],
                                &[BorrowedData::Integer(30), BorrowedData::Integer(40)],
                            ),
                            d,
                            &mut output,
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        outcomes(&output[..used]),
                        [WriteResult::Success, WriteResult::Failure(3)]
                    );
                    assert_eq!(
                        group.disconnect(CallerMmsReportAssociation {
                            id: 8,
                            generation: 2
                        }),
                        0
                    );
                    assert_eq!(group.expire(10_000), 1);
                    assert_eq!(group.expire(10_000), 0);
                    assert_eq!(
                        group.disconnect(CallerMmsReportAssociation {
                            id: 7,
                            generation: 1
                        }),
                        0
                    );
                    assert_eq!(
                        group.disconnect(CallerMmsReportAssociation {
                            id: 8,
                            generation: 1
                        }),
                        1
                    );
                    assert!(devices.iter().all(|device| device.calls.get() == 0));
                });
            });
        });
    }
}

#[test]
fn complete_group_reply_and_late_read_denial_preserve_every_endpoint() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |group, model, devices, _| {
                dispatch(|d| {
                    let names = [
                        attribute(b"A", CallerSettingAttribute::Edit),
                        attribute(b"B", CallerSettingAttribute::Edit),
                    ];
                    let values = [BorrowedData::Unsigned(2), BorrowedData::Unsigned(3)];
                    let mut reply = [0; 2048];
                    let required = encode_write_response_into_with_limits(
                        1,
                        &[WriteResult::Failure(7); 2],
                        d.limits.services.services.variables,
                        &mut reply,
                    )
                    .unwrap();
                    for capacity in 0..required {
                        let mut short = [0xa5; 2048];
                        assert!(
                            group
                                .handle_mms(
                                    model,
                                    None,
                                    write(1, &names, &values),
                                    d,
                                    &mut short[..capacity]
                                )
                                .is_err()
                        );
                        assert_eq!(short, [0xa5; 2048]);
                        assert_eq!(d.policy.batch, 0);
                    }
                    assert_eq!(group.disconnect(d.context.association), 0);
                    let names = [SG_A, SG_B, SG_BOOL];
                    let required = group
                        .handle_mms(model, None, read(2, &names), d, &mut reply)
                        .unwrap()
                        .unwrap();
                    let calls = d.policy.members;
                    for capacity in 0..required {
                        let mut short = [0xa5; 2048];
                        assert!(
                            group
                                .handle_mms(model, None, read(2, &names), d, &mut short[..capacity])
                                .is_err()
                        );
                        assert_eq!(short, [0xa5; 2048]);
                        assert_eq!(d.policy.members, calls);
                    }
                    d.policy.deny = Some(2);
                    reply.fill(0xa5);
                    assert!(
                        group
                            .handle_mms(model, None, read(2, &names), d, &mut reply)
                            .is_err()
                    );
                    assert_eq!(reply, [0xa5; 2048]);
                    assert!(devices.iter().all(|device| device.calls.get() == 0));
                });
            });
        });
    }
}

#[test]
fn table_bounds_and_wrong_exact_activation_cardinality_refuse_before_any_handler() {
    fixture(|model, a, b| {
        let device = Device::default();
        let mut first = Handler {
            device: &device,
            members: 1,
        };
        let mut second = Handler {
            device: &device,
            members: 2,
        };
        let mut act_a = CallerSettingModelActivation;
        let mut act_b = CallerSettingModelActivation;
        let mut ep_a = CallerSettingEndpoint::<3, _, _>::new(a, &mut first, &mut act_a);
        {
            let mut ep_b = CallerSettingEndpoint::<4, _, _>::new(b, &mut second, &mut act_b);
            let mut entries: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut ep_b];
            assert!(matches!(
                CallerMmsSettingServiceGroup::new(
                    model,
                    &mut entries,
                    CallerSettingServiceGroupLimits {
                        maximum_endpoints: 1,
                        maximum_names: 20
                    },
                    TypeLimits::default()
                ),
                Err(CallerSettingServiceGroupError::Limits)
            ));
            assert!(matches!(
                CallerMmsSettingServiceGroup::new(
                    model,
                    &mut entries,
                    CallerSettingServiceGroupLimits {
                        maximum_endpoints: 2,
                        maximum_names: 19
                    },
                    TypeLimits::default()
                ),
                Err(CallerSettingServiceGroupError::Limits)
            ));
        }
        let mut wrong = CallerSettingEndpoint::<3, _, _>::new(b, &mut second, &mut act_b);
        let mut entries: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut ep_a, &mut wrong];
        assert!(matches!(
            CallerMmsSettingServiceGroup::new(
                model,
                &mut entries,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default()
            ),
            Err(CallerSettingServiceGroupError::Endpoint { index: 1, .. })
        ));
        assert_eq!(device.calls.get(), 0);
    });
}

#[test]
fn all_named_scopes_route_full_heterogeneous_batches_and_require_both_policies() {
    for runtime_profile in [false, true] {
        for scope in 0..3 {
            for denial in 0..3 {
                fixture(|model, a, b| {
                    grouped_profile(runtime_profile, model, a, b, |group, model, devices, _| {
                        dispatch(|d| {
                            let lists = [
                                ObjectName::AssociationSpecific(b"mixed"),
                                ObjectName::DomainSpecific {
                                    domain_id: b"A",
                                    item_id: b"mixed",
                                },
                                ObjectName::VmdSpecific(b"mixed"),
                            ];
                            let aa = commands();
                            let mut domain = aa;
                            domain.swap(0, 1);
                            let mut vmd = aa;
                            vmd[..3].rotate_left(1);
                            let definitions =
                                core::array::from_fn::<_, 3, _>(|i| BorrowedNamedVariableList {
                                    name: lists[i],
                                    variables: BorrowedVariables::from_names(
                                        [&aa, &domain, &vmd][i],
                                    ),
                                });
                            let mut ordinary = Policy {
                                allow: denial != 1,
                                ..Policy::default()
                            };
                            d.policy.allow = denial != 2;
                            local(model, &definitions, &mut ordinary, |services| {
                                let mut values = proposed();
                                if scope == 1 {
                                    values.swap(0, 1);
                                }
                                if scope == 2 {
                                    values[..3].rotate_left(1);
                                }
                                let mut output = [0xa5; 2048];
                                let request = BorrowedServerRequest {
                                    invoke_id: 1,
                                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                        variables: BorrowedVariableAccess::VariableListName(
                                            lists[scope],
                                        ),
                                        values: BorrowedDataValues::from_slice(&values),
                                    }),
                                };
                                let result =
                                    services.handle_setting_groups(group, request, d, &mut output);
                                if denial == 0 {
                                    assert_eq!(
                                        outcomes(&output[..result.unwrap().unwrap()]),
                                        [WriteResult::Success; 10]
                                    );
                                } else {
                                    assert!(result.is_err());
                                    assert_eq!(output, [0xa5; 2048]);
                                }
                            });
                            assert_eq!(devices[0].calls.get(), usize::from(denial == 0));
                            assert_eq!(devices[1].calls.get(), usize::from(denial == 0));
                            assert_eq!(d.policy.lists, 1);
                            assert_eq!(ordinary.lists, usize::from(denial != 2));
                        });
                    });
                });
            }
        }
    }
}

#[test]
fn metadata_and_parent_policy_resolve_each_original_scope_without_shared_state() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |group, model, _, _| {
                dispatch(|d| {
                    d.limits.metadata = true;
                    let mut output = [0; 2048];
                    for domain in [b"A".as_slice(), b"B".as_slice()] {
                        let request = BorrowedServerRequest {
                            invoke_id: 1,
                            value: BorrowedMmsRequest::GetVariableAccessAttributes {
                                name: name(domain, b"LLN0$SP$SGCB"),
                                limits: TypeLimits::default(),
                            },
                        };
                        let required = group
                            .handle_mms(model, None, request, d, &mut output)
                            .unwrap()
                            .unwrap();
                        for size in 0..required {
                            let mut short = [0xa5; 2048];
                            assert!(
                                group
                                    .handle_mms(model, None, request, d, &mut short[..size])
                                    .is_err()
                            );
                            assert_eq!(short, [0xa5; 2048]);
                        }
                    }
                    let names = [name(b"A", b"LLN0$SP$SGCB"), name(b"B", b"LLN0$SP$SGCB")];
                    let used = group
                        .handle_mms(model, None, read(1, &names), d, &mut output)
                        .unwrap()
                        .unwrap();
                    for (index, result) in decode_read_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .enumerate()
                    {
                        let BorrowedAccessResult::Success(BorrowedData::Structure(fields)) = result
                        else {
                            panic!("parent")
                        };
                        assert_eq!(
                            fields.iter().next(),
                            Some(BorrowedData::Unsigned(if index == 0 { 2 } else { 3 }))
                        );
                    }
                    d.policy.deny_name = Some(attribute(b"B", CallerSettingAttribute::Reservation));
                    output.fill(0xa5);
                    assert!(
                        group
                            .handle_mms(model, None, read(1, &names), d, &mut output)
                            .is_err()
                    );
                    assert_eq!(output, [0xa5; 2048]);
                });
            });
        });
    }
}

#[test]
fn duplicate_original_bindings_are_rejected_and_empty_groups_delegate() {
    fixture(|model, a, _| {
        let device = Device::default();
        let mut first = Handler {
            device: &device,
            members: 1,
        };
        let mut second = Handler {
            device: &device,
            members: 1,
        };
        let mut strategy = CallerSettingModelActivation;
        let mut other_strategy = CallerSettingModelActivation;
        let attrs = attributes(b"A");
        let seed = CallerSettingGroupSeed {
            bindings: &PAIRS_A,
            attributes: &attrs,
            groups: &VALUES_A,
            working: &VALUES_A[..1],
            active_group: 1,
        };
        let mut bytes = [[0; 32]; 3];
        let mut values = seed
            .initialize_storage(
                bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
                CallerMmsInitializationLimits::default(),
            )
            .unwrap();
        let mut duplicate = seed
            .install_storage(
                model,
                &mut values,
                TypeLimits::default(),
                CallerSettingGroupLimits::default(),
            )
            .unwrap();
        let mut endpoint = CallerSettingEndpoint::<3, _, _>::new(a, &mut first, &mut strategy);
        let mut other =
            CallerSettingEndpoint::<3, _, _>::new(&mut duplicate, &mut second, &mut other_strategy);
        let mut entries: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut endpoint, &mut other];
        assert!(matches!(
            CallerMmsSettingServiceGroup::new(
                model,
                &mut entries,
                CallerSettingServiceGroupLimits::default(),
                TypeLimits::default()
            ),
            Err(CallerSettingServiceGroupError::Overlap {
                first: 0,
                second: 1
            })
        ));
        assert_eq!(device.calls.get(), 0);
        let mut entries = [];
        let mut group = CallerMmsSettingServiceGroup::new(
            model,
            &mut entries,
            CallerSettingServiceGroupLimits {
                maximum_endpoints: 0,
                maximum_names: 0,
            },
            TypeLimits::default(),
        )
        .unwrap();
        dispatch(|d| {
            d.workspace.owners = &mut [];
            d.workspace.service.targets = &mut [];
            let mut output = [0xa5; 16];
            assert!(
                group
                    .handle_mms(model, None, read(1, &[SG_A]), d, &mut output)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(output, [0xa5; 16]);
            assert_eq!(group.disconnect(d.context.association), 0);
            assert_eq!(group.expire(u64::MAX), 0);
        });
    });
}

#[cfg(feature = "std")]
#[path = "caller_setting_services/peer.rs"]
mod peer;

#[test]
fn short_routing_value_workspaces_and_wrong_original_model_fail_before_callbacks() {
    for runtime_profile in [false, true] {
        for mode in 0..6 {
            fixture(|model, a, b| {
                grouped_profile(runtime_profile, model, a, b, |group, model, devices, _| {
                    dispatch(|d| {
                        let names = [
                            attribute(b"A", CallerSettingAttribute::Edit),
                            attribute(b"B", CallerSettingAttribute::Edit),
                        ];
                        let values = [BorrowedData::Unsigned(2), BorrowedData::Unsigned(3)];
                        match mode {
                            0 => d.workspace.owners = &mut [],
                            1 => d.workspace.service.targets = &mut [],
                            2 => d.workspace.service.candidates = &mut [],
                            3 => d.workspace.service.results = &mut [],
                            4 => d.workspace.service.reads = &mut [],
                            _ => {}
                        }
                        let mut output = [0xa5; 2048];
                        let request = if mode == 4 {
                            read(1, &names)
                        } else {
                            write(1, &names, &values)
                        };
                        let result = if mode == 5 {
                            let mut rows = [];
                            let mut other =
                                CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default())
                                    .unwrap();
                            group.handle_mms(&mut other, None, request, d, &mut output)
                        } else {
                            group.handle_mms(model, None, request, d, &mut output)
                        };
                        assert!(result.is_err());
                        assert_eq!(output, [0xa5; 2048]);
                        assert_eq!(d.policy.batch, 0);
                        assert_eq!(d.policy.members, 0);
                        assert_eq!(group.disconnect(d.context.association), 0);
                        assert!(devices.iter().all(|device| device.calls.get() == 0));
                    });
                });
            });
        }
    }
}
