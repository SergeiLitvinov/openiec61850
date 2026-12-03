//! SGCB/SG/SE requests through the shared no-heap typed server and selection engines.
#![allow(
    clippy::too_many_lines,
    reason = "Keep complete caller storage and wire admission scenarios together"
)]
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::{setting_group::*, *},
    variable_access::{type_description::*, *},
};
const INT: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Integer(16);
const UINT: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Unsigned(8);
const ARRAY: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Array {
    count: 3,
    element: BorrowedType::from_node(&UINT),
};
const FIELDS: [BorrowedTypeComponent<'static>; 2] = [
    BorrowedTypeComponent {
        name: Some(b"v"),
        description: BorrowedType::from_node(&INT),
    },
    BorrowedTypeComponent {
        name: Some(b"a"),
        description: BorrowedType::from_node(&ARRAY),
    },
];
const STRUCT: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&FIELDS));
const fn name(item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item,
    }
}
const SG: ObjectName<'static> = name(b"LLN0$SG$S$v");
const SE: ObjectName<'static> = name(b"LLN0$SE$S$v");
const NAMES: [ObjectName<'static>; 8] = [
    SG,
    SE,
    name(b"LLN0$SP$SGCB$NumOfSG"),
    name(b"LLN0$SP$SGCB$ActSG"),
    name(b"LLN0$SP$SGCB$EditSG"),
    name(b"LLN0$SP$SGCB$CnfEdit"),
    name(b"LLN0$SP$SGCB$LActTm"),
    name(b"LLN0$SP$SGCB$ResvTms"),
];
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
const CONTEXT: CallerSettingServiceContext = CallerSettingServiceContext {
    association: OWNER,
    now: 0,
    activation_utc: [1; 8],
};
fn encode(value: i64, samples: [u64; 3], out: &mut [u8]) -> usize {
    let samples = samples.map(BorrowedData::Unsigned);
    let fields = [
        BorrowedData::Integer(value),
        BorrowedData::Array(BorrowedDataValues::from_slice(&samples)),
    ];
    encode_data_into_with_limits(
        BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
        DataLimits::default(),
        out,
    )
    .unwrap()
}
fn fixture(
    short: bool,
    timeout: u64,
    test: impl FnOnce(&mut CallerMmsSettingGroup<'_, '_, '_, '_>, &mut CallerMmsModel<'_, '_, '_, '_>),
) {
    fixture_profile(short, timeout, true, test);
}
fn fixture_profile(
    short: bool,
    timeout: u64,
    reservation: bool,
    test: impl FnOnce(&mut CallerMmsSettingGroup<'_, '_, '_, '_>, &mut CallerMmsModel<'_, '_, '_, '_>),
) {
    fixture_bound(short, timeout, reservation, false, test);
}
fn fixture_bound(
    short: bool,
    timeout: u64,
    reservation: bool,
    conflicting_parent: bool,
    test: impl FnOnce(&mut CallerMmsSettingGroup<'_, '_, '_, '_>, &mut CallerMmsModel<'_, '_, '_, '_>),
) {
    fixture_extra(
        short,
        timeout,
        reservation,
        conflicting_parent,
        name(b"LLN0$ST$spare"),
        test,
    );
}
fn fixture_extra(
    short: bool,
    timeout: u64,
    reservation: bool,
    conflicting_parent: bool,
    extra: ObjectName<'static>,
    test: impl FnOnce(&mut CallerMmsSettingGroup<'_, '_, '_, '_>, &mut CallerMmsModel<'_, '_, '_, '_>),
) {
    let mut schemas = [[0; 256]; 9];
    let mut schema_lengths = [0; 9];
    let mut values = [[0; 256]; 9];
    let mut lengths = [0; 9];
    for i in 0..9 {
        let kind = match i {
            0 | 1 => STRUCT,
            8 if !conflicting_parent => STRUCT,
            2..=4 => UINT,
            6 => BorrowedTypeDescription::UtcTime,
            7 => BorrowedTypeDescription::Unsigned(16),
            _ => BorrowedTypeDescription::Boolean,
        };
        schema_lengths[i] = encode_type_into(
            BorrowedType::from_node(&kind),
            TypeLimits::default(),
            &mut schemas[i],
        )
        .unwrap();
        lengths[i] = if i < 2 || (i == 8 && !conflicting_parent) {
            encode(10, [1, 2, 3], &mut values[i])
        } else {
            let value = match i {
                2 => BorrowedData::Unsigned(2),
                3 => BorrowedData::Unsigned(1),
                4 | 7 => BorrowedData::Unsigned(0),
                5 | 8 => BorrowedData::Boolean(false),
                _ => BorrowedData::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
            };
            encode_data_into_with_limits(value, DataLimits::default(), &mut values[i]).unwrap()
        };
    }
    let seeds = core::array::from_fn::<_, 9, _>(|i| CallerMmsVariableSeed {
        name: if i < 8 {
            NAMES[i]
        } else if conflicting_parent {
            name(b"LLN0$SP$SGCB")
        } else {
            extra
        },
        encoded_value: &values[i][..lengths[i]],
        encoded_type: &schemas[i][..schema_lengths[i]],
        writable: i == 8 && !conflicting_parent,
    });
    let mut memory = [[0; 256]; 9];
    let mut i = 0;
    let buffers = memory.each_mut().map(|b| {
        let length = if (short && i == 0) || i == 7 {
            lengths[i]
        } else {
            b.len()
        };
        i += 1;
        &mut b[..length]
    });
    let mut rows =
        initialize_caller_model(&seeds, buffers, CallerMmsInitializationLimits::default()).unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let pair = [CallerSettingBinding {
        committed: SG,
        editable: SE,
        encoded_type: seeds[0].encoded_type,
    }];
    let roles = [
        CallerSettingAttribute::Number,
        CallerSettingAttribute::Active,
        CallerSettingAttribute::Edit,
        CallerSettingAttribute::Confirm,
        CallerSettingAttribute::LastActivation,
        CallerSettingAttribute::Reservation,
    ];
    let attributes = core::array::from_fn::<_, 6, _>(|i| CallerSettingAttributeSeed {
        role: roles[i],
        name: NAMES[i + 2],
        encoded_type: seeds[i + 2].encoded_type,
    });
    let mut second = [0; 256];
    let second_len = encode(20, [4, 5, 6], &mut second);
    let group_seeds = [
        CallerMmsValueSeed {
            encoded_value: seeds[0].encoded_value,
            encoded_type: seeds[0].encoded_type,
        },
        CallerMmsValueSeed {
            encoded_value: &second[..second_len],
            encoded_type: seeds[0].encoded_type,
        },
    ];
    let mut group_memory = [[0; 256]; 2];
    let mut working_memory = [[0; 256]; 1];
    let mut groups = initialize_caller_values(
        &group_seeds,
        group_memory.each_mut().map(<[u8; 256]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut working = initialize_caller_values(
        &group_seeds[..1],
        working_memory.each_mut().map(<[u8; 256]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let seed = CallerSettingGroupSeed {
        bindings: &pair,
        attributes: if reservation {
            &attributes
        } else {
            &attributes[..5]
        },
        groups: &group_seeds,
        working: &group_seeds[..1],
        active_group: 1,
    };
    let mut runtime = seed
        .install(
            &model,
            &mut groups,
            &mut working,
            TypeLimits::default(),
            CallerSettingGroupLimits {
                edit_timeout: timeout,
                ..CallerSettingGroupLimits::default()
            },
        )
        .unwrap();
    test(&mut runtime, &mut model);
}
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent original batch/list/parent/type disclosure fault switches"
)]
struct Policy {
    batch: usize,
    members: usize,
    lists: usize,
    allow: bool,
    allow_list: bool,
    deny: Option<usize>,
    deny_name: Option<ObjectName<'static>>,
    parent: bool,
    metadata: bool,
    parent_calls: usize,
    metadata_calls: usize,
}
impl CallerSettingServicePolicy for Policy {
    fn authorize_parent(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
        self.parent_calls += 1;
        self.parent
    }
    fn authorize_metadata(&mut self, _: CallerSettingServiceContext, name: ObjectName<'_>) -> bool {
        self.metadata_calls += 1;
        self.metadata && self.deny_name != Some(name)
    }
    fn authorize_batch(&mut self, _: CallerSettingServiceContext, _: bool, _: usize) -> bool {
        self.batch += 1;
        self.allow
    }
    fn authorize_member(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.members += 1;
        self.deny != Some(a.index) && self.deny_name != Some(a.variable.name)
    }
    fn authorize_named_list(
        &mut self,
        _: CallerSettingServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.lists += 1;
        self.allow_list
    }
}
struct Actuator {
    calls: usize,
    reject: bool,
    last: i64,
}
impl CallerSettingGroupHandler for Actuator {
    type Error = u16;
    fn activate(&mut self, _: u16, v: CallerSettingValues<'_, '_, '_>) -> Result<(), u16> {
        self.calls += 1;
        if self.reject {
            return Err(9);
        }
        let BorrowedData::Structure(fields) = v.value(0).unwrap() else {
            panic!("structure")
        };
        let BorrowedData::Integer(value) = fields.iter().next().unwrap() else {
            panic!("integer")
        };
        self.last = value;
        Ok(())
    }
}
fn dispatch(test: impl FnOnce(&mut CallerSettingServiceDispatch<'_, '_, Policy, Actuator>)) {
    let mut targets = [CallerSettingTarget::Unknown; 16];
    let mut read_memory = [[0; 512]; 16];
    let mut candidate_memory = [[0; 512]; 16];
    let mut branch_memory = [[0; 512]; 16];
    let mut reads = read_memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut branch_slots = branch_memory.each_mut().into_iter();
    let mut candidates = candidate_memory
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::with_branch_scratch(b, branch_slots.next().unwrap()));
    let mut results = [WriteResult::Success; 16];
    let mut policy = Policy {
        batch: 0,
        members: 0,
        lists: 0,
        allow: true,
        allow_list: true,
        deny: None,
        deny_name: None,
        parent: false,
        metadata: false,
        parent_calls: 0,
        metadata_calls: 0,
    };
    let mut actuator = Actuator {
        calls: 0,
        reject: false,
        last: 0,
    };
    let mut d = CallerSettingServiceDispatch {
        context: CONTEXT,
        policy: &mut policy,
        handler: &mut actuator,
        workspace: CallerSettingServiceWorkspace {
            targets: &mut targets,
            reads: &mut reads,
            candidates: &mut candidates,
            results: &mut results,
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
fn write<'a>(
    id: u32,
    vars: &'a [BorrowedVariableSpecification<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: id,
        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(vars)),
            values: BorrowedDataValues::from_slice(values),
        }),
    }
}
fn read<'a>(id: u32, vars: &'a [BorrowedVariableSpecification<'a>]) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: id,
        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(vars)),
        }),
    }
}
fn scalar(name: ObjectName<'_>) -> BorrowedVariableSpecification<'_> {
    BorrowedVariableSpecification {
        name,
        alternate_access: None,
    }
}
fn handle_runtime_profile(
    runtime_profile: bool,
    runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    lists: Option<&CallerNamedListRegistry<'_, '_>>,
    request: BorrowedServerRequest<'_>,
    dispatch: &mut CallerSettingServiceDispatch<'_, '_, Policy, Actuator>,
    output: &mut [u8],
) -> Result<Option<usize>, CallerSettingServiceError> {
    if runtime_profile {
        let mut bytes = [[0; 512]; 3];
        let mut candidates = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut encoded = [0; 1536];
        let mut activation = CallerSettingCandidateActivation {
            candidates: &mut candidates,
            encoded_values: &mut encoded,
        };
        runtime.handle_mms_runtime(model, lists, request, dispatch, &mut activation, output)
    } else {
        runtime.handle_mms::<3, _, _>(model, lists, request, dispatch, output)
    }
}
#[test]
fn ready_typed_service_reads_metadata_and_private_selection_then_confirms_and_activates() {
    for runtime_profile in [false, true] {
        fixture(false, 300_000, |runtime, model| {
            dispatch(|d| {
                let mut output = [0; 1024];
                let selected = [scalar(NAMES[4])];
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(1, &selected, &[BorrowedData::Unsigned(2)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Success)
                );
                let request = BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&NAMES[2..]),
                    ),
                };
                let mut input = [0; 256];
                let input_len = encode_read_request_into(2, request, &mut input).unwrap();
                let limits = d.limits.services;
                {
                    let mut handler = runtime.mms_service::<3, _, _>(model, None, d);
                    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, limits);
                    let used = adapter
                        .handle_pdu(&input[..input_len], &mut output)
                        .unwrap();
                    let (_, values) = decode_read_response_borrowed(&output[..used]).unwrap();
                    assert_eq!(
                        values.iter().nth(2),
                        Some(BorrowedAccessResult::Success(BorrowedData::Unsigned(2)))
                    );
                    assert_eq!(
                        values.iter().nth(5),
                        Some(BorrowedAccessResult::Success(BorrowedData::Unsigned(300)))
                    );
                }
                let selected = [BorrowedVariableSpecification {
                    name: SE,
                    alternate_access: Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Component(b"v"),
                    )),
                }];
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(3, &selected, &[BorrowedData::Integer(33)]),
                    d,
                    &mut output,
                )
                .unwrap();
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    read(4, &selected),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_read_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::Integer(33)))
                );
                let actions = [scalar(NAMES[5]), scalar(NAMES[3])];
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(
                        5,
                        &actions,
                        &[BorrowedData::Boolean(true), BorrowedData::Unsigned(2)],
                    ),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .all(|r| r == WriteResult::Success)
                );
                assert_eq!(d.handler.calls, 1);
                assert_eq!(d.handler.last, 33);
                assert_eq!(runtime.core().state().active_group(), 2);
                assert_eq!(runtime.activation_time(), [1; 8]);
                let BorrowedData::Structure(fields) = model.get(SG).unwrap().value().unwrap()
                else {
                    panic!("structure")
                };
                assert_eq!(fields.iter().next(), Some(BorrowedData::Integer(33)));
            });
        });
    }
}
#[test]
fn complete_reply_capacity_and_policy_precede_selection_and_activation() {
    for runtime_profile in [false, true] {
        fixture(false, 60000, |runtime, model| {
            dispatch(|d| {
                let vars = [scalar(NAMES[4])];
                let values = [BorrowedData::Unsigned(2)];
                let mut expected = [0; 128];
                let worst =
                    encode_write_response_into(1, &[WriteResult::Failure(7)], &mut expected)
                        .unwrap();
                for capacity in 0..worst {
                    let mut output = [0xa5; 128];
                    assert!(
                        handle_runtime_profile(
                            runtime_profile,
                            runtime,
                            model,
                            None,
                            write(1, &vars, &values),
                            d,
                            &mut output[..capacity]
                        )
                        .is_err()
                    );
                    assert_eq!(output, [0xa5; 128]);
                    assert_eq!(d.policy.batch, 0);
                    assert_eq!(d.policy.members, 0);
                    assert!(runtime.core().current_edit(0).is_none());
                    assert_eq!(d.handler.calls, 0);
                }
                let mut output = [0xa5; 128];
                d.policy.allow = false;
                assert!(matches!(
                    handle_runtime_profile(
                        runtime_profile,
                        runtime,
                        model,
                        None,
                        write(1, &vars, &values),
                        d,
                        &mut output
                    ),
                    Err(CallerSettingServiceError::Denied)
                ));
                assert!(runtime.core().current_edit(0).is_none());
                assert_eq!(output, [0xa5; 128]);
                d.policy.allow = true;
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(1, &vars, &values),
                    d,
                    &mut output,
                )
                .unwrap();
                let owner = runtime.core().current_edit(0).unwrap();
                d.context.association.generation += 1;
                let selected = [BorrowedVariableSpecification {
                    name: SE,
                    alternate_access: Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Component(b"v"),
                    )),
                }];
                assert!(
                    handle_runtime_profile(
                        runtime_profile,
                        runtime,
                        model,
                        None,
                        read(2, &selected),
                        d,
                        &mut output
                    )
                    .is_err()
                );
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(3, &selected, &[BorrowedData::Integer(90)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Failure(3))
                );
                assert_eq!(runtime.core().current_edit(0), Some(owner));
            });
        });
    }
}
#[test]
fn selected_ranges_and_partial_write_failures_preserve_earlier_admissions() {
    for runtime_profile in [false, true] {
        fixture(false, 60000, |runtime, model| {
            dispatch(|d| {
                let mut output = [0; 1024];
                let selected = [scalar(NAMES[4])];
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(1, &selected, &[BorrowedData::Unsigned(2)]),
                    d,
                    &mut output,
                )
                .unwrap();
                let path = [
                    AlternateAccessStep::Component(b"a"),
                    AlternateAccessStep::IndexRange {
                        low_index: 1,
                        number_of_elements: 2,
                    },
                ];
                let vars = [
                    BorrowedVariableSpecification {
                        name: SE,
                        alternate_access: Some(BorrowedAlternateAccess::Path(
                            BorrowedAccessPath::from_slice(&path),
                        )),
                    },
                    scalar(NAMES[2]),
                ];
                let replacement = [BorrowedData::Unsigned(7), BorrowedData::Unsigned(8)];
                let values = [
                    BorrowedData::Array(BorrowedDataValues::from_slice(&replacement)),
                    BorrowedData::Unsigned(3),
                ];
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(2, &vars, &values),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                let mut results = decode_write_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter();
                assert_eq!(results.next(), Some(WriteResult::Success));
                assert_eq!(results.next(), Some(WriteResult::Failure(10)));
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    read(3, &vars[..1]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                let BorrowedAccessResult::Success(BorrowedData::Array(values)) =
                    decode_read_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next()
                        .unwrap()
                else {
                    panic!("array")
                };
                assert_eq!(values.iter().next(), Some(BorrowedData::Unsigned(7)));
                assert_eq!(values.iter().nth(1), Some(BorrowedData::Unsigned(8)));
                d.context.now = 60000;
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(4, &[scalar(NAMES[5])], &[BorrowedData::Boolean(true)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Failure(3))
                );
                assert_eq!(runtime.core().state().active_group(), 1);
            });
        });
    }
}
#[test]
fn activation_storage_and_application_refusal_leave_original_process_unchanged() {
    for runtime_profile in [false, true] {
        fixture(true, 60000, |runtime, model| {
            dispatch(|d| {
                let mut output = [0; 1024];
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(1, &[scalar(NAMES[4])], &[BorrowedData::Unsigned(2)]),
                    d,
                    &mut output,
                )
                .unwrap();
                let selected = [BorrowedVariableSpecification {
                    name: SE,
                    alternate_access: Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Component(b"v"),
                    )),
                }];
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(2, &selected, &[BorrowedData::Integer(1000)]),
                    d,
                    &mut output,
                )
                .unwrap();
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(3, &[scalar(NAMES[5])], &[BorrowedData::Boolean(true)]),
                    d,
                    &mut output,
                )
                .unwrap();
                let before = model.get(SG).unwrap().encoded();
                let mut saved = [0; 128];
                let length = before.len();
                saved[..length].copy_from_slice(before);
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(4, &[scalar(NAMES[3])], &[BorrowedData::Unsigned(2)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Failure(7))
                );
                assert_eq!(d.handler.calls, 0);
                assert_eq!(runtime.core().state().active_group(), 1);
                assert_eq!(model.get(SG).unwrap().encoded(), &saved[..length]);
            });
        });
        fixture(false, 60000, |runtime, model| {
            dispatch(|d| {
                let mut output = [0; 1024];
                d.handler.reject = true;
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(5, &[scalar(NAMES[3])], &[BorrowedData::Unsigned(2)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Failure(9))
                );
                assert_eq!(runtime.core().state().active_group(), 1);
                assert_eq!(runtime.activation_time(), [0, 0, 0, 0, 0, 0, 0, 0x60]);
            });
        });
    }
}

#[test]
fn named_lists_keep_original_specification_and_authority_for_sequential_commands() {
    for runtime_profile in [false, true] {
        fixture(false, 60000, |runtime, model| {
            dispatch(|d| {
                let list_name = ObjectName::AssociationSpecific(b"settings");
                let vars = [
                    scalar(NAMES[4]),
                    BorrowedVariableSpecification {
                        name: SE,
                        alternate_access: Some(BorrowedAlternateAccess::Selection(
                            AlternateAccessStep::Component(b"v"),
                        )),
                    },
                    scalar(NAMES[5]),
                    scalar(NAMES[3]),
                ];
                let mut bytes = [0; 1024];
                let mut slots = [CallerNamedListSlot::new(&mut bytes)];
                let mut lists =
                    CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                        .unwrap();
                lists
                    .define_projected_bound(
                        model,
                        BorrowedNamedVariableList {
                            name: list_name,
                            variables: BorrowedVariables::from_slice(&vars),
                        },
                        Some(OWNER.id),
                        true,
                        CallerMmsReadLimits::default(),
                    )
                    .unwrap();
                let values = [
                    BorrowedData::Unsigned(2),
                    BorrowedData::Integer(33),
                    BorrowedData::Boolean(true),
                    BorrowedData::Unsigned(2),
                ];
                let request = BorrowedServerRequest {
                    invoke_id: 9,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(list_name),
                        values: BorrowedDataValues::from_slice(&values),
                    }),
                };
                let mut output = [0xa5; 1024];
                d.policy.allow_list = false;
                assert!(matches!(
                    handle_runtime_profile(
                        runtime_profile,
                        runtime,
                        model,
                        Some(&lists),
                        request,
                        d,
                        &mut output
                    ),
                    Err(CallerSettingServiceError::Denied)
                ));
                assert_eq!(output, [0xa5; 1024]);
                assert!(runtime.core().current_edit(0).is_none());
                assert_eq!(d.policy.members, 0);
                d.policy.allow_list = true;
                handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    Some(&lists),
                    write(1, &vars[..1], &values[..1]),
                    d,
                    &mut output,
                )
                .unwrap();
                let read_request = BorrowedServerRequest {
                    invoke_id: 10,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: true,
                        variables: BorrowedVariableAccess::VariableListName(list_name),
                    }),
                };
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    Some(&lists),
                    read_request,
                    d,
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
                    Some(BorrowedVariableAccess::VariableListName(list_name))
                );
                assert_eq!(response.results.len(), 4);
                let used = handle_runtime_profile(
                    runtime_profile,
                    runtime,
                    model,
                    Some(&lists),
                    request,
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .all(|r| r == WriteResult::Success)
                );
                assert_eq!(d.handler.calls, 1);
                assert_eq!(d.handler.last, 33);
                assert!(runtime.core().current_edit(0).is_none());
                d.context.association.id = 8;
                assert!(matches!(
                    handle_runtime_profile(
                        runtime_profile,
                        runtime,
                        model,
                        Some(&lists),
                        request,
                        d,
                        &mut output
                    ),
                    Err(CallerSettingServiceError::Target)
                ));
                assert_eq!(d.handler.calls, 1);
            });
        });
    }
}
#[test]
fn read_capacity_and_foreign_delegation_require_no_setting_side_effects() {
    fixture(false, 60000, |runtime, model| {
        dispatch(|d| {
            let vars = [scalar(NAMES[2]), scalar(NAMES[3])];
            let mut output = [0; 1024];
            let required = runtime
                .handle_mms::<3, _, _>(model, None, read(55, &vars), d, &mut output)
                .unwrap()
                .unwrap();
            d.policy.batch = 0;
            d.policy.members = 0;
            for capacity in 0..required {
                let mut output = [0xa5; 1024];
                assert!(
                    runtime
                        .handle_mms::<3, _, _>(
                            model,
                            None,
                            read(55, &vars),
                            d,
                            &mut output[..capacity]
                        )
                        .is_err()
                );
                assert_eq!(output, [0xa5; 1024]);
                assert_eq!(d.policy.batch, 0);
                assert_eq!(d.policy.members, 0);
                assert!(runtime.core().current_edit(0).is_none());
            }
            d.workspace.targets = &mut [];
            let vars = [scalar(name(b"LLN0$ST$Elsewhere$v"))];
            assert_eq!(
                runtime
                    .handle_mms::<2, _, _>(model, None, read(1, &vars), d, &mut output)
                    .unwrap(),
                None
            );
            assert_eq!(d.policy.batch, 0);
        });
    });
}
#[test]
fn branch_profile_is_explicit_and_overlays_the_original_private_parent() {
    fixture(false, 60000, |runtime, model| {
        dispatch(|d| {
            let mut output = [0; 1024];
            runtime
                .handle_mms::<3, _, _>(
                    model,
                    None,
                    write(1, &[scalar(NAMES[4])], &[BorrowedData::Unsigned(1)]),
                    d,
                    &mut output,
                )
                .unwrap();
            let a = [AlternateAccessStep::Component(b"v")];
            let b = [
                AlternateAccessStep::Component(b"a"),
                AlternateAccessStep::Index(0),
            ];
            let branches = [
                BorrowedAccessBranch {
                    component_name: Some(b"first"),
                    path: BorrowedAccessPath::from_slice(&a),
                },
                BorrowedAccessBranch {
                    component_name: Some(b"second"),
                    path: BorrowedAccessPath::from_slice(&b),
                },
            ];
            let vars = [BorrowedVariableSpecification {
                name: SE,
                alternate_access: Some(BorrowedAlternateAccess::Branches(
                    BorrowedAccessBranches::from_slice(&branches),
                )),
            }];
            let parts = [BorrowedData::Integer(77), BorrowedData::Unsigned(9)];
            let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
                &parts,
            ))];
            let used = runtime
                .handle_mms::<3, _, _>(model, None, write(2, &vars, &proposed), d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(7))
            );
            d.limits.write.allow_branch_structure = true;
            d.limits.read.allow_branch_structure = true;
            let used = runtime
                .handle_mms::<3, _, _>(model, None, write(3, &vars, &proposed), d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Success)
            );
            let used = runtime
                .handle_mms::<3, _, _>(model, None, read(4, &vars), d, &mut output)
                .unwrap()
                .unwrap();
            let BorrowedAccessResult::Success(BorrowedData::Structure(parts)) =
                decode_read_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .next()
                    .unwrap()
            else {
                panic!("branches")
            };
            assert_eq!(parts.iter().next(), Some(BorrowedData::Integer(77)));
            assert_eq!(parts.iter().nth(1), Some(BorrowedData::Unsigned(9)));
        });
    });
}

#[path = "caller_setting_service/publication.rs"]
mod publication;

#[cfg(feature = "std")]
#[path = "caller_setting_service/peer.rs"]
mod peer;

#[path = "caller_setting_service/parent.rs"]
mod parent;

#[path = "caller_setting_service/lifecycle.rs"]
mod lifecycle;
#[path = "caller_setting_service/mixed.rs"]
mod mixed;
const NEGATIVE_CLASSES: [openiec61850_mms::error_pdu::ErrorClass; 2] = [
    openiec61850_mms::error_pdu::ErrorClass { class: 7, value: 3 },
    openiec61850_mms::error_pdu::ErrorClass { class: 7, value: 2 },
];
fn negative_class(
    _: BorrowedServerRequest<'_>,
    error: &CallerSettingServiceError,
) -> Option<usize> {
    match error {
        CallerSettingServiceError::Denied
        | CallerSettingServiceError::Core(CallerSettingGroupError::State(
            SettingStateError::Owned | SettingStateError::NoEdit,
        )) => Some(0),
        CallerSettingServiceError::Target
        | CallerSettingServiceError::NamedList(CallerNamedListError::NotFound) => Some(1),
        _ => None,
    }
}

#[test]
fn activation_sources_use_exact_installed_names_and_exclude_private_editing() {
    fixture(false, 1000, |runtime, _model| {
        assert_eq!(runtime.activation_assignment_count(), 3);
        for (index, expected) in [SG, NAMES[3], NAMES[6]].into_iter().enumerate() {
            assert_eq!(runtime.activation_assignment_name(index), Some(expected));
            assert_eq!(runtime.activation_assignment_index(expected), Some(index));
        }
        for excluded in [
            SE,
            NAMES[2],
            NAMES[4],
            NAMES[5],
            NAMES[7],
            ObjectName::VmdSpecific(b"LLN0$SG$S$v"),
            ObjectName::DomainSpecific {
                domain_id: b"other",
                item_id: b"LLN0$SG$S$v",
            },
            name(b"LLN0$SG$S"),
        ] {
            assert_eq!(runtime.activation_assignment_index(excluded), None);
        }
        assert_eq!(runtime.activation_assignment_name(3), None);
        assert_eq!(runtime.activation_assignment_name(usize::MAX), None);
    });
}

#[test]
fn activation_event_map_tracks_dataset_order_and_preserves_selection_without_authority() {
    fixture(false, 1000, |runtime, _model| {
        let flags = openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x50).unwrap();
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"v"),
        ));
        for (dataset_index, name, source) in [(0, NAMES[6], 2), (1, SG, 0), (4, NAMES[3], 1)] {
            let binding = runtime
                .activation_event_binding(
                    dataset_index,
                    BorrowedVariableSpecification {
                        name,
                        alternate_access: selection,
                    },
                    flags,
                )
                .unwrap();
            assert_eq!(
                (binding.member.index, binding.member.source),
                (dataset_index, source)
            );
            assert_eq!(binding.member.selection, selection);
            assert!(binding.updated);
            assert_eq!(binding.declaration.wire_byte(), 0x50);
            assert_eq!(binding.member.reference, None);
            assert_eq!(binding.member.reason, None);
        }
        assert!(
            runtime
                .activation_event_binding(
                    0,
                    BorrowedVariableSpecification {
                        name: SE,
                        alternate_access: None
                    },
                    flags
                )
                .is_none()
        );
    });
}

#[test]
fn grouped_activation_map_preserves_output_on_quota_and_capacity_refusal() {
    fixture(false, 1000, |runtime, _model| {
        let flags = openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x50).unwrap();
        let mut variables =
            [NAMES[6], SE, SG, SG, NAMES[3]].map(|name| BorrowedVariableSpecification {
                name,
                alternate_access: None,
            });
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"v"),
        ));
        variables[3].alternate_access = selection;
        let mut definition = [0; 512];
        let mut slots = [CallerNamedListSlot::new(&mut definition)];
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        lists.enable_bindings(1).unwrap();
        let name = ObjectName::VmdSpecific(b"activation");
        lists
            .define(
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_slice(&variables),
                },
                None,
                false,
            )
            .unwrap();
        let identity = lists.identity(name, OWNER.id).unwrap();
        let dataset = lists.bind(identity, OWNER.id).unwrap();
        let members = dataset.list().definition.variables;
        let sentinel = runtime
            .activation_event_binding(999, variables[0], flags)
            .unwrap();
        let mut output = [sentinel; 5];
        assert_eq!(
            runtime.activation_event_bindings_from_variables_into(members, flags, 29, &mut output),
            Err(CallerSettingEventMapError::Work)
        );
        assert!(output.iter().all(|b| b.member.index == 999));
        assert_eq!(
            runtime.activation_event_bindings_from_variables_into(
                members,
                flags,
                30,
                &mut output[..3]
            ),
            Err(CallerSettingEventMapError::Capacity { required: 4 })
        );
        assert!(output.iter().all(|b| b.member.index == 999));
        assert_eq!(
            runtime.activation_event_bindings_from_variables_into(members, flags, 30, &mut output),
            Ok(4)
        );
        assert_eq!(output[1].member.selection, None);
        assert_eq!(output[2].member.selection, selection);
        let other_flags =
            openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x40).unwrap();
        let mut first = [sentinel; 5];
        let mut second = [sentinel; 5];
        for (capacity, quota, expected) in [
            (5, 59, Err(CallerSettingEventMapError::Work)),
            (
                3,
                60,
                Err(CallerSettingEventMapError::Capacity { required: 4 }),
            ),
            (5, 60, Ok(())),
        ] {
            let mut targets = [
                CallerSettingEventMapTarget {
                    variables: members,
                    declaration: flags,
                    bindings: &mut first,
                    used: 99,
                },
                CallerSettingEventMapTarget {
                    variables: members,
                    declaration: other_flags,
                    bindings: &mut second[..capacity],
                    used: 88,
                },
            ];
            assert_eq!(
                runtime.activation_event_maps_into(&mut targets, quota),
                expected
            );
            if expected.is_err() {
                assert_eq!(targets.map(|target| target.used), [99, 88]);
                assert!(first.iter().chain(&second).all(|b| b.member.index == 999));
            } else {
                assert_eq!(targets.map(|target| target.used), [4, 4]);
                assert_eq!(first.map(|b| b.member.index), [0, 2, 3, 4, 999]);
                assert_eq!(second.map(|b| b.member.index), [0, 2, 3, 4, 999]);
                assert_eq!(second[2].member.selection, selection);
                assert_eq!(second[2].declaration, other_flags);
            }
        }
        assert_eq!(
            output.map(|b| (b.member.index, b.member.source)),
            [(0, 2), (2, 0), (3, 0), (4, 1), (999, 2)]
        );
        assert_eq!(
            runtime.activation_event_bindings_into(&[], flags, 0, &mut []),
            Ok(0)
        );
        assert_eq!(
            runtime.activation_event_bindings_into(&variables[1..2], flags, 6, &mut []),
            Ok(0)
        );
    });
}
