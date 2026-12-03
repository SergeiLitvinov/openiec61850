//! Multi-RCB transactions use original report owners, clocks and windows without allocation.
#![allow(
    clippy::too_many_lines,
    reason = "Keep cross-endpoint atomic admission and original-resource assertions together"
)]
use core::cell::Cell;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::ReportClass},
    data::*,
    runner::BorrowedMmsRequest,
    server::*,
    variable_access::*,
};
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
#[path = "caller_rcb_group/data.rs"]
mod mixed_data;
#[path = "caller_rcb_group/structures.rs"]
mod structures;
const CONTEXT: CallerMmsRcbServiceContext = CallerMmsRcbServiceContext {
    association: OWNER,
    now: 1,
};
const fn name(item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item,
    }
}
const RESV: ObjectName<'static> = name(b"LLN0$RP$r1$Resv");
const ENABLE: ObjectName<'static> = name(b"LLN0$RP$r1$RptEna");
const BUFFER: ObjectName<'static> = name(b"LLN0$RP$r1$BufTm");
const OPTIONS: ObjectName<'static> = name(b"LLN0$RP$r1$OptFlds");
const GI: ObjectName<'static> = name(b"LLN0$RP$r1$GI");
const SEQUENCE: ObjectName<'static> = name(b"LLN0$RP$r1$SqNum");
const B_ENABLE: ObjectName<'static> = name(b"LLN0$BR$r2$RptEna");
const B_BUFFER: ObjectName<'static> = name(b"LLN0$BR$r2$BufTm");
const B_GI: ObjectName<'static> = name(b"LLN0$BR$r2$GI");
const B_SEQUENCE: ObjectName<'static> = name(b"LLN0$BR$r2$SqNum");
struct Metrics {
    parent: Cell<bool>,
    parent_calls: Cell<usize>,
    leaf_calls: Cell<usize>,
    deny_attribute: Cell<Option<CallerRcbAttribute>>,
    batches: Cell<usize>,
    count: Cell<usize>,
    members: Cell<u32>,
    lists: Cell<usize>,
    allow: Cell<bool>,
    named: Cell<bool>,
    deny: Cell<Option<usize>>,
    lease: Cell<bool>,
}
impl Default for Metrics {
    fn default() -> Self {
        Self {
            parent: Cell::new(false),
            parent_calls: Cell::new(0),
            leaf_calls: Cell::new(0),
            deny_attribute: Cell::new(None),
            batches: Cell::new(0),
            count: Cell::new(0),
            members: Cell::new(0),
            lists: Cell::new(0),
            allow: Cell::new(true),
            named: Cell::new(true),
            deny: Cell::new(None),
            lease: Cell::new(true),
        }
    }
}
struct Policy<'a>(&'a Metrics);
impl CallerMmsRcbAccessPolicy for Policy<'_> {
    fn authorize_read_control(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbReference<'_>,
    ) -> bool {
        self.0.parent_calls.set(self.0.parent_calls.get() + 1);
        self.0.parent.get()
    }
    fn authorize_named_list(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.0.lists.set(self.0.lists.get() + 1);
        self.0.named.get()
    }
    fn authorize_configuration(&mut self, _: CallerMmsRcbServiceContext) -> bool {
        self.0.lease.get()
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, count: usize) -> bool {
        self.0.batches.set(self.0.batches.get() + 1);
        self.0.count.set(count);
        self.0.allow.get()
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        index: usize,
        attribute: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0.members.set(self.0.members.get() | (1 << index));
        self.0.leaf_calls.set(self.0.leaf_calls.get() + 1);
        self.0.deny.get() != Some(index) && self.0.deny_attribute.get() != Some(attribute)
    }
}
fn reference(class: ReportClass) -> CallerRcbReference<'static> {
    CallerRcbReference::new(
        "LD",
        "LLN0",
        if class == ReportClass::Unbuffered {
            "r1"
        } else {
            "r2"
        },
        class,
    )
    .unwrap()
}
fn binding(reference: CallerRcbReference<'static>) -> CallerMmsRcbBinding<'static> {
    CallerMmsRcbBinding {
        reference,
        report_id: "rpt",
        data_set: "LD/LLN0$values",
        options: ReportOptions::from_wire([0x54, 0]).unwrap(),
        configuration_revision: 7,
    }
}
type Endpoint<'a, 'slots, 'name, 'memory, 'binding, 'work, 'policy> = CallerMmsRcbService<
    'a,
    'slots,
    'name,
    'memory,
    'binding,
    'work,
    dyn CallerMmsRcbAccessPolicy + 'policy,
>;
fn fixture(
    test: impl FnOnce(
        &mut CallerMmsRcbGroupService<'_, '_, Endpoint<'_, '_, '_, '_, '_, '_, '_>>,
        &[Metrics; 2],
    ),
) {
    fixture_profile(
        reference(ReportClass::Buffered),
        CONTEXT,
        &ServerServiceLimits::default(),
        None,
        test,
    );
}
fn fixture_profile(
    second: CallerRcbReference<'static>,
    context: CallerMmsRcbServiceContext,
    limits: &ServerServiceLimits,
    principal: Option<CallerBrcbPrincipal>,
    test: impl FnOnce(
        &mut CallerMmsRcbGroupService<'_, '_, Endpoint<'_, '_, '_, '_, '_, '_, '_>>,
        &[Metrics; 2],
    ),
) {
    let mut a = [0; 128];
    let mut b = [0; 128];
    let mut slots_a = [CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a)];
    let mut slots_b = [CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b)];
    let changes_a =
        CallerMmsReportChangeBuffer::attach(&mut slots_a, 3, DataLimits::default(), 1).unwrap();
    let changes_b =
        CallerMmsReportChangeBuffer::attach(&mut slots_b, 5, DataLimits::default(), 1).unwrap();
    let config = |class| CallerMmsReportSampleConfig {
        class,
        triggers: TriggerOptions::from_wire(0x7c).unwrap(),
        integrity_period: None,
    };
    let mut runtime_a =
        CallerMmsReportRuntime::new(config(ReportClass::Unbuffered), 255, changes_a).unwrap();
    let mut runtime_b = CallerMmsReportRuntime::new(
        config(second.class()),
        if second.class() == ReportClass::Buffered {
            65535
        } else {
            0
        },
        changes_b,
    )
    .unwrap();
    let metrics = core::array::from_fn(|_| Metrics::default());
    let mut policy_a = Policy(&metrics[0]);
    let mut policy_b = Policy(&metrics[1]);
    let policy_a: &mut dyn CallerMmsRcbAccessPolicy = &mut policy_a;
    let policy_b: &mut dyn CallerMmsRcbAccessPolicy = &mut policy_b;
    let mut history_bytes = [0; 256];
    let mut history_slots = [CallerBrcbHistorySlot::new(&mut history_bytes)];
    let mut history = CallerBrcbReportRuntime::new(
        CallerBrcbHistory::new(&mut history_slots, 1, Default::default()).unwrap(),
    );
    let unbuffered = CallerMmsRcbService::new(
        &mut runtime_a,
        binding(reference(ReportClass::Unbuffered)),
        CONTEXT,
        CallerMmsRcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        policy_a,
        ServerServiceLimits::default(),
    )
    .unwrap();
    let buffered = CallerMmsRcbService::new(
        &mut runtime_b,
        binding(second),
        context,
        CallerMmsRcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        policy_b,
        *limits,
    )
    .unwrap();
    let buffered = match principal {
        Some(principal) => buffered.with_brcb_history(&mut history, principal).unwrap(),
        None => buffered,
    };
    let mut endpoints = [unbuffered, buffered];
    let mut targets = [CallerMmsRcbGroupTarget {
        endpoint: 0,
        target: CallerMmsRcbReadTarget::Attribute(CallerRcbAttribute::Unbuffered(
            UrcbAttribute::ReportId,
        )),
    }; 16];
    let mut commands = [CallerMmsReportCommand::Enable(false); 16];
    let mut candidates = core::array::from_fn::<_, 2, _>(|_| None);
    let mut results = [WriteResult::Success; 16];
    let mut group = CallerMmsRcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut targets,
            commands: &mut commands,
            candidates: &mut candidates,
            results: &mut results,
        },
    };
    test(&mut group, &metrics);
}
fn read<'a>(id: u32, names: &'a [ObjectName<'a>]) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: id,
        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            specification_with_result: false,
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
fn commands() -> [ObjectName<'static>; 6] {
    [RESV, BUFFER, B_ENABLE, ENABLE, GI, B_GI]
}
fn values() -> [BorrowedData<'static>; 6] {
    [
        BorrowedData::Boolean(true),
        BorrowedData::Unsigned(17),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
    ]
}

#[test]
fn mixed_rp_br_commands_commit_original_owners_clocks_and_live_scalar_views() {
    fixture(|group, metrics| {
        let names = commands();
        let values = values();
        let mut input = [0; 1024];
        let mut output = [0; 1024];
        let used = encode_write_request_into(
            1,
            BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
                values: BorrowedDataValues::from_slice(&values),
            },
            &mut input,
        )
        .unwrap();
        {
            let mut adapter = group.adapter().unwrap();
            let used = adapter.handle_pdu(&input[..used], &mut output).unwrap();
            assert!(
                decode_write_response_borrowed(&output[..used])
                    .unwrap()
                    .1
                    .iter()
                    .all(|v| v == WriteResult::Success)
            );
        }
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner() == Some(OWNER) && e.runtime().clock().is_enabled())
        );
        assert!(group.workspace.candidates.iter().all(Option::is_none));
        assert_eq!(metrics[0].members.get(), 0b01_1011);
        assert_eq!(metrics[1].members.get(), 0b10_0100);
        assert!(metrics.iter().all(|m| m.count.get() == 6));
        let names = [ENABLE, B_ENABLE, BUFFER, SEQUENCE, B_SEQUENCE];
        let used = group.handle_service(read(2, &names), &mut output).unwrap();
        assert_eq!(
            decode_read_response_borrowed(&output[..used])
                .unwrap()
                .1
                .iter()
                .collect::<std::vec::Vec<_>>(),
            [
                BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                BorrowedAccessResult::Success(BorrowedData::Unsigned(17)),
                BorrowedAccessResult::Success(BorrowedData::Unsigned(255)),
                BorrowedAccessResult::Success(BorrowedData::Unsigned(65535))
            ]
        );
    });
}

#[test]
fn late_original_owner_or_policy_refusal_rolls_back_every_stream_and_retries_cleanly() {
    for mode in 0..3 {
        fixture(|group, metrics| {
            let mut output = [0xa5; 1024];
            if mode == 1 {
                metrics[1].deny.set(Some(2));
            }
            if mode == 2 {
                metrics[0].lease.set(false);
            }
            let names = if mode == 0 {
                [RESV, ENABLE, B_BUFFER]
            } else {
                [RESV, BUFFER, B_ENABLE]
            };
            let values = if mode == 0 {
                [
                    BorrowedData::Boolean(true),
                    BorrowedData::Boolean(true),
                    BorrowedData::Unsigned(23),
                ]
            } else {
                [
                    BorrowedData::Boolean(true),
                    BorrowedData::Unsigned(17),
                    BorrowedData::Boolean(true),
                ]
            };
            assert!(
                group
                    .handle_service(write(1, &names, &values), &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|e| e.runtime().owner().is_none() && !e.runtime().clock().is_enabled())
            );
            assert!(group.workspace.candidates.iter().all(Option::is_none));
            metrics[1].deny.set(None);
            metrics[0].lease.set(true);
            group
                .handle_service(write(2, &commands(), &self::values()), &mut output)
                .unwrap();
            assert!(group.endpoints.iter().all(|e|e.runtime().owner()==Some(OWNER)&&e.runtime().clock().is_enabled()));
        });
    }
}

#[test]
fn all_short_replies_and_late_read_denial_preserve_output_and_original_state() {
    fixture(|group, metrics| {
        let mut output = [0; 1024];
        let names = commands();
        let values = values();
        let required = encode_write_response_into_with_limits(
            1,
            &[WriteResult::Success; 6],
            group.service_limits().unwrap().services.variables,
            &mut output,
        )
        .unwrap();
        for size in 0..required {
            let mut short = [0xa5; 1024];
            assert!(
                group
                    .handle_service(write(1, &names, &values), &mut short[..size])
                    .is_err()
            );
            assert_eq!(short, [0xa5; 1024]);
        }
        assert!(metrics.iter().all(|m| m.batches.get() == 0));
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner().is_none())
        );
        let names = [BUFFER, B_BUFFER, OPTIONS, B_SEQUENCE];
        let used = group.handle_service(read(2, &names), &mut output).unwrap();
        let calls = [metrics[0].batches.get(), metrics[1].batches.get()];
        for size in 0..used {
            let mut short = [0xa5; 1024];
            assert!(
                group
                    .handle_service(read(2, &names), &mut short[..size])
                    .is_err()
            );
            assert_eq!(short, [0xa5; 1024]);
        }
        assert_eq!(calls, [metrics[0].batches.get(), metrics[1].batches.get()]);
        metrics[1].deny.set(Some(3));
        output.fill(0xa5);
        assert!(group.handle_service(read(3, &names), &mut output).is_err());
        assert_eq!(output, [0xa5; 1024]);
    });
}

#[test]
fn context_generation_duplicate_identity_and_workspace_refusals_are_closed() {
    fixture_profile(
        reference(ReportClass::Unbuffered),
        CONTEXT,
        &ServerServiceLimits::default(),
        None,
        |group, metrics| {
            assert!(matches!(
                group.service_limits(),
                Err(CallerMmsRcbServiceError::Binding)
            ));
            assert!(metrics.iter().all(|m| m.batches.get() == 0));
        },
    );
    let other = CallerMmsRcbServiceContext {
        association: CallerMmsReportAssociation {
            generation: 2,
            ..OWNER
        },
        ..CONTEXT
    };
    fixture_profile(
        reference(ReportClass::Buffered),
        other,
        &ServerServiceLimits::default(),
        None,
        |group, _| {
            assert!(group.service_limits().is_err());
            group.set_context(CONTEXT);
            assert!(group.service_limits().is_ok());
        },
    );
    for mode in 0..5 {
        fixture(|group, metrics| {
            match mode {
                0 => group.workspace.targets = &mut [],
                1 => group.workspace.commands = &mut [],
                2 => group.workspace.candidates = &mut [],
                3 => group.workspace.results = &mut [],
                _ => {}
            }
            if mode == 4 {
                group.endpoints[1].set_context(other);
            }
            let mut output = [0xa5; 1024];
            assert!(
                group
                    .handle_service(write(1, &commands(), &values()), &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
            assert!(metrics.iter().all(|m| m.batches.get() == 0));
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|e| e.runtime().owner().is_none())
            );
        });
    }
}

#[test]
fn late_configuration_lease_and_generation_refusals_preserve_both_original_owners() {
    fixture(|group, metrics| {
        metrics[1].lease.set(false);
        let mut output = [0xa5; 1024];
        let names = [RESV, B_ENABLE, B_ENABLE, B_BUFFER, ENABLE, B_ENABLE];
        let proposed = [
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(false),
            BorrowedData::Unsigned(23),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
        ];
        assert!(matches!(
            group.handle_service(write(1, &names, &proposed), &mut output),
            Err(CallerMmsRcbServiceError::Quiescence)
        ));
        assert_eq!(output, [0xa5; 1024]);
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner().is_none())
        );
        assert!(group.workspace.candidates.iter().all(Option::is_none));
        metrics[1].lease.set(true);
        group
            .handle_service(write(2, &names, &proposed), &mut output)
            .unwrap();
        group.set_context(CallerMmsRcbServiceContext {
            association: CallerMmsReportAssociation {
                generation: 2,
                ..OWNER
            },
            now: 2,
        });
        output.fill(0xa5);
        assert!(
            group
                .handle_service(
                    write(3, &[ENABLE, B_ENABLE], &[BorrowedData::Boolean(false); 2]),
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0xa5; 1024]);
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner() == Some(OWNER) && e.runtime().clock().is_enabled())
        );
    });
}

#[test]
fn retained_reservation_and_group_configuration_commit_only_for_the_rebound_principal() {
    let principal = CallerBrcbPrincipal::new(b"first").unwrap();
    let other = CallerBrcbPrincipal::new(b"second").unwrap();
    fixture_profile(
        reference(ReportClass::Buffered),
        CONTEXT,
        &Default::default(),
        Some(principal),
        |group, metrics| {
            let names = [RESV, BUFFER, name(b"LLN0$BR$r2$ResvTms"), B_BUFFER];
            let values = [
                BorrowedData::Boolean(true),
                BorrowedData::Unsigned(41),
                BorrowedData::Integer(30),
                BorrowedData::Unsigned(42),
            ];
            let mut out = [0xa5; 512];
            metrics[1].lease.set(false);
            assert!(matches!(
                group.handle_service(write(1, &names, &values), &mut out),
                Err(CallerMmsRcbServiceError::Quiescence)
            ));
            assert_eq!(out, [0xa5; 512]);
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.runtime().owner().is_none())
            );
            assert_eq!(group.endpoints[0].runtime().changes().buffer_time(), 3);
            assert_eq!(group.endpoints[1].runtime().changes().buffer_time(), 5);
            metrics[1].lease.set(true);
            // The refused candidate did not retain the first principal.
            group.set_context_with_principal(CONTEXT, other);
            group
                .handle_service(write(2, &names, &values), &mut out)
                .unwrap();
            assert_eq!(group.endpoints[0].runtime().changes().buffer_time(), 41);
            assert_eq!(group.endpoints[1].runtime().changes().buffer_time(), 42);
            assert_eq!(group.disconnect(OWNER, 2).unwrap(), 2);
            let next = CallerMmsRcbServiceContext {
                association: CallerMmsReportAssociation {
                    generation: 2,
                    ..OWNER
                },
                now: 3,
            };
            group.set_context(next);
            for binding in [None, Some(principal)] {
                if let Some(identity) = binding {
                    group.set_context_with_principal(next, identity);
                }
                out.fill(0xa5);
                assert!(matches!(
                    group.handle_service(write(3, &names, &values), &mut out),
                    Err(CallerMmsRcbServiceError::History(
                        CallerBrcbHistoryError::Owner
                    ))
                ));
                assert_eq!(out, [0xa5; 512]);
                assert!(
                    group
                        .endpoints
                        .iter()
                        .all(|endpoint| endpoint.runtime().owner().is_none())
                );
            }
            group.set_context_with_principal(next, other);
            group.set_context(CallerMmsRcbServiceContext { now: 4, ..next });
            group
                .handle_service(write(4, &names, &values), &mut out)
                .unwrap();
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.runtime().owner() == Some(next.association))
            );
        },
    );
}

fn ordered<T: Copy>(a: [T; 6], scope: usize) -> [T; 6] {
    match scope {
        1 => [a[2], a[0], a[1], a[3], a[4], a[5]],
        2 => [a[2], a[5], a[0], a[1], a[3], a[4]],
        _ => a,
    }
}
fn with_lists(
    test: impl FnOnce(
        &mut CallerNamedListRegistry<'_, '_>,
        [ObjectName<'static>; 3],
        [ObjectName<'static>; 3],
    ),
) {
    let named = [
        ObjectName::AssociationSpecific(b"commands"),
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"commands",
        },
        ObjectName::VmdSpecific(b"commands"),
    ];
    let status = [
        ObjectName::AssociationSpecific(b"status"),
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"status",
        },
        ObjectName::VmdSpecific(b"status"),
    ];
    let aa = commands();
    let domain = ordered(aa, 1);
    let vmd = ordered(aa, 2);
    let read = [ENABLE, B_ENABLE, BUFFER, SEQUENCE, B_SEQUENCE];
    let mut read_domain = read;
    read_domain.rotate_left(1);
    let mut read_vmd = read;
    read_vmd.rotate_left(2);
    let mut bytes = [[0; 1024]; 6];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    for i in 0..6 {
        let definition = BorrowedNamedVariableList {
            name: if i < 3 { named[i] } else { status[i - 3] },
            variables: BorrowedVariables::from_names(if i < 3 {
                [&aa, &domain, &vmd][i].as_slice()
            } else {
                [&read, &read_domain, &read_vmd][i - 3].as_slice()
            }),
        };
        registry
            .define(definition, (i == 0 || i == 3).then_some(OWNER.id), false)
            .unwrap();
    }
    test(&mut registry, named, status);
}

#[test]
fn all_named_scopes_preserve_membership_specification_and_both_original_policies() {
    for scope in 0..3 {
        fixture(|group, metrics| {
            with_lists(|registry, names, status| {
                let proposed = ordered(values(), scope);
                let request = BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(names[scope]),
                        values: BorrowedDataValues::from_slice(&proposed),
                    }),
                };
                let mut output = [0; 1024];
                let used = group
                    .handle_service_with_lists(request, registry, &mut output)
                    .unwrap();
                assert!(
                    decode_write_response_borrowed(&output[..used])
                        .unwrap()
                        .1
                        .iter()
                        .all(|r| r == WriteResult::Success)
                );
                let request = BorrowedServerRequest {
                    invoke_id: 2,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        variables: BorrowedVariableAccess::VariableListName(status[scope]),
                        specification_with_result: true,
                    }),
                };
                let limits = group.service_limits().unwrap();
                let mut input = [0; 1024];
                let BorrowedMmsRequest::Read(read) = request.value else {
                    unreachable!()
                };
                let length = encode_read_request_into(2, read, &mut input).unwrap();
                let used = {
                    let mut handler = group.mms_service_with_lists(registry);
                    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, limits);
                    adapter.handle_pdu(&input[..length], &mut output).unwrap()
                };
                let (invoke, response) = decode_read_response_with_specification_borrowed(
                    &output[..used],
                    limits.services.variables,
                )
                .unwrap();
                assert_eq!(invoke, 2);
                assert_eq!(
                    response.variables,
                    Some(BorrowedVariableAccess::VariableListName(status[scope]))
                );
                let mut expected = [
                    BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                    BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                    BorrowedAccessResult::Success(BorrowedData::Unsigned(17)),
                    BorrowedAccessResult::Success(BorrowedData::Unsigned(255)),
                    BorrowedAccessResult::Success(BorrowedData::Unsigned(65535)),
                ];
                if scope == 1 {
                    expected.rotate_left(1);
                }
                if scope == 2 {
                    expected.rotate_left(2);
                }
                assert_eq!(
                    response.results.iter().collect::<std::vec::Vec<_>>(),
                    expected
                );
                assert!(
                    metrics
                        .iter()
                        .all(|m| m.lists.get() == 2 && m.count.get() == 5)
                );
            });
        });
    }
}

#[test]
fn named_denial_and_unresolved_members_preserve_candidates_and_allow_retry() {
    for mode in 0..3 {
        fixture(|group, metrics| {
            with_lists(|registry, names, _| {
                let values = values();
                let mut output = [0xa5; 1024];
                if mode == 0 {
                    metrics[1].named.set(false);
                }
                if mode == 1 {
                    metrics[1].allow.set(false);
                }
                let request = BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(if mode == 2 {
                            ObjectName::AssociationSpecific(b"missing")
                        } else {
                            names[0]
                        }),
                        values: BorrowedDataValues::from_slice(&values),
                    }),
                };
                assert!(
                    group
                        .handle_service_with_lists(request, registry, &mut output)
                        .is_err()
                );
                assert_eq!(output, [0xa5; 1024]);
                assert!(group.workspace.candidates.iter().all(Option::is_none));
                assert!(
                    group
                        .endpoints
                        .iter()
                        .all(|e| e.runtime().owner().is_none())
                );
                metrics[1].named.set(true);
                metrics[1].allow.set(true);
                let request = BorrowedServerRequest {
                    invoke_id: 2,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::VariableListName(names[0]),
                        values: BorrowedDataValues::from_slice(&values),
                    }),
                };
                group
                    .handle_service_with_lists(request, registry, &mut output)
                    .unwrap();
                assert!(
                    group
                        .endpoints
                        .iter()
                        .all(|e| e.runtime().owner() == Some(OWNER))
                );
            });
        });
    }
}

#[test]
fn invalid_late_scalar_or_alternate_access_never_changes_an_earlier_stream() {
    for mode in 0..3 {
        fixture(|group, metrics| {
            let mut output = [0xa5; 1024];
            let names = [RESV, B_BUFFER];
            let proposed = [
                BorrowedData::Boolean(true),
                if mode == 0 {
                    BorrowedData::Boolean(true)
                } else {
                    BorrowedData::Unsigned(1u64 << 32)
                },
            ];
            if mode < 2 {
                assert!(
                    group
                        .handle_service(write(1, &names, &proposed), &mut output)
                        .is_err()
                );
            } else {
                let variables = [
                    BorrowedVariableSpecification {
                        name: RESV,
                        alternate_access: None,
                    },
                    BorrowedVariableSpecification {
                        name: B_BUFFER,
                        alternate_access: Some(BorrowedAlternateAccess::Selection(
                            AlternateAccessStep::Index(0),
                        )),
                    },
                ];
                let request = BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_slice(&variables),
                        ),
                        values: BorrowedDataValues::from_slice(&[
                            BorrowedData::Boolean(true),
                            BorrowedData::Unsigned(17),
                        ]),
                    }),
                };
                assert!(group.handle_service(request, &mut output).is_err());
            }
            assert_eq!(output, [0xa5; 1024]);
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|e| e.runtime().owner().is_none())
            );
            assert!(metrics.iter().all(|m| m.batches.get() == 0));
        });
    }
}

#[test]
fn original_generation_teardown_preflights_every_matching_clock_and_ignores_stale_time() {
    fixture(|group, _| {
        let mut output = [0; 1024];
        group
            .handle_service(write(1, &commands(), &values()), &mut output)
            .unwrap();
        group.set_context(CallerMmsRcbServiceContext { now: 2, ..CONTEXT });
        group
            .handle_service(
                write(2, &[B_GI], &[BorrowedData::Boolean(true)]),
                &mut output,
            )
            .unwrap();
        assert!(group.disconnect(OWNER, 1).is_err());
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner() == Some(OWNER) && e.runtime().clock().is_enabled())
        );
        assert_eq!(
            group
                .disconnect(
                    CallerMmsReportAssociation {
                        generation: 2,
                        ..OWNER
                    },
                    0
                )
                .unwrap(),
            0
        );
        assert_eq!(group.disconnect(OWNER, 2).unwrap(), 2);
        assert!(
            group
                .endpoints
                .iter()
                .all(|e| e.runtime().owner().is_none() && !e.runtime().clock().is_enabled())
        );
    });
}

#[test]
fn grouped_configuration_refreshes_original_live_bits_without_endpoint_recreation() {
    fixture(|group, _| {
        let mut output = [0; 1024];
        let trigger = name(b"LLN0$RP$r1$TrgOps");
        let names = [RESV, OPTIONS, trigger];
        let proposed = [
            BorrowedData::Boolean(true),
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 6,
                bytes: &[0x40, 0],
            }),
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 2,
                bytes: &[0x44],
            }),
        ];
        group
            .handle_service(write(1, &names, &proposed), &mut output)
            .unwrap();
        let used = group
            .handle_service(read(2, &names[1..]), &mut output)
            .unwrap();
        assert_eq!(
            decode_read_response_borrowed(&output[..used])
                .unwrap()
                .1
                .iter()
                .collect::<std::vec::Vec<_>>(),
            [
                BorrowedAccessResult::Success(proposed[1]),
                BorrowedAccessResult::Success(proposed[2])
            ]
        );
        assert_eq!(group.endpoints[0].runtime().owner(), Some(OWNER));
        assert!(group.endpoints[1].runtime().owner().is_none());
    });
}

#[cfg(feature = "std")]
#[path = "caller_rcb_group/peer.rs"]
mod peer;
