//! Shared original RCB and protected ordinary model dispatch with caller-only workspace.
use super::*;
use openiec61850_mms::variable_access::type_description::*;
use std::vec::Vec;
const INPUT: ObjectName<'static> = ObjectName::VmdSpecific(b"input");
#[path = "data/producers.rs"]
mod producers;
#[path = "data/structures.rs"]
mod structures;
#[derive(Default)]
struct State {
    batches: Cell<usize>,
    members: Cell<u32>,
    lists: Cell<usize>,
    deny_batch: Cell<bool>,
    deny_list: Cell<bool>,
    deny: Cell<Option<usize>>,
}
struct DataPolicy<'a>(&'a State);
impl CallerMmsAccessPolicy for DataPolicy<'_> {
    fn authorize_named_list(&mut self, r: CallerMmsNamedListAccess<'_>) -> bool {
        assert_eq!(r.association, OWNER.id);
        self.0.lists.set(self.0.lists.get() + 1);
        !self.0.deny_list.get()
    }
    fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
        assert!(r.variables.len() >= 2);
        if let Some(values) = r.values {
            assert_eq!(values.len(), r.variables.len());
        }
        self.0.batches.set(self.0.batches.get() + 1);
        !self.0.deny_batch.get()
    }
    fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
        assert_eq!(r.variable.name, INPUT);
        self.0.members.set(self.0.members.get() | (1 << r.index));
        self.0.deny.get() != Some(r.index)
    }
}
fn data(
    state: &State,
    definitions: &[(BorrowedNamedVariableList<'_>, Option<u64>)],
    limits: CallerMmsDataServiceLimits,
    test: impl FnOnce(&mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, DataPolicy<'_>>),
) {
    let mut bytes = [0; 64];
    bytes[..3].copy_from_slice(&[0x85, 1, 1]);
    let schema = BorrowedTypeDescription::Integer(16);
    let mut rows = [CallerMmsVariable::new(
        INPUT,
        CallerMmsValue::attach(
            &mut bytes,
            3,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap(),
        true,
    )];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut list_bytes = [[0; 1024]; 2];
    let mut slots = list_bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    for (definition, owner) in definitions {
        lists.define(*definition, *owner, true).unwrap();
    }
    let mut scratch = [[0; 256]; 1];
    let mut candidates = scratch.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    let mut policy = DataPolicy(state);
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        OWNER.id,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut candidates,
            write_results: &mut results,
        },
        limits,
    )
    .unwrap();
    test(&mut services);
}
fn dispatch(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, DataPolicy<'_>>,
    group: &mut CallerMmsRcbGroupService<'_, '_, Endpoint<'_, '_, '_, '_, '_, '_, '_>>,
    request: BorrowedServerRequest<'_>,
    failures: &mut Vec<(usize, CallerMmsRcbDataError)>,
    output: &mut [u8],
) -> Result<Option<usize>, CallerMmsRcbDataError> {
    let mut targets = [None; 16];
    let mut bytes = [[0; 256]; 16];
    let mut reads = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    services.handle_rcb_data(
        group,
        request,
        &mut CallerMmsRcbDataWorkspace {
            targets: &mut targets,
            reads: &mut reads,
            results: &mut results,
        },
        &mut |f: CallerMmsRcbDataFailure<'_>| {
            failures.push((f.index, f.error.clone()));
            5
        },
        output,
    )
}
#[test]
fn mixed_explicit_and_all_named_scopes_preserve_live_values_and_original_policy_indices() {
    for scope in 0_usize..4 {
        fixture(|group, metrics| {
            let state = State::default();
            let names = [INPUT, RESV, BUFFER, ENABLE, B_ENABLE];
            let list_names = [
                ObjectName::AssociationSpecific(b"mixed"),
                name(b"LLN0$mixed"),
                ObjectName::VmdSpecific(b"mixed"),
            ];
            let definition = BorrowedNamedVariableList {
                name: list_names[scope.saturating_sub(1)],
                variables: BorrowedVariables::from_names(&names),
            };
            let definitions = [(definition, (scope == 1).then_some(OWNER.id))];
            data(
                &state,
                if scope == 0 { &[] } else { &definitions },
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let proposed = [
                        BorrowedData::Integer(9),
                        BorrowedData::Boolean(true),
                        BorrowedData::Unsigned(17),
                        BorrowedData::Boolean(true),
                        BorrowedData::Boolean(true),
                    ];
                    let access = if scope == 0 {
                        BorrowedVariableAccess::ListOfVariables(definition.variables)
                    } else {
                        BorrowedVariableAccess::VariableListName(definition.name)
                    };
                    let request = BorrowedServerRequest {
                        invoke_id: 1,
                        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                            variables: access,
                            values: BorrowedDataValues::from_slice(&proposed),
                        }),
                    };
                    let mut failures = Vec::new();
                    let mut output = [0; 1024];
                    let length = dispatch(services, group, request, &mut failures, &mut output)
                        .unwrap()
                        .unwrap();
                    assert!(
                        decode_write_response_borrowed(&output[..length])
                            .unwrap()
                            .1
                            .iter()
                            .all(|r| r == WriteResult::Success)
                    );
                    assert_eq!(
                        failures,
                        [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                    );
                    assert_eq!(state.members.get(), 1);
                    assert_eq!(state.batches.get(), 1);
                    assert_eq!(metrics[0].count.get(), 5);
                    assert_eq!(metrics[0].members.get(), 0b01110);
                    assert_eq!(metrics[1].members.get(), 0b10000);
                    assert!(
                        group
                            .endpoints
                            .iter()
                            .all(|e| e.runtime().clock().is_enabled())
                    );
                    let request = BorrowedServerRequest {
                        invoke_id: 2,
                        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                            variables: access,
                            specification_with_result: true,
                        }),
                    };
                    let length = dispatch(services, group, request, &mut failures, &mut output)
                        .unwrap()
                        .unwrap();
                    let reply = decode_read_response_with_specification_borrowed(
                        &output[..length],
                        VariableAccessLimits::default(),
                    )
                    .unwrap()
                    .1;
                    assert_eq!(reply.variables, Some(access));
                    assert_eq!(
                        reply.results.iter().collect::<Vec<_>>(),
                        proposed.map(BorrowedAccessResult::Success)
                    );
                    assert_eq!(state.batches.get(), 2);
                    assert_eq!(state.lists.get(), if scope == 0 { 0 } else { 2 });
                    assert_eq!(metrics[0].lists.get(), state.lists.get());
                    assert_eq!(group.disconnect(OWNER, 2).unwrap(), 2);
                },
            );
        });
    }
}
#[test]
fn aggregate_reply_and_late_read_refusals_preserve_output_owners_and_model_then_retry() {
    fixture(|group, metrics| {
        let state = State::default();
        data(
            &state,
            &[],
            CallerMmsDataServiceLimits::default(),
            |services| {
                let names = [INPUT, RESV, ENABLE];
                let values = [
                    BorrowedData::Integer(9),
                    BorrowedData::Boolean(true),
                    BorrowedData::Boolean(true),
                ];
                let request = write(1, &names, &values);
                let mut failures = Vec::new();
                let mut output = [0x77; 1024];
                assert!(
                    dispatch(services, group, request, &mut failures, &mut output[..0]).is_err()
                );
                assert_eq!(state.batches.get(), 0);
                assert_eq!(metrics[0].batches.get(), 0);
                state.deny_batch.set(true);
                assert!(dispatch(services, group, request, &mut failures, &mut output).is_err());
                assert_eq!(state.members.get(), 0);
                assert_eq!(metrics[0].batches.get(), 0);
                assert_eq!(group.endpoints[0].runtime().owner(), None);
                assert_eq!(
                    services.model().get(INPUT).unwrap().value().unwrap(),
                    BorrowedData::Integer(1)
                );
                assert_eq!(output, [0x77; 1024]);
                state.deny_batch.set(false);
                metrics[0].allow.set(false);
                assert!(dispatch(services, group, request, &mut failures, &mut output).is_err());
                assert_eq!(state.members.get(), 0);
                assert_eq!(group.endpoints[0].runtime().owner(), None);
                metrics[0].allow.set(true);
                dispatch(services, group, request, &mut failures, &mut output)
                    .unwrap()
                    .unwrap();
                let read_names = [ENABLE, INPUT];
                let request = read(2, &read_names);
                state.deny.set(Some(1));
                output.fill(0x77);
                assert!(dispatch(services, group, request, &mut failures, &mut output).is_err());
                assert_eq!(output, [0x77; 1024]);
                assert!(group.endpoints[0].runtime().clock().is_enabled());
                state.deny.set(None);
                dispatch(services, group, request, &mut failures, &mut output)
                    .unwrap()
                    .unwrap();
            },
        );
    });
}
#[test]
fn mixed_write_is_sequential_while_pure_rcb_keeps_atomic_rollback() {
    fixture(|group, metrics| {
        let state = State::default();
        data(
            &state,
            &[],
            CallerMmsDataServiceLimits::default(),
            |services| {
                let mut failures = Vec::new();
                let mut output = [0; 1024];
                let names = [INPUT, RESV, ENABLE, B_BUFFER];
                let values = [
                    BorrowedData::Integer(9),
                    BorrowedData::Boolean(true),
                    BorrowedData::Boolean(true),
                    BorrowedData::Unsigned(17),
                ];
                let length = dispatch(
                    services,
                    group,
                    write(1, &names, &values),
                    &mut failures,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_write_response_borrowed(&output[..length])
                        .unwrap()
                        .1
                        .iter()
                        .collect::<Vec<_>>(),
                    [
                        WriteResult::Success,
                        WriteResult::Success,
                        WriteResult::Success,
                        WriteResult::Failure(5)
                    ]
                );
                assert_eq!(failures[0].0, 3);
                assert_eq!(
                    services.model().get(INPUT).unwrap().value().unwrap(),
                    BorrowedData::Integer(9)
                );
                assert!(group.endpoints[0].runtime().clock().is_enabled());
                assert!(
                    dispatch(
                        services,
                        group,
                        write(
                            2,
                            &[ENABLE, B_BUFFER],
                            &[BorrowedData::Boolean(false), BorrowedData::Unsigned(17)]
                        ),
                        &mut failures,
                        &mut output
                    )
                    .is_err()
                );
                assert!(group.endpoints[0].runtime().clock().is_enabled());
                let length = dispatch(
                    services,
                    group,
                    write(
                        3,
                        &[INPUT, B_ENABLE, name(b"LN$CO$x$Oper")],
                        &[
                            BorrowedData::Integer(10),
                            BorrowedData::Boolean(true),
                            BorrowedData::Boolean(false),
                        ],
                    ),
                    &mut failures,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    failures.last().unwrap(),
                    &(
                        2,
                        CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Access)
                    )
                );
                assert_eq!(
                    decode_write_response_borrowed(&output[..length])
                        .unwrap()
                        .1
                        .iter()
                        .last(),
                    Some(WriteResult::Failure(5))
                );
                assert!(group.endpoints[1].runtime().clock().is_enabled());
                assert_eq!(
                    services.model().get(INPUT).unwrap().value().unwrap(),
                    BorrowedData::Integer(10)
                );
                failures.clear();
                metrics[0].deny.set(Some(2));
                dispatch(
                    services,
                    group,
                    write(
                        4,
                        &[INPUT, B_ENABLE, ENABLE],
                        &[
                            BorrowedData::Integer(11),
                            BorrowedData::Boolean(false),
                            BorrowedData::Boolean(false),
                        ],
                    ),
                    &mut failures,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    failures,
                    [(
                        2,
                        CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Denied(Some(2)))
                    )]
                );
                assert!(group.endpoints[0].runtime().clock().is_enabled());
                assert!(!group.endpoints[1].runtime().clock().is_enabled());
                metrics[0].deny.set(None);
                metrics[0].lease.set(false);
                failures.clear();
                dispatch(
                    services,
                    group,
                    write(
                        5,
                        &[INPUT, ENABLE, BUFFER],
                        &[
                            BorrowedData::Integer(12),
                            BorrowedData::Boolean(false),
                            BorrowedData::Unsigned(22),
                        ],
                    ),
                    &mut failures,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    failures,
                    [(
                        2,
                        CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Quiescence)
                    )]
                );
                assert!(!group.endpoints[0].runtime().clock().is_enabled());
                assert_eq!(group.endpoints[0].runtime().changes().buffer_time(), 3);
                metrics[0].lease.set(true);
                failures.clear();
                dispatch(
                    services,
                    group,
                    write(
                        6,
                        &[INPUT, BUFFER],
                        &[BorrowedData::Integer(13), BorrowedData::Unsigned(22)],
                    ),
                    &mut failures,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    failures,
                    [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                );
                assert_eq!(group.endpoints[0].runtime().changes().buffer_time(), 22);
            },
        );
    });
}
#[test]
fn narrowed_pure_rcb_read_and_wrong_original_association_fail_before_policies() {
    fixture(|group, metrics| {
        let state = State::default();
        let mut limits = CallerMmsDataServiceLimits::default();
        limits.read.data.max_value_octets = 1;
        data(&state, &[], limits, |services| {
            let mut failures = Vec::new();
            let mut output = [0x77; 1024];
            assert!(
                dispatch(
                    services,
                    group,
                    read(1, &[name(b"LLN0$RP$r1$RptID")]),
                    &mut failures,
                    &mut output
                )
                .is_err()
            );
            assert_eq!(metrics[0].batches.get(), 0);
            assert_eq!(output, [0x77; 1024]);
            group.set_context(CallerMmsRcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: OWNER.id + 1,
                    generation: 1,
                },
                now: 1,
            });
            assert!(
                dispatch(
                    services,
                    group,
                    read(2, &[INPUT, ENABLE]),
                    &mut failures,
                    &mut output
                )
                .is_err()
            );
            assert_eq!(state.batches.get(), 0);
            assert_eq!(output, [0x77; 1024]);
        });
    });
}
