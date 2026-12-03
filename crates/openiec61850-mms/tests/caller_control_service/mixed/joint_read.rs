//! Unrelated Read must not reparse CO contracts; CO, Write and model identity stay guarded.
use super::*;
use openiec61850_mms::server::setting_group::*;
struct Allow;
impl CallerMmsAccessPolicy for Allow {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Allow {}
struct Empty;
impl CallerMmsLcbAccessPolicy for Empty {}
impl CallerSettingServicePolicy for Empty {}
#[allow(
    clippy::too_many_lines,
    reason = "Keep the disjoint original caller workspaces and shared composition explicit"
)]
fn serve(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    lists: &mut CallerNamedListRegistry<'_, '_>,
    request: BorrowedServerRequest<'_>,
    out: &mut [u8],
    calls: &Cell<usize>,
) -> Result<usize, CallerMmsRcbDataError> {
    let mut endpoints: [CallerMmsRcbService<'_, '_, '_, '_, '_, '_, CallerMmsRcbDenyAll>; 0] = [];
    let mut reports = CallerMmsRcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut [],
            commands: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Empty>; 0] = [];
    let mut logs = CallerMmsLcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut endpoints = [];
    let mut settings = CallerMmsSettingServiceGroup::new(
        model,
        &mut endpoints,
        CallerSettingServiceGroupLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut settings_dispatch = CallerSettingGroupDispatch {
        context: CallerSettingServiceContext {
            association: OWNER,
            now: 0,
            activation_utc: [0; 8],
        },
        policy: &mut Empty,
        workspace: CallerSettingGroupWorkspace {
            owners: &mut [],
            service: CallerSettingServiceWorkspace {
                targets: &mut [],
                reads: &mut [],
                candidates: &mut [],
                results: &mut [],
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
    let mut control_policy = GroupPolicy {
        denied: None,
        calls: 0,
    };
    let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
        calls.set(calls.get() + 1);
        Ok::<(), u16>(())
    };
    let mut value = [0; 256];
    let mut control_dispatch = ControlDispatch {
        association: OWNER,
        now: 0,
        max_response_bytes: 1024,
        policy: &mut control_policy,
        handler: &mut handler,
        value: &mut value,
        candidates: &mut [],
    };
    let mut data = [[0; 256]; 4];
    let mut reads = data.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut workspace = CallerMmsProducerDataWorkspace {
        data: CallerMmsRcbDataWorkspace {
            targets: &mut [None; 4],
            reads: &mut reads,
            results: &mut [WriteResult::Success; 4],
        },
        logs: &mut [None; 4],
    };
    let mut bytes = [[0; 256]; 4];
    let mut writes = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut data_policy = Allow;
    let mut write_results = [WriteResult::Success; 4];
    let mut services = CallerMmsLocalDataServices::new(
        model,
        lists,
        OWNER.id,
        &mut data_policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut writes,
            write_results: &mut write_results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    match services.handle_ied_data(
        &mut reports,
        &mut logs,
        &mut settings,
        &mut settings_dispatch,
        group,
        &mut control_dispatch,
        &mut [0; 1024],
        request,
        &mut workspace,
        &mut |_: CallerMmsRcbDataFailure<'_>| 3,
        out,
    )? {
        Some(size) => Ok(size),
        None => services.handle_service(request, out).map_err(|e| match e {
            CallerMmsDataServiceError::Model(e) => CallerMmsRcbDataError::Model(e),
            other => panic!("unexpected fallback {other:?}"),
        }),
    }
}
#[test]
fn explicit_and_named_ordinary_reads_survive_cf_disagreement_but_co_and_all_writes_still_refuse() {
    groups::with_group(
        [ControlModel::SelectBeforeOperate, ControlModel::Direct],
        |model, group| {
            let mut storage = [0; 256];
            let mut slots = [CallerNamedListSlot::new(&mut storage)];
            let mut lists =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            lists
                .define_bound(
                    model,
                    BorrowedNamedVariableList {
                        name: LIST,
                        variables: BorrowedVariables::from_names(&[A]),
                    },
                    Some(OWNER.id),
                    true,
                )
                .unwrap();
            model
                .update_process_atomic(&[CallerMmsWrite {
                    name: MODEL,
                    value: BorrowedData::Integer(4),
                }])
                .unwrap();
            let calls = Cell::new(0);
            let mut out = [0xa5; 1024];
            for variables in [
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&[A])),
                BorrowedVariableAccess::VariableListName(LIST),
            ] {
                let size = serve(
                    model,
                    group,
                    &mut lists,
                    BorrowedServerRequest {
                        invoke_id: 1,
                        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                            variables,
                            specification_with_result: false,
                        }),
                    },
                    &mut out,
                    &calls,
                )
                .unwrap();
                assert_eq!(
                    decode_read_response_borrowed(&out[..size])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::Integer(1)))
                );
            }
            out.fill(0xa5);
            let request = BorrowedServerRequest {
                invoke_id: 2,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&[A, SBO]),
                    ),
                    specification_with_result: false,
                }),
            };
            assert!(matches!(
                serve(model, group, &mut lists, request, &mut out, &calls),
                Err(CallerMmsRcbDataError::Control(ControlServiceError::Schema))
            ));
            assert_eq!(out, [0xa5; 1024]);
            assert_eq!(calls.get(), 0);
            let request = BorrowedServerRequest {
                invoke_id: 3,
                value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&[A]),
                    ),
                    values: BorrowedDataValues::from_slice(&[BorrowedData::Integer(9)]),
                }),
            };
            assert!(matches!(
                serve(model, group, &mut lists, request, &mut out, &calls),
                Err(CallerMmsRcbDataError::Control(ControlServiceError::Schema))
            ));
            assert_eq!(
                model.get(A).unwrap().value().unwrap(),
                BorrowedData::Integer(1)
            );
            assert_eq!(calls.get(), 0);
            let mut retained = [0; 16];
            retained[..3].copy_from_slice(&[0x85, 1, 7]);
            let mut rows = [CallerMmsVariable::new(
                A,
                CallerMmsValue::attach(
                    &mut retained,
                    3,
                    Some(BorrowedType::from_node(&INTEGER)),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                true,
            )];
            let mut foreign =
                CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
            let request = BorrowedServerRequest {
                invoke_id: 4,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&[A]),
                    ),
                    specification_with_result: false,
                }),
            };
            assert!(matches!(
                serve(&mut foreign, group, &mut lists, request, &mut out, &calls),
                Err(CallerMmsRcbDataError::Control(
                    ControlServiceError::ModelIdentity
                ))
            ));
        },
    );
}
