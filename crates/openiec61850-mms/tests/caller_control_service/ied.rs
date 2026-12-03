//! Whole IED admission preserves the original selector and actuator lifecycles.
use super::*;
use core::cell::RefCell;
use openiec61850_mms::server::setting_group::*;
const A: ObjectName<'static> = ObjectName::VmdSpecific(b"a");
const SECOND: ObjectName<'static> = name(b"CSWI2$CO$Pos$SBO");
#[derive(Default)]
struct Observed {
    empty_controls: Cell<bool>,
    deny_data: Cell<bool>,
    indices: RefCell<Vec<usize>>,
    batches: Cell<usize>,
}
struct DataPolicy<'a>(&'a Observed);
impl CallerMmsAccessPolicy for DataPolicy<'_> {
    fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
        self.0.batches.set(r.variables.len());
        true
    }
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
        self.0.indices.borrow_mut().push(r.index);
        !self.0.deny_data.get()
    }
}
impl CallerNamedListManagementPolicy for DataPolicy<'_> {}
struct Commands {
    allow_batch: bool,
    denied: Option<ObjectName<'static>>,
    calls: usize,
    count: usize,
    named: usize,
}
impl ControlServicePolicy for Commands {
    fn authorize_ied_batch(&mut self, _: CallerMmsReportAssociation, _: bool, n: usize) -> bool {
        self.count = n;
        self.allow_batch
    }
    fn authorize_ied_named_list(
        &mut self,
        _: CallerMmsReportAssociation,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.named += 1;
        self.allow_batch
    }
    fn authorize(&mut self, r: ControlAccessRequest<'_>) -> bool {
        self.calls += 1;
        Some(r.attribute) != self.denied
    }
}
struct NoLog;
impl CallerMmsLcbAccessPolicy for NoLog {}
struct NoSettings;
impl CallerSettingServicePolicy for NoSettings {}
fn fixture(
    profiles: [ControlModel; 2],
    state: &Observed,
    list: Option<(BorrowedNamedVariableList<'_>, Option<u64>)>,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, DataPolicy<'_>>,
        &mut CallerMmsControlGroup<'_, 'static, '_>,
        &mut CallerMmsSettingServiceGroup<'_, '_>,
    ),
) {
    groups::with_group(profiles, |model, controls| {
        let mut empty_endpoints = [];
        let mut empty_group =
            CallerMmsControlGroup::new(model, &mut empty_endpoints, ControlGroupLimits::default())
                .unwrap();
        let mut definitions = [[0; 1024]; 1];
        let mut slots = definitions.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        if let Some((definition, owner)) = list {
            lists.define_bound(model, definition, owner, true).unwrap();
        }
        let mut endpoints = [];
        let mut settings = CallerMmsSettingServiceGroup::new(
            model,
            &mut endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let mut bytes = [[0; 512]; 3];
        let mut candidates = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut results = [WriteResult::Success; 4];
        let mut policy = DataPolicy(state);
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut results,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        if state.empty_controls.get() {
            test(&mut services, &mut empty_group, &mut settings);
        } else {
            test(&mut services, controls, &mut settings);
        }
    });
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original independent service owners, policies and refusal boundaries"
)]
fn dispatch<H: CallerControlGroupHandler<Error = u16>>(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, DataPolicy<'_>>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    request: BorrowedMmsRequest<'_>,
    cp: &mut Commands,
    handler: &mut H,
    capacities: (usize, usize),
    refused: &mut Vec<(usize, CallerMmsRcbDataError)>,
    output: &mut [u8],
) -> Result<Option<usize>, CallerMmsRcbDataError> {
    let mut report_endpoints: [CallerMmsRcbService<'_, '_, '_, '_, '_, '_, CallerMmsRcbDenyAll>;
        0] = [];
    let mut reports = CallerMmsRcbGroupService {
        endpoints: &mut report_endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut [],
            commands: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut log_endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>; 0] = [];
    let mut logs = CallerMmsLcbGroupService {
        endpoints: &mut log_endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut sp = NoSettings;
    let mut sg = CallerSettingGroupDispatch {
        context: CallerSettingServiceContext {
            association: OWNER,
            now: 0,
            activation_utc: [0; 8],
        },
        policy: &mut sp,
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
    let mut value = [0; 256];
    let mut control = ControlDispatch {
        association: OWNER,
        now: 0,
        max_response_bytes: 1024,
        policy: cp,
        handler,
        value: &mut value,
        candidates: &mut [],
    };
    let mut targets = [None; 4];
    let mut log_targets = [None; 4];
    let mut results = [WriteResult::Success; 4];
    let mut bytes = [[0; 512]; 4];
    let mut reads = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut workspace = CallerMmsProducerDataWorkspace {
        data: CallerMmsRcbDataWorkspace {
            targets: &mut targets,
            reads: &mut reads,
            results: &mut results[..capacities.1],
        },
        logs: &mut log_targets,
    };
    let mut reply = [0; 1024];
    services.handle_ied_data(
        &mut reports,
        &mut logs,
        settings,
        &mut sg,
        controls,
        &mut control,
        &mut reply[..capacities.0],
        BorrowedServerRequest {
            invoke_id: 19,
            value: request,
        },
        &mut workspace,
        &mut |f: CallerMmsRcbDataFailure<'_>| {
            refused.push((f.index, f.error.clone()));
            i64::MIN
        },
        output,
    )
}
fn read(access: BorrowedVariableAccess<'_>) -> BorrowedMmsRequest<'_> {
    BorrowedMmsRequest::Read(BorrowedReadRequest {
        variables: access,
        specification_with_result: true,
    })
}
fn commands() -> Commands {
    Commands {
        allow_batch: true,
        denied: None,
        calls: 0,
        count: 0,
        named: 0,
    }
}
#[test]
fn specialized_read_requires_explicit_authority_and_unbound_names_never_delegate() {
    for empty in [false, true] {
        let state = Observed::default();
        state.empty_controls.set(empty);
        fixture(
            [ControlModel::SelectBeforeOperate; 2],
            &state,
            None,
            |services, controls, settings| {
                let cached = [OPER];
                let foreign = [name(b"CSWI9$CO$Pos$Oper")];
                let configuration = [MODEL];
                let value = [BorrowedData::Integer(1)];
                let requests = [
                    read(BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&cached),
                    )),
                    read(BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&foreign),
                    )),
                    BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&configuration),
                        ),
                        values: BorrowedDataValues::from_slice(&value),
                    }),
                ];
                let mut cp = commands();
                let mut refused = Vec::new();
                let mut output = [0xa5; 1024];
                let mut actuator = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                    panic!("unsupported access cannot actuate")
                };
                for (index, request) in requests.into_iter().enumerate() {
                    let error = dispatch(
                        services,
                        controls,
                        settings,
                        request,
                        &mut cp,
                        &mut actuator,
                        (1024, 4),
                        &mut refused,
                        &mut output,
                    )
                    .unwrap_err();
                    if index == 0 && !empty {
                        assert_eq!(
                            error,
                            CallerMmsRcbDataError::Control(ControlServiceError::AccessDenied)
                        );
                    } else {
                        assert_eq!(
                            error,
                            CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Access)
                        );
                    }
                }
                let ordinary = [A];
                assert_eq!(
                    dispatch(
                        services,
                        controls,
                        settings,
                        read(BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&ordinary)
                        )),
                        &mut cp,
                        &mut actuator,
                        (1024, 4),
                        &mut refused,
                        &mut output
                    )
                    .unwrap(),
                    None
                );
                assert_eq!(cp.calls, 0);
                assert_eq!(cp.count, usize::from(!empty));
                assert_eq!(state.batches.get(), usize::from(!empty));
                assert!(state.indices.borrow().is_empty());
                assert_eq!(
                    refused,
                    [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                );
                assert_eq!(output, [0xa5; 1024]);
                for i in 0..controls.len() {
                    assert_eq!(controls.control(i).unwrap().state(), ControlState::Idle);
                }
            },
        );
    }
}

#[test]
fn noncontrol_read_authorization_precedes_selection_and_late_co_denial_is_indexed() {
    let state = Observed::default();
    fixture(
        [ControlModel::SelectBeforeOperate; 2],
        &state,
        None,
        |services, controls, settings| {
            let names = [SBO, A, SECOND];
            let request = read(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&names),
            ));
            let mut cp = commands();
            cp.denied = Some(SECOND);
            let mut refused = Vec::new();
            let mut output = [0xa5; 1024];
            let mut actuator =
                |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("Read cannot actuate");
            state.deny_data.set(true);
            assert!(matches!(
                dispatch(
                    services,
                    controls,
                    settings,
                    request,
                    &mut cp,
                    &mut actuator,
                    (1024, 4),
                    &mut refused,
                    &mut output
                ),
                Err(CallerMmsRcbDataError::Model(
                    CallerMmsModelError::AccessDenied { index: Some(1) }
                ))
            ));
            assert_eq!(cp.calls, 0);
            assert_eq!(output, [0xa5; 1024]);
            assert!(
                controls
                    .control(0)
                    .is_some_and(|c| c.state() == ControlState::Idle)
            );
            state.deny_data.set(false);
            let length = dispatch(
                services,
                controls,
                settings,
                request,
                &mut cp,
                &mut actuator,
                (1024, 4),
                &mut refused,
                &mut output,
            )
            .unwrap()
            .unwrap();
            let result = decode_read_response_borrowed(&output[..length]).unwrap();
            assert_eq!(result.0, 19);
            let values = result.1.iter().collect::<Vec<_>>();
            assert!(matches!(
                values[0],
                BorrowedAccessResult::Success(BorrowedData::VisibleString(_))
            ));
            assert_eq!(
                values[1],
                BorrowedAccessResult::Success(BorrowedData::Integer(1))
            );
            assert_eq!(values[2], BorrowedAccessResult::Failure(i64::MIN));
            assert_eq!(cp.count, 3);
            assert_eq!(cp.calls, 2);
            assert_eq!(*state.indices.borrow(), [1, 1]);
            assert_eq!(
                refused,
                [(
                    2,
                    CallerMmsRcbDataError::Control(ControlServiceError::AccessDenied)
                )]
            );
            assert!(matches!(
                controls.control(0).unwrap().state(),
                ControlState::Selected { .. }
            ));
            assert_eq!(controls.control(1).unwrap().state(), ControlState::Idle);
        },
    );
}
#[test]
fn whole_reply_singleton_scratch_and_result_admission_precede_selection() {
    for case in 0..4 {
        let state = Observed::default();
        fixture(
            [ControlModel::SelectBeforeOperate; 2],
            &state,
            None,
            |services, controls, settings| {
                let names = [SBO, A, SECOND];
                let request = read(BorrowedVariableAccess::ListOfVariables(
                    BorrowedVariables::from_names(&names),
                ));
                let mut cp = commands();
                cp.allow_batch = case != 3;
                let mut refused = Vec::new();
                let mut output = [0xa5; 1024];
                let caps = (
                    if case == 1 { 1 } else { 1024 },
                    if case == 2 { 2 } else { 4 },
                );
                assert!(
                    dispatch(
                        services,
                        controls,
                        settings,
                        request,
                        &mut cp,
                        &mut |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!(
                            "Read cannot actuate"
                        ),
                        caps,
                        &mut refused,
                        &mut output[..if case == 0 { 1 } else { 1024 }]
                    )
                    .is_err()
                );
                assert_eq!(cp.calls, 0);
                assert_eq!(
                    refused,
                    [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                );
                assert_eq!(output, [0xa5; 1024]);
                assert!(state.indices.borrow().is_empty());
                for i in 0..2 {
                    assert_eq!(controls.control(i).unwrap().state(), ControlState::Idle);
                }
                if case != 3 {
                    assert_eq!(cp.count, 0);
                    assert_eq!(state.batches.get(), 0);
                }
            },
        );
    }
}
#[test]
fn mixed_write_retains_original_success_actuation_and_indexed_late_failures() {
    let state = Observed::default();
    fixture(
        [ControlModel::DirectEnhanced; 2],
        &state,
        None,
        |services, controls, settings| {
            let names = [
                A,
                groups::OPERS[0],
                ObjectName::VmdSpecific(b"c"),
                groups::OPERS[1],
            ];
            let mut encoded = [0; 256];
            let length = command(&mut encoded, true, 9, 0, 0);
            let value = decode_data_borrowed_with_limits(&encoded[..length], DataLimits::default())
                .unwrap();
            let values = [
                BorrowedData::Integer(9),
                value,
                BorrowedData::Boolean(true),
                value,
            ];
            let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
                values: BorrowedDataValues::from_slice(&values),
            });
            let mut cp = commands();
            let mut refused = Vec::new();
            let mut output = [0; 1024];
            let mut actuated = Vec::new();
            let length = dispatch(
                services,
                controls,
                settings,
                request,
                &mut cp,
                &mut |target: ObjectName<'_>, op: CallerControlOperation<'_>| {
                    assert_eq!(op.value, BorrowedData::Boolean(true));
                    actuated.push(target == groups::OPERS[0]);
                    if target == groups::OPERS[0] {
                        Ok(())
                    } else {
                        Err(42u16)
                    }
                },
                (1024, 4),
                &mut refused,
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
                    WriteResult::Failure(i64::MIN),
                    WriteResult::Failure(i64::MIN)
                ]
            );
            assert_eq!(actuated, [true, false]);
            assert_eq!(cp.count, 4);
            assert_eq!(cp.calls, 2);
            assert_eq!(refused.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [2, 3]);
            assert!(matches!(refused[1].1, CallerMmsRcbDataError::Control(_)));
            assert_eq!(*state.indices.borrow(), [0]);
        },
    );
}
#[test]
fn original_scoped_lists_admit_pure_co_without_ordinary_authority() {
    for name in [
        ObjectName::AssociationSpecific(b"controls"),
        ObjectName::VmdSpecific(b"controls"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"controls",
        },
    ] {
        let state = Observed::default();
        state.deny_data.set(true);
        let names = [SBO, SECOND];
        let definition = BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&names),
        };
        let owner = matches!(name, ObjectName::AssociationSpecific(_)).then_some(OWNER.id);
        fixture(
            [ControlModel::SelectBeforeOperate; 2],
            &state,
            Some((definition, owner)),
            |services, controls, settings| {
                let mut cp = commands();
                let mut refused = Vec::new();
                let mut output = [0; 1024];
                let length = dispatch(
                    services,
                    controls,
                    settings,
                    read(BorrowedVariableAccess::VariableListName(name)),
                    &mut cp,
                    &mut |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                        panic!("Read cannot actuate")
                    },
                    (1024, 4),
                    &mut refused,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert!(
                    decode_read_response_borrowed(&output[..length])
                        .unwrap()
                        .1
                        .iter()
                        .all(|r| matches!(r, BorrowedAccessResult::Success(_)))
                );
                assert_eq!(cp.named, 1);
                assert_eq!(cp.count, 2);
                assert_eq!(cp.calls, 2);
                assert_eq!(state.batches.get(), 0);
                assert!(state.indices.borrow().is_empty());
                assert_eq!(
                    refused,
                    [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                );
            },
        );
    }
}
