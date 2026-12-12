//! Project-authored loopback interoperability driver; external peer code is never imported.
#![allow(
    dead_code,
    unused_imports,
    reason = "Reuse shared caller protocol buffers for the focused external TCP peer"
)]
include!("../support/borrowed_mms.rs");
use openiec61850_mms::server::setting_group::*;
use openiec61850_mms::{
    data::*,
    server::control::*,
    server::control_service::*,
    variable_access::{type_description::*, *},
};
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock, TcpError};
use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct NoLog;
impl CallerMmsLcbAccessPolicy for NoLog {}
struct NoSettings;
impl CallerSettingServicePolicy for NoSettings {}
const CANONICAL_FIELDS: [BorrowedTypeComponent<'static>; 7] = [
    super::FIELDS[2],
    super::FIELDS[6],
    super::FIELDS[0],
    super::FIELDS[4],
    super::FIELDS[3],
    super::FIELDS[1],
    super::FIELDS[5],
];
const COMMAND: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&CANONICAL_FIELDS));
const CANCEL: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&[
        CANONICAL_FIELDS[0],
        CANONICAL_FIELDS[1],
        CANONICAL_FIELDS[2],
        CANONICAL_FIELDS[3],
        CANONICAL_FIELDS[4],
        CANONICAL_FIELDS[5],
    ]));
const TEXT: BorrowedTypeDescription<'static> = BorrowedTypeDescription::VisibleString(-64);
const INTEGER: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Integer(32);
const BOOLEAN: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Boolean;
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
const fn name(item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: item,
    }
}
const OPERS: [ObjectName<'static>; 2] = [name(b"CSWI1$CO$Pos$Oper"), name(b"CSWI2$CO$Pos$Oper")];
const MODELS: [ObjectName<'static>; 2] = [
    name(b"CSWI1$CF$Pos$ctlModel"),
    name(b"CSWI2$CF$Pos$ctlModel"),
];
const SELECT: [ObjectName<'static>; 2] = [name(b"CSWI1$CO$Pos$SBO"), name(b"CSWI2$CO$Pos$SBO")];
const SELECT_VALUE: [ObjectName<'static>; 2] =
    [name(b"CSWI1$CO$Pos$SBOw"), name(b"CSWI2$CO$Pos$SBOw")];
const CANCELS: [ObjectName<'static>; 2] =
    [name(b"CSWI1$CO$Pos$Cancel"), name(b"CSWI2$CO$Pos$Cancel")];
const DATA: ObjectName<'static> = name(b"GGIO1$SP$Set$setVal");
const INPUT: ObjectName<'static> = name(b"GGIO1$ST$Ind$stVal");
fn mode(profile: &str) -> ControlModel {
    match profile {
        "direct" | "scheduled-direct" => ControlModel::Direct,
        "sbo" | "named-read" | "scheduled-sbo" => ControlModel::SelectBeforeOperate,
        "sbo-enhanced"
        | "cancel"
        | "mismatch"
        | "operate-without-selection"
        | "scheduled-sbo-enhanced"
        | "scheduled-cancel-fingerprint-sbo" => ControlModel::SelectBeforeOperateEnhanced,
        _ => ControlModel::DirectEnhanced,
    }
}
fn wire_mode(model: ControlModel) -> i64 {
    match model {
        ControlModel::Direct => 1,
        ControlModel::SelectBeforeOperate => 2,
        ControlModel::DirectEnhanced => 3,
        ControlModel::SelectBeforeOperateEnhanced => 4,
    }
}
fn command(out: &mut [u8], cancel: bool) -> usize {
    let origin = [BorrowedData::Integer(3), BorrowedData::OctetString(b"peer")];
    let values = [
        BorrowedData::Boolean(false),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(0),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Boolean(false),
        BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0],
        }),
    ];
    encode_data_into_with_limits(
        BorrowedData::Structure(BorrowedDataValues::from_slice(
            &values[..if cancel { 6 } else { 7 }],
        )),
        DataLimits::default(),
        out,
    )
    .unwrap()
}
struct Permit;
impl CallerMmsAccessPolicy for Permit {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Permit {
    fn authorize_attributes(&mut self, _: CallerNamedListAttributesAccess<'_>) -> bool {
        true
    }
}
impl CallerNamedListDirectoryPolicy for Permit {}
impl CallerMmsModelDirectoryPolicy for Permit {
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        true
    }
}
impl ControlGroupAttributesPolicy for Permit {
    fn authorize_control_attributes(&mut self, _: ControlGroupAttributesAccess<'_>) -> bool {
        true
    }
}
struct Commands<'a> {
    profile: &'a str,
    wall_ms: u64,
    mono_ms: u64,
    due: Option<u64>,
}
impl ControlServicePolicy for Commands<'_> {
    fn authorize_ied_read(
        &mut self,
        _: CallerMmsReportAssociation,
        _: usize,
        _: BorrowedVariableSpecification<'_>,
        _: BorrowedData<'_>,
    ) -> bool {
        true
    }
    fn authorize_ied_batch(&mut self, _: CallerMmsReportAssociation, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_ied_named_list(
        &mut self,
        _: CallerMmsReportAssociation,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
        self.profile != "denied" && !self.profile.ends_with("-denied")
    }
    fn activation_time(&mut self, utc: [u8; 8], now: u64) -> Option<u64> {
        let seconds = u64::from(u32::from_be_bytes(utc[..4].try_into().ok()?));
        let fraction = u64::from(u32::from_be_bytes([0, utc[4], utc[5], utc[6]]));
        let wall = seconds
            .checked_mul(1000)?
            .checked_add((fraction * 1000) >> 24)?;
        let due = self.mono_ms.checked_add(wall.checked_sub(self.wall_ms)?)?;
        if due <= now || due > now.checked_add(2000)? {
            return None;
        }
        self.due = Some(due);
        Some(due)
    }
}
fn actuator<'a>(
    profile: &'a str,
    calls: &'a mut [usize; 2],
    times: &'a mut [Option<u64>; 2],
    clock: &'a SystemMonotonicClock,
) -> impl CallerControlGroupHandler<Error = u16> + 'a {
    move |target: ObjectName<'_>, operation: CallerControlOperation<'_>| {
        let index = OPERS
            .iter()
            .position(|name| *name == target)
            .expect("original control target");
        assert_eq!(operation.association, super::AssociationId(OWNER.id));
        assert_eq!(operation.origin.identifier, b"peer");
        assert_eq!(operation.value, BorrowedData::Boolean(index == 0));
        calls[index] += 1;
        times[index] = Some(clock.now_ms());
        if matches!(profile, "reject" | "scheduled-fail") {
            Err(8)
        } else {
            Ok(())
        }
    }
}
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
fn with_model(
    profile: &str,
    test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>, &mut CallerMmsControlGroup<'_, '_, '_>),
) {
    let selected = mode(profile);
    let mut storage = [[0; 512]; 10];
    let mut index = 0;
    let mut rows = storage.each_mut().map(|bytes| {
        let position = index;
        index += 1;
        let (name, schema, length, writable) = if position >= 8 {
            let (name, schema, value) = if position == 8 {
                (DATA, &INTEGER, BorrowedData::Integer(1))
            } else {
                (INPUT, &BOOLEAN, BorrowedData::Boolean(false))
            };
            (
                name,
                BorrowedType::from_node(schema),
                encode_data_into_with_limits(value, DataLimits::default(), bytes).unwrap(),
                position == 8,
            )
        } else {
            let object = position / 4;
            match position % 4 {
                0 => (
                    OPERS[object],
                    BorrowedType::from_node(&COMMAND),
                    command(bytes, false),
                    false,
                ),
                1 => (
                    MODELS[object],
                    BorrowedType::from_node(&INTEGER),
                    encode_data_into_with_limits(
                        BorrowedData::Integer(wire_mode(selected)),
                        DataLimits::default(),
                        bytes,
                    )
                    .unwrap(),
                    false,
                ),
                2 if selected == ControlModel::SelectBeforeOperate => (
                    SELECT[object],
                    BorrowedType::from_node(&TEXT),
                    encode_data_into_with_limits(
                        BorrowedData::VisibleString(b""),
                        DataLimits::default(),
                        bytes,
                    )
                    .unwrap(),
                    false,
                ),
                2 if selected == ControlModel::SelectBeforeOperateEnhanced => (
                    SELECT_VALUE[object],
                    BorrowedType::from_node(&COMMAND),
                    command(bytes, false),
                    false,
                ),
                2 => (
                    if object == 0 {
                        name(b"GGIO1$ST$Spare1$stVal")
                    } else {
                        name(b"GGIO1$ST$Spare2$stVal")
                    },
                    BorrowedType::from_node(&BOOLEAN),
                    encode_data_into_with_limits(
                        BorrowedData::Boolean(false),
                        DataLimits::default(),
                        bytes,
                    )
                    .unwrap(),
                    false,
                ),
                _ => (
                    CANCELS[object],
                    BorrowedType::from_node(&CANCEL),
                    command(bytes, true),
                    false,
                ),
            }
        };
        CallerMmsVariable::new(
            name,
            CallerMmsValue::attach(
                bytes,
                length,
                Some(schema),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            writable,
        )
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut values = [[0; 64]; 2];
    let mut origins = [[0; 64]; 2];
    let mut selections = [[0; 512]; 2];
    let mut accepted = [[0; 512]; 2];
    let mut info = [[0; 1024]; 2];
    let [v0, v1] = &mut values;
    let [o0, o1] = &mut origins;
    let [s0, s1] = &mut selections;
    let [a0, a1] = &mut accepted;
    let [i0, i1] = &mut info;
    let mut references = [[0; 128]; 2];
    let [r0, r1] = &mut references;
    let build = |object, value, origin, selection, accepted, information, references| {
        let (binding, derived) = ControlBinding::from_model(
            &model,
            OPERS[object],
            references,
            ControlServiceLimits::default(),
        )
        .unwrap();
        assert_eq!(derived, selected);
        CallerMmsControlService::new(
            binding,
            &model,
            CallerControlObject::new(
                ControlPolicy {
                    model: selected,
                    cancel_scheduled_on_disconnect: profile != "disconnect-retain",
                    ..Default::default()
                },
                value,
                origin,
            ),
            ControlServiceBuffers {
                selection,
                accepted,
                information,
            },
            ControlServiceLimits::default(),
            ControlFailureProfile { error: 1 },
        )
        .unwrap()
    };
    let mut controls = [
        build(0, v0, o0, s0, a0, i0, r0),
        build(1, v1, o1, s1, a1, i1, r1),
    ];
    let mut group =
        CallerMmsControlGroup::new(&model, &mut controls, ControlGroupLimits::default()).unwrap();
    test(&mut model, &mut group);
}
fn run(peer: &std::path::Path, profile: &str) {
    with_model(profile, |model, group| {
        let mut bytes = [[0; 512]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let (list, owner) = if profile.starts_with("named-domain") {
            (name(b"mix"), None)
        } else if profile.starts_with("named-vmd") {
            (ObjectName::VmdSpecific(b"mix"), None)
        } else {
            (ObjectName::AssociationSpecific(b"mix"), Some(OWNER.id))
        };
        let mixed = [DATA, OPERS[0], INPUT];
        lists
            .define_bound(
                model,
                BorrowedNamedVariableList {
                    name: list,
                    variables: BorrowedVariables::from_names(&mixed),
                },
                owner,
                true,
            )
            .unwrap();
        if mode(profile) == ControlModel::SelectBeforeOperate {
            lists
                .define_bound(
                    model,
                    BorrowedNamedVariableList {
                        name: ObjectName::AssociationSpecific(b"select"),
                        variables: BorrowedVariables::from_names(&[DATA, SELECT[0]]),
                    },
                    Some(OWNER.id),
                    true,
                )
                .unwrap();
        }
        let mut policy = Permit;
        let mut candidate = [[0; 512]; 3];
        let mut candidates = candidate.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut write_results = [WriteResult::Success; 4];
        let mut setting_endpoints = [];
        let mut settings = CallerMmsSettingServiceGroup::new(
            model,
            &mut setting_endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let mut rcb_endpoints: [CallerMmsRcbService<'_, '_, '_, '_, '_, '_, CallerMmsRcbDenyAll>;
            0] = [];
        let mut reports = CallerMmsRcbGroupService {
            endpoints: &mut rcb_endpoints,
            workspace: CallerMmsRcbGroupWorkspace {
                targets: &mut [],
                commands: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        };
        let mut lcb_endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>; 0] = [];
        let mut logs = CallerMmsLcbGroupService {
            endpoints: &mut lcb_endpoints,
            workspace: CallerMmsLcbGroupWorkspace {
                targets: &mut [],
                values: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        };
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut write_results,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut command = Command::new(peer);
        let child = command
            .args([
                port.to_string(),
                profile.to_owned(),
                wire_mode(mode(profile)).to_string(),
            ])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            child.creation_flags(0x0800_0000);
        }
        let mut child = Guard(child.spawn().unwrap());
        let start = Instant::now();
        let socket = loop {
            if let Ok((stream, _)) = listener.accept() {
                break stream;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "accept {profile}");
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!("peer exited before accept: {status}");
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let probe = profile
            .starts_with("disconnect-")
            .then(|| socket.try_clone().unwrap());
        let mut wire = StdTcpStream::from_connected(socket).unwrap();
        let clock = SystemMonotonicClock::default();
        let cancel = NeverCancel;
        let context = OperationContext::new(clock.now_ms() + 12_000, &clock, &cancel);
        let mut transport = Storage::new();
        let mut upper = Upper::new();
        let server_policy = policy_for_peer();
        let mut runner = server_with_session(
            &mut transport,
            &mut upper,
            1024,
            server_policy,
            SessionRunnerConfig {
                maximum_segment_payload: 1024,
                ..session_config(true)
            },
        );
        runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .set_extended_peer_size_offers::<TcpError>(true)
            .unwrap();
        let mut cp = Commands {
            profile,
            wall_ms: u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
            mono_ms: clock.now_ms(),
            due: None,
        };
        let mut calls = [0; 2];
        let mut times = [None; 2];
        let mut scratch = [0; 1024];
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "peer {profile}: {status}");
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "peer timeout {profile}"
            );
            let turn = runner.poll_next(&mut wire, context);
            match turn {
                Ok(turn) => match turn.event {
                    Some(BorrowedMmsEvent::AssociationRequested { .. }) => runner
                        .respond::<TcpError>(
                            Some(&[3, 4]),
                            None,
                            BorrowedContextResults::from_slice(&results()),
                            &response(AssociateResult::Accepted),
                        )
                        .unwrap(),
                    Some(BorrowedMmsEvent::Data(_)) => {
                        let limits = ServerServiceLimits {
                            max_pdu_size: 1024,
                            ..Default::default()
                        };
                        let mut handler = |request: BorrowedServerRequest<'_>,
                                           out: &mut [u8]|
                         -> Result<usize, String> {
                            println!("REQUEST {profile} {:?}", request.value.operation());
                            let mut act = actuator(profile, &mut calls, &mut times, &clock);
                            let mut value = [0; 64];
                            let mut external = [];
                            let mut d = ControlDispatch {
                                association: OWNER,
                                now: clock.now_ms(),
                                max_response_bytes: 1024,
                                policy: &mut cp,
                                handler: &mut act,
                                value: &mut value,
                                candidates: &mut external,
                            };
                            let mut values = [[0; 512]; 4];
                            let mut buffers =
                                values.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                            let mut outcomes = [WriteResult::Success; 4];
                            let mut targets = [None; 4];
                            let mut log_targets = [None; 4];
                            let mut sp = NoSettings;
                            let mut sd = CallerSettingGroupDispatch {
                                context: CallerSettingServiceContext {
                                    association: d.association,
                                    now: d.now,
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
                            let mut reply = [0; 1024];
                            if let Some(length) = services
                                .handle_ied_data(
                                    &mut reports,
                                    &mut logs,
                                    &mut settings,
                                    &mut sd,
                                    group,
                                    &mut d,
                                    &mut reply,
                                    request,
                                    &mut CallerMmsProducerDataWorkspace {
                                        data: CallerMmsRcbDataWorkspace {
                                            targets: &mut targets,
                                            reads: &mut buffers,
                                            results: &mut outcomes,
                                        },
                                        logs: &mut log_targets,
                                    },
                                    &mut |r: CallerMmsRcbDataFailure<'_>| {
                                        println!("REFUSED {} {:?}", r.index, r.error);
                                        3
                                    },
                                    out,
                                )
                                .map_err(|e| {
                                    println!("SERVICE {profile} {e:?}");
                                    e.to_string()
                                })?
                            {
                                return Ok(length);
                            }
                            if let Some(length) = services
                                .handle_control_attributes(group, request, out)
                                .map_err(|e| {
                                    println!("SERVICE {profile} {e:?}");
                                    e.to_string()
                                })?
                            {
                                return Ok(length);
                            }
                            services
                                .with_discovery(&mut [0; 16], CallerMmsDirectoryLimits::default())
                                .handle_service(request, out)
                                .map_err(|e| {
                                    println!("SERVICE {profile} {e:?}");
                                    e.to_string()
                                })
                        };
                        let mut adapter = CallerMmsServiceAdapter::new(&mut handler, limits);
                        let result =
                            runner.dispatch_received_pdu::<TcpError, _>(&mut scratch, &mut adapter);
                        if let Err(error) = result {
                            println!("DISPATCH {profile} {error:?}");
                            assert!(
                                runner.prepared_response().is_some(),
                                "dispatch {profile}: {error:?}"
                            );
                        }
                    }
                    Some(BorrowedMmsEvent::ConcludeRequested) => {
                        runner.respond_conclude::<TcpError>().unwrap();
                    }
                    Some(BorrowedMmsEvent::ReleaseRequested(_)) => runner
                        .respond_release::<TcpError>(release_response(
                            ReleaseResponseReason::Normal,
                        ))
                        .unwrap(),
                    _ => {}
                },
                Err(error) => {
                    for _ in 0..100 {
                        if child.0.try_wait().unwrap().is_some() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let status = child.0.try_wait().unwrap();
                    assert!(
                        status.is_some_and(|s| s.success()),
                        "transport {profile}: {error:?}, peer {status:?}"
                    );
                    break;
                }
            }
            if runner.prepared_response().is_some()
                && let Err(error) = runner.retry_prepared_response::<TcpError>()
            {
                println!("RETRY {profile} {error:?}");
            }
            if let Some(turn) = services.poll_control_group(
                group,
                clock.now_ms(),
                2,
                &mut actuator(profile, &mut calls, &mut times, &clock),
            ) && let Err(error) = turn.result
            {
                assert_eq!(profile, "scheduled-fail", "poll {error:?}");
            }
            for (index, oper) in OPERS.iter().enumerate().take(group.len()) {
                if let ControlState::AwaitingTermination { control_number, .. } =
                    group.control(index).unwrap().state()
                {
                    let termination = if profile == "negative"
                        || (profile == "multiple-negative" && index == 0)
                    {
                        CommandTermination::Failure {
                            additional_cause: 8,
                        }
                    } else {
                        CommandTermination::Success
                    };
                    services
                        .complete_control_group(
                            group,
                            *oper,
                            ControlCompletion {
                                association: OWNER,
                                number: control_number,
                                termination,
                                variables: BorrowedVariables::from_names(&[]),
                                values: BorrowedDataValues::from_slice(&[]),
                            },
                        )
                        .unwrap();
                }
            }
            if runner.prepared_response().is_none() {
                let _ = group.queue_information_next::<TcpError>(OWNER, 2, &mut runner);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(socket) = probe {
            use std::io::ErrorKind;
            let due = cp.due.expect("missing scheduled activation");
            socket.set_nonblocking(true).unwrap();
            loop {
                assert!(clock.now_ms() < due, "TCP did not close before activation");
                match socket.peek(&mut [0]) {
                    Ok(0) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::NotConnected
                        ) =>
                    {
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => panic!("expected TCP closure: {other:?}"),
                }
            }
            assert!(matches!(
                group.control(0).unwrap().state(),
                ControlState::Scheduled { .. }
            ));
        }
        group.disconnect(OWNER);
        if profile.starts_with("disconnect") {
            assert_eq!(calls, [0, 0]);
            if profile == "disconnect-retain" {
                assert!(matches!(
                    group.control(0).unwrap().state(),
                    ControlState::Scheduled { .. }
                ));
                while group.wake_at().is_some() {
                    assert!(start.elapsed() < Duration::from_secs(12));
                    if let Some(turn) = services.poll_control_group(
                        group,
                        clock.now_ms(),
                        2,
                        &mut actuator(profile, &mut calls, &mut times, &clock),
                    ) {
                        turn.result.unwrap();
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                let ControlState::AwaitingTermination { control_number, .. } =
                    group.control(0).unwrap().state()
                else {
                    panic!("retained enhanced execution")
                };
                services
                    .complete_control_group(
                        group,
                        OPERS[0],
                        ControlCompletion {
                            association: OWNER,
                            number: control_number,
                            termination: CommandTermination::Success,
                            variables: BorrowedVariables::from_names(&[]),
                            values: BorrowedDataValues::from_slice(&[]),
                        },
                    )
                    .unwrap();
            } else {
                assert!(
                    services
                        .poll_control_group(
                            group,
                            clock.now_ms() + 2000,
                            2,
                            &mut actuator(profile, &mut calls, &mut times, &clock)
                        )
                        .is_none()
                );
            }
            assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
            assert!(group.information_next(OWNER, 2).is_none());
        }
        if let (Some(due), Some(actual)) = (cp.due, times[0]) {
            assert!(actual >= due, "early scheduled actuation");
        }
        let expected = if profile.starts_with("multiple") {
            [1, 1]
        } else {
            [
                usize::from(
                    !profile.starts_with("scheduled-cancel")
                        && !profile.ends_with("-denied")
                        && !matches!(
                            profile,
                            "denied"
                                | "mismatch"
                                | "operate-without-selection"
                                | "scheduled-invalid-activation"
                                | "disconnect-cancel"
                        ),
                ),
                0,
            ]
        };
        assert_eq!(calls, expected, "actuator count {profile}");
        println!("PASS caller CO profile {profile} calls={calls:?}");
    });
}
fn policy_for_peer() -> ServerPolicy<'static> {
    // InformationReport (79) carries LastApplError and command termination.
    static SERVICES: [u8; 11] = [0x4e, 0x1c, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    ServerPolicy {
        parameter_cbb: BitString {
            unused_bits: 5,
            bytes: &[0xff, 0],
        },
        max_nesting_level: Some(16),
        services_supported: BitString {
            unused_bits: 3,
            bytes: &SERVICES,
        },
        ..policy()
    }
}
#[test]
#[ignore = "Requires run-control-peer-test.py and the separately built pinned upstream C client"]
fn pinned_upstream_control_client() {
    let peer =
        std::env::var_os("OPENIEC61850_CONTROL_PEER").expect("external comparison client path");
    for profile in [
        "direct",
        "sbo",
        "direct-enhanced",
        "sbo-enhanced",
        "cancel",
        "negative",
        "reject",
        "denied",
        "mismatch",
        "operate-without-selection",
        "mixed",
        "named",
        "named-read",
        "scheduled-direct",
        "scheduled-invalid-activation",
        "scheduled-sbo",
        "scheduled-enhanced",
        "scheduled-sbo-enhanced",
        "scheduled-cancel",
        "scheduled-cancel-fingerprint-direct",
        "scheduled-cancel-fingerprint-sbo",
        "scheduled-fail",
        "multiple",
        "multiple-negative",
        "disconnect-cancel",
        "disconnect-retain",
    ] {
        println!("PROFILE {profile}");
        run(std::path::Path::new(&peer), profile);
    }
}

#[test]
#[ignore = "requires both pinned control clients"]
fn paired_control_outcomes() {
    for name in [
        "OPENIEC61850_CONTROL_PEER",
        "OPENIEC61850_INDEPENDENT_CONTROL",
    ] {
        let peer = std::env::var_os(name).expect("missing control peer");
        for profile in [
            "direct",
            "sbo",
            "direct-enhanced",
            "sbo-enhanced",
            "cancel",
            "negative",
            "reject",
            "denied",
            "mismatch",
            "operate-without-selection",
            "scheduled-direct",
            "scheduled-sbo",
            "scheduled-enhanced",
            "scheduled-sbo-enhanced",
            "scheduled-invalid-activation",
            "scheduled-cancel",
            "scheduled-fail",
            "named",
            "named-denied",
            "named-domain",
            "named-domain-denied",
            "named-vmd",
            "named-vmd-denied",
            "named-read",
            "multiple",
            "multiple-negative",
            "disconnect-cancel",
            "disconnect-retain",
        ] {
            run(std::path::Path::new(&peer), profile);
        }
        println!("{name} CONTROL PASS");
    }
}
