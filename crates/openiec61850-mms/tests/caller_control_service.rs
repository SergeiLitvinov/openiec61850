//! Original-model CO admission, physical feedback and retained wire termination without alloc.
#![allow(
    clippy::too_many_lines,
    reason = "Keep complete admission and recovery scenarios together"
)]
use core::cell::Cell;
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::control::*,
    server::control_service::*,
    server::*,
    variable_access::{information_report::*, type_description::*, *},
};
const BOOLEAN: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Boolean;
const INTEGER: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Integer(8);
const UNSIGNED: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Unsigned(8);
const OCTETS: BorrowedTypeDescription<'static> = BorrowedTypeDescription::OctetString(-64);
const TIME: BorrowedTypeDescription<'static> = BorrowedTypeDescription::UtcTime;
const CHECK: BorrowedTypeDescription<'static> = BorrowedTypeDescription::BitString(2);
const ORIGIN_FIELDS: [BorrowedTypeComponent<'static>; 2] = [
    component(b"orCat", &INTEGER),
    component(b"orIdent", &OCTETS),
];
const ORIGIN: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&ORIGIN_FIELDS));
const FIELDS: [BorrowedTypeComponent<'static>; 7] = [
    component(b"origin", &ORIGIN),
    component(b"Test", &BOOLEAN),
    component(b"ctlVal", &BOOLEAN),
    component(b"T", &TIME),
    component(b"ctlNum", &UNSIGNED),
    component(b"Check", &CHECK),
    component(b"operTm", &TIME),
];
const SCHEMA: BorrowedTypeDescription<'static> =
    BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&FIELDS));
const fn component(
    name: &'static [u8],
    node: &'static BorrowedTypeDescription<'static>,
) -> BorrowedTypeComponent<'static> {
    BorrowedTypeComponent {
        name: Some(name),
        description: BorrowedType::from_node(node),
    }
}
const fn name(item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: item,
    }
}
const OPER: ObjectName<'static> = name(b"CSWI1$CO$Pos$Oper");
const MODEL: ObjectName<'static> = name(b"CSWI1$CF$Pos$ctlModel");
const SBO: ObjectName<'static> = name(b"CSWI1$CO$Pos$SBO");
const SBOW: ObjectName<'static> = name(b"CSWI1$CO$Pos$SBOw");
const CANCEL: ObjectName<'static> = name(b"CSWI1$CO$Pos$Cancel");
const STATUS: ObjectName<'static> = name(b"CSWI1$ST$Pos$stVal");
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 3,
};
const OTHER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 8,
    generation: 3,
};
const RECONNECTED: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 4,
};
fn binding(mode: ControlModel) -> ControlBinding<'static> {
    ControlBinding {
        oper: OPER,
        model: MODEL,
        sbo: (mode == ControlModel::SelectBeforeOperate).then_some(SBO),
        sbow: (mode == ControlModel::SelectBeforeOperateEnhanced).then_some(SBOW),
        cancel: Some(CANCEL),
        selection_token: b"LD0/CSWI1$CO$Pos",
        oper_reference: "LD0/CSWI1$CO$Pos$Oper",
    }
}
fn command(out: &mut [u8], value: bool, number: u8, t: u8, at: u8) -> usize {
    let origin = [
        BorrowedData::Integer(1),
        BorrowedData::OctetString(b"station"),
    ];
    let timestamp = [t; 8];
    let activation = [at; 8];
    let fields = [
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Boolean(false),
        BorrowedData::Boolean(value),
        BorrowedData::UtcTime(&timestamp),
        BorrowedData::Unsigned(u64::from(number)),
        BorrowedData::BitString(openiec61850_mms::BitString {
            unused_bits: 6,
            bytes: &[0x40],
        }),
        BorrowedData::UtcTime(&activation),
    ];
    encode_data_into_with_limits(
        BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
        DataLimits::default(),
        out,
    )
    .unwrap()
}
#[allow(
    clippy::similar_names,
    reason = "SBO and SBOw buffers follow the original protocol attribute names"
)]
fn fixture(mode: ControlModel, test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let mut oper_bytes = [0; 256];
    let mut model_bytes = [0; 32];
    let mut sbo_bytes = [0; 64];
    let mut sbow_bytes = [0; 256];
    let mut cancel_bytes = [0; 256];
    let mut status_bytes = [0; 32];
    let oper_length = command(&mut oper_bytes, false, 0, 0, 0);
    let sbow_length = command(&mut sbow_bytes, false, 0, 0, 0);
    let cancel_length = command(&mut cancel_bytes, false, 0, 0, 0);
    let mode = match mode {
        ControlModel::Direct => 1,
        ControlModel::SelectBeforeOperate => 2,
        ControlModel::DirectEnhanced => 3,
        ControlModel::SelectBeforeOperateEnhanced => 4,
    };
    let model_length = encode_data_into_with_limits(
        BorrowedData::Integer(mode),
        DataLimits::default(),
        &mut model_bytes,
    )
    .unwrap();
    let sbo_length = encode_data_into_with_limits(
        BorrowedData::VisibleString(b""),
        DataLimits::default(),
        &mut sbo_bytes,
    )
    .unwrap();
    let status_length = encode_data_into_with_limits(
        BorrowedData::Boolean(false),
        DataLimits::default(),
        &mut status_bytes,
    )
    .unwrap();
    let val = |storage, len, schema| {
        CallerMmsValue::attach(
            storage,
            len,
            schema,
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap()
    };
    let schema = Some(BorrowedType::from_node(&SCHEMA));
    let mut rows = [
        CallerMmsVariable::new(OPER, val(&mut oper_bytes, oper_length, schema), false),
        CallerMmsVariable::new(MODEL, val(&mut model_bytes, model_length, None), false),
        CallerMmsVariable::new(SBO, val(&mut sbo_bytes, sbo_length, None), false),
        CallerMmsVariable::new(SBOW, val(&mut sbow_bytes, sbow_length, schema), false),
        CallerMmsVariable::new(CANCEL, val(&mut cancel_bytes, cancel_length, schema), false),
        CallerMmsVariable::new(
            STATUS,
            val(
                &mut status_bytes,
                status_length,
                Some(BorrowedType::from_node(&BOOLEAN)),
            ),
            false,
        ),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
}
#[allow(
    clippy::too_many_arguments,
    reason = "All retained buffer capacities are explicit"
)]
fn endpoint<'a>(
    mode: ControlModel,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    value: &'a mut [u8],
    origin: &'a mut [u8],
    selection: &'a mut [u8],
    accepted: &'a mut [u8],
    info: &'a mut [u8],
) -> CallerMmsControlService<'static, 'a> {
    CallerMmsControlService::new(
        binding(mode),
        model,
        CallerControlObject::new(
            ControlPolicy {
                model: mode,
                selection_timeout: 10,
                ..Default::default()
            },
            value,
            origin,
        ),
        ControlServiceBuffers {
            selection,
            accepted,
            information: info,
        },
        ControlServiceLimits::default(),
        ControlFailureProfile { error: -3 },
    )
    .unwrap()
}
struct Policy {
    allow: bool,
    calls: usize,
}
struct LocalPolicy;
impl CallerMmsAccessPolicy for LocalPolicy {}
impl CallerNamedListManagementPolicy for LocalPolicy {}
impl ControlServicePolicy for Policy {
    fn authorize(&mut self, request: ControlAccessRequest<'_>) -> bool {
        assert!(matches!(request.association.generation, 3 | 4));
        assert!(matches!(request.attribute, OPER | SBO | SBOW | CANCEL));
        assert_eq!(
            request.value.is_none(),
            request.operation == ControlAccess::Select
        );
        self.calls += 1;
        self.allow
    }
    fn activation_time(&mut self, _: [u8; 8], _: u64) -> Option<u64> {
        Some(20)
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Scenario driver keeps each boundary explicit"
)]
fn dispatch<H: CallerControlHandler<Error = u16>>(
    service: &mut CallerMmsControlService<'_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    name: ObjectName<'_>,
    encoded: Option<&[u8]>,
    owner: CallerMmsReportAssociation,
    now: u64,
    policy: &mut impl ControlServicePolicy,
    handler: &mut H,
    out: &mut [u8],
) -> Result<Option<usize>, ControlServiceError> {
    let names = [name];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let values = [encoded.map_or(BorrowedData::Boolean(false), |bytes| {
        decode_data_borrowed_with_limits(bytes, DataLimits::default()).unwrap()
    })];
    let request = if encoded.is_some() {
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        })
    } else {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: true,
            variables,
        })
    };
    let mut data = [0; 256];
    // This fixture's SBOw ctlVal is BOOLEAN and fits in three encoded octets.
    let value_scratch = if name == SBOW {
        &mut data[..3]
    } else {
        &mut data
    };
    let mut candidate = [0; 512];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
    service.handle(
        model,
        19,
        request,
        &mut ControlDispatch {
            association: owner,
            now,
            max_response_bytes: 512,
            policy,
            handler,
            value: value_scratch,
            candidates: &mut candidates,
        },
        out,
    )
}
macro_rules! buffers {
    () => {
        ([0; 256], [0; 64], [0; 256], [0; 256], [0; 512])
    };
}

#[test]
fn four_control_models_use_original_cache_and_explicit_physical_feedback() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        fixture(mode, |model| {
            let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = endpoint(
                mode,
                model,
                &mut cv,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            let mut encoded = [0; 256];
            let n = command(&mut encoded, true, 9, 1, 0);
            // The compatibility decoder accepts a quality-only operTm as immediate.
            encoded[n - 1] = 0x0a;
            let bytes = &encoded[..n];
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |op: CallerControlOperation<'_>| {
                assert_eq!(op.value, BorrowedData::Boolean(true));
                assert_eq!(op.origin.identifier, b"station");
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut out = [0; 512];
            if mode == ControlModel::SelectBeforeOperate {
                let n = dispatch(
                    &mut service,
                    model,
                    SBO,
                    None,
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut out,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_read_response_borrowed(&out[..n])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
                        binding(mode).selection_token
                    )))
                );
            }
            if mode == ControlModel::SelectBeforeOperateEnhanced {
                dispatch(
                    &mut service,
                    model,
                    SBOW,
                    Some(bytes),
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut out,
                )
                .unwrap();
            }
            let n = dispatch(
                &mut service,
                model,
                OPER,
                Some(bytes),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&out[..n])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Success)
            );
            assert_eq!(calls.get(), 1);
            assert_eq!(model.get(OPER).unwrap().encoded(), bytes);
            assert_eq!(
                model.get(STATUS).unwrap().value().unwrap(),
                BorrowedData::Boolean(false)
            );
            if matches!(
                mode,
                ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
            ) {
                assert!(matches!(
                    service.state(),
                    ControlState::AwaitingTermination { .. }
                ));
                let awaiting = service.state();
                let mut cancel = [0; 256];
                let cancel_len = command(&mut cancel, true, 10, 1, 0);
                assert_eq!(
                    dispatch(
                        &mut service,
                        model,
                        CANCEL,
                        Some(&cancel[..cancel_len]),
                        OWNER,
                        2,
                        &mut policy,
                        &mut handler,
                        &mut out,
                    ),
                    Err(ControlServiceError::Control(ControlError::Busy))
                );
                assert_eq!(service.state(), awaiting);
                assert_eq!(model.get(OPER).unwrap().encoded(), bytes);
                assert!(service.information(OTHER).is_none());
                let report = service.information(OWNER).unwrap();
                let diagnostic = decode_information_report_borrowed(
                    report.encoded,
                    InformationReportLimits::default(),
                )
                .unwrap();
                assert_eq!(diagnostic.results.len(), 1);
                let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
                    diagnostic.results.iter().next()
                else {
                    panic!("expected Cancel LastApplError");
                };
                assert_eq!(
                    fields.iter().next(),
                    Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Cancel"))
                );
                assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(10)));
                assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(12)));
                let token = report.token;
                let names = [STATUS];
                let values = [BorrowedData::Boolean(true)];
                let mut candidate = [0; 32];
                let mut scratch = [CallerMmsWriteBuffer::new(&mut candidate)];
                assert_eq!(
                    service.complete(
                        model,
                        OWNER,
                        9,
                        CommandTermination::Success,
                        BorrowedVariables::from_names(&names),
                        BorrowedDataValues::from_slice(&values),
                        &mut scratch,
                    ),
                    Err(ControlServiceError::PendingInformation)
                );
                assert_eq!(service.state(), awaiting);
                assert_eq!(service.information(OWNER).unwrap().token, token);
                assert_eq!(
                    model.get(STATUS).unwrap().value().unwrap(),
                    BorrowedData::Boolean(false)
                );
                service.acknowledge_information(token).unwrap();
                service
                    .complete(
                        model,
                        OWNER,
                        9,
                        CommandTermination::Success,
                        BorrowedVariables::from_names(&names),
                        BorrowedDataValues::from_slice(&values),
                        &mut scratch,
                    )
                    .unwrap();
                assert_eq!(
                    model.get(STATUS).unwrap().value().unwrap(),
                    BorrowedData::Boolean(true)
                );
                let report = service.information(OWNER).unwrap();
                let token = report.token;
                let decoded = decode_information_report_borrowed(
                    report.encoded,
                    InformationReportLimits::default(),
                )
                .unwrap();
                let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
                    decoded.results.iter().next()
                else {
                    panic!("successful termination must echo Oper");
                };
                assert_eq!(fields.iter().last(), Some(BorrowedData::UtcTime(&[0; 8])));
                assert_eq!(model.get(OPER).unwrap().encoded(), bytes);
                let binding = openiec61850_mms::caller_ied::control::CallerTerminationBinding::new(
                    OPER,
                    BorrowedType::from_node(&SCHEMA),
                    openiec61850_mms::caller_ied::control::ControlOrigin {
                        category: 1,
                        identifier: b"station",
                    },
                    9,
                    TypeLimits::default(),
                    DataLimits::default(),
                )
                .unwrap();
                assert_eq!(
                    binding.correlate(decoded).unwrap(),
                    Some(openiec61850_mms::caller_ied::control::CommandTermination::Success)
                );
                assert!(service.information(OTHER).is_none());
                assert!(service.information(RECONNECTED).is_none());
                assert_eq!(service.information(OWNER).unwrap().encoded, report.encoded);
                service.acknowledge_information(token).unwrap();
                assert!(service.acknowledge_information(token).is_err());
            }
        });
    }
}

#[test]
fn preflight_denial_schema_and_model_mismatch_never_actuate() {
    fixture(ControlModel::Direct, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::Direct,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let before = model.get(OPER).unwrap().encoded().to_vec();
        let mut bytes = [0; 256];
        let n = command(&mut bytes, true, 4, 0, 0);
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut policy = Policy {
            allow: false,
            calls: 0,
        };
        let mut short = [0xa5; 1];
        assert!(matches!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut short
            ),
            Err(ControlServiceError::Capacity { .. })
        ));
        assert_eq!(policy.calls, 0);
        assert_eq!(short, [0xa5]);
        let mut out = [0xa5; 512];
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::AccessDenied)
        );
        assert_eq!(policy.calls, 1);
        assert_eq!(calls.get(), 0);
        assert_eq!(out, [0xa5; 512]);
        assert_eq!(model.get(OPER).unwrap().encoded(), before);
        fixture(ControlModel::Direct, |other| {
            policy.allow = true;
            assert_eq!(
                dispatch(
                    &mut service,
                    other,
                    OPER,
                    Some(&bytes[..n]),
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut out
                ),
                Err(ControlServiceError::ModelIdentity)
            );
        });
        assert_eq!(calls.get(), 0);
        model.enable_versioning(23).unwrap();
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::ModelIdentity)
        );
        assert_eq!(calls.get(), 0);
    });
}

#[test]
fn rejected_activation_time_retains_diagnostic_and_selection_for_retry() {
    struct TimePolicy(Option<u64>);
    impl ControlServicePolicy for TimePolicy {
        fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
            true
        }
        fn activation_time(&mut self, _: [u8; 8], _: u64) -> Option<u64> {
            self.0
        }
    }
    let mode = ControlModel::SelectBeforeOperateEnhanced;
    fixture(mode, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            mode,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut immediate = [0; 256];
        let immediate_len = command(&mut immediate, true, 17, 0, 0);
        let mut timed = [0; 256];
        let timed_len = command(&mut timed, true, 17, 0, 1);
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut out = [0; 512];
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&timed[..timed_len]),
                OWNER,
                0,
                &mut TimePolicy(None),
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::Control(ControlError::NotSelected)),
        );
        let report = service.information(OWNER).unwrap();
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError")
        };
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(18)));
        service.acknowledge_information(report.token).unwrap();
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&immediate[..immediate_len]),
            OWNER,
            0,
            &mut TimePolicy(None),
            &mut handler,
            &mut out,
        )
        .unwrap();
        let state = service.state();
        let original = model.get(OPER).unwrap().encoded().to_vec();
        for (conversion, expected) in [
            (None, ControlServiceError::ActivationTime),
            (
                Some(0),
                ControlServiceError::Control(ControlError::ActivationInPast),
            ),
        ] {
            let previous = out;
            assert_eq!(
                dispatch(
                    &mut service,
                    model,
                    OPER,
                    Some(&timed[..timed_len]),
                    OWNER,
                    1,
                    &mut TimePolicy(conversion),
                    &mut handler,
                    &mut out
                ),
                Err(expected)
            );
            assert_eq!(out, previous);
            assert_eq!(service.state(), state);
            assert_eq!(model.get(OPER).unwrap().encoded(), original);
            assert_eq!(calls.get(), 0);
            assert!(service.information(OTHER).is_none());
            let report = service.information(OWNER).unwrap();
            let decoded = decode_information_report_borrowed(
                report.encoded,
                InformationReportLimits::default(),
            )
            .unwrap();
            let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
                decoded.results.iter().next()
            else {
                panic!("expected LastApplError")
            };
            assert_eq!(
                fields.iter().next(),
                Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Oper"))
            );
            assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(17)));
            assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(0)));
            let token = report.token;
            service.acknowledge_information(token).unwrap();
        }
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&immediate[..immediate_len]),
            OWNER,
            2,
            &mut TimePolicy(None),
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
    });
}

#[test]
fn enhanced_selection_compares_command_metadata_but_allows_new_timestamp() {
    fixture(ControlModel::SelectBeforeOperateEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::SelectBeforeOperateEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 1, 1, 0);
        let mut b = [0; 256];
        let bn = command(&mut b, false, 1, 2, 0);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&a[..an]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let deadline = service.wake_at();
        assert_eq!(
            dispatch(
                &mut service,
                model,
                SBOW,
                Some(&b[..bn]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::AlreadySelected),
        );
        assert_eq!(service.wake_at(), deadline);
        let report = service.information(OWNER).unwrap();
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError fields");
        };
        assert_eq!(
            fields.iter().next(),
            Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$SBOw"))
        );
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(19)));
        let token = report.token;
        service.acknowledge_information(token).unwrap();
        policy.allow = false;
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&b[..bn]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::AccessDenied)
        );
        policy.allow = true;
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&a[..an]),
                OTHER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Association)
        );
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&a[..an]),
                RECONNECTED,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Association)
        );
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&b[..bn]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::CommandMismatch)
        );
        assert_eq!(service.state(), ControlState::Idle);
        assert!(service.information(OTHER).is_none());
        let report = service
            .information(OWNER)
            .expect("owner's mismatch diagnostic");
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        assert_eq!(decoded.results.iter().count(), 1);
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError fields");
        };
        assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(1)));
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(26)));
        let token = report.token;
        service.acknowledge_information(token).unwrap();
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&a[..an]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Control(ControlError::NotSelected))
        );
        assert!(service.information(OTHER).is_none());
        let report = service
            .information(OWNER)
            .expect("missing selection diagnostic");
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError fields");
        };
        assert_eq!(
            fields.iter().next(),
            Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Oper"))
        );
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(18)));
        let token = report.token;
        service.acknowledge_information(token).unwrap();
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&a[..an]),
            OWNER,
            1,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let bn = command(&mut b, true, 1, 2, 0);
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&b[..bn]),
            OWNER,
            1,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
    });
}

#[test]
fn cancel_checks_number_and_origin_then_releases_original_selection() {
    fixture(ControlModel::SelectBeforeOperateEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::SelectBeforeOperateEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 1, 0, 0);
        let mut b = [0; 256];
        let bn = command(&mut b, true, 2, 0, 0);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| panic!("Cancel must not actuate");
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&a[..an]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let deadline = service.wake_at().unwrap();
        policy.allow = false;
        assert_eq!(
            dispatch(
                &mut service,
                model,
                CANCEL,
                Some(&b[..bn]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::AccessDenied),
        );
        assert_eq!(service.wake_at(), Some(deadline));
        assert!(service.information(OWNER).is_none());
        policy.allow = true;
        assert_eq!(
            dispatch(
                &mut service,
                model,
                CANCEL,
                Some(&b[..bn]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::CommandMismatch)
        );
        assert_eq!(service.wake_at(), Some(deadline));
        assert!(service.information(OTHER).is_none());
        let report = service.information(OWNER).unwrap();
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected Cancel LastApplError");
        };
        assert_eq!(
            fields.iter().next(),
            Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Cancel"))
        );
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(26)));
        let token = report.token;
        service.acknowledge_information(token).unwrap();
        dispatch(
            &mut service,
            model,
            CANCEL,
            Some(&a[..an]),
            OWNER,
            1,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(service.state(), ControlState::Idle);
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&a[..an]),
            OWNER,
            deadline,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let expired_at = service.wake_at().unwrap();
        assert_eq!(
            dispatch(
                &mut service,
                model,
                CANCEL,
                Some(&b[..bn]),
                OWNER,
                expired_at,
                &mut policy,
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::Control(ControlError::NotSelected)),
        );
        assert_eq!(service.state(), ControlState::Idle);
        let report = service.information(OWNER).unwrap();
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected expired Cancel LastApplError");
        };
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(18)));
    });
}

#[test]
fn selection_expires_while_sbow_diagnostic_is_backpressured() {
    fixture(ControlModel::SelectBeforeOperateEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::SelectBeforeOperateEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut value = [0; 256];
        let length = command(&mut value, true, 1, 0, 0);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| panic!("SBOw must not actuate");
        dispatch(
            &mut service,
            model,
            SBOW,
            Some(&value[..length]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            dispatch(
                &mut service,
                model,
                SBOW,
                Some(&value[..length]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::AlreadySelected),
        );
        let token = service.information(OWNER).unwrap().token;
        assert_eq!(
            service.poll(model, OTHER, 10, &mut handler),
            Err(ControlServiceError::Association)
        );
        assert_eq!(service.wake_at(), Some(10));
        assert_eq!(
            service.poll(model, OWNER, 10, &mut handler),
            Err(ControlServiceError::PendingInformation),
        );
        assert_eq!(service.state(), ControlState::Idle);
        assert_eq!(service.wake_at(), None);
        assert_eq!(service.information(OWNER).unwrap().token, token);
        service.acknowledge_information(token).unwrap();
    });
}

#[test]
fn schedule_retains_command_polls_once_and_queues_failure_for_original_owner() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::DirectEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 5, 0, 1);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |op: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            assert_eq!(op.value, BorrowedData::Boolean(true));
            Err::<(), u16>(42)
        };
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&a[..an]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        a.fill(0xcc);
        assert_eq!(service.wake_at(), Some(20));
        assert_eq!(calls.get(), 0);
        let mut second = [0; 256];
        let length = command(&mut second, false, 6, 0, 2);
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&second[..length]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            ),
            Err(ControlServiceError::Control(ControlError::Busy)),
        );
        let diagnostic = service.information(OWNER).unwrap();
        let decoded = decode_information_report_borrowed(
            diagnostic.encoded,
            InformationReportLimits::default(),
        )
        .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError fields");
        };
        assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(6)));
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(12)));
        let token = diagnostic.token;
        assert_eq!(service.wake_at(), Some(20));
        assert_eq!(calls.get(), 0);
        assert_eq!(
            service.poll(model, OWNER, 20, &mut handler),
            Err(ControlServiceError::Control(ControlError::Application(42))),
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(service.wake_at(), None);
        assert_eq!(service.information(OWNER).unwrap().token, token);
        service.acknowledge_information(token).unwrap();
        assert_eq!(service.wake_at(), Some(0));
        reengineering::transport::connected(|runner| {
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.rebind_drained(model, &[lease], 1),
                Err(ControlServiceError::PendingInformation)
            );
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.reengineer_drained(
                    model,
                    binding(ControlModel::DirectEnhanced),
                    &[lease],
                    1,
                ),
                Err(ControlServiceError::PendingInformation)
            );
            let mut group = CallerMmsControlGroup::new(
                model,
                core::slice::from_mut(&mut service),
                ControlGroupLimits::default(),
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                group.rebind_drained(model, &[lease], 1),
                Err(ControlServiceError::PendingInformation)
            );
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                group.reengineer_drained(
                    model,
                    &[binding(ControlModel::DirectEnhanced)],
                    &[lease],
                    1,
                ),
                Err(ControlServiceError::PendingInformation)
            );
        });
        assert_eq!(
            service.poll(model, RECONNECTED, 20, &mut handler),
            Err(ControlServiceError::Association)
        );
        assert_eq!(service.poll(model, OWNER, 20, &mut handler).unwrap(), None);
        assert_eq!(calls.get(), 1);
        let report = service.information(OWNER).unwrap();
        let token = report.token;
        let original = report.encoded.to_vec();
        let binding = openiec61850_mms::caller_ied::control::CallerTerminationBinding::new(
            OPER,
            BorrowedType::from_node(&SCHEMA),
            openiec61850_mms::caller_ied::control::ControlOrigin {
                category: 1,
                identifier: b"station",
            },
            5,
            TypeLimits::default(),
            DataLimits::default(),
        )
        .unwrap();
        assert_eq!(
            binding
                .correlate(
                    decode_information_report_borrowed(
                        report.encoded,
                        InformationReportLimits::default()
                    )
                    .unwrap()
                )
                .unwrap(),
            Some(
                openiec61850_mms::caller_ied::control::CommandTermination::Failure {
                    error: -3,
                    additional_cause: 42
                }
            )
        );
        assert_eq!(
            service.poll(model, OWNER, 21, &mut handler),
            Err(ControlServiceError::PendingInformation)
        );
        assert_eq!(service.information(OWNER).unwrap().encoded, original);
        service.acknowledge_information(token).unwrap();
        reengineering::transport::connected(|runner| {
            let lease = runner.engineering_lease().unwrap();
            service.rebind_drained(model, &[lease], 1).unwrap();
        });
        assert_eq!(service.poll(model, OWNER, 22, &mut handler).unwrap(), None);
        assert_eq!(calls.get(), 1);
    });
}

#[test]
fn completion_feedback_failure_preserves_pending_lifecycle_and_model() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::DirectEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 3, 0, 0);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| Ok::<(), u16>(());
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&a[..an]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let state = service.state();
        let names = [STATUS];
        let wrong = [BorrowedData::Integer(3)];
        let mut candidate = [0; 256];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
        assert!(
            service
                .complete(
                    model,
                    OWNER,
                    3,
                    CommandTermination::Success,
                    BorrowedVariables::from_names(&names),
                    BorrowedDataValues::from_slice(&wrong),
                    &mut candidates
                )
                .is_err()
        );
        assert_eq!(service.state(), state);
        assert!(service.information(OWNER).is_none());
        assert_eq!(
            model.get(STATUS).unwrap().value().unwrap(),
            BorrowedData::Boolean(false)
        );
        let right = [BorrowedData::Boolean(true)];
        service
            .complete(
                model,
                OWNER,
                3,
                CommandTermination::Failure {
                    additional_cause: 9,
                },
                BorrowedVariables::from_names(&names),
                BorrowedDataValues::from_slice(&right),
                &mut candidates,
            )
            .unwrap();
        assert_eq!(service.state(), ControlState::Idle);
        assert!(service.information(OWNER).is_some());
    });
}

#[test]
fn disconnect_reclaims_generation_and_number_while_wrong_disconnect_does_nothing() {
    fixture(ControlModel::Direct, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::Direct,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 3, 0, 0);
        let mut out = [0; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&a[..an]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        service.disconnect(RECONNECTED);
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&a[..an]),
                RECONNECTED,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Association)
        );
        service.disconnect(OWNER);
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&a[..an]),
            RECONNECTED,
            1,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(calls.get(), 2);
    });
}

#[test]
fn mixed_batch_is_refused_before_callbacks_and_ordinary_read_delegates() {
    fixture(ControlModel::Direct, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            ControlModel::Direct,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| panic!("batch must not actuate");
        let names = [OPER, STATUS];
        let values = [BorrowedData::Boolean(true), BorrowedData::Boolean(true)];
        let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        });
        let mut value = [0; 256];
        let mut scratch = [0; 256];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut scratch)];
        let mut out = [0xa5; 512];
        assert_eq!(
            service.handle(
                model,
                1,
                request,
                &mut ControlDispatch {
                    association: OWNER,
                    now: 0,
                    max_response_bytes: 512,
                    policy: &mut policy,
                    handler: &mut handler,
                    value: &mut value,
                    candidates: &mut candidates
                },
                &mut out
            ),
            Err(ControlServiceError::RequestProfile)
        );
        assert_eq!(policy.calls, 0);
        assert_eq!(out, [0xa5; 512]);
        assert_eq!(
            dispatch(
                &mut service,
                model,
                STATUS,
                None,
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            )
            .unwrap(),
            None
        );
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                None,
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            )
            .unwrap(),
            None
        );
    });
}

#[test]
fn insufficient_retained_buffers_and_invalid_binding_refuse_before_actuator() {
    fixture(ControlModel::Direct, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, _) = buffers!();
        let mut info = [0; 1];
        let mut service = endpoint(
            ControlModel::Direct,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut a = [0; 256];
        let an = command(&mut a, true, 1, 0, 0);
        let mut out = [0xa5; 512];
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| panic!("capacity must be preflighted");
        assert!(matches!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&a[..an]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Capacity { .. })
        ));
        assert_eq!(policy.calls, 0);
        assert_eq!(out, [0xa5; 512]);
        let mut bad = binding(ControlModel::Direct);
        bad.oper_reference = "LD0/other";
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        assert!(matches!(
            CallerMmsControlService::new(
                bad,
                model,
                CallerControlObject::new(
                    ControlPolicy {
                        model: ControlModel::Direct,
                        ..Default::default()
                    },
                    &mut cv,
                    &mut origin
                ),
                ControlServiceBuffers {
                    selection: &mut selection,
                    accepted: &mut accepted,
                    information: &mut info
                },
                ControlServiceLimits::default(),
                ControlFailureProfile { error: -3 }
            ),
            Err(ControlServiceError::Schema)
        ));
    });
}

#[test]
fn service_owner_uses_original_workspace_and_peer_write_cannot_bypass_co() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut control = endpoint(
            ControlModel::DirectEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let mut slots = [];
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let mut policy = LocalPolicy;
        let mut staging = [0; 512];
        let mut scratch = [CallerMmsWriteBuffer::new(&mut staging)];
        let mut results = [WriteResult::Failure(0)];
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut scratch,
                write_results: &mut results,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        let mut a = [0; 256];
        let an = command(&mut a, true, 6, 0, 0);
        let value = decode_data_borrowed_with_limits(&a[..an], DataLimits::default()).unwrap();
        let names = [OPER];
        let values = [value];
        let request = BorrowedServerRequest {
            invoke_id: 2,
            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
                values: BorrowedDataValues::from_slice(&values),
            }),
        };
        let mut ordinary_out = [0xa5; 512];
        assert!(services.handle_service(request, &mut ordinary_out).is_err());
        assert_eq!(ordinary_out, [0xa5; 512]);
        let mut cp = Policy {
            allow: true,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut actuator = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut ctl = [0; 256];
        let mut unused = [];
        // Empty external candidates prove the service forwards its own original workspace.
        let mut d = ControlDispatch {
            association: OWNER,
            now: 0,
            max_response_bytes: 512,
            policy: &mut cp,
            handler: &mut actuator,
            value: &mut ctl,
            candidates: &mut unused,
        };
        services
            .handle_control_service(&mut control, request, &mut d, &mut ordinary_out)
            .unwrap()
            .unwrap();
        let names = [STATUS];
        let values = [BorrowedData::Boolean(true)];
        services
            .complete_control_service(
                &mut control,
                OWNER,
                6,
                CommandTermination::Success,
                BorrowedVariables::from_names(&names),
                BorrowedDataValues::from_slice(&values),
            )
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            model.get(STATUS).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
    });
}

#[test]
fn enhanced_oper_preflights_positive_report_names_before_actuation() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut limits = ControlServiceLimits::default();
        // LastApplError fits this identifier bound, while the original Oper name does not.
        limits.information.variables.max_identifier_length = b"LastApplError".len();
        let mut control = CallerMmsControlService::new(
            binding(ControlModel::DirectEnhanced),
            model,
            CallerControlObject::new(
                ControlPolicy {
                    model: ControlModel::DirectEnhanced,
                    ..Default::default()
                },
                &mut cv,
                &mut origin,
            ),
            ControlServiceBuffers {
                selection: &mut selection,
                accepted: &mut accepted,
                information: &mut info,
            },
            limits,
            ControlFailureProfile { error: -3 },
        )
        .unwrap();
        let before = model.get(OPER).unwrap().encoded().to_vec();
        let mut value = [0; 256];
        let length = command(&mut value, true, 7, 0, 0);
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut handler = |_: CallerControlOperation<'_>| {
            panic!("positive termination must be admissible before actuation")
        };
        let mut out = [0xa5; 512];
        assert!(matches!(
            dispatch(
                &mut control,
                model,
                OPER,
                Some(&value[..length]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Wire(_))
        ));
        assert_eq!(policy.calls, 0);
        assert_eq!(out, [0xa5; 512]);
        assert_eq!(control.state(), ControlState::Idle);
        assert_eq!(model.get(OPER).unwrap().encoded(), before);
    });
}

#[allow(
    dead_code,
    unused_imports,
    reason = "Reuse the shared complete MMS association fixture for one focused queue regression"
)]
mod wire_transport {
    include!("support/borrowed_mms.rs");

    #[test]
    fn failed_runner_admission_preserves_original_termination_then_sends_once() {
        super::fixture(super::ControlModel::DirectEnhanced, |model| {
            let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut control = super::endpoint(
                super::ControlModel::DirectEnhanced,
                model,
                &mut cv,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            let mut a = [0; 256];
            let an = super::command(&mut a, true, 8, 0, 0);
            let mut out = [0; 512];
            let mut policy = super::Policy {
                allow: true,
                calls: 0,
            };
            let calls = core::cell::Cell::new(0);
            let mut handler = |_: super::CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            super::dispatch(
                &mut control,
                model,
                super::OPER,
                Some(&a[..an]),
                super::OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut out,
            )
            .unwrap();
            control
                .complete(
                    model,
                    super::OWNER,
                    8,
                    super::CommandTermination::Success,
                    super::BorrowedVariables::from_names(&[]),
                    super::BorrowedDataValues::from_slice(&[]),
                    &mut [],
                )
                .unwrap();
            let retained = control.information(super::OWNER).unwrap().encoded.to_vec();
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let mut left = client(&mut ls, &mut lu, true);
            let mut right = server(&mut rs, &mut ru, true);
            assert!(
                control
                    .queue_information::<Infallible>(super::OWNER, &mut right)
                    .is_err()
            );
            assert_eq!(control.information(super::OWNER).unwrap().encoded, retained);
            connect(&mut left, &mut right, true);
            assert!(
                !control
                    .queue_information::<Infallible>(super::RECONNECTED, &mut right)
                    .unwrap()
            );
            assert!(
                control
                    .queue_information::<Infallible>(super::OWNER, &mut right)
                    .unwrap()
            );
            assert!(control.information(super::OWNER).is_none());
            assert!(
                !control
                    .queue_information::<Infallible>(super::OWNER, &mut right)
                    .unwrap()
            );
            let mut wire = drain(&mut right, 1);
            match event(&mut left, &mut wire) {
                BorrowedMmsEvent::Data(bytes) => assert_eq!(bytes, retained),
                other => panic!("{other:?}"),
            }
            assert_eq!(calls.get(), 1);
        });
    }
    #[test]
    fn grouped_output_retries_original_reports_fairly_then_delivers_each_once() {
        super::groups::with_group([super::ControlModel::DirectEnhanced; 2], |model, group| {
            use super::groups::{GroupPolicy, OPERS, complete, dispatch_group, payloads, write};
            let mut storage = [[0; 256]; 2];
            let lengths = payloads(&mut storage, 0);
            let values = [
                super::decode_data_borrowed_with_limits(
                    &storage[0][..lengths[0]],
                    super::DataLimits::default(),
                )
                .unwrap(),
                super::decode_data_borrowed_with_limits(
                    &storage[1][..lengths[1]],
                    super::DataLimits::default(),
                )
                .unwrap(),
            ];
            let mut policy = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = core::cell::Cell::new(0);
            let mut handler = |_: super::ObjectName<'_>, _: super::CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            dispatch_group(
                group,
                model,
                write(&OPERS, &values),
                super::OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut Vec::new(),
                &mut [0; 512],
            )
            .unwrap();
            complete(group, model, 0);
            complete(group, model, 1);
            let original0 = group
                .information_next(super::OWNER, 2)
                .unwrap()
                .encoded
                .to_vec();
            let original1 = group
                .information_next(super::OWNER, 2)
                .unwrap()
                .encoded
                .to_vec();
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let mut left = client(&mut ls, &mut lu, true);
            let mut right = server(&mut rs, &mut ru, true);
            assert!(
                group
                    .queue_information_next::<Infallible>(super::OWNER, 1, &mut right)
                    .is_err()
            );
            assert!(
                group
                    .queue_information_next::<Infallible>(super::OWNER, 1, &mut right)
                    .is_err()
            );
            assert_eq!(
                group.information_next(super::OWNER, 1).unwrap().encoded,
                original0
            );
            assert_eq!(
                group.information_next(super::OWNER, 1).unwrap().encoded,
                original1
            );
            connect(&mut left, &mut right, true);
            assert_eq!(
                group
                    .queue_information_next::<Infallible>(super::RECONNECTED, 2, &mut right)
                    .unwrap(),
                None
            );
            for (index, original) in [&original0, &original1].into_iter().enumerate() {
                assert_eq!(
                    group
                        .queue_information_next::<Infallible>(super::OWNER, 1, &mut right)
                        .unwrap(),
                    Some(index)
                );
                let mut wire = drain(&mut right, 1);
                match event(&mut left, &mut wire) {
                    BorrowedMmsEvent::Data(bytes) => assert_eq!(bytes, original),
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(
                group
                    .queue_information_next::<Infallible>(super::OWNER, 2, &mut right)
                    .unwrap(),
                None
            );
            assert_eq!(calls.get(), 2);
        });
    }
}

#[path = "caller_control_service/events.rs"]
mod events;
#[path = "caller_control_service/groups.rs"]
mod groups;
#[path = "caller_control_service/joint_reengineering.rs"]
mod joint_reengineering;
#[path = "caller_control_service/model_producers.rs"]
mod model_producers;
#[path = "caller_control_service/reengineering.rs"]
mod reengineering;

#[path = "caller_control_service/attributes.rs"]
mod attributes;
#[path = "caller_control_service/binding_plan.rs"]
mod binding_plan;
#[path = "caller_control_service/ied.rs"]
mod ied;
#[path = "caller_control_service/mixed.rs"]
mod mixed;
#[cfg(feature = "std")]
#[path = "caller_control_service/peer.rs"]
mod peer;
#[path = "caller_control_service/plan.rs"]
mod plan;
#[path = "caller_control_service/recovery.rs"]
mod recovery;

#[test]
fn duplicate_ctl_num_retains_owner_diagnostic_and_next_number_wraps() {
    let mode = ControlModel::Direct;
    fixture(mode, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut service = endpoint(
            mode,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let mut out = [0; 512];
        let mut bytes = [0; 256];
        let len = command(&mut bytes, true, 255, 0, 0);
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&bytes[..len]),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        let original = model.get(OPER).unwrap().encoded().to_vec();
        let len = command(&mut bytes, false, 255, 1, 0);
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..len]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::Control(
                ControlError::DuplicateControlNumber(255)
            ))
        );
        assert_eq!(model.get(OPER).unwrap().encoded(), original);
        assert_eq!(calls.get(), 1);
        assert!(service.information(OTHER).is_none());
        let report = service.information(OWNER).unwrap();
        let decoded =
            decode_information_report_borrowed(report.encoded, InformationReportLimits::default())
                .unwrap();
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            decoded.results.iter().next()
        else {
            panic!("expected LastApplError")
        };
        assert_eq!(
            fields.iter().next(),
            Some(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Oper"))
        );
        assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(255)));
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(26)));
        let token = report.token;
        let len = command(&mut bytes, false, 0, 2, 0);
        assert_eq!(
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..len]),
                OWNER,
                2,
                &mut policy,
                &mut handler,
                &mut out
            ),
            Err(ControlServiceError::PendingInformation)
        );
        service.acknowledge_information(token).unwrap();
        dispatch(
            &mut service,
            model,
            OPER,
            Some(&bytes[..len]),
            OWNER,
            2,
            &mut policy,
            &mut handler,
            &mut out,
        )
        .unwrap();
        assert_eq!(calls.get(), 2);
    });
}
