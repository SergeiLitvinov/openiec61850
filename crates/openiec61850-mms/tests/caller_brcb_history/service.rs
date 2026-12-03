//! Original service composition, stable reservations and reply-before-mutation admission.
use super::*;
use openiec61850_mms::{
    caller_ied::rcb::*, data::BorrowedDataValues, runner::BorrowedMmsRequest, variable_access::*,
};
pub(super) struct Permit;
impl CallerMmsRcbAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
    fn authorize_read_control(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbReference<'_>,
    ) -> bool {
        true
    }
    fn authorize_configuration(&mut self, _: CallerMmsRcbServiceContext) -> bool {
        true
    }
}
pub(super) fn serve(
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    history: &mut CallerBrcbReportRuntime<'_, '_>,
    context: CallerMmsRcbServiceContext,
    principal: CallerBrcbPrincipal,
    request: BorrowedServerRequest<'_>,
    out: &mut [u8],
) -> Result<usize, CallerMmsRcbServiceError> {
    let mut attributes = [CallerRcbAttribute::Buffered(BrcbAttribute::EntryId); 16];
    let mut commands = [CallerMmsReportCommand::Enable(false); 16];
    let mut results = [WriteResult::Success; 16];
    CallerMmsRcbService::new(
        runtime,
        CallerMmsRcbBinding {
            reference: CallerRcbReference::new("LD", "LLN0", "events", ReportClass::Buffered)
                .unwrap(),
            report_id: "buffered",
            data_set: "LD/LLN0$set",
            options: ReportOptions::from_wire(header(1).options).unwrap(),
            configuration_revision: 1,
        },
        context,
        CallerMmsRcbServiceWorkspace {
            attributes: &mut attributes,
            commands: &mut commands,
            results: &mut results,
        },
        &mut Permit,
        Default::default(),
    )
    .unwrap()
    .with_brcb_history(history, principal)?
    .handle_service(request, out)
}
pub(super) fn with_runtime(
    test: impl FnOnce(&mut CallerMmsReportRuntime<'_, '_, '_>, &mut CallerBrcbReportRuntime<'_, '_>),
) {
    let mut value_bytes = [0; 256];
    let mut slots = [CallerMmsReportChangeSlot::new(None, &mut value_bytes)];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut slots, 0, Default::default(), 1).unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        CallerMmsReportSampleConfig {
            class: ReportClass::Buffered,
            triggers: TriggerOptions::from_wire(0x7c).unwrap(),
            integrity_period: None,
        },
        0,
        changes,
    )
    .unwrap();
    let mut bytes = [[0; 2048]; 8];
    let mut records = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut history = CallerBrcbReportRuntime::new(
        CallerBrcbHistory::new(&mut records, 1, Default::default()).unwrap(),
    );
    test(&mut runtime, &mut history);
}
fn write<'a>(
    names: &'a [ObjectName<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: 1,
        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        }),
    }
}
const RESERVE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$BR$events$ResvTms",
};
const ENABLE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$BR$events$RptEna",
};
const ENTRY: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$BR$events$EntryID",
};
const PURGE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD",
    item_id: b"LLN0$BR$events$PurgeBuf",
};
#[test]
fn wire_reply_preflight_and_stable_principal_resume_preserve_original_history() {
    with_runtime(|runtime, history| {
        let context = CallerMmsRcbServiceContext {
            association: OWNER,
            now: 10,
        };
        let principal = CallerBrcbPrincipal::new(&[127, 0, 0, 1]).unwrap();
        let first = history
            .append(
                header(1),
                &[0; 6],
                &[member(0, BorrowedData::Boolean(true))],
                &mut [0],
            )
            .unwrap();
        let mut tiny = [0xa5; 1];
        assert!(
            serve(
                runtime,
                history,
                context,
                principal,
                write(
                    &[RESERVE, PURGE],
                    &[BorrowedData::Integer(1), BorrowedData::Boolean(true)]
                ),
                &mut tiny
            )
            .is_err()
        );
        assert_eq!(tiny, [0xa5]);
        assert_eq!(history.history().len(), 1);
        assert!(runtime.owner().is_none());
        let mut out = [0; 2048];
        serve(
            runtime,
            history,
            context,
            principal,
            write(
                &[RESERVE, ENABLE],
                &[BorrowedData::Integer(1), BorrowedData::Boolean(true)],
            ),
            &mut out,
        )
        .unwrap();
        assert!(history.enabled());
        runtime.disconnect(OWNER, 20).unwrap();
        history.disconnect(OWNER, 20).unwrap();
        let next = CallerMmsRcbServiceContext {
            association: CallerMmsReportAssociation {
                generation: 2,
                ..OWNER
            },
            now: 30,
        };
        let wrong = CallerBrcbPrincipal::new(&[127, 0, 0, 2]).unwrap();
        assert!(
            serve(
                runtime,
                history,
                next,
                wrong,
                write(&[ENABLE], &[BorrowedData::Boolean(true)]),
                &mut out
            )
            .is_err()
        );
        serve(
            runtime,
            history,
            next,
            principal,
            write(
                &[ENTRY, ENABLE],
                &[
                    BorrowedData::OctetString(&first),
                    BorrowedData::Boolean(true),
                ],
            ),
            &mut out,
        )
        .unwrap();
        assert!(history.enabled());
        assert_eq!(runtime.owner(), Some(next.association));
        let names = [ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$events",
        }];
        let size = serve(
            runtime,
            history,
            next,
            principal,
            BorrowedServerRequest {
                invoke_id: 2,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                    specification_with_result: false,
                }),
            },
            &mut out,
        )
        .unwrap();
        let response = decode_read_response_borrowed(&out[..size]).unwrap().1;
        let BorrowedAccessResult::Success(BorrowedData::Structure(fields)) =
            response.iter().next().unwrap()
        else {
            panic!("parent")
        };
        assert_eq!(fields.len(), 15);
    });
}
#[test]
fn late_bad_resume_rolls_back_purge_and_expiry_releases_original_principal() {
    with_runtime(|runtime, history| {
        let principal = CallerBrcbPrincipal::new(b"owner").unwrap();
        history
            .append(
                header(1),
                &[0; 6],
                &[member(0, BorrowedData::Boolean(true))],
                &mut [0],
            )
            .unwrap();
        let mut out = [0; 2048];
        let context = CallerMmsRcbServiceContext {
            association: OWNER,
            now: 0,
        };
        assert!(
            serve(
                runtime,
                history,
                context,
                principal,
                write(
                    &[RESERVE, PURGE, ENTRY],
                    &[
                        BorrowedData::Integer(1),
                        BorrowedData::Boolean(true),
                        BorrowedData::OctetString(&99u64.to_be_bytes())
                    ]
                ),
                &mut out
            )
            .is_err()
        );
        assert_eq!(history.history().len(), 1);
        assert!(runtime.owner().is_none());
        serve(
            runtime,
            history,
            context,
            principal,
            write(&[RESERVE], &[BorrowedData::Integer(1)]),
            &mut out,
        )
        .unwrap();
        runtime.disconnect(OWNER, 10).unwrap();
        history.disconnect(OWNER, 10).unwrap();
        let context = CallerMmsRcbServiceContext {
            association: CallerMmsReportAssociation {
                id: 2,
                generation: 1,
            },
            now: 1010,
        };
        serve(
            runtime,
            history,
            context,
            CallerBrcbPrincipal::new(b"new").unwrap(),
            write(&[ENABLE], &[BorrowedData::Boolean(true)]),
            &mut out,
        )
        .unwrap();
        assert_eq!(history.history().len(), 1);
    });
}

#[test]
fn original_buftm_and_gi_causes_commit_only_after_successful_history_admission() {
    with_runtime(|capture, history| {
        let name = ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"input",
        };
        let schema =
            openiec61850_mms::variable_access::type_description::BorrowedTypeDescription::Boolean;
        let mut retained = [0; 16];
        retained[..3].copy_from_slice(&[0x83, 1, 0]);
        let mut rows = [CallerMmsVariable::new(
            name,
            CallerMmsValue::attach(
                &mut retained,
                3,
                Some(
                    openiec61850_mms::variable_access::type_description::BorrowedType::from_node(
                        &schema,
                    ),
                ),
                Default::default(),
                Default::default(),
            )
            .unwrap(),
            true,
        )];
        let mut model = CallerMmsModel::attach(&mut rows, Default::default()).unwrap();
        capture.reserve(OWNER).unwrap();
        capture.enable(OWNER, 0).unwrap();
        let mut candidate = [0; 16];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
        let names = [name];
        let values = [BorrowedData::Boolean(true)];
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_names(&names),
                BorrowedDataValues::from_slice(&values),
                Default::default(),
                &mut candidates,
            )
            .unwrap();
        let mapping = CallerMmsReportMemberMapping {
            index: 0,
            source: 0,
            selection: None,
            reference: None,
            reason: None,
        };
        let bindings = [CallerMmsEventBinding {
            member: mapping,
            declaration: TriggerOptions::from_wire(0x40).unwrap(),
            updated: true,
        }];
        let (mut old, mut final_value, mut encoded) = ([0; 16], [0; 16], [0; 16]);
        let mut final_values = [CallerMmsWriteBuffer::new(&mut encoded)];
        capture
            .stage_detected_changes(
                5,
                prepared,
                CallerMmsReportEventStaging {
                    bindings: &bindings,
                    members: &mut [mapping],
                    previous: &mut old,
                    candidate: &mut final_value,
                    values: &mut final_values,
                    projection: Default::default(),
                },
                None,
            )
            .unwrap();
        assert_eq!(
            model.get(name).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
        let mut short = [0; 8];
        let mut slots = [CallerBrcbHistorySlot::new(&mut short)];
        let mut refused = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap(),
        );
        let CallerMmsReportRuntimeWork::Buffered(turn) = capture.prepare_next(OWNER, 5).unwrap()
        else {
            panic!("change turn")
        };
        assert!(
            turn.capture_history::<1>(&mut refused, header(1), &[0, 0, 0, 5, 0, 0], &mut [0])
                .is_err()
        );
        assert_eq!(capture.changes().pending_count(), 1);
        assert_eq!(capture.clock().sequence(), 0);
        assert!(refused.history().is_empty());
        let CallerMmsReportRuntimeWork::Buffered(turn) = capture.prepare_next(OWNER, 5).unwrap()
        else {
            panic!("retry change turn")
        };
        // N is an admission ceiling, not an allocated member array, even for usize::MAX.
        turn.capture_history::<{ usize::MAX }>(history, header(1), &[0, 0, 0, 5, 0, 0], &mut [0])
            .unwrap();
        assert_eq!(capture.changes().pending_count(), 0);
        assert_eq!(capture.clock().sequence(), 1);
        capture.request_general_interrogation(OWNER, 10).unwrap();
        let CallerMmsReportRuntimeWork::Snapshot(turn) = capture.prepare_next(OWNER, 10).unwrap()
        else {
            panic!("GI turn")
        };
        assert!(
            turn.capture_history(
                history,
                header(1),
                &[0, 0, 0, 10, 0, 0],
                &[member(0, BorrowedData::Boolean(true))],
                &mut [0]
            )
            .is_err()
        );
        assert_eq!(capture.clock().sequence(), 1);
        let CallerMmsReportRuntimeWork::Snapshot(turn) = capture.prepare_next(OWNER, 10).unwrap()
        else {
            panic!("retry GI turn")
        };
        let mut current = member(0, BorrowedData::Boolean(true));
        current.reason = Some(turn.reason());
        turn.capture_history(
            history,
            header(1),
            &[0, 0, 0, 10, 0, 0],
            &[current],
            &mut [0],
        )
        .unwrap();
        assert_eq!(capture.clock().sequence(), 2);
        assert_eq!(history.history().len(), 2);
    });
}
