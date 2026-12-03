//! Retained scalar configuration, engineering quiescence and original report options.
use super::super::{
    changes::{accumulate, buffer_plan, flush, mappings, with_write},
    runtime::with_runtime,
};
use super::*;
fn config_values() -> [BorrowedData<'static>; 7] {
    [
        BorrowedData::Boolean(true),
        BorrowedData::Unsigned(5),
        BorrowedData::Unsigned(20),
        BorrowedData::BitString(openiec61850_mms::BitString {
            unused_bits: 2,
            bytes: &[0x6c],
        }),
        BorrowedData::BitString(openiec61850_mms::BitString {
            unused_bits: 6,
            bytes: &[0x50, 0],
        }),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
    ]
}
fn config_attributes() -> [CallerRcbAttribute; 7] {
    [
        UrcbAttribute::Reserved,
        UrcbAttribute::BufferTime,
        UrcbAttribute::IntegrityPeriod,
        UrcbAttribute::TriggerOptions,
        UrcbAttribute::OptionalFields,
        UrcbAttribute::ReportEnabled,
        UrcbAttribute::GeneralInterrogation,
    ]
    .map(ur)
}
fn options() -> ReportOptions {
    ReportOptions::from_wire([0x50, 0]).unwrap()
}
fn configure_commands() -> [CallerMmsReportCommand; 4] {
    [
        CallerMmsReportCommand::BufferTime(5),
        CallerMmsReportCommand::IntegrityPeriod(20),
        CallerMmsReportCommand::TriggerOptions(TriggerOptions::from_wire(0x6c).unwrap()),
        CallerMmsReportCommand::ReportOptions(options()),
    ]
}
#[test]
fn configuration_ack_preflight_atomic_enable_and_live_scalar_readback() {
    fixture_service_with_configuration(ReportClass::Unbuffered, None, true, |service, calls| {
        let mut storage = [[0; 64]; 7];
        let names = names(ReportClass::Unbuffered, config_attributes(), &mut storage);
        let values = config_values();
        let request = write(&names, &values);
        let mut ack = [0; 128];
        let required =
            encode_write_response_into(129, &[WriteResult::Success; 7], &mut ack).unwrap();
        for capacity in 0..required {
            let mut output = [0xa5; 128];
            assert!(
                service
                    .handle_service(request, &mut output[..capacity])
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(service.runtime().clock().report_options(), None);
            assert_eq!(service.runtime().owner(), None);
        }
        let BorrowedMmsRequest::Write(payload) = request.value else {
            panic!()
        };
        let mut input = [0; 512];
        let n = encode_write_request_into(129, payload, &mut input).unwrap();
        let mut output = [0xa5; 512];
        let n = service
            .adapter()
            .handle_pdu(&input[..n], &mut output)
            .unwrap();
        assert_eq!(&output[..n], &ack[..required]);
        assert_eq!(calls.get(), 9);
        assert_eq!(service.runtime().owner(), Some(OWNER));
        assert!(service.runtime().clock().is_enabled());
        assert_eq!(service.runtime().changes().buffer_time(), 5);
        assert_eq!(
            service.runtime().clock().config().integrity_period,
            Some(20)
        );
        assert_eq!(
            service.runtime().clock().config().triggers.wire_byte(),
            0x6c
        );
        assert_eq!(service.runtime().clock().report_options(), Some(options()));
        let mut storage = [[0; 64]; 4];
        let names = super::names(
            ReportClass::Unbuffered,
            [
                ur(UrcbAttribute::BufferTime),
                ur(UrcbAttribute::IntegrityPeriod),
                ur(UrcbAttribute::TriggerOptions),
                ur(UrcbAttribute::OptionalFields),
            ],
            &mut storage,
        );
        let read = BorrowedServerRequest {
            invoke_id: 130,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            }),
        };
        let n = service.handle_service(read, &mut output).unwrap();
        let (id, results) = decode_read_response_borrowed(&output[..n]).unwrap();
        assert_eq!(id, 130);
        assert_eq!(
            results.iter().collect::<Vec<_>>(),
            [
                BorrowedAccessResult::Success(values[1]),
                BorrowedAccessResult::Success(values[2]),
                BorrowedAccessResult::Success(values[3]),
                BorrowedAccessResult::Success(values[4]),
            ]
        );
    });
}
#[test]
fn malformed_late_configuration_active_order_and_external_quiescence_refuse_atomically() {
    for failure in 0..7 {
        fixture_service_with_configuration(
            ReportClass::Unbuffered,
            (failure == 6).then_some(4),
            failure != 5,
            |service, calls| {
                let mut attrs = config_attributes();
                let mut values = config_values();
                match failure {
                    0 => values[4] = BorrowedData::Unsigned(0),
                    1 => {
                        values[3] = BorrowedData::BitString(openiec61850_mms::BitString {
                            unused_bits: 2,
                            bytes: &[0x80],
                        });
                    }
                    2 => {
                        values[4] = BorrowedData::BitString(openiec61850_mms::BitString {
                            unused_bits: 5,
                            bytes: &[0x50, 0],
                        });
                    }
                    3 => {
                        attrs[6] = ur(UrcbAttribute::BufferTime);
                        values[6] = BorrowedData::Unsigned(9);
                    }
                    4 => service.set_context(CallerMmsRcbServiceContext {
                        association: OWNER,
                        now: u64::MAX,
                    }),
                    _ => {}
                }
                let mut storage = [[0; 64]; 7];
                let names = names(ReportClass::Unbuffered, attrs, &mut storage);
                let mut output = [0xa5; 128];
                let result = service.handle_service(write(&names, &values), &mut output);
                assert!(result.is_err(), "failure {failure}");
                if failure == 5 {
                    assert_eq!(result, Err(CallerMmsRcbServiceError::Quiescence));
                }
                if failure < 3 {
                    assert_eq!(calls.get(), 0);
                }
                assert_eq!(output, [0xa5; 128]);
                assert_eq!(service.runtime().owner(), None);
                assert!(!service.runtime().clock().is_enabled());
                assert_eq!(
                    service.runtime().clock().config().integrity_period,
                    Some(10)
                );
                assert_eq!(
                    service.runtime().clock().config().triggers.wire_byte(),
                    0x7c
                );
                assert_eq!(service.runtime().clock().report_options(), None);
                assert_eq!(service.runtime().changes().buffer_time(), 1);
            },
        );
    }
}
#[test]
fn buffered_pending_window_requires_explicit_local_discard_and_all_commands_remain_abortable() {
    fixture(true, |model| {
        with_runtime(ReportClass::Buffered, 1, |runtime| {
            runtime.reserve(OWNER).unwrap();
            runtime.enable(OWNER, 0).unwrap();
            super::super::runtime::stage(runtime, model, 1, [10, 20], None).unwrap();
            runtime.disable(OWNER, 1).unwrap();
            assert!(matches!(
                runtime.prepare_control(OWNER, &configure_commands(), 1, 4),
                Err(CallerMmsReportRuntimeError::PendingChanges)
            ));
            assert_eq!(runtime.changes().pending_count(), 2);
            let cfg = configure_commands();
            let commands = [
                CallerMmsReportCommand::DiscardChanges,
                cfg[0],
                cfg[1],
                cfg[2],
                cfg[3],
                CallerMmsReportCommand::Enable(true),
            ];
            drop(runtime.prepare_control(OWNER, &commands, 1, 6).unwrap());
            assert_eq!(runtime.changes().pending_count(), 2);
            assert_eq!(runtime.changes().buffer_time(), 1);
            assert_eq!(runtime.clock().report_options(), None);
            let mut late_failure = commands.to_vec();
            late_failure.push(CallerMmsReportCommand::Reserve(false));
            assert!(runtime.prepare_control(OWNER, &late_failure, 1, 7).is_err());
            assert_eq!(runtime.changes().pending_count(), 2);
            runtime
                .prepare_control(OWNER, &commands, 1, 6)
                .unwrap()
                .commit();
            assert_eq!(runtime.changes().pending_count(), 0);
            assert_eq!(runtime.changes().buffer_time(), 5);
            assert_eq!(runtime.clock().report_options(), Some(options()));
            assert_eq!(runtime.wake_at(), Some(21));
            assert_eq!(runtime.clock().sequence(), 9);
        });
    });
}
#[test]
fn configured_options_survive_endpoint_recreation_and_reference_admission_uses_complete_dataset() {
    let mut value = [0; 64];
    let mut slots = [CallerMmsReportChangeSlot::new(None, &mut value)];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 1).unwrap();
    let mut runtime =
        CallerMmsReportRuntime::new(config(ReportClass::Unbuffered, 0x7c, Some(10)), 9, changes)
            .unwrap();
    runtime.reserve(OWNER).unwrap();
    let invalid = [
        CallerMmsReportCommand::BufferTime(5),
        CallerMmsReportCommand::ReportOptions(ReportOptions::from_wire([0x54, 0]).unwrap()),
    ];
    assert!(matches!(
        runtime.prepare_control(OWNER, &invalid, 0, 2),
        Err(CallerMmsReportRuntimeError::References)
    ));
    assert_eq!(runtime.changes().buffer_time(), 1);
    runtime
        .prepare_control(OWNER, &configure_commands(), 0, 4)
        .unwrap()
        .commit();
    for _ in 0..2 {
        let calls = Cell::new(0);
        let mut policy = Policy {
            calls: &calls,
            deny: None,
            configuration: false,
        };
        let mut attrs = [ur(UrcbAttribute::ReportId); 2];
        let mut commands = [CallerMmsReportCommand::Enable(false); 2];
        let mut results = [WriteResult::Success; 2];
        let mut endpoint = CallerMmsRcbService::new(
            &mut runtime,
            binding(ReportClass::Unbuffered),
            CallerMmsRcbServiceContext {
                association: OWNER,
                now: 0,
            },
            CallerMmsRcbServiceWorkspace {
                attributes: &mut attrs,
                commands: &mut commands,
                results: &mut results,
            },
            &mut policy,
            ServerServiceLimits::default(),
        )
        .unwrap();
        let mut storage = [[0; 64]; 2];
        let names = names(
            ReportClass::Unbuffered,
            [
                ur(UrcbAttribute::OptionalFields),
                ur(UrcbAttribute::TriggerOptions),
            ],
            &mut storage,
        );
        let request = BorrowedServerRequest {
            invoke_id: 1,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            }),
        };
        let mut output = [0; 128];
        let length = endpoint.handle_service(request, &mut output).unwrap();
        let (_, values) = decode_read_response_borrowed(&output[..length]).unwrap();
        assert_eq!(
            values.iter().collect::<Vec<_>>(),
            [
                BorrowedAccessResult::Success(BorrowedData::BitString(
                    openiec61850_mms::BitString {
                        unused_bits: 6,
                        bytes: &[0x50, 0]
                    }
                )),
                BorrowedAccessResult::Success(BorrowedData::BitString(
                    openiec61850_mms::BitString {
                        unused_bits: 2,
                        bytes: &[0x6c]
                    }
                ))
            ]
        );
    }
}
#[test]
fn configured_options_apply_to_headers_and_stale_snapshot_candidate_and_buffer_plans_are_refused() {
    for path in 0..3 {
        fixture(true, |model| {
            with_runtime(ReportClass::Unbuffered, 1, |runtime| {
                runtime.reserve(OWNER).unwrap();
                runtime
                    .prepare_control(OWNER, &configure_commands(), 0, 4)
                    .unwrap()
                    .commit();
                runtime.enable(OWNER, 0).unwrap();
                let mut clock = runtime.clock().clone();
                let mut bytes = [[0; 256]; 2];
                let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
                let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, 1).unwrap();
                if path == 0 {
                    clock.request_general_interrogation(0).unwrap();
                    let sample = clock.prepare(0).unwrap().unwrap();
                    assert_eq!(sample.header(header()).options, [0x50, 0]);
                    let members = members();
                    let mut plans = [plan(&sample, &members)];
                    plans[0].header.options = [0x54, 0];
                    assert!(matches!(
                        publish(sample, model, &mut queue, &plans, 0),
                        Err(CallerMmsReportSampleError::Plan(_))
                    ));
                    let sample = clock.prepare(0).unwrap().unwrap();
                    let plans = [plan(&sample, &members)];
                    publish(sample, model, &mut queue, &plans, 0).unwrap();
                    assert_eq!(clock.sequence(), 10);
                } else if path == 1 {
                    let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
                    with_write(model, [10, 20], |prepared| {
                        let turn = clock.prepare_changes(0).unwrap().unwrap();
                        let maps = mappings();
                        let mut h = turn.header(header());
                        assert_eq!(h.options, [0x50, 0]);
                        h.options = [0x54, 0];
                        let plans = [CallerMmsCandidateReportPlan {
                            header: h,
                            members: &maps,
                            not_before: 0,
                            deadline: 100,
                        }];
                        let mut values_bytes = [[0; 64]; 2];
                        let mut values = values_bytes
                            .each_mut()
                            .map(|b| CallerMmsWriteBuffer::new(b));
                        let mut packet = [0; 256];
                        assert!(matches!(
                            turn.publish_candidate_reports(
                                prepared,
                                CallerMmsCandidatePublication {
                                    outbox: &mut queue,
                                    plans: &plans,
                                    projection: CallerMmsReadLimits::default(),
                                    encoding: CallerIedReportEncodeLimits::default(),
                                    values: &mut values,
                                    packets: &mut [CallerMmsWriteBuffer::new(&mut packet)],
                                    inclusion: &mut [0],
                                    lengths: &mut [0],
                                    now: 0,
                                },
                                None
                            ),
                            Err(CallerMmsReportSampleError::Plan(_))
                        ));
                    });
                    assert_eq!(
                        NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                        before
                    );
                    assert!(queue.is_empty());
                    assert_eq!(clock.sequence(), 9);
                } else {
                    let mut a = [0; 64];
                    let mut b = [0; 64];
                    let mut slots = [
                        CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
                        CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
                    ];
                    let mut buffer = CallerMmsReportChangeBuffer::attach(
                        &mut slots,
                        0,
                        DataLimits::default(),
                        2,
                    )
                    .unwrap();
                    with_write(model, [10, 20], |prepared| {
                        accumulate(
                            clock.prepare_changes(0).unwrap().unwrap(),
                            prepared,
                            &mut buffer,
                            &mappings(),
                            None,
                        )
                        .unwrap()
                    });
                    let turn = clock.prepare_changes(0).unwrap().unwrap();
                    let mut plans = [buffer_plan(&turn, header())];
                    plans[0].header.options = [0x54, 0];
                    assert!(matches!(
                        flush(turn, &mut buffer, &mut queue, &plans, 0),
                        Err(CallerMmsReportSampleError::Plan(_))
                    ));
                    assert_eq!(buffer.pending_count(), 2);
                    assert_eq!(clock.sequence(), 9);
                    let turn = clock.prepare_changes(0).unwrap().unwrap();
                    let plans = [buffer_plan(&turn, header())];
                    flush(turn, &mut buffer, &mut queue, &plans, 0).unwrap();
                    assert_eq!(buffer.pending_count(), 0);
                    assert_eq!(clock.sequence(), 10);
                }
            });
        });
    }
}
