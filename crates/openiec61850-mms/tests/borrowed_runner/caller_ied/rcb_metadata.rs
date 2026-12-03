//! Fragmented original-owner guarded metadata and retained reports, through the shared core.
use super::*;
use core::cell::Cell;
use openiec61850_mms::caller_ied::{rcb::*, report::*, settings::*};
struct Lease {
    version: Cell<u64>,
    live: Cell<bool>,
}
impl CallerSettingEngineeringGuard for Lease {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        self.live.get().then_some(CallerSettingEngineeringEvidence {
            association_epoch: 37,
            model_version: self.version.get(),
        })
    }
}
fn binding(lease: &Lease) -> CallerSettingEngineeringBinding<'_> {
    CallerSettingEngineeringBinding::new(
        lease,
        CallerSettingEngineeringEvidence {
            association_epoch: 37,
            model_version: 7,
        },
    )
}
fn capture_request(
    session: &mut CallerRcbSubscription<'_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    class: ReportClass,
) {
    let phase = session.metadata_capture().unwrap().phase();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(peer, &mut capture.0) else {
        panic!();
    };
    if phase == CallerRcbMetadataPhase::Members {
        let (actual, name) = decode_get_named_variable_list_attributes_request_borrowed(
            data,
            VariableAccessLimits::default(),
        )
        .unwrap();
        assert_eq!(actual, id);
        assert_eq!(
            name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"LLN0$events"
            }
        );
    } else {
        let (actual, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(vars) = request.variables else {
            panic!();
        };
        let suffix = match phase {
            CallerRcbMetadataPhase::ReportId => "RptID",
            CallerRcbMetadataPhase::DataSet => "DatSet",
            CallerRcbMetadataPhase::ConfigurationRevision => "ConfRev",
            _ => panic!(),
        };
        let item = format!(
            "LLN0${}$events${suffix}",
            if class == ReportClass::Unbuffered {
                "RP"
            } else {
                "BR"
            }
        );
        assert_eq!(vars.len(), 1);
        assert_eq!(
            vars.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: item.as_bytes()
            }
        );
    }
}
fn reply(
    session: &mut CallerRcbSubscription<'_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    wrong: bool,
) {
    let mut bytes = [0; 512];
    let n = if session.metadata_capture().unwrap().phase() == CallerRcbMetadataPhase::Members {
        let vars = [BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"value"),
            alternate_access: None,
        }; 2];
        encode_get_named_variable_list_attributes_response_into(
            id,
            BorrowedNamedVariableListAttributes {
                deletable: false,
                variables: BorrowedVariables::from_slice(&vars),
            },
            VariableAccessLimits::default(),
            &mut bytes,
        )
        .unwrap()
    } else {
        let value = match session.metadata_capture().unwrap().phase() {
            CallerRcbMetadataPhase::ReportId => BorrowedData::VisibleString(b"events"),
            CallerRcbMetadataPhase::DataSet => BorrowedData::VisibleString(b"LD0/LLN0$events"),
            CallerRcbMetadataPhase::ConfigurationRevision => BorrowedData::Unsigned(9),
            _ => panic!(),
        };
        let values = [BorrowedAccessResult::Success(value); 2];
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values[..if wrong { 2 } else { 1 }]),
            &mut bytes,
        )
        .unwrap()
    };
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    let mut wire = drain(peer, 1);
    loop {
        if session
            .poll_next(&mut wire, context())
            .unwrap()
            .event
            .is_some()
        {
            break;
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Original guarded source, complete metadata and retained publication are one ownership fixture"
)]
fn guarded_urcb_and_brcb_metadata_handoff_retains_original_client_and_revokes_source() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        for revoke in [false, true] {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let mut item = [0; 64];
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let reference = CallerRcbReference::new("LD0", "LLN0", "events", class).unwrap();
            let lease = Lease {
                version: Cell::new(7),
                live: Cell::new(true),
            };
            let buffered = CallerBrcbConfig {
                common: urcb_config(),
                reservation_seconds: Some(-1),
                start: CallerBrcbStart::Resume([7; 8]),
            };
            let mut session = if class == ReportClass::Unbuffered {
                CallerRcbSubscription::new(client, reference, urcb_config(), 50).unwrap()
            } else {
                CallerRcbSubscription::new_buffered(client, reference, buffered, 50).unwrap()
            };
            session.bind_engineering(binding(&lease)).unwrap();
            while session.phase() != CallerRcbPhase::Active {
                if class == ReportClass::Unbuffered {
                    urcb_step(&mut session, &mut right, false).unwrap();
                } else {
                    brcb_step(&mut session, &mut right, buffered, false).unwrap();
                }
            }
            session
                .begin_metadata(
                    1,
                    60,
                    CallerRcbMetadataLimits {
                        maximum_members: 2,
                        maximum_response_bytes: 2048,
                    },
                )
                .unwrap();
            let mut original_bytes = 0;
            for phase in [
                CallerRcbMetadataPhase::ReportId,
                CallerRcbMetadataPhase::DataSet,
                CallerRcbMetadataPhase::ConfigurationRevision,
                CallerRcbMetadataPhase::Members,
            ] {
                assert_eq!(session.metadata_capture().unwrap().phase(), phase);
                let id = session.advance_metadata::<Infallible>(1).unwrap();
                assert!(session.advance_metadata::<Infallible>(1).is_err());
                assert!(session.begin_gi(70).is_err());
                capture_request(&mut session, &mut right, id, class);
                if phase == CallerRcbMetadataPhase::ReportId {
                    reply(&mut session, &mut right, id + 1, true);
                    assert_eq!(
                        session.accept_metadata_response::<Infallible>(
                            1,
                            MmsResponseLimits::default()
                        ),
                        Err(CallerRcbLifecycleError::Metadata(
                            CallerRcbMetadataError::Response
                        ))
                    );
                    assert_eq!(session.metadata_capture().unwrap().pending(), Some(id));
                    assert_eq!(session.client().mms().pending_count(), 1);
                }
                reply(&mut session, &mut right, id, false);
                session
                    .accept_metadata_response::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap();
                assert!(
                    session
                        .metadata_capture()
                        .unwrap()
                        .accepted_response_bytes()
                        > original_bytes
                );
                original_bytes = session
                    .metadata_capture()
                    .unwrap()
                    .accepted_response_bytes();
            }
            assert_eq!(
                session.observed_metadata::<Infallible>().unwrap(),
                CallerRcbReportMetadata {
                    configuration_revision: 9,
                    member_count: 2
                }
            );
            let mut retained = [[0; 256]; 2];
            let mut slots = retained
                .each_mut()
                .map(|bytes| CallerReportSegmentSlot::new(bytes));
            let mut members = [CallerReportMemberSlot::EMPTY; 2];
            let assembler = CallerReportAssembler::new(
                &mut slots,
                &mut members,
                class,
                CallerReportAssemblyLimits {
                    envelope: InformationReportLimits {
                        max_pdu_size: 256,
                        ..Default::default()
                    },
                    max_segments: 2,
                    max_segment_bytes: 256,
                    max_total_bytes: 512,
                    max_members: 2,
                },
            )
            .unwrap();
            let (mut last_id, mut last_set) = ([0; 129], [0; 129]);
            let tracker = CallerReportTracker::new(&mut last_id, &mut last_set).unwrap();
            let Ok(mut reports) = session.into_report_stream(assembler, tracker) else {
                panic!();
            };
            reports.begin_gi(70).unwrap();
            let id = reports.advance::<Infallible>(1).unwrap().unwrap();
            let mut capture = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            loop {
                if reports
                    .poll_next(&mut capture, context())
                    .unwrap()
                    .io
                    .transmit
                    == TpktTransmitStatus::Idle
                {
                    break;
                }
            }
            assert!(matches!(
                event(&mut right, &mut capture.0),
                BorrowedMmsEvent::Data(_)
            ));
            let mut bytes = [0; 256];
            for (sub, now, deadline) in [(0, 10, 20), (0, 21, 30), (1, 22, 30)] {
                let ok = BorrowedAccessResult::Success;
                let inclusion = [if sub == 0 { 0x80 } else { 0x40 }];
                let fields = [
                    ok(BorrowedData::VisibleString(b"events")),
                    ok(BorrowedData::BitString(openiec61850_mms::BitString {
                        unused_bits: 6,
                        bytes: &[0x48, 0xc0],
                    })),
                    ok(BorrowedData::Unsigned(1)),
                    ok(BorrowedData::VisibleString(b"LD0/LLN0$events")),
                    ok(BorrowedData::Unsigned(9)),
                    ok(BorrowedData::Unsigned(sub)),
                    ok(BorrowedData::Boolean(sub == 0)),
                    ok(BorrowedData::BitString(openiec61850_mms::BitString {
                        unused_bits: 6,
                        bytes: &inclusion,
                    })),
                    ok(BorrowedData::Boolean(true)),
                ];
                let n = encode_information_report_into(
                    BorrowedInformationReport {
                        variables: BorrowedVariableAccess::VariableListName(
                            ObjectName::VmdSpecific(b"RPT"),
                        ),
                        results: BorrowedAccessResults::from_slice(&fields),
                    },
                    InformationReportLimits::default(),
                    &mut bytes,
                )
                .unwrap();
                right.queue_data::<Infallible>(&bytes[..n]).unwrap();
                let mut wire = drain(&mut right, 1);
                loop {
                    if reports
                        .poll_next(&mut wire, context())
                        .unwrap()
                        .event
                        .is_some()
                    {
                        break;
                    }
                }
                let delivery = reports
                    .accept_report_with_deadline::<Infallible>(now, deadline)
                    .unwrap();
                assert_eq!(reports.subscription().pending(), Some(id));
                if sub == 0 {
                    assert_eq!(delivery, CallerReportDelivery::Partial);
                    assert!(reports.complete::<Infallible>().unwrap().is_none());
                    assert_eq!(
                        reports.partial_deadline::<Infallible>().unwrap(),
                        Some(deadline)
                    );
                    assert!(reports.accept_report::<Infallible>().is_err());
                    if now == 10 {
                        assert!(reports.expire_partial::<Infallible>(9).is_err());
                        assert!(reports.expire_partial::<Infallible>(20).unwrap());
                        assert_eq!(reports.partial_deadline::<Infallible>().unwrap(), None);
                    }
                } else {
                    assert!(matches!(delivery, CallerReportDelivery::Complete(_)));
                    assert!(!reports.expire_partial::<Infallible>(30).unwrap());
                }
            }
            assert_eq!(reports.subscription().pending(), Some(id));
            let snapshot = reports.complete::<Infallible>().unwrap().unwrap();
            assert_eq!(snapshot.segment(0).unwrap().configuration_revision, Some(9));
            assert_eq!(snapshot.members().len(), 2);
            let n = encode_write_response_into(id, &[WriteResult::Success], &mut bytes).unwrap();
            right.queue_data::<Infallible>(&bytes[..n]).unwrap();
            let mut wire = drain(&mut right, 1);
            loop {
                if reports
                    .poll_next(&mut wire, context())
                    .unwrap()
                    .event
                    .is_some()
                {
                    break;
                }
            }
            assert_eq!(
                reports
                    .accept_response::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap(),
                CallerRcbPhase::Active
            );
            if revoke {
                lease.version.set(8);
                assert!(reports.complete::<Infallible>().is_err());
                lease.version.set(7);
                assert!(reports.complete::<Infallible>().is_err());
            } else {
                reports.begin_unsubscribe(80).unwrap();
                assert!(reports.complete::<Infallible>().is_err());
            }
            reports.cancel::<Infallible>().unwrap();
            let (session, _, _) = reports.into_parts();
            let (client, recovery) = session.into_recovery();
            assert!(recovery.mutation_possible && recovery.lease_possible);
            assert_eq!(client.mms().pending_count(), 0);
        }
    }
}
#[test]
fn guarded_capture_deadline_and_lease_loss_keep_original_pending_id_for_explicit_cancel() {
    for (lose_lease, shorten_deadline) in [(false, false), (true, false), (false, true)] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0; 64];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let lease = Lease {
            version: Cell::new(7),
            live: Cell::new(true),
        };
        let mut session = CallerRcbSubscription::new(
            client,
            CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap(),
            urcb_config(),
            50,
        )
        .unwrap();
        session.bind_engineering(binding(&lease)).unwrap();
        while session.phase() != CallerRcbPhase::Active {
            urcb_step(&mut session, &mut right, false).unwrap();
        }
        session
            .begin_metadata(
                1,
                2,
                CallerRcbMetadataLimits {
                    maximum_members: 2,
                    maximum_response_bytes: 2048,
                },
            )
            .unwrap();
        let id = session.advance_metadata::<Infallible>(1).unwrap();
        if shorten_deadline {
            let mut transport = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            assert!(matches!(
                session.poll_next(&mut transport, context().with_deadline(0)),
                Err(openiec61850_mms::runner::CallerMmsPollError::Stream(
                    openiec61850_osi::TpktStreamError::Stopped(
                        openiec61850_platform::OperationStop::DeadlineElapsed
                    )
                ))
            ));
            assert_eq!(transport.0.bytes, [] as [u8; 0]);
            assert_eq!(session.metadata_capture().unwrap().deadline_ms(), 2);
            assert_eq!(
                session.accept_metadata_response::<Infallible>(1, MmsResponseLimits::default()),
                Err(CallerRcbLifecycleError::Metadata(
                    CallerRcbMetadataError::Deadline
                ))
            );
        }
        if lose_lease {
            lease.live.set(false);
        }
        assert!(
            session
                .advance_metadata::<Infallible>(if lose_lease { 1 } else { 2 })
                .is_err()
        );
        assert_eq!(session.metadata_capture().unwrap().pending(), Some(id));
        assert!(session.client().mms().pending_operation(id).is_some());
        assert_eq!(session.phase(), CallerRcbPhase::Failed);
        let mut transport = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Default::default()
        });
        assert!(session.poll_next(&mut transport, context()).is_err());
        assert_eq!(transport.0.bytes, [] as [u8; 0]);
        session.cancel::<Infallible>().unwrap();
        assert_eq!(session.metadata_capture().unwrap().pending(), None);
        assert_eq!(session.client().mms().pending_count(), 0);
    }
}
