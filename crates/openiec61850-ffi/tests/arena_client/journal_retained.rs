//! Caller-memory reconnection, original quotas and guarded complete-only publication.
use super::*;
use openiec61850_mms::{CallerIedClient, caller_ied::logs::*, journal::*};
use openiec61850_platform::OperationStop;

const FILTERED_START: JournalStart<'_> = JournalStart::Time(b"\0\0\0\x01\0\0");
const FILTERED_STOP: JournalStop<'_> = JournalStop::Time(b"\0\0\0\x08\0\0");

struct LostWire {
    fail: bool,
    calls: usize,
}
impl ByteStream for LostWire {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        self.calls += 1;
        if self.fail {
            Err(std::io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(ReceiveStatus::EndOfStream)
        }
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.calls += 1;
        Ok(TransmitStatus::WouldBlock)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn metadata() -> BorrowedLogHistorySnapshot<'static> {
    BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
        source: b"peer",
        history: b"history",
        journal: ObjectName::VmdSpecific(b"log"),
        cursor: BorrowedJournalCursor {
            time: b"\0\0\0\x07",
            entry_id: b"\xff",
        },
        anchor_position: Some(7),
        retained_from: 7,
        next_position: 12,
        observed_at_ms: 1,
    }
}
fn exchange<'e>(
    log: &mut CallerHistoryLogQuery<'e, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    entry_id: u8,
    more: bool,
    evidence: Option<CallerLogHistoryObservation<'e>>,
    selectors: (&[&[u8]], Option<JournalStart<'_>>, JournalStop<'_>),
) {
    let (filters, original_start, original_stop) = selectors;
    let mut outgoing = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        if log
            .poll_next(&mut outgoing, context(), 0, || evidence)
            .unwrap()
            .io
            .transmit
            == TpktTransmitStatus::Idle
        {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(peer, &mut outgoing.0) else {
        panic!("request");
    };
    let (received_id, query) =
        decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
    assert_eq!(received_id, id);
    assert!(query.variables.iter().eq(filters.iter().copied()));
    let expected_start = match original_start {
        Some(JournalStart::Entry(_)) if evidence.is_some() => None,
        start => start,
    };
    assert_eq!(query.start, expected_start);
    let stop = if evidence.is_some() {
        assert_eq!(query.after.unwrap().entry_id, [255]);
        match original_stop {
            JournalStop::Entries(n) => JournalStop::Entries(n - n.signum()),
            stop @ JournalStop::Time(_) => stop,
        }
    } else {
        original_stop
    };
    assert_eq!(query.stop, Some(stop));
    let tag = if entry_id == 3 {
        b"unrequested".as_slice()
    } else {
        b"value".as_slice()
    };
    let pairs = [(tag, b"\x83\x01\xff".as_slice())];
    let variables = if filters.is_empty() {
        &[][..]
    } else {
        &pairs[..]
    };
    let entries = [BorrowedJournalDataEntry {
        entry_id: &[entry_id],
        time: if entry_id == 4 {
            b"\0\0\0\x07\0\x01"
        } else if filters.is_empty() {
            b"\0\0\0\x07"
        } else {
            b"\0\0\0\x07\0\0"
        },
        variables: BorrowedJournalEncodedVariables::from_slice(variables),
    }];
    let mut bytes = [0; 128];
    let length =
        encode_read_journal_response_into(id, &entries, more, JournalLimits::default(), &mut bytes)
            .unwrap();
    peer.queue_data::<Infallible>(&bytes[..length]).unwrap();
    let mut incoming = drain(peer, 1);
    loop {
        if log
            .poll_next(&mut incoming, context(), 0, || evidence)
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
    reason = "Keep caller owners visible through repeated handoffs and refusal paths"
)]
fn retained_caller_history_preserves_owners_quotas_and_publication_without_allocation() {
    // Nominal, sparse unknown, dense loss, wrong association, post-accept evidence loss,
    // post-I/O evidence loss, and expiry share a real caller-buffer wire fixture.
    for mode in 0..19 {
        let tags = [b"value".as_slice(), b"other".as_slice()];
        let filtered = (11..=13).contains(&mode);
        let filters = if filtered { &tags[..] } else { &[][..] };
        let reverse = mode == 14;
        let start = if mode == 16 {
            Some(JournalStart::Entry(b"\xff"))
        } else {
            filtered.then_some(FILTERED_START)
        };
        let stop = if filtered {
            FILTERED_STOP
        } else {
            JournalStop::Entries(if reverse { -2 } else { 2 })
        };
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
        let mut item = [];
        let original = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut cursors = [[0; 16]; 4];
        let mut history = cursors.each_mut().map(|v| CallerJournalCursorSlot::new(v));
        let traversal = CallerJournalTraversal::new(
            BorrowedJournalQuery {
                name: ObjectName::VmdSpecific(b"log"),
                start,
                stop: Some(stop),
                variables: BorrowedJournalFilters::from_slice(filters),
                after: None,
            },
            CallerJournalTraversalLimits::default(),
            50,
            &mut history,
        )
        .unwrap();
        let mut pages = [[0; 128]; 3];
        let mut slots = pages.each_mut().map(|v| CallerLogPageSlot::new(v));
        let query = CallerLogQuery::new(original, traversal, &mut slots, 1).unwrap();
        let (mut first_token, mut second_token, mut third_token) = (
            CallerLogAssociationToken::new(),
            CallerLogAssociationToken::new(),
            CallerLogAssociationToken::new(),
        );
        let mut log = no_alloc(|| match query.bind_history(&mut first_token) {
            Ok(log) => log,
            Err(owner) => panic!("fresh: {:?}", owner.recovery()),
        });
        no_alloc(|| log.set_request_limit(3)).unwrap();
        assert_eq!(
            no_alloc(|| log.advance::<Infallible>(1, 0, || None)).unwrap(),
            7
        );
        exchange(
            &mut log,
            &mut right,
            7,
            255,
            true,
            None,
            (filters, start, stop),
        );
        no_alloc(|| log.accept_response::<Infallible>(1, 0, || None)).unwrap();
        let mut snapshot = metadata();
        if filtered {
            snapshot.cursor.time = b"\0\0\0\x07\0\0";
        }
        if mode == 1 || mode == 16 || filtered {
            snapshot.profile = LogHistoryProfile::AppendOnlyRetainedAnchor;
        }
        if reverse {
            snapshot.profile = LogHistoryProfile::AppendOnlyReverseRetainedAnchor;
            snapshot.anchor_position = Some(9);
        }
        let first_observation = log.history_binding().observe(snapshot);
        let before = log.recovery();
        let detach_at = if mode == 10 { 2 } else { 1 };
        let (old_client, retained) =
            no_alloc(
                || match log.retain(Some(first_observation), detach_at, detach_at - 1) {
                    Ok(parts) => parts,
                    Err((_, error)) => panic!("retain: {error:?}"),
                },
            );
        assert_eq!(old_client.mms().pending_count(), 0);
        assert_eq!(retained.recovery().usage, before.usage);
        assert_eq!(retained.recovery().requested_pages, 1);

        let (mut ls2, mut rs2, mut lu2, mut ru2) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left2, mut right2) = (
            client(&mut ls2, &mut lu2, true),
            server(&mut rs2, &mut ru2, true),
        );
        connect(&mut left2, &mut right2, true);
        let mut operations2 = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left2,
            &mut operations2,
            CallerMmsInvokeSequence::new(70),
        )
        .unwrap();
        let mut item2 = [];
        let new_client =
            CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item2);
        let mut bad = snapshot;
        if mode == 1 || mode == 2 {
            bad.anchor_position = None;
            bad.retained_from = 10;
        } else if mode == 18 {
            bad.anchor_position = Some(8);
        } else if mode == 11 {
            bad.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
        } else if reverse {
            bad.retained_from += 1;
        } else if mode != 10 {
            bad.source = b"other";
        }
        let (retained, new_client, second_token) = no_alloc(|| {
            match retained.resume(
                new_client,
                &mut second_token,
                bad,
                if mode == 6 { 50 } else { 1 },
                0,
            ) {
                Err((owner, client, token, error)) => {
                    match mode {
                        1 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                status: LogHistoryStatus::Unverifiable,
                                reason: LogHistoryReason::AnchorAbsent
                            })
                        )),
                        2 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                status: LogHistoryStatus::LossDetected,
                                ..
                            })
                        )),
                        18 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                status: LogHistoryStatus::Unverifiable,
                                reason: LogHistoryReason::AnchorReused,
                            })
                        )),
                        6 => assert!(matches!(
                            error,
                            CallerLogResumeError::Stop(OperationStop::DeadlineElapsed)
                        )),
                        10 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                reason: LogHistoryReason::ClockRegression,
                                ..
                            })
                        )),
                        11 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                status: LogHistoryStatus::Unsupported,
                                reason: LogHistoryReason::QueryUnsupported,
                            })
                        )),
                        14 => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                reason: LogHistoryReason::ReverseRetentionAdvanced,
                                ..
                            })
                        )),
                        _ => assert!(matches!(
                            error,
                            CallerLogResumeError::History(LogHistoryAssessment {
                                reason: LogHistoryReason::SourceChanged,
                                ..
                            })
                        )),
                    }
                    (owner, client, token)
                }
                Ok(_) => panic!("bad handoff"),
            }
        });
        if mode == 6 {
            continue;
        }
        if mode == 10 {
            assert_eq!(retained.recovery().usage, before.usage);
            snapshot.observed_at_ms = detach_at;
            let recovered = no_alloc(|| {
                match retained.resume(new_client, second_token, snapshot, detach_at, 0) {
                    Ok(log) => log,
                    Err((_, _, _, error)) => panic!("resume at original clock floor: {error:?}"),
                }
            });
            assert_eq!(recovered.recovery().deadline_ms, before.deadline_ms);
            continue;
        }
        if mode == 2 || mode == 18 {
            assert_eq!(retained.loss_detected(), mode == 2);
            no_alloc(
                || match retained.resume(new_client, second_token, snapshot, 1, 0) {
                    Err((_, _, _, CallerLogResumeError::State)) => (),
                    _ => panic!("loss is terminal"),
                },
            );
            continue;
        }
        assert!(!retained.loss_detected());
        let resume_snapshot = BorrowedLogHistorySnapshot {
            next_position: snapshot.next_position + u64::from(mode == 17),
            ..snapshot
        };
        let mut recovered =
            no_alloc(
                || match retained.resume(new_client, second_token, resume_snapshot, 1, 0) {
                    Ok(log) => log,
                    Err((_, _, _, error)) => panic!("verified handoff: {error:?}"),
                },
            );
        let evidence = recovered.history_binding().observe(resume_snapshot);
        let regressed = recovered.history_binding().observe(snapshot);
        assert!(no_alloc(|| recovered.set_request_limit(99)).is_err());
        assert_eq!(recovered.recovery().deadline_ms, 50);
        assert!(no_alloc(|| recovered.publish::<Infallible>(1, 0, || Some(evidence))).is_err());
        if mode == 3 {
            let before = recovered.recovery();
            assert!(matches!(
                no_alloc(|| recovered.advance::<Infallible>(1, 0, || Some(first_observation))),
                Err(CallerLogResumeError::History(LogHistoryAssessment {
                    reason: LogHistoryReason::AssociationMismatch,
                    ..
                }))
            ));
            assert_eq!(recovered.recovery(), before);
            assert!(recovered.is_blocked());
        } else {
            assert_eq!(
                no_alloc(|| recovered.advance::<Infallible>(1, 0, || Some(evidence))).unwrap(),
                70
            );
            if mode == 15 {
                struct DeadlineClock(core::cell::Cell<u64>);
                impl openiec61850_platform::MonotonicClock for DeadlineClock {
                    fn now_ms(&self) -> u64 {
                        self.0.get()
                    }
                }
                let clock = DeadlineClock(core::cell::Cell::new(1));
                let context = OperationContext::new(2, &clock, &openiec61850_platform::NeverCancel);
                let mut wire = LostWire {
                    fail: false,
                    calls: 0,
                };
                let before = recovered.recovery();
                let error = no_alloc(|| {
                    recovered
                        .poll_next(&mut wire, context, 0, || {
                            clock.0.set(2);
                            Some(evidence)
                        })
                        .unwrap_err()
                });
                assert!(matches!(
                    error,
                    CallerLogResumeError::Stop(OperationStop::DeadlineElapsed)
                ));
                assert_eq!(wire.calls, 0);
                assert_eq!(recovered.recovery(), before);
                assert!(recovered.is_blocked());
                continue;
            } else if mode == 7 || mode == 8 {
                let mut lost = LostWire {
                    fail: mode == 8,
                    calls: 0,
                };
                let error = no_alloc(|| {
                    recovered
                        .poll_next(&mut lost, context(), 0, || Some(evidence))
                        .unwrap_err()
                });
                if mode == 7 {
                    assert!(matches!(error, CallerLogResumeError::ConnectionLost));
                } else {
                    assert!(matches!(error, CallerLogResumeError::Poll(_)));
                }
                assert!(lost.calls > 0);
                assert!(recovered.is_blocked());
            } else if mode == 5 {
                let mut wire = SubscriptionTransmit(Wire {
                    chunk: 1,
                    ..Default::default()
                });
                let mut calls = 0;
                let error = recovered
                    .poll_next(&mut wire, context(), 0, || {
                        calls += 1;
                        (calls == 1).then_some(evidence)
                    })
                    .unwrap_err();
                assert!(matches!(
                    error,
                    CallerLogResumeError::History(LogHistoryAssessment {
                        reason: LogHistoryReason::NoEvidence,
                        ..
                    })
                ));
                assert_eq!(calls, 2);
                assert_eq!(recovered.recovery().requested_pages, 2);
            } else {
                let before = recovered.recovery();
                exchange(
                    &mut recovered,
                    &mut right2,
                    70,
                    match mode {
                        12 => 3,
                        13 => 4,
                        _ => 2,
                    },
                    false,
                    Some(evidence),
                    (filters, start, stop),
                );
                let mut calls = 0;
                let result = no_alloc(|| {
                    recovered.accept_response::<Infallible>(1, 0, || {
                        calls += 1;
                        if mode == 4 && calls == 2 {
                            None
                        } else if mode == 17 && calls == 2 {
                            Some(regressed)
                        } else {
                            Some(evidence)
                        }
                    })
                });
                if mode == 17 {
                    assert!(matches!(
                        result,
                        Err(CallerLogResumeError::History(LogHistoryAssessment {
                            reason: LogHistoryReason::MetadataRegression,
                            ..
                        }))
                    ));
                    assert!(recovered.is_blocked());
                    assert!(
                        no_alloc(|| recovered.publish::<Infallible>(1, 0, || Some(evidence)))
                            .is_err()
                    );
                    continue;
                } else if matches!(mode, 12 | 13) {
                    let expected = if mode == 12 {
                        "journal entry does not match recovery filter"
                    } else {
                        "journal entry outside recovery time range"
                    };
                    assert!(matches!(
                        result,
                        Err(CallerLogResumeError::Query(CallerLogQueryError::Journal(
                            openiec61850_mms::variable_access::VariableAccessError::MissingField(
                                message
                            )
                        ))) if message == expected
                    ));
                    assert_eq!(recovered.recovery(), before);
                    assert!(
                        no_alloc(|| recovered.publish::<Infallible>(1, 0, || Some(evidence)))
                            .is_err()
                    );
                    continue;
                } else if mode == 4 {
                    assert!(result.is_err());
                    assert!(recovered.is_blocked());
                } else if mode == 9 {
                    result.unwrap();
                    let mut lost = LostWire {
                        fail: false,
                        calls: 0,
                    };
                    let error = no_alloc(|| {
                        recovered
                            .poll_next(&mut lost, context(), 0, || Some(evidence))
                            .unwrap_err()
                    });
                    assert!(matches!(error, CallerLogResumeError::ConnectionLost));
                    assert!(recovered.is_blocked());
                } else {
                    result.unwrap();
                    no_alloc(|| {
                        let complete = recovered
                            .publish::<Infallible>(1, 0, || Some(evidence))
                            .unwrap();
                        assert_eq!(complete.len(), 2);
                        let mut entries = complete.entries();
                        assert_eq!(entries.next().unwrap().cursor.entry_id, [255]);
                        assert_eq!(entries.next().unwrap().cursor.entry_id, [2]);
                        assert!(entries.next().is_none());
                    });
                    continue;
                }
            }
        }
        let usage = recovered.recovery();
        assert!(no_alloc(|| recovered.publish::<Infallible>(1, 0, || Some(evidence))).is_err());
        let (_, retained) = no_alloc(|| match recovered.retain(None, 1, 0) {
            Ok(parts) => parts,
            Err((_, error)) => panic!("repeat retain: {error:?}"),
        });
        assert_eq!(retained.original_history().cursor.entry_id, [255]);
        assert_eq!(retained.recovery().requested_pages, usage.requested_pages);
        let (mut ls3, mut rs3, mut lu3, mut ru3) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left3, mut right3) = (
            client(&mut ls3, &mut lu3, true),
            server(&mut rs3, &mut ru3, true),
        );
        connect(&mut left3, &mut right3, true);
        let mut operations3 = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left3,
            &mut operations3,
            CallerMmsInvokeSequence::new(90),
        )
        .unwrap();
        let mut item3 = [];
        let client3 = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item3);
        let mut recovered =
            no_alloc(
                || match retained.resume(client3, &mut third_token, snapshot, 1, 0) {
                    Ok(log) => log,
                    Err((_, _, _, error)) => panic!("third association: {error:?}"),
                },
            );
        let evidence = recovered.history_binding().observe(snapshot);
        if mode != 4 && mode != 9 {
            assert_eq!(
                no_alloc(|| recovered.advance::<Infallible>(1, 0, || Some(evidence))).unwrap(),
                90
            );
            exchange(
                &mut recovered,
                &mut right3,
                90,
                2,
                false,
                Some(evidence),
                (filters, start, stop),
            );
            no_alloc(|| recovered.accept_response::<Infallible>(1, 0, || Some(evidence))).unwrap();
        }
        no_alloc(|| {
            let complete = recovered
                .publish::<Infallible>(1, 0, || Some(evidence))
                .unwrap();
            assert_eq!(complete.len(), 2);
        });
        assert_eq!(
            recovered.recovery().requested_pages,
            if mode == 3 || mode == 4 || mode == 9 {
                2
            } else {
                3
            }
        );
        assert_eq!(recovered.recovery().initial_invoke_id, Some(7));
        assert_eq!(recovered.recovery().deadline_ms, 50);
    }
}
