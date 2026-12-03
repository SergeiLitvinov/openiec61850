//! Shared dense evaluator, caller-owned page admission and post-I/O phase fencing.
use super::*;
use openiec61850_mms::{CallerIedClient, caller_ied::logs::*, journal::*};
use std::cell::Cell;

struct TestClock(Cell<u64>);
impl openiec61850_platform::MonotonicClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}
struct TestCancel(Cell<bool>);
impl openiec61850_platform::Cancellation for TestCancel {
    fn is_cancelled(&self) -> bool {
        self.0.get()
    }
}
struct StoppingWire<'a> {
    clock: &'a TestClock,
    cancel: &'a TestCancel,
    mode: u8,
    calls: usize,
}
impl ByteStream for StoppingWire<'_> {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.calls += 1;
        Ok(TransmitStatus::WouldBlock)
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        self.calls += 1;
        match self.mode {
            10 => {
                self.clock.0.set(4);
                return Ok(ReceiveStatus::EndOfStream);
            }
            11 => {
                self.clock.0.set(4);
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            12 => self.clock.0.set(50),
            13 => self.clock.0.set(0),
            14 => self.cancel.0.set(true),
            15 | 16 => self.clock.0.set(4),
            _ => unreachable!(),
        }
        Ok(ReceiveStatus::WouldBlock)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn metadata(id: &'static [u8], position: u64) -> BorrowedLogHistorySnapshot<'static> {
    BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
        source: b"peer",
        history: b"history",
        journal: ObjectName::VmdSpecific(b"log"),
        cursor: BorrowedJournalCursor {
            time: b"\0\0\0\x07",
            entry_id: id,
        },
        anchor_position: Some(position),
        retained_from: position,
        next_position: 12,
        observed_at_ms: 1,
    }
}
fn receipt<'e>(
    log: &CallerHistoryLogQuery<'e, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    snapshot: BorrowedLogHistorySnapshot<'e>,
) -> CallerLogHistoryEvidence<'e> {
    log.history_binding()
        .observe_stage(log.history_stage().unwrap(), snapshot)
        .unwrap()
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep wire selectors and phase policy explicit in the acceptance fixture"
)]
fn exchange<'e>(
    log: &mut CallerHistoryLogQuery<'e, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    after: &[u8],
    count: i32,
    ids: &[&[u8]],
    more: bool,
    anchor: Option<BorrowedLogHistorySnapshot<'e>>,
    staged: bool,
) {
    let mut outgoing = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let idle = if staged {
            let evidence = (!log.history_pending()).then(|| receipt(log, anchor.unwrap()));
            log.poll_next_staged(&mut outgoing, context(), 0, evidence)
                .unwrap()
                .io
                .transmit
                == TpktTransmitStatus::Idle
        } else {
            let evidence = anchor.map(|snapshot| log.history_binding().observe(snapshot));
            log.poll_next(&mut outgoing, context(), 0, || evidence)
                .unwrap()
                .io
                .transmit
                == TpktTransmitStatus::Idle
        };
        if idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(peer, &mut outgoing.0) else {
        panic!("request");
    };
    let (received, query) =
        decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
    assert_eq!(received, id);
    assert_eq!(query.name, ObjectName::VmdSpecific(b"log"));
    assert_eq!(query.after.unwrap().entry_id, after);
    assert_eq!(query.stop, Some(JournalStop::Entries(count)));
    let entries: Vec<_> = ids
        .iter()
        .map(|entry_id| BorrowedJournalDataEntry {
            entry_id,
            time: b"\0\0\0\x07",
            variables: BorrowedJournalEncodedVariables::from_slice(&[]),
        })
        .collect();
    let mut bytes = [0; 256];
    let length =
        encode_read_journal_response_into(id, &entries, more, JournalLimits::default(), &mut bytes)
            .unwrap();
    peer.queue_data::<Infallible>(&bytes[..length]).unwrap();
    let mut incoming = drain(peer, 1);
    loop {
        let has_event = no_alloc(|| {
            if staged {
                log.poll_next_staged(&mut incoming, context(), 0, None)
                    .unwrap()
                    .event
                    .is_some()
            } else {
                let evidence = anchor.map(|snapshot| log.history_binding().observe(snapshot));
                log.poll_next(&mut incoming, context(), 0, || evidence)
                    .unwrap()
                    .event
                    .is_some()
            }
        });
        if has_event {
            break;
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original caller memory and real association owners visible through counted admission and recovery"
)]
fn caller_dense_history_counts_pages_fences_phases_and_preserves_original_context_without_allocation()
 {
    for mode in 0..18 {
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
        let original_client =
            CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut cursors = [[0; 16]; 5];
        let mut history = cursors.each_mut().map(|v| CallerJournalCursorSlot::new(v));
        let query = BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: None,
            stop: Some(JournalStop::Entries(4)),
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: Some(BorrowedJournalCursor {
                time: b"\0\0\0\x07",
                entry_id: b"\x09",
            }),
        };
        let traversal = CallerJournalTraversal::new(
            query,
            CallerJournalTraversalLimits {
                max_entries: if mode == 2 { 2 } else { 4 },
                ..Default::default()
            },
            50,
            &mut history,
        )
        .unwrap();
        let mut pages = [[0; 256]; 4];
        let mut index = 0;
        let mut slots = pages.each_mut().map(|bytes| {
            index += 1;
            CallerLogPageSlot::new(if mode == 1 && index == 2 {
                &mut bytes[..4]
            } else {
                &mut bytes[..]
            })
        });
        let mut larger = [0; 256];
        let mut token = CallerLogAssociationToken::new();
        let original = CallerLogQuery::new(original_client, traversal, &mut slots, 1).unwrap();
        let mut log = match original.bind_history(&mut token) {
            Ok(log) => log,
            Err(owner) => panic!("fresh: {:?}", owner.recovery()),
        };
        no_alloc(|| log.set_request_limit(3)).unwrap();
        assert_eq!(
            no_alloc(|| log.advance::<Infallible>(1, 0, || None)).unwrap(),
            7
        );
        exchange(
            &mut log,
            &mut right,
            7,
            &[9],
            4,
            &[&[255]],
            true,
            None,
            false,
        );
        no_alloc(|| log.accept_response::<Infallible>(1, 0, || None)).unwrap();
        let mut first = metadata(b"\xff", 7);
        if mode == 5 {
            first.profile = LogHistoryProfile::AppendOnlyRetainedAnchor;
        }
        let observation = log.history_binding().observe(first);
        let before = log.recovery();
        no_alloc(|| log.admit_history::<Infallible>(observation, 1, 0)).unwrap();
        assert_eq!(log.recovery(), before);
        assert!(log.history_pending());
        assert!(matches!(
            no_alloc(|| log.publish::<Infallible>(1, 0, || Some(observation))),
            Err(CallerLogResumeError::State)
        ));
        let proof = receipt(&log, first);
        no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)).unwrap();
        assert!(!log.history_pending());
        // A consumed receipt cannot qualify a later phase even when clock ticks are equal.
        assert!(matches!(
            no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)),
            Err(CallerLogResumeError::State)
        ));
        let before = log.recovery();
        assert!(
            no_alloc(|| log.advance_history::<Infallible>(1, 0, receipt(&log, first))).is_err()
        );
        assert_eq!(log.recovery(), before);
        assert!(!log.is_blocked());
        let old_phase = receipt(&log, first);
        let mut before_read = first;
        before_read.next_position += u64::from(mode == 17);
        let observation = log.history_binding().observe(before_read);
        assert_eq!(
            no_alloc(|| log.advance::<Infallible>(1, 0, || Some(observation))).unwrap(),
            8
        );
        if mode == 17 {
            let mut wire = SubscriptionTransmit(Wire::default());
            let proof = receipt(&log, first);
            assert!(matches!(
                no_alloc(|| log.poll_next_staged(&mut wire, context(), 0, Some(proof))),
                Err(CallerLogResumeError::History(LogHistoryAssessment {
                    reason: LogHistoryReason::MetadataRegression,
                    ..
                }))
            ));
            assert_eq!(wire.0.bytes, [] as [u8; 0]);
            continue;
        }
        if mode == 5 {
            let mut empty = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            let proof = receipt(&log, first);
            assert!(matches!(
                log.poll_next_staged(&mut empty, context(), 0, Some(proof)),
                Err(CallerLogResumeError::History(LogHistoryAssessment {
                    status: LogHistoryStatus::Unsupported,
                    ..
                }))
            ));
            assert_eq!(empty.0.bytes.as_slice(), &[]);
            assert!(!log.is_blocked());
            continue;
        }
        if mode >= 10 {
            let clock = TestClock(Cell::new(1));
            let cancel = TestCancel(Cell::new(false));
            let mut wire = StoppingWire {
                clock: &clock,
                cancel: &cancel,
                mode,
                calls: 0,
            };
            let proof = receipt(&log, first);
            let before = log.recovery();
            let live = OperationContext::new(100, &clock, &cancel);
            if mode >= 15 {
                let mut captures = 0;
                let binding = log.history_binding();
                let result = no_alloc(|| {
                    log.poll_next(&mut wire, live, 10, || {
                        captures += 1;
                        let mut snapshot = first;
                        if captures == 2 && mode == 16 {
                            snapshot.observed_at_ms = clock.0.get();
                        }
                        Some(binding.observe(snapshot))
                    })
                    .map(|_| ())
                });
                if mode == 15 {
                    assert!(matches!(
                        result,
                        Err(CallerLogResumeError::History(LogHistoryAssessment {
                            reason: LogHistoryReason::StaleEvidence,
                            ..
                        }))
                    ));
                    assert!(log.is_blocked());
                } else {
                    assert!(result.is_ok());
                    assert!(!log.is_blocked());
                }
                assert_eq!(captures, 2);
                assert_eq!(log.recovery(), before);
                continue;
            }
            let error = no_alloc(|| {
                log.poll_next_staged(&mut wire, live, 0, Some(proof))
                    .unwrap_err()
            });
            match mode {
                10 => assert!(matches!(error, CallerLogResumeError::ConnectionLost)),
                11 => assert!(matches!(
                    error,
                    CallerLogResumeError::Poll(CallerMmsPollError::Stream(
                        TpktStreamError::Transport(_)
                    ))
                )),
                12 => assert!(matches!(
                    error,
                    CallerLogResumeError::Stop(
                        openiec61850_platform::OperationStop::DeadlineElapsed
                    )
                )),
                13 => assert!(matches!(
                    error,
                    CallerLogResumeError::History(LogHistoryAssessment {
                        reason: LogHistoryReason::ClockRegression,
                        ..
                    })
                )),
                14 => assert!(matches!(
                    error,
                    CallerLogResumeError::Stop(openiec61850_platform::OperationStop::Cancelled)
                )),
                _ => unreachable!(),
            }
            assert!(wire.calls > 0);
            assert!(log.is_blocked());
            assert_eq!(log.recovery(), before);
            assert!(no_alloc(|| log.publish::<Infallible>(1, 0, || Some(observation))).is_err());
            let calls = wire.calls;
            let detach_at = clock.0.get().max(1);
            let log = if detach_at > 1 {
                no_alloc(|| match log.retain(None, 1, 0) {
                    Err((
                        owner,
                        CallerLogResumeError::History(LogHistoryAssessment {
                            reason: LogHistoryReason::ClockRegression,
                            ..
                        }),
                    )) => owner,
                    _ => panic!("handoff clock must include the failed I/O"),
                })
            } else {
                log
            };
            assert_eq!(log.recovery(), before);
            let (client, retained) = no_alloc(|| match log.retain(None, detach_at, 0) {
                Ok(parts) => parts,
                Err((_, e)) => panic!("retain: {e:?}"),
            });
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(wire.calls, calls);
            assert_eq!(retained.recovery().requested_pages, 2);
            assert_eq!(retained.recovery().usage.entries, 1);
            assert_eq!(retained.recovery().deadline_ms, 50);
            continue;
        }
        let before = log.recovery();
        let mut probe = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Default::default()
        });
        assert!(matches!(
            no_alloc(|| log
                .poll_next_staged(&mut probe, context(), 0, None)
                .unwrap_err()),
            CallerLogResumeError::State
        ));
        assert!(matches!(
            no_alloc(|| log
                .poll_next_staged(&mut probe, context(), 0, Some(old_phase))
                .unwrap_err()),
            CallerLogResumeError::State
        ));
        assert_eq!(probe.0.bytes.as_slice(), &[]);
        assert_eq!(log.recovery(), before);
        exchange(
            &mut log,
            &mut right,
            8,
            &[255],
            3,
            if mode == 7 || mode == 8 {
                &[]
            } else {
                &[&[2], &[3]]
            },
            mode != 7 && mode != 8,
            Some(first),
            true,
        );
        assert!(log.history_pending());
        let before = log.recovery();
        assert_eq!(before.usage.entries, 1);
        assert_eq!(before.requested_pages, 2);
        assert!(matches!(
            no_alloc(|| log.advance::<Infallible>(1, 0, || Some(observation))),
            Err(CallerLogResumeError::State)
        ));
        assert!(matches!(
            no_alloc(|| log.accept_response::<Infallible>(1, 0, || Some(observation))),
            Err(CallerLogResumeError::State)
        ));
        assert!(!log.is_blocked());
        if mode == 2 {
            assert!(matches!(
                no_alloc(|| log.pending_history_cursor::<Infallible>(1)),
                Err(CallerLogResumeError::Query(CallerLogQueryError::Journal(_)))
            ));
            let proof = receipt(&log, metadata(b"\x03", 9));
            assert!(matches!(
                no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, proof)),
                Err(CallerLogResumeError::Query(CallerLogQueryError::Journal(_)))
            ));
            assert_eq!(log.recovery(), before);
            assert_eq!(log.history_anchor().unwrap().cursor.entry_id, [255]);
            continue;
        }
        if mode == 7 || mode == 8 {
            assert!(
                no_alloc(|| log.pending_history_cursor::<Infallible>(1))
                    .unwrap()
                    .is_none()
            );
            let proof = receipt(&log, first);
            assert!(matches!(
                no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, proof)),
                Err(CallerLogResumeError::State)
            ));
            if mode == 8 {
                let mut absent = first;
                absent.anchor_position = None;
                absent.retained_from = 8;
                let proof = receipt(&log, absent);
                assert!(matches!(
                    no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)),
                    Err(CallerLogResumeError::History(LogHistoryAssessment {
                        status: LogHistoryStatus::Unverifiable,
                        ..
                    }))
                ));
                assert!(log.is_blocked());
                assert_eq!(log.recovery(), before);
                assert!(
                    no_alloc(|| log.publish::<Infallible>(1, 0, || Some(observation))).is_err()
                );
                continue;
            }
            no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)).unwrap();
            no_alloc(|| log.accept_response::<Infallible>(1, 0, || Some(observation))).unwrap();
            no_alloc(|| {
                assert_eq!(
                    log.publish::<Infallible>(1, 0, || Some(observation))
                        .unwrap()
                        .len(),
                    1
                );
            });
            continue;
        }
        assert_eq!(
            no_alloc(|| log.pending_history_cursor::<Infallible>(1))
                .unwrap()
                .unwrap()
                .entry_id,
            [3]
        );
        assert!(matches!(
            no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, old_phase)),
            Err(CallerLogResumeError::State)
        ));
        let wrong = receipt(&log, metadata(b"\x02", 9));
        assert!(matches!(
            no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, wrong)),
            Err(CallerLogResumeError::History(LogHistoryAssessment {
                reason: LogHistoryReason::ContextChanged,
                ..
            }))
        ));
        let mut second = metadata(b"\x03", 9);
        let mut plain = second;
        plain.profile = LogHistoryProfile::AppendOnlyRetainedAnchor;
        let plain_proof = receipt(&log, plain);
        assert!(matches!(
            no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, plain_proof)),
            Err(CallerLogResumeError::History(LogHistoryAssessment {
                status: LogHistoryStatus::Unsupported,
                ..
            }))
        ));
        assert!(!log.is_blocked());
        if mode == 3 {
            second.anchor_position = Some(10);
            second.retained_from = 10;
        }
        if mode == 4 {
            second.history = b"rotated";
        }
        let proof = receipt(&log, second);
        let result = no_alloc(|| {
            log.accept_response_dense::<Infallible>(if mode == 9 { 2 } else { 1 }, 0, proof)
        });
        if mode == 3 || mode == 4 || mode == 9 {
            assert!(matches!(result, Err(CallerLogResumeError::History(_))));
            assert_eq!(log.recovery(), before);
            assert!(log.is_blocked());
            assert!(no_alloc(|| log.publish::<Infallible>(1, 0, || Some(observation))).is_err());
            let (_, retained) = no_alloc(|| match log.retain(None, 1, 0) {
                Ok(parts) => parts,
                Err((_, e)) => panic!("retain: {e:?}"),
            });
            assert_eq!(retained.loss_detected(), mode == 3);
            assert_eq!(retained.original_history().cursor.entry_id, [255]);
            continue;
        }
        if mode == 1 {
            assert!(matches!(
                result,
                Err(CallerLogResumeError::Query(CallerLogQueryError::Capacity))
            ));
            assert_eq!(log.recovery(), before);
            assert_eq!(log.history_anchor().unwrap().cursor.entry_id, [255]);
            assert_eq!(
                no_alloc(|| log.replace_next_page_storage(&mut larger))
                    .unwrap()
                    .len(),
                4
            );
            no_alloc(|| log.accept_response_dense::<Infallible>(1, 0, proof)).unwrap();
        } else {
            result.unwrap();
        }
        assert_eq!(log.recovery().usage.entries, 3);
        assert_eq!(log.recovery().requested_pages, 2);
        assert_eq!(log.history_anchor().unwrap().cursor.entry_id, [3]);
        assert!(log.history_pending());
        assert!(matches!(
            no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)),
            Err(CallerLogResumeError::State)
        ));
        let proof = receipt(&log, second);
        no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)).unwrap();
        let current = log.history_binding().observe(second);
        assert_eq!(
            no_alloc(|| log.advance::<Infallible>(1, 0, || Some(current))).unwrap(),
            9
        );
        exchange(
            &mut log,
            &mut right,
            9,
            &[3],
            1,
            &[&[4]],
            false,
            Some(second),
            false,
        );
        no_alloc(|| log.accept_response::<Infallible>(1, 0, || Some(current))).unwrap();
        let final_anchor = metadata(b"\x04", 10);
        if mode != 6 {
            let proof = receipt(&log, final_anchor);
            let before = log.recovery();
            no_alloc(|| log.advance_history::<Infallible>(1, 0, proof)).unwrap();
            assert_eq!(log.recovery(), before);
            let final_observation = log.history_binding().observe(final_anchor);
            assert!(matches!(
                no_alloc(|| log.publish::<Infallible>(1, 0, || Some(final_observation))),
                Err(CallerLogResumeError::State)
            ));
            let proof = receipt(&log, final_anchor);
            no_alloc(|| log.qualify_history::<Infallible>(1, 0, proof)).unwrap();
            let before = log.recovery();
            let duplicate = receipt(&log, final_anchor);
            assert!(matches!(
                no_alloc(|| log.advance_history::<Infallible>(1, 0, duplicate)),
                Err(CallerLogResumeError::State)
            ));
            assert_eq!(log.recovery(), before);
        }
        let (_, retained) = no_alloc(|| match log.retain(None, 1, 0) {
            Ok(parts) => parts,
            Err((_, e)) => panic!("retain: {e:?}"),
        });
        assert_eq!(
            retained.original_history().cursor.entry_id,
            if mode == 6 { &[3] } else { &[4] }
        );
        assert_eq!(retained.recovery().requested_pages, 3);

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
        let mut token2 = CallerLogAssociationToken::new();
        let mut resumed = no_alloc(|| {
            match retained.resume(
                new_client,
                &mut token2,
                if mode == 6 { second } else { final_anchor },
                1,
                0,
            ) {
                Ok(log) => log,
                Err((_, _, _, e)) => panic!("resume: {e:?}"),
            }
        });
        if mode == 6 {
            let proof = receipt(&resumed, final_anchor);
            no_alloc(|| resumed.advance_history::<Infallible>(1, 0, proof)).unwrap();
            let proof = receipt(&resumed, final_anchor);
            no_alloc(|| resumed.qualify_history::<Infallible>(1, 0, proof)).unwrap();
        }
        let current = resumed.history_binding().observe(final_anchor);
        no_alloc(|| {
            let result = resumed
                .publish::<Infallible>(1, 0, || Some(current))
                .unwrap();
            assert_eq!(result.len(), 4);
            let mut entries = result.entries();
            for expected in [255, 2, 3, 4] {
                assert_eq!(entries.next().unwrap().cursor.entry_id, [expected]);
            }
            assert!(entries.next().is_none());
        });
        let checkpoint = resumed.checkpoint().unwrap();
        assert_eq!(checkpoint.original_query().after.unwrap().entry_id, [9]);
        assert_eq!(
            checkpoint.original_query().stop,
            Some(JournalStop::Entries(4))
        );
        assert_eq!(resumed.recovery().deadline_ms, 50);
        assert_eq!(resumed.recovery().request_limit, Some(3));
        assert_eq!(resumed.recovery().requested_pages, 3);
        assert_eq!(resumed.recovery().usage.entries, 4);
        assert!(no_alloc(|| resumed.set_request_limit(99)).is_err());
    }
}
