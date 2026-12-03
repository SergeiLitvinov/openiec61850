use super::*;
use openiec61850_mms::{caller_ied::logs::*, journal::*};

#[test]
fn history_bank_repair_preserves_initial_marker_and_does_not_relax_query_quotas() {
    let query = BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: Some(BorrowedJournalCursor {
            time: &[0, 0, 0, 9],
            entry_id: &[9],
        }),
    };
    let mut old_bytes = [0xa5; 16];
    let mut old = [CallerJournalCursorSlot::new(&mut old_bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query,
        CallerJournalTraversalLimits {
            max_entries: 1,
            ..CallerJournalTraversalLimits::default()
        },
        50,
        &mut old,
    )
    .unwrap();
    let mut occupied_bytes = [0xb6; 16];
    let mut occupied = [CallerJournalCursorSlot::new(&mut occupied_bytes)];
    let occupied = CallerJournalTraversal::new(
        query,
        CallerJournalTraversalLimits::default(),
        50,
        &mut occupied,
    )
    .unwrap()
    .into_slots();
    let Err(unchanged) = traversal.replace_history_slots(occupied) else {
        panic!("occupied bank rejected")
    };
    assert_eq!(unchanged[0].cursor().unwrap(), query.after.unwrap());
    let mut larger_bytes = [[0xc7; 16]; 3];
    let mut larger = larger_bytes
        .each_mut()
        .map(|b| CallerJournalCursorSlot::new(b));
    let Ok(previous) = traversal.replace_history_slots(&mut larger) else {
        panic!("fresh bank")
    };
    assert!(previous[0].cursor().is_none());
    assert_eq!(traversal.history_len(), 1);
    assert_eq!(traversal.query(1).unwrap().after, query.after);
    assert_eq!(traversal.deadline_ms(), 50);
    let pairs = [(&b"value"[..], &b"\x83\x01\xff"[..])];
    let entries = [BorrowedJournalDataEntry {
        entry_id: &[1],
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
    }];
    let mut output = [0; 256];
    let length =
        encode_read_journal_response_into(7, &entries, true, JournalLimits::default(), &mut output)
            .unwrap();
    assert!(traversal.accept_response(7, 1, &output[..length]).is_err());
    assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
    assert_eq!(traversal.query(1).unwrap().after, query.after);
    // The same entry is admissible as the terminal page within the original quota.
    let length = encode_read_journal_response_into(
        7,
        &entries,
        false,
        JournalLimits::default(),
        &mut output,
    )
    .unwrap();
    traversal.accept_response(7, 1, &output[..length]).unwrap();
    assert_eq!(traversal.usage().entries, 1);
    assert_eq!(traversal.history_len(), 2);
    let mut rejected = [0xd8; 16];
    assert_eq!(
        traversal
            .replace_cursor_storage(2, &mut rejected)
            .unwrap_err(),
        &[0xd8; 16]
    );
}

#[test]
fn retained_log_grows_both_banks_and_repairs_cursor_width_without_losing_accepted_pages() {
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
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut cursor = [0xa5; 16];
    let mut history = [CallerJournalCursorSlot::new(&mut cursor)];
    let mut cursor_buffers = [[0xc7; 16]; 3];
    let mut grown_history = cursor_buffers
        .each_mut()
        .map(|b| CallerJournalCursorSlot::new(b));
    let mut fixed_cursor = [0xd8; 16];
    let mut rejected_cursor = [0xe9; 16];
    let mut pages = [[0xb6; 256]; 2];
    let mut slots = pages.each_mut().map(|b| CallerLogPageSlot::new(b));
    let mut grown_pages = [[0xf0; 256]; 3];
    let mut grown_slots = grown_pages.each_mut().map(|b| CallerLogPageSlot::new(b));
    let mut empty_pages = [];
    let mut empty_history = [];
    let mut log =
        CallerLogQuery::new(client, traversal(&mut history, None), &mut slots, 1).unwrap();
    request(&mut log, &mut right);
    reply(&mut log, &mut right, 7, 1, true);
    log.accept_response::<Infallible>(1).unwrap();
    request(&mut log, &mut right);
    reply(&mut log, &mut right, 8, 2, false);
    let saved = log.recovery();
    assert!(matches!(
        log.accept_response::<Infallible>(1),
        Err(CallerLogQueryError::Journal(_))
    ));
    assert!(log.replace_page_slots(&mut empty_pages).is_err());
    assert!(log.replace_history_slots(&mut empty_history).is_err());
    assert_eq!(log.recovery(), saved);
    assert_eq!(log.history_len(), 1);
    let Ok(old_pages) = log.replace_page_slots(&mut grown_slots) else {
        panic!("fresh page bank")
    };
    assert_eq!(old_pages.len(), 2);
    let Ok(old_history) = log.replace_history_slots(&mut grown_history) else {
        panic!("fresh history bank")
    };
    assert!(old_history[0].cursor().is_none());
    assert_eq!(
        log.replace_cursor_storage(0, &mut rejected_cursor)
            .unwrap_err(),
        &[0xe9; 16]
    );
    // Deliberately replace the next spare with a short buffer; validation remains atomic.
    let mut short = [0x81; 2];
    assert_eq!(
        log.replace_cursor_storage(1, &mut short).unwrap(),
        &[0xc7; 16]
    );
    assert!(matches!(
        log.accept_response::<Infallible>(1),
        Err(CallerLogQueryError::Journal(_))
    ));
    assert_eq!(log.recovery(), saved);
    assert_eq!(
        log.replace_cursor_storage(1, &mut fixed_cursor).unwrap(),
        &[0x81; 2]
    );
    assert_eq!(log.recovery(), saved);
    assert_eq!(
        log.accept_response::<Infallible>(1).unwrap(),
        CallerLogQueryPhase::Complete
    );
    assert_eq!(log.history_len(), 2);
    assert_eq!(
        log.complete()
            .unwrap()
            .entries()
            .map(|e| e.cursor.entry_id[0])
            .collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        log.client().mms().invoke_sequence().unwrap().next_id(),
        Some(9)
    );
    assert_eq!(log.client().mms().pending_count(), 0);
    let (client, traversal, _, _) = log.into_parts();
    assert_eq!(client.mms().pending_count(), 0);
    let final_history = traversal.into_slots();
    assert_eq!(final_history[0].cursor().unwrap().entry_id, &[1]);
    assert_eq!(final_history[1].cursor().unwrap().entry_id, &[2]);
}

struct RepairableLogWire {
    wire: Wire,
    receive_enabled: bool,
    fail_read: bool,
    fail_write: bool,
}
#[derive(Debug)]
struct LogTransportFailure;
impl core::fmt::Display for LogTransportFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("injected journal transport failure")
    }
}
impl core::error::Error for LogTransportFailure {}
impl ByteStream for RepairableLogWire {
    type Error = LogTransportFailure;
    fn peer_metadata(&self) -> PeerMetadata {
        self.wire.peer_metadata()
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if core::mem::take(&mut self.fail_read) {
            return Err(LogTransportFailure);
        }
        if !self.receive_enabled {
            return Ok(ReceiveStatus::WouldBlock);
        }
        self.wire.receive(output).map_err(|never| match never {})
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        if core::mem::take(&mut self.fail_write) {
            return Err(LogTransportFailure);
        }
        self.wire.transmit(input).map_err(|never| match never {})
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn retained_log_resumes_original_partial_transport_after_explicit_backend_repair() {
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
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut cursor = [0xa5; 16];
    let mut history = [CallerJournalCursorSlot::new(&mut cursor)];
    let mut page = [0xb6; 256];
    let mut slots = [CallerLogPageSlot::new(&mut page)];
    let mut log =
        CallerLogQuery::new(client, traversal(&mut history, None), &mut slots, 1).unwrap();
    assert_eq!(log.advance::<Infallible>(1).unwrap(), 7);
    let saved = log.recovery();
    let mut transport = RepairableLogWire {
        wire: Wire {
            chunk: 1,
            ..Default::default()
        },
        receive_enabled: false,
        fail_read: false,
        fail_write: false,
    };
    log.poll_next(&mut transport, context()).unwrap();
    let sent = transport.wire.bytes.len();
    assert!(sent > 0);
    transport.fail_write = true;
    assert!(matches!(
        log.poll_next(&mut transport, context()),
        Err(CallerMmsPollError::Stream(_))
    ));
    assert_eq!(transport.wire.bytes.len(), sent);
    assert_eq!(log.recovery(), saved);
    assert!(log.complete().is_none());
    loop {
        let turn = log.poll_next(&mut transport, context()).unwrap();
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(&mut right, &mut transport.wire) else {
        panic!("one request")
    };
    assert_eq!(
        decode_read_journal_request_borrowed(data, JournalLimits::default())
            .unwrap()
            .0,
        7
    );
    let mut response = [0; 256];
    let length =
        encode_read_journal_response_into(7, &[], false, JournalLimits::default(), &mut response)
            .unwrap();
    right.queue_data::<Infallible>(&response[..length]).unwrap();
    transport.wire = drain(&mut right, 1);
    transport.receive_enabled = true;
    log.poll_next(&mut transport, context()).unwrap();
    let received = transport.wire.offset;
    assert_eq!(received, 1);
    transport.fail_read = true;
    assert!(matches!(
        log.poll_next(&mut transport, context()),
        Err(CallerMmsPollError::Stream(_))
    ));
    assert_eq!(transport.wire.offset, received);
    assert_eq!(log.recovery(), saved);
    assert_eq!(log.client().mms().pending_count(), 1);
    loop {
        if log
            .poll_next(&mut transport, context())
            .unwrap()
            .event
            .is_some()
        {
            break;
        }
    }
    assert_eq!(
        log.accept_response::<Infallible>(1).unwrap(),
        CallerLogQueryPhase::Complete
    );
    assert!(log.complete().unwrap().is_empty());
    assert_eq!(
        log.client().mms().invoke_sequence().unwrap().next_id(),
        Some(8)
    );
    assert_eq!(log.client().mms().pending_count(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the empty and negative page lifecycle in a shared fixture"
)]
fn retained_log_empty_and_negative_pages_preserve_attachment_owners_and_publication_contract() {
    for case in 0..3 {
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
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut cursors = [[0xa5; 16]; 1];
        let mut history = cursors
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut empty = [];
        let error = CallerLogQuery::new(client, traversal(&mut history, None), &mut empty, 1)
            .err()
            .unwrap();
        assert!(matches!(error.reason(), CallerLogQueryError::Capacity));
        let (client, traversal, _) = error.into_parts();
        assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
        assert_eq!(traversal.usage().pages, 0);
        let mut page = [0xb6; 256];
        let mut slots = [CallerLogPageSlot::new(&mut page)];
        let mut log = CallerLogQuery::new(client, traversal, &mut slots, 1).unwrap();
        if case == 2 {
            assert_eq!(log.advance::<Infallible>(1).unwrap(), 7);
            let pending = log.recovery();
            let mut capture = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            for context in [context().with_deadline(0), context()] {
                assert!(matches!(
                    log.poll_next(&mut capture, context),
                    Err(openiec61850_mms::runner::CallerMmsPollError::Stream(
                        openiec61850_osi::TpktStreamError::Stopped(
                            openiec61850_platform::OperationStop::DeadlineElapsed
                        )
                    ))
                ));
                assert_eq!(log.recovery(), pending);
                assert_eq!(capture.0.bytes, [] as [u8; 0]);
            }
            assert_eq!(
                log.accept_response::<Infallible>(1),
                Err(CallerLogQueryError::Deadline)
            );
            assert_eq!(log.recovery().pending, None);
            assert!(log.complete().is_none());
            continue;
        }
        let negative = case == 1;
        request(&mut log, &mut right);
        let mut output = [0; 256];
        let length = if negative {
            use openiec61850_mms::error_pdu::*;
            encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 7,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut output,
            )
            .unwrap()
        } else {
            encode_read_journal_response_into(7, &[], false, JournalLimits::default(), &mut output)
                .unwrap()
        };
        right.queue_data::<Infallible>(&output[..length]).unwrap();
        let mut wire = drain(&mut right, 1);
        loop {
            if log.poll_next(&mut wire, context()).unwrap().event.is_some() {
                break;
            }
        }
        if negative {
            assert_eq!(
                log.accept_response::<Infallible>(1),
                Err(CallerLogQueryError::Negative)
            );
            assert!(log.complete().is_none());
            assert_eq!(log.recovery().usage.pages, 0);
            assert_eq!(log.recovery().pending, None);
            assert_eq!(log.client().mms().pending_count(), 0);
        } else {
            assert_eq!(
                log.accept_response::<Infallible>(1).unwrap(),
                CallerLogQueryPhase::Complete
            );
            let snapshot = log.complete().unwrap();
            assert!(snapshot.is_empty());
            assert_eq!(snapshot.pages(), 1);
            assert_eq!(snapshot.entries().count(), 0);
        }
    }
}

fn request(
    log: &mut CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) -> u32 {
    let id = log.advance::<Infallible>(1).unwrap();
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        let turn = log.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(peer, &mut capture.0) else {
        panic!()
    };
    let (actual, query) =
        decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
    assert_eq!(actual, id);
    assert_eq!(
        query.name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$log"
        }
    );
    if id == 8 {
        assert_eq!(query.after.unwrap().entry_id, &[1]);
    }
    id
}
fn reply(
    log: &mut CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    entry: u8,
    more: bool,
) {
    let pairs = [(&b"value"[..], &b"\x83\x01\xff"[..])];
    let entries = [BorrowedJournalDataEntry {
        entry_id: &[entry],
        time: &[0, 0, 0, entry],
        variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
    }];
    let mut output = [0; 256];
    let length = encode_read_journal_response_into(
        id,
        &entries,
        more,
        JournalLimits::default(),
        &mut output,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(peer, 1);
    loop {
        if log.poll_next(&mut wire, context()).unwrap().event.is_some() {
            break;
        }
    }
}
fn traversal<'h, 'b>(
    slots: &'h mut [CallerJournalCursorSlot<'b>],
    count: Option<i32>,
) -> CallerJournalTraversal<'static, 'h, 'b> {
    CallerJournalTraversal::new(
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$log",
            },
            start: None,
            stop: count.map(JournalStop::Entries),
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        CallerJournalTraversalLimits::default(),
        50,
        slots,
    )
    .unwrap()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn recoverable_filtered_entry_start_continues_from_exclusive_cursor_without_heap() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server(&mut rs, &mut ru, true);
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut cursor_bytes = [[0; 16]; 2];
    let mut cursors = cursor_bytes
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let tags = [b"value".as_slice()];
    let original = BorrowedJournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$log",
        },
        start: Some(JournalStart::Entry(&[1])),
        stop: Some(JournalStop::Entries(2)),
        variables: BorrowedJournalFilters::from_slice(&tags),
        after: None,
    };
    let traversal = CallerJournalTraversal::new(
        original,
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut bytes = [[0; 256]; 2];
    let mut slots = bytes.each_mut().map(|bytes| CallerLogPageSlot::new(bytes));
    let mut token = CallerLogAssociationToken::new();
    let mut replacement_token = CallerLogAssociationToken::new();
    let (mut new_client_lower, mut new_peer_lower, mut new_client_upper, mut new_peer_upper) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut new_operations = [MmsOperationSlot::EMPTY; 1];
    let mut new_item = [];
    let snapshot = BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        source: b"device",
        history: b"journal epoch",
        journal: original.name,
        cursor: BorrowedJournalCursor {
            time: &[0, 0, 0, 1],
            entry_id: &[1],
        },
        anchor_position: Some(1),
        retained_from: 1,
        next_position: 3,
        observed_at_ms: 1,
    };
    let mut log = CallerLogQuery::new(client, traversal, &mut slots, 1)
        .unwrap()
        .bind_history(&mut token)
        .unwrap_or_else(|_| panic!("expected history binding"));
    let mut replacement_token = Some(&mut replacement_token);
    for id in [7, 8] {
        if id == 8 {
            let baseline = log.history_binding().observe(snapshot);
            let (_, retained) = log
                .retain(Some(baseline), 1, 0)
                .unwrap_or_else(|_| panic!("expected retained query"));
            let mut left = super::client(&mut new_client_lower, &mut new_client_upper, true);
            right = server(&mut new_peer_lower, &mut new_peer_upper, true);
            connect(&mut left, &mut right, true);
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut new_operations,
                CallerMmsInvokeSequence::new(8),
            )
            .unwrap();
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut new_item);
            log = retained
                .resume(client, replacement_token.take().unwrap(), snapshot, 1, 0)
                .unwrap_or_else(|_| panic!("expected resume on replacement association"));
        }
        let binding = log.history_binding();
        let evidence = || (id == 8).then(|| binding.observe(snapshot));
        assert_eq!(log.recovery().deadline_ms, 50);
        assert!(matches!(
            log.publish::<Infallible>(1, 0, evidence),
            Err(CallerLogResumeError::State)
        ));
        assert_eq!(log.advance::<Infallible>(1, 0, evidence).unwrap(), id);
        let mut capture = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Default::default()
        });
        while log
            .poll_next(&mut capture, context(), 0, evidence)
            .unwrap()
            .io
            .transmit
            != TpktTransmitStatus::Idle
        {}
        let BorrowedMmsEvent::Data(data) = event(&mut right, &mut capture.0) else {
            panic!("expected journal request");
        };
        let (_, query) =
            decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
        assert!(query.variables.iter().eq(tags));
        assert_eq!(query.start, if id == 7 { original.start } else { None });
        assert_eq!(
            query.after.map(|cursor| cursor.entry_id),
            if id == 8 { Some(&[1][..]) } else { None }
        );
        let entry = u8::try_from(id - 6).unwrap();
        let pairs = [(b"value".as_slice(), b"\x83\x01\xff".as_slice())];
        let entries = [BorrowedJournalDataEntry {
            entry_id: &[entry],
            time: &[0, 0, 0, entry],
            variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
        }];
        let mut output = [0; 256];
        let length = encode_read_journal_response_into(
            id,
            &entries,
            id == 7,
            JournalLimits::default(),
            &mut output,
        )
        .unwrap();
        right.queue_data::<Infallible>(&output[..length]).unwrap();
        let mut wire = drain(&mut right, 1);
        while log
            .poll_next(&mut wire, context(), 0, evidence)
            .unwrap()
            .event
            .is_none()
        {}
        log.accept_response::<Infallible>(1, 0, evidence).unwrap();
    }
    assert_eq!(log.recovery().deadline_ms, 50);
    let binding = log.history_binding();
    let result = log
        .publish::<Infallible>(1, 0, || Some(binding.observe(snapshot)))
        .unwrap();
    assert_eq!((result.pages(), result.len()), (2, 2));
    assert!(
        result
            .entries()
            .map(|entry| entry.cursor.entry_id)
            .eq([&[1][..], &[2][..]])
    );
}

#[test]
fn retained_log_repairs_page_capacity_without_replaying_request_or_changing_history() {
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
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut cursors = [[0xa5; 16]; 2];
    let mut history = cursors
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let mut first = [0xb6; 256];
    let mut small = [0xc7; 8];
    let mut replacement = [0xd8; 256];
    let mut rejected = [0xe9; 256];
    let mut empty = [];
    let mut slots = [
        CallerLogPageSlot::new(&mut first),
        CallerLogPageSlot::new(&mut small),
    ];
    let mut log =
        CallerLogQuery::new(client, traversal(&mut history, None), &mut slots, 1).unwrap();
    request(&mut log, &mut right);
    reply(&mut log, &mut right, 7, 1, true);
    log.accept_response::<Infallible>(1).unwrap();
    request(&mut log, &mut right);
    reply(&mut log, &mut right, 8, 2, false);
    let saved = log.recovery();
    assert_eq!(
        log.accept_response::<Infallible>(1),
        Err(CallerLogQueryError::Capacity)
    );
    assert!(log.replace_next_page_storage(&mut empty).is_err());
    assert_eq!(log.recovery(), saved);
    let original = log.replace_next_page_storage(&mut replacement).unwrap();
    assert_eq!(original, &[0xc7; 8]);
    assert_eq!(log.recovery(), saved);
    assert_eq!(log.client().mms().pending_count(), 1);
    assert_eq!(
        log.client().mms().invoke_sequence().unwrap().next_id(),
        Some(9)
    );
    assert_eq!(
        log.accept_response::<Infallible>(1).unwrap(),
        CallerLogQueryPhase::Complete
    );
    assert_eq!(
        log.complete()
            .unwrap()
            .entries()
            .map(|e| e.cursor.entry_id[0])
            .collect::<Vec<_>>(),
        [1, 2]
    );
    let complete = log.recovery();
    let untouched = log.replace_next_page_storage(&mut rejected).unwrap_err();
    assert_eq!(untouched, &[0xe9; 256]);
    assert_eq!(log.recovery(), complete);
    assert_eq!(
        log.accept_response::<Infallible>(1),
        Err(CallerLogQueryError::State)
    );
    assert_eq!(log.client().mms().pending_count(), 0);
}

#[test]
fn retained_log_snapshot_preserves_query_direction_and_outlives_original_client() {
    for count in [None, Some(2), Some(-2)] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let mut cursors = [[0xa5; 16]; 2];
        let mut history = cursors
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut pages = [[0xb6; 256]; 2];
        let mut slots = pages.each_mut().map(|bytes| CallerLogPageSlot::new(bytes));
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let mut item = [];
        let snapshot = {
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let mut log =
                CallerLogQuery::new(client, traversal(&mut history, count), &mut slots, 1).unwrap();
            assert!(log.complete().is_none());
            assert_eq!(request(&mut log, &mut right), 7);
            reply(&mut log, &mut right, 7, 1, true);
            assert_eq!(
                log.accept_response::<Infallible>(1).unwrap(),
                CallerLogQueryPhase::Active
            );
            assert_eq!(log.recovery().usage.entries, 1);
            assert!(log.complete().is_none());
            assert_eq!(request(&mut log, &mut right), 8);
            reply(&mut log, &mut right, 8, 2, count.is_some());
            assert_eq!(
                log.accept_response::<Infallible>(1).unwrap(),
                CallerLogQueryPhase::Complete
            );
            let recovery = log.recovery();
            assert_eq!(
                (
                    recovery.initial_invoke_id,
                    recovery.invoke_id,
                    recovery.pending,
                    recovery.deadline_ms
                ),
                (Some(7), Some(8), None, 50)
            );
            assert_eq!(
                log.advance::<Infallible>(1),
                Err(CallerLogQueryError::State)
            );
            log.cancel::<Infallible>().unwrap();
            assert_eq!(log.recovery(), recovery);
            let Ok((client, history, snapshot)) = log.into_snapshot() else {
                panic!("complete journal snapshot");
            };
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(history.state(), CallerJournalTraversalState::Complete);
            snapshot
        };
        assert_eq!(
            (snapshot.pages(), snapshot.len(), snapshot.is_empty()),
            (2, 2, false)
        );
        let ids: Vec<_> = snapshot
            .entries()
            .map(|entry| entry.cursor.entry_id[0])
            .collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(snapshot.page(1).unwrap().entries.len(), 1);
        assert!(snapshot.page(2).is_none());
    }
}

#[test]
fn retained_log_rejects_storage_cycles_wrong_ids_and_expiry_before_retiring_original_page() {
    for case in 0..5 {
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
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut cursors = [[0xa5; 16]; 2];
        let mut history = cursors
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut first = [0xb6; 256];
        let mut second = [0xc7; 256];
        let mut slots = [
            CallerLogPageSlot::new(&mut first),
            CallerLogPageSlot::new(if case == 0 {
                &mut second[..8]
            } else {
                &mut second
            }),
        ];
        let mut log =
            CallerLogQuery::new(client, traversal(&mut history, None), &mut slots, 1).unwrap();
        request(&mut log, &mut right);
        reply(&mut log, &mut right, 7, 1, true);
        log.accept_response::<Infallible>(1).unwrap();
        if case == 4 {
            let saved = log.recovery();
            assert_eq!(
                log.advance::<Infallible>(50),
                Err(CallerLogQueryError::Deadline)
            );
            assert_eq!(log.recovery().usage, saved.usage);
            assert_eq!(log.recovery().phase, CallerLogQueryPhase::Failed);
            assert_eq!(log.recovery().invoke_id, Some(7));
            assert!(log.complete().is_none());
            let (client, _, _, recovery) = log.into_parts();
            assert_eq!(recovery.pending, None);
            assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(second, [0xc7; 256]);
            continue;
        }
        request(&mut log, &mut right);
        reply(
            &mut log,
            &mut right,
            if case == 2 { 9 } else { 8 },
            if case == 1 { 1 } else { 2 },
            false,
        );
        let saved = log.recovery();
        assert!(
            log.accept_response::<Infallible>(if case == 3 { 50 } else { 1 })
                .is_err()
        );
        assert!(log.complete().is_none());
        assert_eq!(log.recovery().usage, saved.usage);
        if case != 3 {
            assert_eq!(log.recovery(), saved);
        }
        log.cancel::<Infallible>().unwrap();
        let (client, _, _, recovery) = log.into_parts();
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(recovery.usage.entries, 1);
        assert_eq!(recovery.invoke_id, Some(8));
        assert_eq!(second, [0xc7; 256]);
    }
}
