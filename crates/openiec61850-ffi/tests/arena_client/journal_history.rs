//! Allocation-counted common history and caller checkpoint/request-budget rules.
use super::*;
use openiec61850_mms::{CallerIedClient, caller_ied::logs::*, journal::*};

fn snapshot(cursor: BorrowedJournalCursor<'_>) -> BorrowedLogHistorySnapshot<'_> {
    BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
        source: b"source",
        history: b"history",
        journal: ObjectName::VmdSpecific(b"log"),
        cursor,
        anchor_position: Some(7),
        retained_from: 6,
        next_position: 9,
        observed_at_ms: 1,
    }
}
#[test]
fn shared_history_evaluation_allocates_nothing_for_retained_loss_and_dense_advance() {
    let old = snapshot(BorrowedJournalCursor {
        time: b"\0\0\0\x07",
        entry_id: b"\xff",
    });
    let mut current = old;
    current.anchor_position = Some(9);
    current.retained_from = 9;
    current.next_position = 10;
    current.cursor.entry_id = b"\x02";
    let (retained, advanced, absent, loss) = no_alloc(|| {
        let mut absent = old;
        absent.anchor_position = None;
        absent.retained_from = 9;
        (
            old.assess_resume(Some(old), 1, 0),
            old.validate_advance(current, 2, 1, 0),
            old.assess_resume(None, 1, 0),
            old.assess_resume(Some(absent), 1, 0),
        )
    });
    assert_eq!(retained.status, LogHistoryStatus::ContinuityProven);
    assert_eq!(advanced, Ok(()));
    assert_eq!(absent.status, LogHistoryStatus::Unverifiable);
    assert_eq!(loss.status, LogHistoryStatus::LossDetected);
}
fn receive_page(
    log: &mut CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    expected_id: u32,
    entry_id: u8,
) {
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        if log.poll_next(&mut capture, context()).unwrap().io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(peer, &mut capture.0) else {
        panic!("journal request");
    };
    assert_eq!(
        decode_read_journal_request_borrowed(data, JournalLimits::default())
            .unwrap()
            .0,
        expected_id
    );
    let entries = [BorrowedJournalDataEntry {
        entry_id: &[entry_id],
        time: b"\0\0\0\x07",
        variables: BorrowedJournalEncodedVariables::from_slice(&[]),
    }];
    let mut bytes = [0; 128];
    let length = encode_read_journal_response_into(
        expected_id,
        &entries,
        true,
        JournalLimits::default(),
        &mut bytes,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&bytes[..length]).unwrap();
    let mut incoming = drain(peer, 1);
    loop {
        if log
            .poll_next(&mut incoming, context())
            .unwrap()
            .event
            .is_some()
        {
            break;
        }
    }
    no_alloc(|| log.accept_response::<Infallible>(1)).unwrap();
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep caller buffer lifetimes visible through repair and failed reattachment"
)]
fn caller_checkpoint_and_request_limit_survive_storage_repair_without_allocation() {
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
    let mut cursors = [[0; 16]; 4];
    let mut history = cursors.each_mut().map(|v| CallerJournalCursorSlot::new(v));
    let original = BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: Some(JournalStop::Entries(3)),
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: Some(BorrowedJournalCursor {
            time: b"\0\0\0\x07",
            entry_id: b"\x09",
        }),
    };
    let traversal = CallerJournalTraversal::new(
        original,
        CallerJournalTraversalLimits::default(),
        50,
        &mut history,
    )
    .unwrap();
    let mut pages = [[0; 128]; 3];
    let mut slots = pages.each_mut().map(|v| CallerLogPageSlot::new(v));
    let mut replacements = [[0; 128]; 4];
    let mut replacement_slots = replacements.each_mut().map(|v| CallerLogPageSlot::new(v));
    let mut log = no_alloc(|| CallerLogQuery::new(client, traversal, &mut slots, 1).unwrap());
    assert!(log.checkpoint().is_none());
    assert!(log.set_request_limit(0).is_err());
    no_alloc(|| log.set_request_limit(2)).unwrap();
    assert_eq!(no_alloc(|| log.advance::<Infallible>(1)).unwrap(), 7);
    let before = log.recovery();
    assert!(no_alloc(|| log.advance::<Infallible>(1)).is_err());
    assert_eq!(log.recovery(), before);
    receive_page(&mut log, &mut right, 7, 255);
    let (assessment, original_count, original_id, cursor_id) = no_alloc(|| {
        let checkpoint = log.checkpoint().unwrap();
        let request = checkpoint.original_query();
        (
            checkpoint.assess_history(Some(snapshot(checkpoint.cursor())), 1, 0),
            request.stop,
            request.after.unwrap().entry_id[0],
            checkpoint.cursor().entry_id[0],
        )
    });
    assert_eq!(assessment.status, LogHistoryStatus::ContinuityProven);
    assert_eq!(original_count, Some(JournalStop::Entries(3)));
    assert_eq!((original_id, cursor_id), (9, 255));
    assert_eq!(no_alloc(|| log.advance::<Infallible>(1)).unwrap(), 8);
    receive_page(&mut log, &mut right, 8, 2);
    let before = log.recovery();
    assert_eq!(
        (
            before.requested_pages,
            before.request_limit,
            before.usage.pages
        ),
        (2, Some(2), 2)
    );
    assert!(no_alloc(|| log.set_request_limit(3)).is_err());
    let Ok(old_slots) = no_alloc(|| log.replace_page_slots(&mut replacement_slots)) else {
        panic!("fresh bank");
    };
    assert_eq!(old_slots.len(), 3);
    assert!(matches!(
        no_alloc(|| log.advance::<Infallible>(1)),
        Err(CallerLogQueryError::RequestLimit)
    ));
    assert_eq!(log.recovery(), before);
    assert!(log.complete().is_none());
    no_alloc(|| log.cancel::<Infallible>()).unwrap();
    assert_eq!(log.checkpoint().unwrap().cursor().entry_id, [2]);
    let (client, traversal, slots, metadata) = log.into_parts();
    assert_eq!((metadata.requested_pages, metadata.deadline_ms), (2, 50));
    let refusal = no_alloc(|| match CallerLogQuery::new(client, traversal, slots, 1) {
        Err(refusal) => refusal,
        Ok(_) => panic!("used traversal cannot rebind"),
    });
    assert!(matches!(refusal.reason(), CallerLogQueryError::State));
}

#[test]
fn caller_checkpoint_does_not_admit_unsupported_query_profiles() {
    for variant in 0..5 {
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
        let mut cursor = [0; 16];
        let mut history = [CallerJournalCursorSlot::new(&mut cursor)];
        let mut input = BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        };
        match variant {
            0 => input.start = Some(JournalStart::Time(b"\0\0\0\0")),
            1 => input.stop = Some(JournalStop::Time(b"\0\0\0\x09")),
            2 => input.stop = Some(JournalStop::Entries(-3)),
            3 => input.variables = BorrowedJournalFilters::from_slice(&[b"v"]),
            4 => input.name = ObjectName::AssociationSpecific(b"log"),
            _ => unreachable!(),
        }
        let traversal = CallerJournalTraversal::new(
            input,
            CallerJournalTraversalLimits::default(),
            50,
            &mut history,
        )
        .unwrap();
        let mut pages = [[0; 128]; 2];
        let mut slots = pages.each_mut().map(|v| CallerLogPageSlot::new(v));
        let mut log = CallerLogQuery::new(client, traversal, &mut slots, 1).unwrap();
        assert_eq!(log.advance::<Infallible>(1).unwrap(), 7);
        receive_page(&mut log, &mut right, 7, 1);
        let checkpoint = log.checkpoint().unwrap();
        let mut evidence = snapshot(checkpoint.cursor());
        evidence.journal = checkpoint.original_query().name;
        let (absent, unsupported) = no_alloc(|| {
            (
                checkpoint.assess_history(None, 1, 0),
                checkpoint.assess_history(Some(evidence), 1, 0),
            )
        });
        assert_eq!(absent.reason, LogHistoryReason::NoEvidence);
        assert_eq!(unsupported.status, LogHistoryStatus::Unsupported);
        assert!(log.complete().is_none());
        log.cancel::<Infallible>().unwrap();
    }
}
