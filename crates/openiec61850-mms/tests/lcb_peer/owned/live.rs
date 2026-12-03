//! Actual upstream-generated change logging, bounded retention and exclusive continuation.
use super::*;
use openiec61850_mms::{
    data_reference::DataReference,
    ied::blocking::IedError,
    ied::logs::{LogQueryEvent, LogQueryLimits},
    journal::{JournalCursor, JournalEntry},
};
fn query(
    client: &mut IedClient<ObservedTcp>,
    after: Option<&JournalCursor>,
    binding: &str,
    context: OperationContext<'_>,
) -> Vec<JournalEntry> {
    let begin = [0; 6];
    let end = [0x05, 0x26, 0x5b, 0xff, 0xff, 0xff];
    let query = JournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"PeerLD0",
            item_id: b"LLN0$secondlog",
        },
        // The pinned peer chooses range selection when both range bounds exist,
        // even if entryToStartAfter is also present. Use its standalone cursor form.
        start: after.is_none().then_some(JournalStart::Time(&begin)),
        stop: after.is_none().then_some(JournalStop::Time(&end)),
        variables: &[],
        after,
    };
    let limits = LogQueryLimits {
        page: openiec61850_mms::journal::JournalLimits {
            encoding: openiec61850_mms::journal::JournalVariableEncoding::ContextTagged,
            max_entries: 3,
            max_variables: 2,
            max_entry_id: 8,
            max_text: 129,
            ..Default::default()
        },
        max_pages: 2,
        max_entries: 3,
        max_bytes: 4096,
    };
    if binding == "blocking" {
        return client.blocking().query_log(query, limits, context).unwrap();
    }
    if binding == "async" {
        let timer = Rc::new(RefCell::new(Timer::default()));
        let mut wake = Runtime(timer.clone());
        let mut adapter = client.asynchronous(&mut wake);
        return run_future(adapter.query_log(query, limits, context), &timer, context).unwrap();
    }
    let mut operation = client
        .begin_query_log(query, limits, context.deadline_ms())
        .unwrap();
    loop {
        match operation.poll(client, context, context.now_ms()).unwrap() {
            LogQueryEvent::Complete(entries) => {
                if let Some(checkpoint) = operation.checkpoint(4096).unwrap() {
                    let refusal = checkpoint
                        .bind_history(client, None, context.now_ms(), 0)
                        .err()
                        .unwrap();
                    assert_eq!(
                        refusal.status,
                        openiec61850_mms::ied::logs::LogHistoryStatus::Unverifiable
                    );
                    assert_eq!(
                        refusal.reason,
                        openiec61850_mms::ied::logs::LogHistoryReason::NoEvidence
                    );
                } else {
                    assert_eq!(entries, [] as [JournalEntry; 0]);
                }
                println!(
                    "LOG HISTORY WIRE UNVERIFIABLE empty={}",
                    u8::from(entries.is_empty())
                );
                return entries;
            }
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            LogQueryEvent::InformationReport(_) => panic!("unexpected journal report"),
        }
    }
}
fn input(
    client: &mut IedClient<ObservedTcp>,
    value: bool,
    binding: &str,
    context: OperationContext<'_>,
) {
    let name =
        DataReference::parse("PeerLD0/LLN0.Input.setVal", "SP".parse().unwrap(), 64).unwrap();
    if binding == "blocking" {
        client
            .blocking()
            .write_value(&name, Data::Boolean(value), context)
            .unwrap();
        return;
    }
    if binding == "async" {
        let timer = Rc::new(RefCell::new(Timer::default()));
        let mut wake = Runtime(timer.clone());
        let mut adapter = client.asynchronous(&mut wake);
        run_future(
            adapter.write_value(&name, Data::Boolean(value), context),
            &timer,
            context,
        )
        .unwrap();
        return;
    }
    let id = client
        .write_value(&name, Data::Boolean(value), context.deadline_ms())
        .unwrap();
    loop {
        match client.poll(context, context.now_ms()).unwrap() {
            MmsClientEvent::Write { invoke_id, results } => {
                assert_eq!(invoke_id, id);
                assert_eq!(results, [WriteResult::Success]);
                return;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            other => panic!("input write: {other:?}"),
        }
    }
}
fn value(entry: &JournalEntry) -> bool {
    assert_eq!(
        (
            entry.cursor.entry_id.len(),
            entry.cursor.time.len(),
            entry.variables.len()
        ),
        (8, 6, 2)
    );
    let reference = core::str::from_utf8(&entry.variables[0].tag).unwrap();
    assert!(reference.contains("Status") && reference.contains("stVal"));
    assert_eq!(entry.variables[1].tag, b"ReasonCode");
    assert!(
        matches!(&entry.variables[1].value,OwnedData::BitString {unused_bits:1,bytes} if bytes==&[0x40]),
        "actual reason {:?}",
        entry.variables[1].value
    );
    let OwnedData::Boolean(value) = entry.variables[0].value else {
        panic!("journal scalar")
    };
    value
}

fn interrupted_query_requires_source_evidence(
    address: std::net::SocketAddr,
    context: OperationContext<'_>,
    pdu_size: usize,
) {
    use openiec61850_mms::ied::logs::LogQueryResumeError;
    let socket = std::net::TcpStream::connect(address).unwrap();
    let interrupt = socket.try_clone().unwrap();
    let mut config = IedClientConfig::default();
    config.stack.mms.max_pdu_size = pdu_size;
    let mut client = IedClient::from_stream(
        StdTcpStream::from_connected(socket).unwrap(),
        config,
        context,
    )
    .unwrap();
    client.blocking().associate(context).unwrap();
    let query = JournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"PeerLD0",
            item_id: b"LLN0$secondlog",
        },
        start: Some(JournalStart::Time(&[0; 6])),
        stop: Some(JournalStop::Time(&[0x05, 0x26, 0x5b, 0xff, 0xff, 0xff])),
        variables: &[],
        after: None,
    };
    let limits = LogQueryLimits {
        page: openiec61850_mms::journal::JournalLimits {
            encoding: openiec61850_mms::journal::JournalVariableEncoding::ContextTagged,
            ..Default::default()
        },
        ..LogQueryLimits::default()
    };
    let mut operation = client
        .begin_recoverable_query_log(query, limits, context.deadline_ms())
        .unwrap();
    let initial = loop {
        match operation.poll(&mut client, context, context.now_ms()) {
            Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => {
                if operation.recovery().accepted_pages != 0 {
                    break Ok(());
                }
            }
            Err(error) => break Err(error),
            Ok(_) => panic!("the constrained peer must return an incomplete first page"),
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    if pdu_size == 128 {
        use openiec61850_mms::{
            client::MmsClientError, ied::IedError, runner::MmsRunnerError,
            variable_access::VariableAccessError,
        };
        assert!(matches!(
            initial,
            Err(IedError::Client(MmsClientError::Protocol(
                MmsRunnerError::VariableAccess(VariableAccessError::MissingField(
                    "nonempty continued journal page"
                ))
            )))
        ));
        let state = operation.recovery();
        assert_eq!(
            (
                state.requested_pages,
                state.accepted_pages,
                state.accepted_entries
            ),
            (1, 0, 0)
        );
        assert!(operation.checkpoint(4096).unwrap().is_none());
        println!("LIVE JOURNAL NO PROGRESS PASS pdu=128 requests=1 accepted=0");
        return;
    }
    initial.unwrap();
    let prefix = operation.recovery();
    assert!((1..3).contains(&prefix.accepted_entries));
    interrupt.shutdown(std::net::Shutdown::Both).unwrap();
    loop {
        match operation.poll(&mut client, context, context.now_ms()) {
            Err(_) => break,
            Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Ok(_) => panic!("unexpected result after TCP interruption"),
        }
    }
    let retained = operation.recovery();
    assert_eq!(retained.accepted_entries, prefix.accepted_entries);
    assert_eq!(retained.deadline_ms, prefix.deadline_ms);
    assert!(operation.checkpoint(4096).unwrap().is_some());
    assert!(matches!(
        operation.take_recovery(&mut client, context, context.now_ms()),
        Err(LogQueryResumeError::Invalid(
            "latest journal cursor lacks qualified history"
        ))
    ));
    assert_eq!(operation.recovery(), retained);
    println!("LIVE JOURNAL INTERRUPT PASS accepted_prefix=true qualified_history=false");
}
#[allow(
    clippy::too_many_lines,
    reason = "One complete real producer/retention/continuation/disable workflow"
)]
pub(super) fn run<'g>(
    mut session: LcbSession<'g, ObservedTcp>,
    guard: &'g Guard,
    profile: CallerLcbProfile,
    binding: &str,
    address: std::net::SocketAddr,
    context: OperationContext<'_>,
) {
    session
        .command(CallerLcbCommand::Configure, context.now_ms())
        .unwrap();
    assert!(
        step(&mut session, context, binding)
            .progress
            .failure
            .is_none()
    );
    assert!(
        step(&mut session, context, binding)
            .progress
            .configuration_verified
    );
    session
        .command(CallerLcbCommand::Enable, context.now_ms())
        .unwrap();
    step(&mut session, context, binding);
    assert_eq!(
        step(&mut session, context, binding).progress.enabled,
        Some(true)
    );
    session
        .command(CallerLcbCommand::Finish, context.now_ms())
        .unwrap();
    let (mut client, p) = session.into_recovery();
    assert_eq!(
        (p.phase, client.state()),
        (CallerLcbPhase::Complete, MmsClientState::Ready)
    );
    guard.0.set(false);
    let mut previous = query(&mut client, None, binding, context);
    let mut evicted = None;
    for index in 0..8 {
        let desired = index % 2 == 0;
        input(&mut client, desired, binding, context);
        let old = previous.last().map(|entry| entry.cursor.clone());
        let mut accepted = None;
        for _ in 0..100 {
            let records = query(&mut client, None, binding, context);
            if records
                .last()
                .is_some_and(|entry| Some(&entry.cursor) != old.as_ref() && value(entry) == desired)
            {
                accepted = Some(records);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        previous = accepted.expect("upstream did not log the acknowledged changed input");
        if index == 0 {
            evicted = previous.last().map(|entry| entry.cursor.clone());
        }
        assert!(previous.len() <= 3);
    }
    assert_eq!(previous.len(), 3);
    assert_eq!(
        previous.iter().map(value).collect::<Vec<_>>(),
        [false, true, false]
    );
    assert!(
        previous
            .windows(2)
            .all(|p| p[0].cursor.entry_id != p[1].cursor.entry_id)
    );
    let tail = query(&mut client, Some(&previous[0].cursor), binding, context);
    assert_eq!(
        tail.iter().map(|e| &e.cursor).collect::<Vec<_>>(),
        previous[1..].iter().map(|e| &e.cursor).collect::<Vec<_>>()
    );
    assert_eq!(
        query(&mut client, Some(&previous[2].cursor), binding, context),
        [] as [openiec61850_mms::journal::JournalEntry; 0]
    );
    input(&mut client, false, binding, context);
    std::thread::sleep(std::time::Duration::from_millis(30));
    assert_eq!(
        query(&mut client, None, binding, context),
        previous,
        "equal value unexpectedly logged as a change"
    );
    guard.0.set(true);
    let reference = LcbReference::new("PeerLD0", "LLN0", "first").unwrap();
    let config = LcbConfiguration::new(
        "PeerLD0/LLN0$alternate",
        "PeerLD0/LLN0$secondlog",
        TriggerOptions::from_wire(0x40).unwrap(),
        0,
    )
    .unwrap();
    let mut session = match client.into_lcb(
        reference,
        config,
        profile,
        CallerSettingEngineeringBinding::new(guard, EVIDENCE),
        context.deadline_ms(),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{:?}", e.reason),
    };
    let out = step(&mut session, context, binding);
    assert_eq!(out.progress.enabled, Some(true));
    let snapshot = out.snapshot.unwrap();
    assert!(
        matches!(snapshot.field(CallerLcbAttribute::OldEntry),CallerLcbField::Value(v) if matches!(v.data(),openiec61850_mms::data::BorrowedData::OctetString(b) if b==previous[0].cursor.entry_id))
    );
    assert!(
        matches!(snapshot.field(CallerLcbAttribute::NewEntry),CallerLcbField::Value(v) if matches!(v.data(),openiec61850_mms::data::BorrowedData::OctetString(b) if b==previous[2].cursor.entry_id))
    );
    session
        .command(CallerLcbCommand::Disable, context.now_ms())
        .unwrap();
    step(&mut session, context, binding);
    assert_eq!(
        step(&mut session, context, binding).progress.enabled,
        Some(false)
    );
    session
        .command(CallerLcbCommand::Finish, context.now_ms())
        .unwrap();
    let (mut client, _) = session.into_recovery();
    guard.0.set(false);
    input(&mut client, true, binding, context);
    std::thread::sleep(std::time::Duration::from_millis(30));
    assert_eq!(
        query(&mut client, None, binding, context),
        previous,
        "disabled LCB emitted a record"
    );
    let signal =
        DataReference::parse("PeerLD0/LLN0.Status.stVal", "ST".parse().unwrap(), 64).unwrap();
    assert_eq!(
        client.blocking().read_value(&signal, context).unwrap(),
        OwnedData::Boolean(true)
    );
    client.disconnect();
    assert_eq!(client.state(), MmsClientState::Disconnected);
    let driver = ObservedTcp {
        tcp: StdTcpStream::connect(address, context).unwrap(),
        current: guard.0.clone(),
        invalidate: Rc::new(Cell::new(false)),
    };
    let mut client = IedClient::from_stream(driver, IedClientConfig::default(), context).unwrap();
    client.blocking().associate(context).unwrap();
    assert_eq!(
        query(&mut client, Some(&previous[0].cursor), binding, context),
        previous[1..]
    );
    assert_eq!(
        query(&mut client, Some(&previous[2].cursor), binding, context),
        [] as [JournalEntry; 0]
    );
    let evicted = evicted.expect("first produced entry");
    assert!(previous.iter().all(|entry| entry.cursor != evicted));
    assert_eq!(
        query(&mut client, Some(&evicted), binding, context),
        [] as [JournalEntry; 0],
        "the peer exposes the missing anchor as an empty result"
    );
    if binding == "owned" {
        let combined = JournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"PeerLD0",
                item_id: b"LLN0$secondlog",
            },
            start: Some(JournalStart::Time(&[0; 6])),
            stop: Some(JournalStop::Time(&[0x05, 0x26, 0x5b, 0xff, 0xff, 0xff])),
            variables: &[],
            after: Some(&previous[0].cursor),
        };
        let limits = LogQueryLimits {
            page: openiec61850_mms::journal::JournalLimits {
                encoding: openiec61850_mms::journal::JournalVariableEncoding::ContextTagged,
                ..Default::default()
            },
            ..Default::default()
        };
        let entry_start = JournalQuery {
            start: Some(JournalStart::Entry(&previous[1].cursor.entry_id)),
            stop: Some(JournalStop::Entries(1)),
            after: None,
            ..combined
        };
        let mut entry_query = client
            .begin_recoverable_query_log(entry_start, limits, context.deadline_ms())
            .unwrap();
        let refusal = loop {
            match entry_query.poll(&mut client, context, context.now_ms()) {
                Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(IedError::Negative(openiec61850_mms::runner::NegativeResponse::Rejected(
                    reason,
                ))) => break reason,
                Err(error) => panic!("entry-start query: {error:?}"),
                Ok(_) => panic!("pinned peer accepted an EntryID start"),
            }
        };
        assert_eq!((refusal.pdu_type, refusal.value), (1, 0));
        assert_eq!(entry_query.recovery().requested_pages, 1);
        assert_eq!(entry_query.recovery().accepted_entries, 0);
        assert!(entry_query.checkpoint(4096).unwrap().is_none());
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(
            query(&mut client, Some(&previous[0].cursor), binding, context),
            previous[1..],
        );
        println!(
            "LIVE JOURNAL ENTRY START LIMIT PASS reason={} association_ready=true exclusive_tail=2",
            refusal.value,
        );
        let reverse = JournalQuery {
            start: None,
            stop: Some(JournalStop::Entries(-1)),
            after: Some(&previous[2].cursor),
            ..combined
        };
        let result = client.blocking().query_log(reverse, limits, context);
        assert!(
            matches!(
                result,
                Err(IedError::Negative(
                    openiec61850_mms::runner::NegativeResponse::Rejected(
                        openiec61850_mms::error_pdu::RejectReason {
                            pdu_type: 1,
                            value: 0
                        },
                    ),
                ))
            ),
            "reverse query: {result:?}"
        );
        assert_eq!(client.state(), MmsClientState::Ready);
        println!("LIVE JOURNAL REVERSE LIMIT PASS confirmed_reject=true association_ready=true");
        assert!(matches!(
            client.blocking().query_log(combined, limits, context),
            Err(IedError::Invalid("duplicate/cycling journal continuation"))
        ));
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(
            query(&mut client, Some(&previous[1].cursor), binding, context),
            previous[2..],
            "a refused continuation must not contaminate a new exclusive cursor query"
        );
        let filtered = JournalQuery {
            variables: &[b"unmatched"],
            ..combined
        };
        let result = client.blocking().query_log(filtered, limits, context);
        assert!(
            matches!(
                result,
                Err(IedError::Client(
                    openiec61850_mms::client::MmsClientError::Protocol(
                        openiec61850_mms::runner::MmsRunnerError::UnexpectedOperation,
                    ),
                ))
            ),
            "filtered query: {result:?}"
        );
        assert_eq!(client.state(), MmsClientState::Failed);
        println!(
            "LIVE JOURNAL SELECTOR LIMITS PASS range_repeats_cursor=true filter_unusable=true"
        );
    } else {
        client.blocking().close(context).unwrap();
    }
    if binding == "owned" {
        interrupted_query_requires_source_evidence(address, context, 128);
        interrupted_query_requires_source_evidence(address, context, 160);
    }
    println!(
        "LIVE JOURNAL RECONNECT PASS binding={binding} exclusive_tail=2 empty_tail=0 evicted_tail=0"
    );
    println!(
        "LIVE JOURNAL PASS binding={binding} changes=8 retained=3 exclusive_tail=2 equal=0 disabled=0"
    );
}
