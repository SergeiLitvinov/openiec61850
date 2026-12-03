//! End-to-end recovery with the production journal store over local TCP.
use super::*;
use crate::logging::{LogLimits, LogStore};
use openiec61850_mms::{
    IedClient,
    client::MmsClientEvent,
    connection::ClientConnectOptions,
    ied::logs::{
        LogHistoryProfile, LogHistoryReason, LogHistorySnapshot, LogQueryEvent, LogQueryLimits,
        LogQueryResumeError,
    },
    journal::{
        BorrowedJournalCursor, JournalCursor, JournalLimits, JournalQuery, JournalStart,
        JournalStop,
    },
};

#[test]
fn authorized_journal_history_requires_the_original_live_connection_owner() {
    use crate::fixed_model::{FixedModelError, JournalHistoryRequest};

    struct LogRead;
    impl AuthorizationPolicy for LogRead {
        fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
            if request.service == AuthorizedService::LogRead {
                AuthorizationDecision::Permit
            } else {
                AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
            }
        }
    }
    let mut network = Network::new(false);
    network
        .model
        .add_journal(
            REFERENCE.into(),
            "value".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    network
        .model
        .append_journal(REFERENCE, OCCURRENCE_MS, 0, &Data::Boolean(true))
        .unwrap();
    let time =
        openiec61850_mms::iec_values::MmsBinaryTime::from_unix_milliseconds_utc(OCCURRENCE_MS)
            .unwrap();
    let id_bytes = 1_u64.to_be_bytes();
    let request = JournalHistoryRequest {
        journal: JOURNAL,
        cursor: BorrowedJournalCursor {
            time: time.octets(),
            entry_id: &id_bytes,
        },
        source: b"source",
        history: b"epoch",
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        observed_at_ms: 1,
    };
    let peer = network.connect();
    let other = network.connect();
    let subject = |id: ServerConnectionId| AuthorizationSubject {
        association: id.association_id(),
        principal: None,
        evidence: AuthenticationEvidence::default(),
    };
    let snapshot = |network: &mut Network, id, owner, request| {
        network.set.journal_history_snapshot_authorized(
            id,
            &network.model,
            request,
            subject(owner),
            &LogRead,
        )
    };
    assert!(matches!(
        snapshot(&mut network, peer.id, other.id, request),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(
        snapshot(&mut network, peer.id, peer.id, request)
            .unwrap()
            .anchor_position,
        Some(1)
    );
    assert!(matches!(
        snapshot(
            &mut network,
            peer.id,
            peer.id,
            JournalHistoryRequest {
                observed_at_ms: 90,
                ..request
            }
        ),
        Err(FixedModelError::AccessDenied)
    ));
    let closed = peer.id;
    network.release(peer);
    assert!(matches!(
        snapshot(&mut network, closed, closed, request),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(snapshot(&mut network, other.id, other.id, request).is_ok());
    network.release(other);
}

const REFERENCE: &str = "LD0/LLN0$log";
const JOURNAL: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"LLN0$log",
};
const OCCURRENCE_MS: u64 = 1_700_000_000_000;

#[test]
fn journal_pages_resume_on_tcp_at_the_negotiated_response_budget() {
    use openiec61850_mms::journal::{decode_read_journal, encode_read_journal};

    let mut network = Network::new(false);
    let limits = JournalLimits::default();
    network
        .model
        .add_journal(
            REFERENCE.into(),
            "value".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            limits,
        )
        .unwrap();
    for value in [true, false] {
        network
            .model
            .append_journal(REFERENCE, OCCURRENCE_MS, 0, &Data::Boolean(value))
            .unwrap();
    }
    let request = |stop, after: Option<&JournalCursor>| {
        let mut bytes = Vec::new();
        encode_read_journal(
            INVOKE,
            JournalQuery {
                name: JOURNAL,
                start: None,
                stop,
                variables: &[],
                after,
            },
            limits,
            &mut bytes,
        )
        .unwrap();
        bytes
    };
    let terminal = network
        .model
        .dispatch_association(
            &request(Some(JournalStop::Entries(1)), None),
            crate::report_control::AssociationId(0),
        )
        .unwrap()
        .len();
    let budget = terminal + 3;
    let mut peer = network.connect_with_limit(Some(u32::try_from(budget).unwrap()));
    let mut cursor = None;
    for (expected, size, more) in [(1_u64, budget, true), (2, terminal, false)] {
        let request = request(None, cursor.as_ref());
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&request)
            .unwrap();
        let response = network.data(&mut peer);
        assert_eq!(response.len(), size);
        let (id, page) = decode_read_journal(&response, limits).unwrap();
        assert_eq!(id, INVOKE);
        assert_eq!(page.more_follows, more);
        let [entry] = page.entries.as_slice() else {
            panic!("expected one journal entry")
        };
        assert_eq!(entry.cursor.entry_id, expected.to_be_bytes());
        cursor = Some(entry.cursor.clone());
    }
    network.release(peer);
}

fn connect(network: &mut Network) -> (IedClient<StdTcpStream>, ServerConnectionId) {
    let stream =
        StdTcpStream::connect(network.listener.local_address().unwrap(), context()).unwrap();
    let mut client = IedClient::connect(
        stream,
        initiator(),
        ClientConnectOptions::default(),
        VariableAccessLimits::default(),
        90,
    )
    .unwrap();
    let id = network.accept_connection();
    loop {
        network.pump();
        if matches!(
            client.poll(context(), network.now).unwrap(),
            MmsClientEvent::Associated
        ) {
            return (client, id);
        }
    }
}

fn observe<'a>(
    model: &FixedMmsModel,
    cursor: &'a JournalCursor,
    now: u64,
) -> LogHistorySnapshot<'a> {
    let snapshot = model
        .journal_history_snapshot(
            JOURNAL,
            BorrowedJournalCursor {
                time: &cursor.time,
                entry_id: &cursor.entry_id,
            },
            b"test-server",
            b"test-history-1",
            LogHistoryProfile::AppendOnlyRetainedAnchor,
            now,
        )
        .unwrap();
    LogHistorySnapshot::from_borrowed(snapshot, cursor).unwrap()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the original checkpoint, disconnect, eviction and published result in one transcript"
)]
fn retained_entry_start_recovers_after_real_store_eviction_and_tcp_loss() {
    for variables in [&[][..], &[b"value".as_slice()][..]] {
        for tail in [
            Tail::Retained,
            Tail::Evicted,
            Tail::Recreated,
            Tail::SourceChanged,
            Tail::RolledBack,
        ] {
            check_retained_entry_start(variables, tail);
        }
    }
}

#[derive(Clone, Copy)]
enum Tail {
    Retained,
    Evicted,
    Recreated,
    SourceChanged,
    RolledBack,
}

#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
#[allow(clippy::cast_sign_loss, reason = "Nonnegative fixture or field")]
fn check_retained_entry_start(variables: &[&[u8]], tail: Tail) {
    let mut network = Network::new(false);
    network
        .model
        .add_journal(
            REFERENCE.into(),
            "value".into(),
            LogStore::new(LogLimits {
                max_entries: 3,
                ..LogLimits::default()
            })
            .unwrap(),
            JournalLimits {
                max_entries: 1,
                ..JournalLimits::default()
            },
        )
        .unwrap();
    let append = |model: &mut FixedMmsModel, value| {
        model
            .append_journal(REFERENCE, OCCURRENCE_MS, 0, &Data::Integer(value))
            .unwrap()
    };
    for value in 1..=3 {
        assert_eq!(
            append(&mut network.model, value),
            u64::try_from(value).unwrap()
        );
    }
    let (mut client, id) = connect(&mut network);
    let start = 1_u64.to_be_bytes();
    let mut operation = client
        .begin_recoverable_query_log(
            JournalQuery {
                name: JOURNAL,
                start: Some(JournalStart::Entry(&start)),
                stop: Some(JournalStop::Entries(4)),
                variables,
                after: None,
            },
            LogQueryLimits {
                max_pages: 6,
                ..LogQueryLimits::default()
            },
            70,
        )
        .unwrap();
    while operation.recovery().accepted_entries < 2 {
        network.pump();
        assert!(matches!(
            operation.poll(&mut client, context(), network.now).unwrap(),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock
        ));
    }
    let checkpoint = operation.checkpoint(1024).unwrap().unwrap();
    let snapshot = observe(&network.model, checkpoint.cursor(), network.now);
    assert_eq!(
        (snapshot.anchor_position, snapshot.retained_from),
        (Some(2), 1)
    );
    let observation = client
        .capture_log_history_observation(snapshot, 1024)
        .unwrap();
    operation
        .admit_recovery_history(&client, observation, 1024, network.now, 0)
        .unwrap();
    assert!(network.set.close(id, &mut network.model));
    loop {
        network.checkpoint();
        if operation.poll(&mut client, context(), network.now).is_err() {
            break;
        }
    }
    let mut state = operation
        .take_recovery(&mut client, context(), network.now)
        .unwrap();
    assert_eq!(state.recovery().requested_pages, 3);
    assert_eq!(append(&mut network.model, 4), 4);
    network.now += 1;
    let (mut client, new_id) = connect(&mut network);
    assert_ne!(id, new_id);
    let snapshot = observe(
        &network.model,
        state.checkpoint().unwrap().cursor(),
        network.now,
    );
    assert_eq!(
        (snapshot.anchor_position, snapshot.retained_from),
        (Some(2), 2)
    );
    let observation = client
        .capture_log_history_observation(snapshot, 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), network.now, 0)
        .unwrap();
    assert_eq!(
        resumed.checkpoint().start(),
        Some(JournalStart::Entry(&start))
    );
    // Admit the fifth read but never deliver its response. Keep page three private.
    while resumed.recovery().requested_pages < 5 {
        network.pump();
        let snapshot = observe(&network.model, resumed.checkpoint().cursor(), network.now);
        let evidence = client
            .capture_log_recovery_evidence(resumed.history_stage().unwrap(), snapshot, 1024)
            .unwrap();
        assert!(matches!(
            resumed
                .poll(&mut client, context(), network.now, Some(&evidence))
                .unwrap(),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock
        ));
    }
    assert!(network.set.close(new_id, &mut network.model));
    loop {
        network.checkpoint();
        let snapshot = observe(&network.model, resumed.checkpoint().cursor(), network.now);
        let evidence = client
            .capture_log_recovery_evidence(resumed.history_stage().unwrap(), snapshot, 1024)
            .unwrap();
        match resumed.poll(&mut client, context(), network.now, Some(&evidence)) {
            Err(LogQueryResumeError::Operation(_)) => break,
            Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => (),
            _ => panic!("second disconnect published or failed with an unexpected outcome"),
        }
    }
    let mut state = resumed
        .into_recovery(&mut client, context(), network.now, 1024)
        .unwrap();
    let accounting = state.recovery();
    assert_eq!(
        (
            accounting.accepted_entries,
            accounting.requested_pages,
            accounting.deadline_ms
        ),
        (3, 5, 70)
    );
    let mut history = b"test-history-1".as_slice();
    match tail {
        Tail::Retained | Tail::SourceChanged => (),
        Tail::RolledBack => {
            // Restore an earlier store with the same epoch and cursor bytes.
            network.model.remove_journals(&[REFERENCE], true).unwrap();
            network
                .model
                .add_journal(
                    REFERENCE.into(),
                    "value".into(),
                    LogStore::new(LogLimits::default()).unwrap(),
                    JournalLimits::default(),
                )
                .unwrap();
            for value in 1..=3 {
                append(&mut network.model, value);
            }
        }
        Tail::Evicted => {
            assert_eq!(append(&mut network.model, 5), 5);
        }
        Tail::Recreated => {
            network.model.remove_journals(&[REFERENCE], true).unwrap();
            network
                .model
                .add_journal(
                    REFERENCE.into(),
                    "value".into(),
                    LogStore::new(LogLimits {
                        max_entries: 3,
                        ..Default::default()
                    })
                    .unwrap(),
                    JournalLimits {
                        max_entries: 1,
                        ..Default::default()
                    },
                )
                .unwrap();
            // The replacement deliberately assigns identical IDs and timestamps to different data.
            for id in 1..=4 {
                assert_eq!(append(&mut network.model, 100 + id), id as u64);
            }
            history = b"test-history-2";
        }
    }
    network.now += 1;
    let (mut client, final_id) = connect(&mut network);
    assert_ne!(final_id, new_id);
    let mut snapshot = observe(
        &network.model,
        state.checkpoint().unwrap().cursor(),
        network.now,
    );
    snapshot.history = history;
    if matches!(tail, Tail::SourceChanged) {
        snapshot.source = b"replacement-source";
    }
    let observation = client
        .capture_log_history_observation(snapshot, 1024)
        .unwrap();
    if matches!(tail, Tail::Retained) {
        let later = network.now + 1;
        assert!(matches!(
            state.begin_resume(&mut client, Some(&observation), context(), later, 0),
            Err(LogQueryResumeError::History(a)) if a.reason == LogHistoryReason::StaleEvidence
        ));
        assert!(matches!(
            state.begin_resume(&mut client, Some(&observation), context(), network.now, 0),
            Err(LogQueryResumeError::History(a)) if a.reason == LogHistoryReason::ClockRegression
        ));
        assert_eq!(state.recovery(), accounting);
        network.now = later;
    }
    let observation = if matches!(tail, Tail::Retained) {
        client
            .capture_log_history_observation(
                observe(
                    &network.model,
                    state.checkpoint().unwrap().cursor(),
                    network.now,
                ),
                1024,
            )
            .unwrap()
    } else {
        observation
    };
    let result = state.begin_resume(&mut client, Some(&observation), context(), network.now, 0);
    if !matches!(tail, Tail::Retained) {
        let Err(LogQueryResumeError::History(assessment)) = result else {
            panic!("unexpected resume outcome")
        };
        assert_eq!(
            assessment.reason,
            match tail {
                Tail::Evicted => LogHistoryReason::AnchorAbsent,
                Tail::Recreated => LogHistoryReason::HistoryChanged,
                Tail::SourceChanged => LogHistoryReason::SourceChanged,
                Tail::RolledBack => LogHistoryReason::MetadataRegression,
                Tail::Retained => unreachable!(),
            }
        );
        assert_eq!(state.recovery(), accounting);
        assert!(network.set.close(final_id, &mut network.model));
        return;
    }
    let mut resumed = result.unwrap();
    let entries = loop {
        network.pump();
        let snapshot = observe(&network.model, resumed.checkpoint().cursor(), network.now);
        let evidence = client
            .capture_log_recovery_evidence(resumed.history_stage().unwrap(), snapshot, 1024)
            .unwrap();
        match resumed
            .poll(&mut client, context(), network.now, Some(&evidence))
            .unwrap()
        {
            LogQueryEvent::Complete(entries) => break entries,
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock => {}
            LogQueryEvent::InformationReport(_) => panic!("unexpected report"),
        }
    };
    assert_eq!(resumed.recovery().requested_pages, 6);
    assert_eq!(resumed.recovery().deadline_ms, 70);
    let expected = [1_u64, 2, 3, 4].map(u64::to_be_bytes);
    assert!(
        entries
            .iter()
            .map(|entry| entry.cursor.entry_id.as_slice())
            .eq(expected.iter().map(<[u8; 8]>::as_slice))
    );
    assert!(
        entries
            .windows(2)
            .all(|pair| pair[0].cursor.time == pair[1].cursor.time)
    );
    assert!(network.set.close(final_id, &mut network.model));
}
