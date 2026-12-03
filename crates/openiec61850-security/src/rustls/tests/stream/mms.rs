use super::*;
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::{
    BitString, InitiateRequest,
    client::{MmsClient, MmsClientEvent, ServiceResult},
    connection::{
        ClientConnectOptions, MmsClientConnect, MmsConnection, MmsPumpStatus, MmsShutdownStatus,
    },
    data::{Data, encode_data},
    ied::{IedClient, logs::LogHistoryCaptureError},
    journal::{BorrowedJournalCursor, BorrowedLogHistorySnapshot, LogHistoryProfile},
    runner::{MmsEvent, OwnedData, ReadResult},
    server::ServerPolicy,
    services::NameListLimits,
    stack::MmsStackConfig,
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
    },
};
use openiec61850_platform::{NeverCancel, OperationContext};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use openiec61850_server::{
    authorization::{
        AuthenticationEvidence, AuthorizationDecision, AuthorizationDenyReason,
        AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject, AuthorizedService,
    },
    fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable},
    report_control::AssociationId,
};
fn oid(arcs: &[u32]) -> ObjectIdentifier {
    ObjectIdentifier::new(arcs.to_vec()).unwrap()
}
fn access() -> VariableAccess<'static> {
    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LN0$CF$value",
    }])
}
struct PeerPolicy {
    principal: String,
    deny_write: Cell<bool>,
    calls: Cell<usize>,
}
impl AuthorizationPolicy for PeerPolicy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(request.subject.principal, Some(self.principal.as_str()));
        assert!(request.subject.evidence.tls);
        if request.service == AuthorizedService::Write && self.deny_write.get() {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fragmented TLS association verifies authorization and the complete MMS lifecycle"
)]
fn mutual_tls_mms_fixed_model_authorization_and_release() {
    protected_lifecycle(CloseMode::Release);
}

#[test]
fn mutual_tls_mms_abort_drains_close_notify_and_waits_for_peer_eof() {
    protected_lifecycle(CloseMode::Abort);
}

#[allow(
    clippy::too_many_lines,
    reason = "complete TLS lifecycle including service authorization and terminal transport checks"
)]
fn protected_lifecycle(mode: CloseMode) {
    let abort = matches!(mode, CloseMode::Abort);
    let certificate = generate_simple_self_signed(["ied.test".to_owned()]).unwrap();
    let fingerprint = Sha256::digest(certificate.cert.der().as_ref()).into();
    let mut provider = provider_with_certificate(&version::TLS13, certificate);
    let Pair {
        client,
        server,
        server_fingerprint,
        clock,
        c2s,
        ..
    } = streams_with_provider(false, &mut provider, fingerprint);
    let bits = BitString {
        unused_bits: 0,
        bytes: &[0xff, 0xff],
    };
    let config = MmsStackConfig::default();
    let runner = config
        .unsecured_initiator::<std::io::Error>(
            1,
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 1,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            1000,
        )
        .unwrap();
    let server_runner = config
        .responder::<std::io::Error>(
            2,
            ServerPolicy {
                max_confirmed_pdu_size: 65536,
                local_detail_called: None,
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .unwrap();
    let mut ied = IedClient::from_mms(
        MmsClient::new(
            MmsClientConnect::new(client, runner, ClientConnectOptions::default(), 1000).unwrap(),
        ),
        VariableAccessLimits::default(),
    );
    assert!(ied.transport().is_none());
    let mut server = MmsConnection::new(server, server_runner);
    let mut encoded = Vec::new();
    encode_data(&Data::Boolean(false), &mut encoded).unwrap();
    let mut model = FixedMmsModel::new_variables(
        b"test",
        b"tls-model",
        b"1",
        vec![FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LN0$CF$value".to_vec(),
            encoded_value: encoded,
        }],
        FixedModelLimits::default(),
    )
    .unwrap();
    let context = OperationContext::new(1000, &clock, &NeverCancel);
    let mut policy: Option<PeerPolicy> = None;
    let mut channel = None;
    let mut stage = 0;
    let mut releasing = false;
    let mut server_shutdown = false;
    let mut closed = false;
    let mut conclude_requests = 0;
    let mut reports_received = 0;
    for _ in 0..100_000 {
        let event = ied.poll(context, 1).unwrap();
        if matches!(event, MmsClientEvent::Associated) {
            let info = ied.transport().unwrap().channel_info().unwrap();
            let source = info.peer_identity.certificate_fingerprint.as_slice();
            assert_eq!(source, server_fingerprint);
            assert_ne!(info.peer_identity.principal, "");
            let snapshot = BorrowedLogHistorySnapshot {
                profile: LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                source,
                history: b"journal-epoch",
                journal: ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"log",
                },
                cursor: BorrowedJournalCursor {
                    time: &[0, 0, 0, 1],
                    entry_id: b"id",
                },
                anchor_position: Some(0),
                retained_from: 0,
                next_position: 1,
                observed_at_ms: 1,
            };
            #[cfg(feature = "journal-evidence")]
            {
                use crate::stream::journal::capture_journal_history;
                use openiec61850_server::{
                    fixed_model::JournalHistoryRequest,
                    logging::{LogLimits, LogStore},
                };
                let reference = "LD0/LLN0$log";
                model
                    .add_journal(
                        reference.into(),
                        "LN0$CF$value".into(),
                        LogStore::new(LogLimits::default()).unwrap(),
                        Default::default(),
                    )
                    .unwrap();
                let utc_ms = 1_700_000_000_000;
                let id = model
                    .append_journal(reference, utc_ms, 0, &Data::Boolean(true))
                    .unwrap()
                    .to_be_bytes();
                let time =
                    openiec61850_mms::iec_values::MmsBinaryTime::from_unix_milliseconds_utc(utc_ms)
                        .unwrap();
                let principal = &server
                    .stream()
                    .channel_info()
                    .unwrap()
                    .peer_identity
                    .principal
                    .clone();
                let request = JournalHistoryRequest {
                    source: &server_fingerprint,
                    history: b"history-1",
                    profile: snapshot.profile,
                    journal: ObjectName::DomainSpecific {
                        domain_id: b"LD0",
                        item_id: b"LLN0$log",
                    },
                    cursor: BorrowedJournalCursor {
                        time: time.octets(),
                        entry_id: &id,
                    },
                    observed_at_ms: 10,
                };
                let record = model
                    .journal_history_snapshot_authorized(
                        request,
                        AuthorizationSubject {
                            association: AssociationId(1),
                            principal: Some(principal),
                            evidence: AuthenticationEvidence {
                                acse: false,
                                tls: true,
                            },
                        },
                        &PeerPolicy {
                            principal: principal.clone(),
                            deny_write: Cell::new(true),
                            calls: Cell::new(0),
                        },
                    )
                    .unwrap();
                assert_eq!(record.anchor_position, Some(1));
                let challenge = [42; 32];
                let tag = server
                    .stream()
                    .journal_history_tag(record, &challenge)
                    .unwrap();
                let verify = |record, challenge, tag, epoch, now| {
                    capture_journal_history(&ied, record, challenge, tag, epoch, 128, now, 5)
                };
                assert!(verify(record, &challenge, &tag, request.history, 15).is_ok());
                use crate::stream::journal::PendingJournalObservation;
                let begin = || {
                    PendingJournalObservation::begin(
                        &ied,
                        record.journal,
                        record.cursor,
                        record.history,
                        record.profile,
                        5,
                    )
                    .unwrap()
                };
                // Client starts at 1 ms; this source counts from an unrelated epoch.
                let past_clock = clock.0.get();
                clock.0.set(1);
                // Carry application records on a disposable loopback socket. The protected
                // MMS stream provides the session binding, the evidence carrier provides framing.
                use crate::stream::journal::{JOURNAL_REPLY_BYTES, JournalEvidenceQuery};
                use std::io::{Read, Write};
                use std::net::{Shutdown, TcpListener, TcpStream};
                let mut carrier = streams_with_provider(false, &mut provider, fingerprint);
                let mut replacement = streams_with_provider(false, &mut provider, fingerprint);
                establish(&mut carrier);
                establish(&mut replacement);
                let pending = begin();
                let mut storage = [0; 256];
                let (encoded, tag) = pending
                    .routed_request(&carrier.client, &mut storage)
                    .unwrap();
                fn transmit_record(tx: &mut Stream, rx: &mut Stream, message: &[u8]) -> Vec<u8> {
                    let mut sent = 0;
                    let mut received = Vec::new();
                    for _ in 0..10_000 {
                        if sent < message.len() {
                            if let TransmitStatus::Data(n) = tx.transmit(&message[sent..]).unwrap()
                            {
                                sent += n;
                            }
                        } else {
                            tx.receive(&mut [0; 1]).unwrap();
                        }
                        let mut buf = [0; 7];
                        if let ReceiveStatus::Data(n) = rx.receive(&mut buf).unwrap() {
                            received.extend_from_slice(&buf[..n]);
                        }
                        if received.len() == message.len() {
                            return received;
                        }
                    }
                    panic!("incomplete protected evidence record");
                }
                let frame = [encoded, &tag].concat();
                let received = transmit_record(&mut carrier.client, &mut carrier.server, &frame);
                let (body, received_tag) = received.split_at(encoded.len());
                let received_tag = received_tag.try_into().unwrap();
                assert!(
                    server
                        .stream()
                        .verify_routed_request(&replacement.server, body, received_tag)
                        .is_none()
                );
                assert!(
                    replacement
                        .server
                        .verify_routed_request(&carrier.server, body, received_tag)
                        .is_none()
                );
                let mut changed = body.to_vec();
                changed[3] ^= 1;
                assert!(
                    server
                        .stream()
                        .verify_routed_request(&carrier.server, &changed, received_tag)
                        .is_none()
                );
                use crate::stream::journal::HostedJournalSource;
                use openiec61850_server::{
                    authorization::DenyAll, connection_set::MmsServerConnections,
                };
                let mut connections = MmsServerConnections::new(1.try_into().unwrap());
                let connection = connections.insert(server, 90).unwrap();
                let source_config = HostedJournalSource {
                    fingerprint: &server_fingerprint,
                    history: request.history,
                    journal: request.journal,
                    profile: request.profile,
                };
                let allow = PeerPolicy {
                    principal: principal.clone(),
                    deny_write: Cell::new(true),
                    calls: Cell::new(0),
                };
                assert!(
                    source_config
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &allow,
                            10,
                            body,
                            received_tag
                        )
                        .is_none()
                );
                connections
                    .poll_authorized(
                        &mut model,
                        context,
                        10,
                        |_| AuthorizationSubject {
                            association: AssociationId(37),
                            principal: Some(principal),
                            evidence: AuthenticationEvidence {
                                acse: false,
                                tls: true,
                            },
                        },
                        &allow,
                    )
                    .unwrap();
                let rotated = HostedJournalSource {
                    history: b"history-2",
                    ..source_config
                };
                assert!(
                    rotated
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &allow,
                            10,
                            body,
                            received_tag
                        )
                        .is_none()
                );
                assert!(
                    source_config
                        .reply(
                            &mut connections,
                            connection,
                            &replacement.server,
                            &model,
                            &allow,
                            10,
                            body,
                            received_tag
                        )
                        .is_none()
                );
                let reply = source_config
                    .reply(
                        &mut connections,
                        connection,
                        &carrier.server,
                        &model,
                        &allow,
                        10,
                        body,
                        received_tag,
                    )
                    .unwrap();
                assert!(
                    source_config
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &DenyAll,
                            10,
                            body,
                            received_tag
                        )
                        .is_none()
                );
                assert!(
                    source_config
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &allow,
                            90,
                            body,
                            received_tag
                        )
                        .is_none()
                );
                let mounted = crate::stream::journal::MountedJournalSource {
                    fingerprint: &server_fingerprint,
                    journal: request.journal,
                    profile: request.profile,
                };
                let old_epoch = model.activate_journal_epoch(request.journal).unwrap();
                let old_request = PendingJournalObservation::begin(
                    &ied,
                    request.journal,
                    request.cursor,
                    &old_epoch,
                    request.profile,
                    5,
                )
                .unwrap();
                let mut old_storage = [0; 256];
                let (old_bytes, old_tag) = old_request
                    .routed_request(&carrier.client, &mut old_storage)
                    .unwrap();
                assert!(model.remove_journals(&[reference], false).is_err());
                assert_eq!(
                    model.activate_journal_epoch(request.journal),
                    Some(old_epoch)
                );
                let original = mounted
                    .reply(
                        &mut connections,
                        connection,
                        &carrier.server,
                        &model,
                        &allow,
                        10,
                        old_bytes,
                        &old_tag,
                    )
                    .unwrap();
                old_request.finish_reply(&original, 128).unwrap();
                model.remove_journals(&[reference], true).unwrap();
                model
                    .add_journal(
                        reference.into(),
                        "LN0$CF$value".into(),
                        LogStore::new(LogLimits::default()).unwrap(),
                        Default::default(),
                    )
                    .unwrap();
                let reused_id = model
                    .append_journal(reference, utc_ms, 0, &Data::Boolean(false))
                    .unwrap();
                assert_eq!(reused_id.to_be_bytes(), id);
                assert!(
                    mounted
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &allow,
                            10,
                            old_bytes,
                            &old_tag
                        )
                        .is_none()
                );
                let new_epoch = model.activate_journal_epoch(request.journal).unwrap();
                assert_ne!(old_epoch, new_epoch);
                assert!(
                    mounted
                        .reply(
                            &mut connections,
                            connection,
                            &carrier.server,
                            &model,
                            &allow,
                            10,
                            old_bytes,
                            &old_tag
                        )
                        .is_none()
                );
                let new_request = PendingJournalObservation::begin(
                    &ied,
                    request.journal,
                    request.cursor,
                    &new_epoch,
                    request.profile,
                    5,
                )
                .unwrap();
                let mut new_storage = [0; 256];
                let (new_bytes, new_tag) = new_request
                    .routed_request(&carrier.client, &mut new_storage)
                    .unwrap();
                let restored = mounted
                    .reply(
                        &mut connections,
                        connection,
                        &carrier.server,
                        &model,
                        &allow,
                        10,
                        new_bytes,
                        &new_tag,
                    )
                    .unwrap();
                new_request.finish_reply(&restored, 128).unwrap();
                server = connections.remove(connection).unwrap();
                let received = transmit_record(&mut carrier.server, &mut carrier.client, &reply);
                assert!(pending.finish_reply(&received, 128).is_ok());
                let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
                for cut in [JOURNAL_REPLY_BYTES / 2, JOURNAL_REPLY_BYTES] {
                    let pending = begin();
                    let mut short = [0x55; 35];
                    assert!(pending.encode_request(&mut short).is_none());
                    assert_eq!(short, [0x55; 35]);
                    let mut storage = [0; 256];
                    let encoded = pending.encode_request(&mut storage).unwrap();
                    for len in 0..encoded.len() {
                        assert!(JournalEvidenceQuery::decode(&encoded[..len]).is_none());
                    }
                    let mut outbound = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                    let (mut inbound, _) = listener.accept().unwrap();
                    for socket in [&outbound, &inbound] {
                        socket
                            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                            .unwrap();
                        socket
                            .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                            .unwrap();
                    }
                    outbound.write_all(encoded).unwrap();
                    outbound.shutdown(Shutdown::Write).unwrap();
                    let mut received = Vec::new();
                    (&mut inbound).take(257).read_to_end(&mut received).unwrap();
                    let query = JournalEvidenceQuery::decode(&received).unwrap();
                    let fresh = model
                        .journal_history_snapshot_authorized(
                            JournalHistoryRequest {
                                journal: query.journal,
                                cursor: query.cursor,
                                profile: query.profile,
                                ..request
                            },
                            AuthorizationSubject {
                                association: AssociationId(1),
                                principal: Some(principal),
                                evidence: AuthenticationEvidence {
                                    acse: false,
                                    tls: true,
                                },
                            },
                            &PeerPolicy {
                                principal: principal.clone(),
                                deny_write: Cell::new(true),
                                calls: Cell::new(0),
                            },
                        )
                        .unwrap();
                    let reply = server
                        .stream()
                        .journal_history_reply(&query, fresh)
                        .unwrap();
                    inbound.write_all(&reply[..cut]).unwrap();
                    inbound.shutdown(Shutdown::Write).unwrap();
                    received.clear();
                    outbound
                        .take((JOURNAL_REPLY_BYTES + 1) as u64)
                        .read_to_end(&mut received)
                        .unwrap();
                    assert_eq!(
                        pending.finish_reply(&received, 128).is_ok(),
                        cut == JOURNAL_REPLY_BYTES
                    );
                    assert!(begin().finish_reply(&received, 128).is_err());
                }
                for offset in [0, 1, 9, 17, 25, 33, 65] {
                    let pending = begin();
                    let mut storage = [0; 256];
                    let query =
                        JournalEvidenceQuery::decode(pending.encode_request(&mut storage).unwrap())
                            .unwrap();
                    let mut reply = server
                        .stream()
                        .journal_history_reply(&query, record)
                        .unwrap();
                    reply[offset] ^= 1;
                    assert!(pending.finish_reply(&reply, 128).is_err());
                }
                let first = begin();
                let second = begin();
                assert_ne!(first.challenge(), second.challenge());
                let remote = BorrowedLogHistorySnapshot {
                    observed_at_ms: u64::MAX,
                    ..record
                };
                let before_loss = begin();
                let before_loss_tag = server
                    .stream()
                    .journal_history_tag(remote, before_loss.challenge())
                    .unwrap();
                clock.0.set(u64::MAX);
                assert!(
                    PendingJournalObservation::begin(
                        &ied,
                        record.journal,
                        record.cursor,
                        record.history,
                        record.profile,
                        u64::MAX
                    )
                    .is_err()
                );
                assert!(before_loss.finish(remote, &before_loss_tag, 128).is_err());
                let tag1 = server
                    .stream()
                    .journal_history_tag(remote, first.challenge())
                    .unwrap();
                clock.0.set(6);
                assert!(first.finish(remote, &tag1, 128).is_ok());
                assert!(matches!(
                    second.finish(remote, &tag1, 128),
                    Err(LogHistoryCaptureError::InvalidMetadata)
                ));
                for (start, end) in [(7, 13), (20, 19)] {
                    clock.0.set(start);
                    let pending = begin();
                    let tag = server
                        .stream()
                        .journal_history_tag(remote, pending.challenge())
                        .unwrap();
                    clock.0.set(end);
                    assert!(matches!(
                        pending.finish(remote, &tag, 128),
                        Err(LogHistoryCaptureError::InvalidMetadata)
                    ));
                }
                for changed in [
                    BorrowedLogHistorySnapshot {
                        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
                        ..remote
                    },
                    BorrowedLogHistorySnapshot {
                        history: b"another epoch",
                        ..remote
                    },
                    BorrowedLogHistorySnapshot {
                        journal: ObjectName::VmdSpecific(b"other"),
                        ..remote
                    },
                    BorrowedLogHistorySnapshot {
                        cursor: BorrowedJournalCursor {
                            entry_id: b"other",
                            ..remote.cursor
                        },
                        ..remote
                    },
                ] {
                    let pending = begin();
                    let signed = server
                        .stream()
                        .journal_history_tag(changed, pending.challenge())
                        .unwrap();
                    assert!(matches!(
                        pending.finish(changed, &signed, 128),
                        Err(LogHistoryCaptureError::InvalidMetadata)
                    ));
                }
                clock.0.set(past_clock);
                let mut other = streams(false);
                establish(&mut other);
                assert_ne!(other.server_fingerprint, server_fingerprint);
                let mut untouched = [0x55; 256];
                assert!(
                    begin()
                        .routed_request(&other.client, &mut untouched)
                        .is_none()
                );
                assert_eq!(untouched, [0x55; 256]);
                assert!(
                    server
                        .stream()
                        .verify_routed_request(&other.server, body, received_tag)
                        .is_none()
                );
                let foreign_tag = other
                    .server
                    .journal_history_tag(record, &challenge)
                    .unwrap();
                for result in [
                    verify(record, &challenge, &foreign_tag, request.history, 10),
                    verify(record, &[43; 32], &tag, request.history, 10),
                    verify(record, &challenge, &tag, b"old", 10),
                    verify(record, &challenge, &tag, request.history, 16),
                    verify(
                        BorrowedLogHistorySnapshot {
                            anchor_position: None,
                            ..record
                        },
                        &challenge,
                        &tag,
                        request.history,
                        10,
                    ),
                    verify(
                        BorrowedLogHistorySnapshot {
                            next_position: record.next_position + 1,
                            ..record
                        },
                        &challenge,
                        &tag,
                        request.history,
                        10,
                    ),
                ] {
                    assert!(matches!(
                        result,
                        Err(LogHistoryCaptureError::InvalidMetadata)
                    ));
                }
            }
            assert!(
                ied.capture_log_history_for_source(snapshot, source, b"journal-epoch", 128)
                    .is_ok()
            );
            for invalid in [
                BorrowedLogHistorySnapshot {
                    source: &[0; 32],
                    ..snapshot
                },
                BorrowedLogHistorySnapshot {
                    history: b"old-epoch",
                    ..snapshot
                },
            ] {
                assert!(matches!(
                    ied.capture_log_history_for_source(
                        invalid,
                        &server_fingerprint,
                        b"journal-epoch",
                        128,
                    ),
                    Err(LogHistoryCaptureError::InvalidMetadata)
                ));
            }
        }
        let client = ied.mms_mut();
        match event {
            MmsClientEvent::Associated => {
                assert_eq!(stage, 0);
                client.identify(900).unwrap();
                stage = 1;
            }
            MmsClientEvent::Identified { result, .. } => {
                assert_eq!(result.model_name, b"tls-model");
                client
                    .logical_devices(None, NameListLimits::default(), 900)
                    .unwrap();
                stage = 2;
            }
            MmsClientEvent::Service {
                result: ServiceResult::LogicalDevices(page),
                ..
            } => {
                assert_eq!(page.identifiers, [b"LD0"]);
                client
                    .logical_nodes(b"LD0", None, NameListLimits::default(), 900)
                    .unwrap();
                stage = 3;
            }
            MmsClientEvent::Service {
                result: ServiceResult::LogicalNodes(page),
                ..
            } => {
                assert_eq!(page.logical_nodes, [b"LN0"]);
                client
                    .read(
                        &ReadRequest {
                            specification_with_result: false,
                            variables: access(),
                        },
                        VariableAccessLimits::default(),
                        900,
                    )
                    .unwrap();
                stage = 4;
            }
            MmsClientEvent::Read { results, .. } => {
                assert_eq!(
                    results,
                    [ReadResult::Success(OwnedData::Boolean(
                        stage == 7 || stage == 9
                    ))]
                );
                if stage == 9 {
                    client.conclude_and_close(950).unwrap();
                    stage = 8;
                } else if stage == 7 {
                    if abort {
                        client.abort(950).unwrap();
                    } else if matches!(
                        mode,
                        CloseMode::Conclude | CloseMode::Refusal | CloseMode::ConcludeReports
                    ) {
                        if matches!(mode, CloseMode::Refusal | CloseMode::ConcludeReports) {
                            client.enable_information_reports(openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap();
                            // Report is queued while the server is still serving, ahead of Conclude.
                            server
                                .runner_mut()
                                .queue_data::<<Stream as ByteStream>::Error>(
                                    b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01",
                                )
                                .unwrap();
                        }
                        client.conclude_and_close(950).unwrap();
                    } else {
                        client.close(950).unwrap();
                    }
                    stage = 8;
                } else {
                    assert!(stage == 4 || stage == 6);
                    client
                        .write(
                            &WriteRequest {
                                variables: access(),
                                values: vec![Data::Boolean(true)],
                            },
                            VariableAccessLimits::default(),
                            900,
                        )
                        .unwrap();
                    stage = if stage == 4 { 5 } else { 7 };
                }
            }
            MmsClientEvent::Write { results, .. } => {
                assert_eq!(
                    results,
                    [if stage == 5 {
                        WriteResult::Failure(3)
                    } else {
                        WriteResult::Success
                    }]
                );
                if stage == 5 {
                    policy.as_ref().unwrap().deny_write.set(false);
                    stage = 6;
                }
                client
                    .read(
                        &ReadRequest {
                            specification_with_result: false,
                            variables: access(),
                        },
                        VariableAccessLimits::default(),
                        900,
                    )
                    .unwrap();
            }
            MmsClientEvent::InformationReport(report) => {
                assert!(matches!(
                    mode,
                    CloseMode::Refusal | CloseMode::ConcludeReports
                ));
                assert_eq!(
                    client.state(),
                    openiec61850_mms::client::MmsClientState::Closing
                );
                assert_eq!(
                    report.as_borrowed().results,
                    [openiec61850_mms::variable_access::AccessResult::Success(
                        Data::Boolean(true)
                    )]
                );
                reports_received += 1;
            }
            MmsClientEvent::ConcludeRefused(error) => {
                assert!(matches!(mode, CloseMode::Refusal));
                assert_eq!(error.error_class.class, 9);
                client
                    .read(
                        &ReadRequest {
                            specification_with_result: false,
                            variables: access(),
                        },
                        VariableAccessLimits::default(),
                        900,
                    )
                    .unwrap();
                stage = 9;
            }
            MmsClientEvent::Closed => {
                assert!(!abort);
                closed = true;
                break;
            }
            MmsClientEvent::Aborted => {
                assert!(abort);
                closed = true;
                break;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            other => panic!("unexpected {other:?}"),
        }
        let status = if let Some(policy) = &policy {
            let info = server.stream().channel_info().unwrap().clone();
            assert_eq!(Some(&info), channel.as_ref());
            model
                .pump_connection_authorized(
                    &mut server,
                    context,
                    1,
                    AuthorizationSubject {
                        association: AssociationId(1),
                        principal: Some(&info.peer_identity.principal),
                        evidence: AuthenticationEvidence {
                            acse: false,
                            tls: true,
                        },
                    },
                    policy,
                )
                .unwrap()
        } else {
            server.pump(context, 1).unwrap()
        };
        match status {
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. }) => {
                let info = server
                    .stream()
                    .channel_info()
                    .expect("TLS before ACSE")
                    .clone();
                assert_eq!(info.generation, handles().2);
                policy = Some(PeerPolicy {
                    principal: info.peer_identity.principal.clone(),
                    deny_write: Cell::new(true),
                    calls: Cell::new(0),
                });
                channel = Some(info);
                let app = oid(&[1, 0, 9506, 2, 3]);
                let results = [1, 3].map(|_| ContextResult {
                    result: ContextResultKind::Acceptance,
                    transfer_syntax: Some(oid(&[2, 1, 1])),
                    provider_reason: None,
                });
                server
                    .respond_association(
                        None,
                        None,
                        &results,
                        AssociateResponse {
                            application_context: &app,
                            result: AssociateResult::Accepted,
                            diagnostic: AssociateDiagnostic::User(0),
                            responding: None,
                            authentication: None,
                            application_context_names: &[],
                            implementation_information: None,
                            user_information: &[],
                        },
                    )
                    .unwrap();
            }
            MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                assert!(matches!(
                    mode,
                    CloseMode::Conclude | CloseMode::Refusal | CloseMode::ConcludeReports
                ));
                conclude_requests += 1;
                if matches!(mode, CloseMode::Refusal) && conclude_requests == 1 {
                    server
                        .runner_mut()
                        .reject_conclude::<<Stream as ByteStream>::Error>(
                            openiec61850_mms::error_pdu::ServiceError {
                                error_class: openiec61850_mms::error_pdu::ErrorClass {
                                    class: 9,
                                    value: 1,
                                },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                        )
                        .unwrap();
                } else {
                    server
                        .runner_mut()
                        .respond_conclude::<<Stream as ByteStream>::Error>()
                        .unwrap();
                }
            }
            MmsPumpStatus::Event(MmsEvent::Aborted { .. }) => {
                assert!(abort);
                releasing = true;
            }
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                server
                    .runner_mut()
                    .respond_release::<<Stream as ByteStream>::Error>(None)
                    .unwrap();
                releasing = true;
            }
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock | MmsPumpStatus::EndOfStream => {}
            other @ MmsPumpStatus::Event(_) => panic!("server {other:?}"),
        }
        if releasing && !server_shutdown {
            server_shutdown = server.shutdown_write().unwrap() == MmsShutdownStatus::Shutdown;
        }
    }
    assert!(closed && server_shutdown);
    assert!(ied.transport().is_none());
    assert_eq!(
        conclude_requests,
        match mode {
            CloseMode::Release | CloseMode::Abort => 0,
            CloseMode::Conclude | CloseMode::ConcludeReports => 1,
            CloseMode::Refusal => 2,
        }
    );
    assert_eq!(
        reports_received,
        usize::from(matches!(
            mode,
            CloseMode::Refusal | CloseMode::ConcludeReports
        ))
    );
    assert_eq!(stage, 8);
    assert!(policy.unwrap().calls.get() >= 8);
    assert!(
        !c2s.borrow()
            .capture
            .windows(b"LN0$CF$value".len())
            .any(|w| w == b"LN0$CF$value")
    );
}

#[derive(Clone, Copy)]
enum CloseMode {
    Release,
    Abort,
    Conclude,
    ConcludeReports,
    Refusal,
}

#[test]
fn mutual_tls_mms_conclude_release_and_close_notify() {
    protected_lifecycle(CloseMode::Conclude);
}

#[test]
fn mutual_tls_conclude_refusal_resumes_read_then_closes() {
    protected_lifecycle(CloseMode::Refusal);
}

#[test]
fn mutual_tls_reports_in_flight_precede_conclude_and_close_notify() {
    protected_lifecycle(CloseMode::ConcludeReports);
}
