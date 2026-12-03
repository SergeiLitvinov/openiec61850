use super::*;
use crate::client::discovery::*;
use crate::confirmed::decode_confirmed_request;
use crate::data_reference::DataReference;
use crate::error_pdu::{ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error};
use crate::services::{ObjectScope, decode_get_name_list_request, encode_get_name_list_response};
use crate::variable_access::type_description::*;
use openiec61850_platform::{Cancellation, OperationStop};

enum Reply {
    Page(&'static [&'static [u8]], bool),
    Type(TypeDescription),
    Negative,
    Malformed,
}
struct Exchange {
    domain: Option<&'static [u8]>,
    marker_or_item: Option<&'static [u8]>,
    reply: Reply,
}
fn page(
    domain: Option<&'static [u8]>,
    marker: Option<&'static [u8]>,
    names: &'static [&'static [u8]],
    more: bool,
) -> Exchange {
    Exchange {
        domain,
        marker_or_item: marker,
        reply: Reply::Page(names, more),
    }
}
fn typed(item: &'static [u8], description: TypeDescription) -> Exchange {
    Exchange {
        domain: Some(b"LD"),
        marker_or_item: Some(item),
        reply: Reply::Type(description),
    }
}
fn run(
    client: &mut MmsClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    limits: DiscoveryLimits,
    script: Vec<Exchange>,
) -> Result<OnlineModel, DiscoveryError<std::io::Error>> {
    let mut scan = ModelDiscovery::new(client, limits, 70)?;
    let mut script = script.into_iter();
    let mut expected_id = 1;
    for _ in 0..100_000 {
        match scan.poll(context(), 1) {
            Ok(DiscoveryEvent::Complete(model)) => {
                assert!(script.next().is_none());
                assert!(matches!(
                    scan.poll(context(), 1),
                    Err(DiscoveryError::Finished)
                ));
                return Ok(model);
            }
            Ok(DiscoveryEvent::Progress | DiscoveryEvent::WouldBlock) => {}
            Ok(other) => panic!("{other:?}"),
            Err(error) => {
                assert!(script.next().is_none(), "unconsumed script");
                assert!(matches!(
                    scan.poll(context(), 1),
                    Err(DiscoveryError::Finished)
                ));
                return Err(error);
            }
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            let step = script
                .next()
                .expect("no extra request after completion or failure");
            let id = decode_confirmed_request(&data).unwrap().invoke_id;
            assert_eq!(id, expected_id);
            expected_id += 1;
            let mut wire = Vec::new();
            match step.reply {
                Reply::Page(names, more) => {
                    let (_, request) = decode_get_name_list_request(&data).unwrap();
                    assert_eq!(
                        request.object_scope,
                        step.domain
                            .map_or(ObjectScope::VmdSpecific, ObjectScope::DomainSpecific)
                    );
                    assert_eq!(request.continue_after, step.marker_or_item);
                    encode_get_name_list_response(id, names, more, &mut wire).unwrap();
                }
                Reply::Type(description) => {
                    let (_, name) = decode_request(&data, TypeLimits::default()).unwrap();
                    assert_eq!(
                        name,
                        ObjectName::DomainSpecific {
                            domain_id: step.domain.unwrap(),
                            item_id: step.marker_or_item.unwrap(),
                        }
                    );
                    encode_response(
                        id,
                        &VariableAttributes {
                            deletable: false,
                            description,
                        },
                        TypeLimits::default(),
                        &mut wire,
                    )
                    .unwrap();
                }
                Reply::Negative => {
                    encode_confirmed_error(
                        ConfirmedErrorPdu {
                            invoke_id: id,
                            modifier_position: None,
                            service_error: ServiceError {
                                error_class: ErrorClass { class: 7, value: 2 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                        },
                        &mut wire,
                    )
                    .unwrap();
                }
                Reply::Malformed => wire.extend_from_slice(&[0xa1, 5, 2, 1, 3, 0xa6, 0]),
            }
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&wire)
                .unwrap();
        }
    }
    panic!("discovery did not finish");
}
fn component(name: &[u8], description: TypeDescription) -> TypeComponent {
    TypeComponent {
        name: Some(name.to_vec()),
        description,
    }
}
#[test]
fn paged_domains_and_variables_resolve_structures_and_survive_release() {
    let (mut client, mut server, _) = pair();
    let nested = TypeDescription::Structure(vec![component(
        b"ST",
        TypeDescription::Structure(vec![component(
            b"DO",
            TypeDescription::Structure(vec![component(b"value", TypeDescription::Integer(16))]),
        )]),
    )]);
    let model = run(
        &mut client,
        &mut server,
        DiscoveryLimits::default(),
        vec![
            page(None, None, &[b"LD"], true),
            page(None, Some(b"LD"), &[b"Empty", b"Other"], false),
            page(Some(b"LD"), None, &[b"LN"], true),
            page(Some(b"LD"), Some(b"LN"), &[b"LN$ST$DO$value"], false),
            typed(b"LN", nested),
            typed(b"LN$ST$DO$value", TypeDescription::Unsigned(8)),
            page(Some(b"Empty"), None, &[], false),
            page(Some(b"Other"), None, &[b"LN"], false),
            Exchange {
                domain: Some(b"Other"),
                marker_or_item: Some(b"LN"),
                reply: Reply::Type(TypeDescription::Boolean),
            },
        ],
    )
    .unwrap();
    assert_eq!(client.state(), MmsClientState::Ready);
    close(&mut client, &mut server, false);
    assert_eq!(model.domains().len(), 3);
    assert_eq!(model.domains()[0].name(), b"LD");
    assert_eq!(model.domains()[1].variables(), []);
    assert_eq!(model.domains()[0].variables()[0].name(), b"LN");
    for (reference, fc, expected) in [
        ("LD/LN.DO.value", "ST", Some(TypeDescription::Unsigned(8))),
        ("LD/LN.DO.missing", "ST", None),
        ("LD/LN.DO.value", "MX", None),
        ("Absent/LN.DO.value", "ST", None),
    ] {
        let reference = DataReference::parse(reference, fc.parse().unwrap(), 256).unwrap();
        assert_eq!(model.resolve_reference(&reference), expected.as_ref());
    }
    let reference = DataReference::parse("LD/LN.DO", "ST".parse().unwrap(), 256).unwrap();
    assert!(matches!(
        model.resolve_reference(&reference),
        Some(TypeDescription::Structure(_))
    ));
}
#[test]
fn empty_model_completes_at_exact_page_budget() {
    let (mut client, mut server, _) = pair();
    let model = run(
        &mut client,
        &mut server,
        DiscoveryLimits {
            max_pages: 1,
            max_domains: 0,
            max_variables: 0,
            max_type_nodes: 0,
            max_identifier_bytes: 0,
            ..DiscoveryLimits::default()
        },
        vec![page(None, None, &[], false)],
    )
    .unwrap();
    assert_eq!(model.domains(), []);
    close(&mut client, &mut server, false);
}
#[test]
fn cycles_and_duplicates_in_both_directory_kinds_stop_without_extra_requests() {
    for domain in [false, true] {
        let (mut client, mut server, _) = pair();
        let script = if domain {
            vec![
                page(None, None, &[b"LD"], false),
                page(Some(b"LD"), None, &[b"a"], true),
                page(Some(b"LD"), Some(b"a"), &[b"a"], true),
            ]
        } else {
            vec![
                page(None, None, &[b"LD", b"other"], true),
                page(None, Some(b"other"), &[b"LD"], false),
            ]
        };
        assert!(matches!(
            run(&mut client, &mut server, DiscoveryLimits::default(), script),
            Err(DiscoveryError::DuplicateName)
        ));
        close(&mut client, &mut server, false);
    }
}
#[test]
fn all_whole_scan_budgets_are_enforced_and_release_remains_possible() {
    for which in 0..6 {
        let (mut client, mut server, _) = pair();
        let mut limits = DiscoveryLimits::default();
        let mut script = vec![page(None, None, &[b"LD"], false)];
        let label = match which {
            0 => {
                limits.max_pages = 1;
                "pages"
            }
            1 => {
                limits.max_domains = 0;
                "domains"
            }
            2 => {
                limits.max_variables = 0;
                "variables"
            }
            3 => {
                limits.max_identifier_bytes = 1;
                "identifier bytes"
            }
            4 => {
                limits.max_type_nodes = 1;
                "type nodes"
            }
            _ => {
                limits.max_identifier_bytes = 3;
                "identifier bytes"
            }
        };
        if matches!(which, 2 | 4 | 5) {
            script.push(page(Some(b"LD"), None, &[b"x"], false));
        }
        if which >= 4 {
            script.push(typed(
                b"x",
                TypeDescription::Structure(vec![component(b"field", TypeDescription::Boolean)]),
            ));
        }
        assert!(matches!(run(&mut client, &mut server, limits, script),
            Err(DiscoveryError::Limit(name)) if name == label));
        close(&mut client, &mut server, false);
    }
}
#[test]
fn array_counts_are_not_expanded_and_type_budget_is_global() {
    for budget in [3, 4] {
        let (mut client, mut server, _) = pair();
        let result = run(
            &mut client,
            &mut server,
            DiscoveryLimits {
                max_type_nodes: budget,
                ..DiscoveryLimits::default()
            },
            vec![
                page(None, None, &[b"LD"], false),
                page(Some(b"LD"), None, &[b"a", b"b"], false),
                typed(
                    b"a",
                    TypeDescription::Array {
                        count: u32::MAX,
                        element: Box::new(TypeDescription::Boolean),
                    },
                ),
                typed(
                    b"b",
                    TypeDescription::Array {
                        count: 2,
                        element: Box::new(TypeDescription::Unsigned(8)),
                    },
                ),
            ],
        );
        if budget == 3 {
            assert!(matches!(result, Err(DiscoveryError::Limit("type nodes"))));
        } else {
            assert_eq!(result.unwrap().domains()[0].variables().len(), 2);
        }
        close(&mut client, &mut server, false);
    }
}
#[test]
fn negative_after_partial_scan_publishes_nothing_and_allows_next_request() {
    let (mut client, mut server, _) = pair();
    assert!(matches!(
        run(
            &mut client,
            &mut server,
            DiscoveryLimits::default(),
            vec![
                page(None, None, &[b"LD"], false),
                page(Some(b"LD"), None, &[b"a", b"b"], false),
                typed(b"a", TypeDescription::Boolean),
                Exchange {
                    domain: Some(b"LD"),
                    marker_or_item: Some(b"b"),
                    reply: Reply::Negative
                },
            ]
        ),
        Err(DiscoveryError::Negative { invoke_id: 4, .. })
    ));
    assert_eq!(client.identify(70).unwrap(), 5);
    request(&mut client, &mut server);
    let mut wire = Vec::new();
    encode_identify_response(
        5,
        IdentifyResponse {
            vendor_name: b"v",
            model_name: b"m",
            revision: b"r",
        },
        &mut wire,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&wire)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::Identified { invoke_id: 5, .. }
    ));
    close(&mut client, &mut server, false);
}
#[test]
fn malformed_metadata_fails_closed_without_partial_snapshot() {
    let (mut client, mut server, stats) = pair();
    assert!(matches!(
        run(
            &mut client,
            &mut server,
            DiscoveryLimits::default(),
            vec![
                page(None, None, &[b"LD"], false),
                page(Some(b"LD"), None, &[b"a"], false),
                Exchange {
                    domain: Some(b"LD"),
                    marker_or_item: Some(b"a"),
                    reply: Reply::Malformed
                },
            ]
        ),
        Err(DiscoveryError::Client(_))
    ));
    assert_eq!(stats.drops.get(), 1);
    assert!(client.transport().is_none());
}
#[test]
fn timeout_and_drop_disconnect_only_when_a_discovery_request_is_pending() {
    for pending in [false, true] {
        for timeout in [false, true] {
            let (mut client, _server, stats) = pair();
            let mut scan =
                ModelDiscovery::new(&mut client, DiscoveryLimits::default(), 70).unwrap();
            if pending {
                scan.poll(context(), 1).unwrap();
            }
            if timeout {
                assert!(matches!(
                    scan.poll(context(), 70),
                    Err(DiscoveryError::Stopped(OperationStop::DeadlineElapsed))
                ));
                assert!(matches!(
                    scan.poll(context(), 1),
                    Err(DiscoveryError::Finished)
                ));
            }
            drop(scan);
            assert_eq!(
                client.state(),
                if pending {
                    MmsClientState::Disconnected
                } else {
                    MmsClientState::Ready
                }
            );
            assert_eq!(stats.drops.get(), usize::from(pending));
        }
    }
}
#[test]
fn invalid_limits_and_busy_client_are_rejected_without_stealing_operations() {
    let (mut client, mut server, _) = pair();
    let mut limits = DiscoveryLimits::default();
    limits.types.max_depth = 65;
    assert!(matches!(
        ModelDiscovery::new(&mut client, limits, 70),
        Err(DiscoveryError::InvalidLimits)
    ));
    assert_eq!(client.identify(70).unwrap(), 1);
    assert!(matches!(
        ModelDiscovery::new(&mut client, DiscoveryLimits::default(), 70),
        Err(DiscoveryError::Client(MmsClientError::NotReady(
            MmsClientState::Busy
        )))
    ));
    request(&mut client, &mut server);
    assert_eq!(client.state(), MmsClientState::Busy);
}
#[test]
fn cancellation_stops_without_replaying_pending_request() {
    struct Cancel;
    impl Cancellation for Cancel {
        fn is_cancelled(&self) -> bool {
            true
        }
    }
    let (mut client, _server, stats) = pair();
    let mut scan = ModelDiscovery::new(&mut client, DiscoveryLimits::default(), 70).unwrap();
    scan.poll(context(), 1).unwrap();
    let writes = stats.writes.get();
    assert!(matches!(
        scan.poll(OperationContext::new(100, &Clock, &Cancel), 1),
        Err(DiscoveryError::Stopped(OperationStop::Cancelled))
    ));
    assert!(matches!(
        scan.poll(context(), 1),
        Err(DiscoveryError::Finished)
    ));
    drop(scan);
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.state(), MmsClientState::Disconnected);
}
#[test]
fn interleaved_report_keeps_scan_pending_and_owned_report_survives_completion() {
    use crate::variable_access::information_report::*;
    let (mut client, mut server, _) = pair();
    client
        .enable_information_reports(InformationReportLimits::default())
        .unwrap();
    let mut scan = ModelDiscovery::new(&mut client, DiscoveryLimits::default(), 70).unwrap();
    let mut sent = false;
    let mut report = None;
    for _ in 0..10000 {
        match scan.poll(context(), 1).unwrap() {
            DiscoveryEvent::InformationReport(value) => {
                assert!(report.replace(value).is_none());
            }
            DiscoveryEvent::Complete(model) => {
                assert_eq!(model.domains(), []);
                drop(scan);
                close(&mut client, &mut server, false);
                assert_eq!(
                    report.unwrap().as_borrowed().results,
                    [AccessResult::Success(Data::Boolean(true))]
                );
                return;
            }
            DiscoveryEvent::Progress | DiscoveryEvent::WouldBlock => {}
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            assert!(!sent);
            sent = true;
            let id = decode_get_name_list_request(&data).unwrap().0;
            assert_eq!(id, 1);
            let mut wire = Vec::new();
            encode_information_report(
                &InformationReport {
                    variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"events")),
                    results: vec![AccessResult::Success(Data::Boolean(true))],
                },
                InformationReportLimits::default(),
                &mut wire,
            )
            .unwrap();
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&wire)
                .unwrap();
            wire.clear();
            encode_get_name_list_response(id, &[], false, &mut wire).unwrap();
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&wire)
                .unwrap();
        }
    }
    panic!("scan did not finish");
}

fn run_owned(
    client: &mut crate::ied::IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    limits: DiscoveryLimits,
    script: Vec<Exchange>,
) -> Result<OnlineModel, DiscoveryError<std::io::Error>> {
    let mut scan = client.begin_discovery(limits, 70)?;
    let mut script = script.into_iter();
    let mut expected_id = 1;
    for _ in 0..100_000 {
        match scan.poll(client, context(), 1) {
            Ok(DiscoveryEvent::Complete(model)) => {
                assert!(script.next().is_none());
                assert!(matches!(
                    scan.poll(client, context(), 1),
                    Err(DiscoveryError::Finished)
                ));
                return Ok(model);
            }
            Ok(DiscoveryEvent::Progress | DiscoveryEvent::WouldBlock) => {}
            Ok(other) => panic!("{other:?}"),
            Err(error) => {
                assert!(script.next().is_none(), "unconsumed script");
                assert!(matches!(
                    scan.poll(client, context(), 1),
                    Err(DiscoveryError::Finished)
                ));
                return Err(error);
            }
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            let step = script
                .next()
                .expect("no extra request after completion or failure");
            let id = decode_confirmed_request(&data).unwrap().invoke_id;
            assert_eq!(id, expected_id);
            expected_id += 1;
            let mut wire = Vec::new();
            match step.reply {
                Reply::Page(names, more) => {
                    let (_, request) = decode_get_name_list_request(&data).unwrap();
                    assert_eq!(
                        request.object_scope,
                        step.domain
                            .map_or(ObjectScope::VmdSpecific, ObjectScope::DomainSpecific)
                    );
                    assert_eq!(request.continue_after, step.marker_or_item);
                    encode_get_name_list_response(id, names, more, &mut wire).unwrap();
                }
                Reply::Type(description) => {
                    let (_, name) = decode_request(&data, TypeLimits::default()).unwrap();
                    assert_eq!(
                        name,
                        ObjectName::DomainSpecific {
                            domain_id: step.domain.unwrap(),
                            item_id: step.marker_or_item.unwrap(),
                        }
                    );
                    encode_response(
                        id,
                        &VariableAttributes {
                            deletable: false,
                            description,
                        },
                        TypeLimits::default(),
                        &mut wire,
                    )
                    .unwrap();
                }
                Reply::Negative => {
                    encode_confirmed_error(
                        ConfirmedErrorPdu {
                            invoke_id: id,
                            modifier_position: None,
                            service_error: ServiceError {
                                error_class: ErrorClass { class: 7, value: 2 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                        },
                        &mut wire,
                    )
                    .unwrap();
                }
                Reply::Malformed => wire.extend_from_slice(&[0xa1, 5, 2, 1, 3, 0xa6, 0]),
            }
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&wire)
                .unwrap();
        }
    }
    panic!("discovery did not finish");
}

#[test]
fn owned_discovery_emits_full_model_and_preserves_empty_domains() {
    let (mms, mut server, stats) = pair();
    let mut client = crate::ied::IedClient::from_mms(mms, VariableAccessLimits::default());
    let model = run_owned(
        &mut client,
        &mut server,
        DiscoveryLimits::default(),
        vec![
            page(None, None, &[b"LD", b"Empty"], false),
            page(Some(b"LD"), None, &[b"a"], false),
            typed(b"a", TypeDescription::Boolean),
            page(Some(b"Empty"), None, &[], false),
        ],
    )
    .unwrap();
    assert_eq!(model.domains().len(), 2);
    let domain = &model.domains()[0];
    assert_eq!(domain.name(), b"LD");
    assert_eq!(domain.variables()[0].name(), b"a");
    let debug = format!("{model:#?} {domain:?} {:?}", domain.variables()[0]);
    assert!(debug.contains("domain_count: 2"));
    assert!(debug.contains("variable_count: 1"));
    assert!(!debug.contains("name:"));
    assert!(!debug.contains("Boolean"));
    assert_eq!(
        model.domains()[0].variables()[0].attributes().description,
        TypeDescription::Boolean
    );
    assert_eq!(model.domains()[1].variables(), []);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
}
#[test]
fn owned_discovery_identity_initial_id_no_io_and_terminal_abandonment() {
    let (mms, _, stats) = pair();
    let mut client = crate::ied::IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    let mut scan = client
        .begin_discovery(DiscoveryLimits::default(), 70)
        .unwrap();
    assert_eq!(scan.initial_invoke_id(), 1);
    assert_eq!(stats.writes.get(), writes);
    let (mms, _, other_stats) = pair();
    let mut other = crate::ied::IedClient::from_mms(mms, VariableAccessLimits::default());
    assert!(scan.poll(&mut other, context(), 1).is_err());
    assert!(scan.abandon(&mut other).is_err());
    assert_eq!(other.state(), MmsClientState::Ready);
    assert_eq!(other_stats.drops.get(), 0);
    scan.abandon(&mut client).unwrap();
    scan.abandon(&mut client).unwrap();
    assert_eq!(stats.drops.get(), 1);
    assert!(matches!(
        scan.poll(&mut client, context(), 1),
        Err(DiscoveryError::Finished)
    ));
}
