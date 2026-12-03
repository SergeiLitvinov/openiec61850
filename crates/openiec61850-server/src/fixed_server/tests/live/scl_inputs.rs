//! Original loopback fixtures; no peer implementation or IEC component is embedded.
mod async_tests;
mod binding_projection;
mod value_projection;
use super::{Application, FixedMmsServer, StdMmsListener, limits};
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use openiec61850_mms::{
    client::rcb::{ReportOptions, TriggerOptions, UrcbAttribute, UrcbValue},
    ied::{
        IedClient,
        connect::IedClientConfig,
        reports::UrcbSubscriptionConfig,
        scl_inputs::{SclReportInputs, SclReportReference, SclReportSubscription},
    },
    variable_access::information_report::InformationReportLimits,
};
use openiec61850_platform::{NeverCancel, OperationContext, SystemMonotonicClock};
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits, PublisherBindingLimits},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

const POLICY: CompatibilityPolicy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);
fn source(buffered: bool) -> String {
    include_str!("../../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("<DataSet name=", "<Inputs><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/></Inputs><DataSet name=")
        .replace("buffered=\"false\"", if buffered { "buffered=\"true\"" } else { "buffered=\"false\"" })
}
fn graph(xml: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        POLICY,
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn plan(xml: &str, instance: Option<u16>) -> Result<SclReportInputs, &'static str> {
    SclReportInputs::from_document(
        &graph(xml),
        &[0],
        &[],
        instance,
        PublisherBindingLimits::default(),
    )
}
#[test]
fn edition_one_report_plan_requires_implicit_indexing() {
    let xml = source(false)
        .replace(r#"version="2007" revision="B" release="4""#, "")
        .replace(r#" gi="true""#, "");
    for (flag, expected) in [
        ("", Ok(())),
        (r#"indexed="false""#, Err("invalid report indexed flag")),
        (r#"indexed="true""#, Err("invalid report indexed flag")),
    ] {
        let input = xml.replace(r#"indexed="true""#, flag);
        let graph = EngineeringDocument::parse(
            input.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition1),
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            SclReportInputs::from_document(
                &graph,
                &[0],
                &[],
                Some(1),
                PublisherBindingLimits::default()
            )
            .map(|_| ()),
            expected
        );
    }
}

#[test]
fn scl_report_instances_are_explicit_and_class_preserving() {
    for buffered in [false, true] {
        let xml = source(buffered);
        for invalid in [None, Some(0), Some(2)] {
            assert!(plan(&xml, invalid).is_err());
        }
        for (from, to, error) in [
            (
                r#"confRev="1""#,
                r#"confRev="4294967296""#,
                "invalid report ConfRev",
            ),
            (r#"confRev="1""#, "", "missing report ConfRev"),
            (
                r#"indexed="true""#,
                r#"indexed=" TRUE ""#,
                "invalid report indexed flag",
            ),
            (r#"max="1""#, r#"max="&#xA0;1""#, "invalid RptEnabled count"),
            (
                r#"max="1""#,
                r#"max="-00""#,
                "unsupported report instance count",
            ),
            (
                "</ReportControl>",
                "<RptEnabled/></ReportControl>",
                "duplicate RptEnabled declaration",
            ),
        ] {
            assert_eq!(plan(&xml.replace(from, to), Some(1)).unwrap_err(), error);
        }
        let value = plan(&xml, Some(1)).unwrap();
        assert_eq!(value.data_set(), "TestIEDLD0/LLN0$events");
        assert_eq!(value.configuration_revision(), 1);
        assert_eq!(value.members(), 1);
        assert_eq!(value.inputs()[0].member, 0);
        assert_eq!(
            matches!(value.reference(), SclReportReference::Buffered(_)),
            buffered
        );
        let unindexed = xml.replace("indexed=\"true\"", "indexed=\"false\"");
        assert!(plan(&unindexed, None).is_ok());
        assert!(plan(&unindexed, Some(1)).is_err());
        assert!(
            SclReportInputs::from_document(
                &graph(&xml),
                &[0, 0],
                &[],
                Some(1),
                PublisherBindingLimits::default()
            )
            .is_err()
        );
    }
    let graph = graph(&source(false));
    let limits = PublisherBindingLimits {
        max_member_checks: graph.nodes.len() - 1,
        ..PublisherBindingLimits::default()
    };
    assert_eq!(
        SclReportInputs::from_document(&graph, &[0], &[], Some(1), limits).unwrap_err(),
        "SCL report membership work limit"
    );
}

fn live(buffered: bool, mismatch: u8) {
    let xml = source(buffered);
    let client_xml = xml
        .replace(r#"confRev="1""#, r#"confRev="&#x9;+0001 ""#)
        .replace(r#"indexed="true""#, r#"indexed=" 1 ""#)
        .replace(r#"max="1""#, r#"max=" +002 ""#);
    let plan = plan(&client_xml, Some(2)).unwrap();
    let xml = xml.replace(r#"max="1""#, r#"max="2""#);
    let runtime = match mismatch {
        1 => xml.replace("confRev=\"1\"", "confRev=\"2\""),
        2 => xml
            .replace(
                "<DA name=\"stVal\"",
                "<DA name=\"other\" bType=\"BOOLEAN\" fc=\"ST\"/><DA name=\"stVal\"",
            )
            .replace("daName=\"stVal\" fc=\"ST\"", "daName=\"other\" fc=\"ST\""),
        _ => xml,
    };
    let (address, stop_tx, worker) = start(runtime);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut blocking = client.blocking();
    blocking
        .on_report(InformationReportLimits::default(), |_| {})
        .unwrap();
    let config = UrcbSubscriptionConfig {
        data_set: plan.data_set().into(),
        report_id: "input_report".into(),
        optional_fields: ReportOptions::default(),
        trigger_options: TriggerOptions::default(),
        buffer_time_ms: 0,
        integrity_period_ms: 0,
    };
    let result = plan.subscribe(&mut blocking, config, None, None, context);
    if mismatch == 0 {
        match result.unwrap() {
            SclReportSubscription::Unbuffered(subscription) => {
                subscription.unsubscribe(context).unwrap();
            }
            SclReportSubscription::Buffered(subscription) => {
                subscription.unsubscribe(context).unwrap();
            }
        }
    } else {
        assert!(matches!(
            result,
            Err(openiec61850_mms::ied::blocking::IedError::Invalid(_))
        ));
        drop(result);
        let value = match plan.reference() {
            SclReportReference::Unbuffered(reference) => blocking
                .read_urcb(reference, UrcbAttribute::ReportEnabled, context)
                .unwrap(),
            SclReportReference::Buffered(reference) => {
                use openiec61850_mms::ied::brcb::{BrcbAttribute, BrcbValue};
                let BrcbValue::Common(value) = blocking
                    .read_brcb(
                        reference,
                        BrcbAttribute::Common(UrcbAttribute::ReportEnabled),
                        context,
                    )
                    .unwrap()
                else {
                    panic!("common attribute");
                };
                value
            }
        };
        assert_eq!(value, UrcbValue::ReportEnabled(false));
    }
    stop_tx.send(()).unwrap();
    worker.join().unwrap();
}
#[test]
fn scl_report_live_urcb_and_brcb_activation_and_read_only_preflight() {
    for buffered in [false, true] {
        for mismatch in 0..=2 {
            live(buffered, mismatch);
        }
    }
}

fn start(
    runtime: String,
) -> (
    std::net::SocketAddr,
    mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    start_controlled(runtime, None, None)
}
#[derive(Clone, Copy)]
enum BindingMutation {
    DataSet(bool),
    ReportId(bool),
}
type RebindCommand = (BindingMutation, mpsc::Sender<()>);
fn mutate_binding(model: &mut crate::fixed_model::FixedMmsModel, mutation: BindingMutation) {
    use openiec61850_mms::{
        data::Data,
        variable_access::{
            ObjectName, VariableAccess, WriteRequest, WriteResult, decode_write_response,
            encode_write_request,
        },
    };
    let (buffered, report_id) = match mutation {
        BindingMutation::DataSet(buffered) => (buffered, false),
        BindingMutation::ReportId(buffered) => (buffered, true),
    };
    let item = if buffered {
        b"LLN0$BR$report01".as_slice()
    } else {
        b"LLN0$RP$report01".as_slice()
    };
    if report_id {
        let field = [item, b"$RptID"].concat();
        let reserve = [item, b"$Resv"].concat();
        let mut variables = Vec::new();
        let mut values = Vec::new();
        if !buffered {
            variables.push(ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: &reserve,
            });
            values.push(Data::Boolean(true));
        }
        variables.push(ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: &field,
        });
        values.push(Data::VisibleString(b"changed"));
        let count = values.len();
        let request = WriteRequest {
            variables: VariableAccess::ListOfVariables(variables),
            values,
        };
        let mut wire = Vec::new();
        encode_write_request(1, &request, &mut wire).unwrap();
        let reply = model
            .dispatch_association(&wire, crate::report_control::AssociationId(99))
            .unwrap();
        assert_eq!(
            decode_write_response(&reply).unwrap().1,
            vec![WriteResult::Success; count]
        );
    } else {
        model
            .rebind_report_controls(
                &[(
                    ObjectName::DomainSpecific {
                        domain_id: b"TestIEDLD0",
                        item_id: item,
                    },
                    "TestIEDLD0/LLN0$replacement",
                )],
                false,
            )
            .unwrap();
    }
}
fn start_controlled(
    runtime: String,
    commands: Option<mpsc::Receiver<RebindCommand>>,
    deny_object: Option<&'static str>,
) -> (
    std::net::SocketAddr,
    mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (address_tx, address_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let model = fixed_model_from_document(
            runtime.as_bytes(),
            DocumentKind::Cid,
            POLICY,
            SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            b"test",
            b"scl",
            b"1",
            SclBuildLimits::default(),
        )
        .unwrap();
        let mut bounds = limits();
        bounds.handshake_timeout_ms = 10_000;
        bounds.association_timeout_ms = 20_000;
        let mut server = FixedMmsServer::new(
            StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
            model,
            Application {
                deny_object,
                ..Application::default()
            },
            bounds,
        )
        .unwrap();
        address_tx.send(server.local_address().unwrap()).unwrap();
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(20_000, &clock, &NeverCancel);
        let deadline = Instant::now() + Duration::from_secs(20);
        while stop_rx.try_recv().is_err() {
            assert!(Instant::now() < deadline, "SCL report test server stalled");
            if let Some(commands) = &commands
                && let Ok((mutation, done)) = commands.try_recv()
            {
                mutate_binding(server.model_mut(), mutation);
                done.send(()).unwrap();
            }
            server.poll(context, 1).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let address = address_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    (address, stop_tx, worker)
}
