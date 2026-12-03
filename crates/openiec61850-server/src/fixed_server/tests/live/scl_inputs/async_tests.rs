//! Manual bounded test executor; production readiness/timers remain application-owned.
use super::*;
use openiec61850_mms::ied::asynchronous::{IedWake, SclReportSession};
use openiec61850_platform::StdTcpStream;
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

#[derive(Default)]
struct TickWake {
    arms: usize,
    disarms: usize,
}
impl IedWake<StdTcpStream> for TickWake {
    fn arm(&mut self, _: Option<&StdTcpStream>, _: &Waker, _: u64) {
        self.arms += 1;
    }
    fn disarm(&mut self) {
        self.disarms += 1;
    }
}
fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < deadline, "async SCL operation stalled");
        if let Poll::Ready(value) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return value;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[test]
fn async_binding_observes_actual_identity_and_disposes_a_dropped_pending_observation() {
    use openiec61850_mms::ied::scl_values::InputProjectionLimits;
    for buffered in [false, true] {
        for dropped in [false, true] {
            let xml = source(buffered)
                .replace("<ReportControl", "<ReportControl rptID=\"async_binding\"");
            let plan = plan(&xml, Some(1)).unwrap();
            let (address, stop, worker) = start(xml);
            let clock = SystemMonotonicClock::new();
            let context = OperationContext::new(15_000, &clock, &NeverCancel);
            let mut client =
                IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                    .unwrap();
            let mut wake = TickWake::default();
            {
                let mut adapter = client.asynchronous(&mut wake);
                let future = adapter.scl_report_binding_projection(
                    &plan,
                    "async_binding",
                    InputProjectionLimits::default(),
                    context,
                );
                if dropped {
                    let mut future = std::pin::pin!(future);
                    assert!(
                        future
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                } else {
                    let projection = run(future).unwrap();
                    assert_eq!(
                        projection
                            .admission()
                            .unwrap()
                            .report_binding()
                            .unwrap()
                            .report_id(),
                        "async_binding"
                    );
                }
            }
            assert_eq!(
                client.state() == openiec61850_mms::client::MmsClientState::Ready,
                !dropped
            );
            stop.send(()).unwrap();
            worker.join().unwrap();
        }
    }
}
#[test]
fn async_scl_reports_use_shared_preflight_and_existing_release() {
    for buffered in [false, true] {
        for mismatch in [false, true] {
            let xml = source(buffered);
            let plan = plan(&xml, Some(1)).unwrap();
            let runtime = if mismatch {
                xml.replace("confRev=\"1\"", "confRev=\"2\"")
            } else {
                xml
            };
            let (address, stop, worker) = start(runtime);
            let clock = SystemMonotonicClock::new();
            let context = OperationContext::new(15_000, &clock, &NeverCancel);
            let mut client =
                IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                    .unwrap();
            let mut wake = TickWake::default();
            {
                let mut adapter = client.asynchronous(&mut wake);
                adapter
                    .on_report(InformationReportLimits::default(), |_| {})
                    .unwrap();
                let config = UrcbSubscriptionConfig {
                    data_set: plan.data_set().into(),
                    report_id: "async_input".into(),
                    optional_fields: ReportOptions::default(),
                    trigger_options: TriggerOptions::default(),
                    buffer_time_ms: 0,
                    integrity_period_ms: 0,
                };
                let result =
                    run(adapter.scl_report_subscription(&plan, config, None, None, context));
                if mismatch {
                    assert!(matches!(
                        result,
                        Err(openiec61850_mms::ied::blocking::IedError::Invalid(_))
                    ));
                } else {
                    match result.unwrap() {
                        SclReportSession::Unbuffered(mut session) => {
                            run(adapter.release_urcb(&mut session, context)).unwrap();
                        }
                        SclReportSession::Buffered(mut session) => {
                            run(adapter.release_brcb(&mut session, context)).unwrap();
                        }
                    }
                }
            }
            assert!(wake.arms > 0 && wake.disarms > 0);
            assert_eq!(
                client.state(),
                openiec61850_mms::client::MmsClientState::Ready
            );
            stop.send(()).unwrap();
            worker.join().unwrap();
        }
    }
}
#[test]
fn polling_scl_preflight_rejects_foreign_clients_without_consuming_responses() {
    let xml = source(false);
    let plan = plan(&xml, Some(1)).unwrap();
    let (address, stop, worker) = start(xml);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut original =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut foreign =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut operation = plan
        .begin_preflight(&mut original, context.deadline_ms())
        .unwrap();
    assert!(operation.poll(&mut foreign, context, 0).is_err());
    assert!(operation.abandon(&mut foreign).is_err());
    assert_eq!(
        foreign.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    loop {
        match operation.poll(&mut original, context, 0).unwrap() {
            openiec61850_mms::ied::scl_inputs::SclReportPreflightEvent::Complete(()) => break,
            _ => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    assert!(operation.poll(&mut original, context, 0).is_err());
    operation.abandon(&mut original).unwrap();
    assert_eq!(
        original.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    stop.send(()).unwrap();
    worker.join().unwrap();
}

struct Cancel;
impl openiec61850_platform::Cancellation for Cancel {
    fn is_cancelled(&self) -> bool {
        true
    }
}
#[test]
fn polling_scl_preflight_disposes_pending_reads_on_cancel_or_fixed_deadline() {
    for cancelled in [false, true] {
        let xml = source(false);
        let plan = plan(&xml, Some(1)).unwrap();
        let (address, stop, worker) = start(xml);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(15_000, &clock, &NeverCancel);
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                .unwrap();
        let deadline = if cancelled { context.deadline_ms() } else { 0 };
        let mut operation = plan.begin_preflight(&mut client, deadline).unwrap();
        let stop_context = if cancelled {
            OperationContext::new(30_000, &clock, &Cancel)
        } else {
            context
        };
        assert!(operation.poll(&mut client, stop_context, 0).is_err());
        let reason = if cancelled {
            openiec61850_mms::ied::scl_values::ProjectionReason::Cancelled
        } else {
            openiec61850_mms::ied::scl_values::ProjectionReason::Deadline
        };
        assert_eq!(operation.diagnostic().unwrap().reason, reason);
        assert!(operation.diagnostic().unwrap().detail.member.is_none());
        assert_ne!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
        assert!(operation.poll(&mut client, context, 0).is_err());
        operation.abandon(&mut client).unwrap();
        stop.send(()).unwrap();
        worker.join().unwrap();
    }
}

#[test]
fn async_scl_projection_observes_live_schema_and_refuses_source_type_changes() {
    use openiec61850_mms::{
        data::BorrowedData, ied::scl_values::InputProjectionLimits, runner::OwnedData,
    };
    for changed in [false, true] {
        let xml = source(false);
        let plan = plan(&xml, Some(1)).unwrap();
        let runtime = if changed {
            xml.replace("bType=\"BOOLEAN\"", "bType=\"INT16\"")
                .replace("<Val>false</Val>", "<Val>0</Val>")
        } else {
            xml
        };
        let (address, stop, worker) = start(runtime);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(15_000, &clock, &NeverCancel);
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                .unwrap();
        let mut wake = TickWake::default();
        {
            let mut adapter = client.asynchronous(&mut wake);
            let result = run(adapter.scl_input_value_projection(
                &plan,
                InputProjectionLimits::default(),
                context,
            ));
            if changed {
                assert!(result.is_err());
            } else {
                assert_eq!(
                    result
                        .unwrap()
                        .project_owned(&[OwnedData::Boolean(false)])
                        .unwrap(),
                    [BorrowedData::Boolean(false)]
                );
            }
        }
        assert!(wake.arms > 0 && wake.disarms > 0);
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
        stop.send(()).unwrap();
        worker.join().unwrap();
    }
}

#[test]
fn polling_scl_projection_stops_without_publishing_partial_schema() {
    use openiec61850_mms::ied::scl_values::InputProjectionLimits;
    let xml = source(false);
    let plan = plan(&xml, Some(1)).unwrap();
    let (address, stop, worker) = start(xml);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut operation = plan
        .begin_value_projection(
            &mut client,
            InputProjectionLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    let cancelled = OperationContext::new(30_000, &clock, &Cancel);
    assert!(operation.poll(&mut client, cancelled, 0).is_err());
    let diagnostic = operation.diagnostic().unwrap().clone();
    assert_eq!(
        diagnostic.reason,
        openiec61850_mms::ied::scl_values::ProjectionReason::Cancelled
    );
    assert_ne!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    assert!(operation.poll(&mut client, context, 0).is_err());
    assert_eq!(operation.diagnostic(), Some(&diagnostic));
    stop.send(()).unwrap();
    worker.join().unwrap();
}

#[test]
fn async_reads_keep_worker_policies_isolated_after_access_denial() {
    use openiec61850_mms::{data_reference::DataReference, ied::IedError, runner::OwnedData};

    let xml = source(false).replace(
        "</DOType>",
        r#"<DA name="other" bType="BOOLEAN" fc="ST"><Val>true</Val></DA></DOType>"#,
    );
    let (restricted, stop_a, a) =
        start_controlled(xml.clone(), None, Some("TestIEDLD0/LLN0$ST$Mod$stVal"));
    let (permitted, stop_b, b) = start(xml);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let connect = |address| {
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context).unwrap()
    };
    let reference = |name| DataReference::parse(name, "ST".parse().unwrap(), 256).unwrap();
    let target = reference("TestIEDLD0/LLN0.Mod.stVal");
    let sibling = reference("TestIEDLD0/LLN0.Mod.other");
    let (mut restricted, mut permitted) = (connect(restricted), connect(permitted));
    let (mut wake_a, mut wake_b) = (TickWake::default(), TickWake::default());
    let mut reader_a = restricted.asynchronous(&mut wake_a);
    let mut reader_b = permitted.asynchronous(&mut wake_b);
    for _ in 0..2 {
        assert!(matches!(
            run(reader_a.read_value(&target, context)),
            Err(IedError::Access(3))
        ));
        assert_eq!(
            run(reader_b.read_value(&target, context)).unwrap(),
            OwnedData::Boolean(false)
        );
        assert_eq!(
            run(reader_a.read_value(&sibling, context)).unwrap(),
            OwnedData::Boolean(true)
        );
    }
    stop_a.send(()).unwrap();
    stop_b.send(()).unwrap();
    a.join().unwrap();
    b.join().unwrap();
}
