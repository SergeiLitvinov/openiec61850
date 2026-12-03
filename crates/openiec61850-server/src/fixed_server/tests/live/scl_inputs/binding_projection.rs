//! Original live binding observations; no independent/normative acceptance claim.
use super::*;
use openiec61850_mms::ied::{
    scl_inputs::{SclInputProjectionEvent, SclInputProjectionSnapshot},
    scl_values::{
        InputProjectionLimits, InputValueProjection, ProjectionReason as R, ProjectionStage as S,
    },
};
use openiec61850_platform::{ByteStream, MonotonicClock};

fn binding_source(buffered: bool) -> String {
    source(buffered).replace("<ReportControl", "<DataSet name=\"replacement\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet><ReportControl rptID=\"binding\"")
}
fn drive<T: ByteStream>(
    operation: &mut SclInputProjectionSnapshot<T::Error>,
    client: &mut IedClient<T>,
    context: OperationContext<'_>,
) -> Result<InputValueProjection, ()> {
    loop {
        match operation.poll(client, context, context.now_ms()) {
            Ok(SclInputProjectionEvent::Complete(value)) => return Ok(value),
            Ok(SclInputProjectionEvent::InformationReport(_)) => panic!("unsubscribed report"),
            Ok(_) => std::thread::sleep(Duration::from_millis(1)),
            Err(_) => return Err(()),
        }
    }
}
#[test]
fn live_binding_reads_actual_identity_for_both_classes_and_refuses_initial_mismatches() {
    for buffered in [false, true] {
        for case in 0..3 {
            let xml = binding_source(buffered);
            let plan = plan(&xml, Some(1)).unwrap();
            let runtime = match case {
                1 => xml.replace("rptID=\"binding\"", "rptID=\"other\""),
                2 => xml.replace("datSet=\"events\"", "datSet=\"replacement\""),
                _ => xml,
            };
            let (address, stop, worker) = start(runtime);
            let clock = SystemMonotonicClock::new();
            let context = OperationContext::new(15_000, &clock, &NeverCancel);
            let mut client =
                IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                    .unwrap();
            assert!(
                plan.begin_report_binding_projection(
                    &mut client,
                    "",
                    InputProjectionLimits::default(),
                    context.deadline_ms()
                )
                .is_err()
            );
            assert_eq!(
                client.state(),
                openiec61850_mms::client::MmsClientState::Ready
            );
            let mut operation = plan
                .begin_report_binding_projection(
                    &mut client,
                    "binding",
                    InputProjectionLimits::default(),
                    context.deadline_ms(),
                )
                .unwrap();
            let result = drive(&mut operation, &mut client, context);
            if case == 0 {
                let projection = result.unwrap();
                let admission = projection.admission().unwrap();
                let binding = admission.report_binding().unwrap();
                assert_eq!(binding.report_id(), "binding");
                assert_eq!(binding.data_set(), plan.data_set());
                assert!(admission.matches_client(&client));
                let hosted = plan
                    .report_binding_projection(
                        &mut client.blocking(),
                        "binding",
                        InputProjectionLimits::default(),
                        context,
                    )
                    .unwrap();
                assert_eq!(hosted.admission().unwrap().report_binding(), Some(binding));
                let ordinary = plan
                    .value_projection(
                        &mut client.blocking(),
                        InputProjectionLimits::default(),
                        context,
                    )
                    .unwrap();
                assert!(ordinary.admission().unwrap().report_binding().is_none());
                client.disconnect();
                assert!(!admission.matches_client(&client));
                drop(client);
                assert_eq!(projection.schema(0), Some([0x83, 0].as_slice()));
            } else {
                assert!(result.is_err());
                let diagnostic = operation.diagnostic().unwrap();
                assert_eq!(
                    (diagnostic.stage, diagnostic.reason),
                    if case == 1 {
                        (S::ReportIdBefore, R::ReportIdMismatch)
                    } else {
                        (S::DataSetBefore, R::DataSetMismatch)
                    }
                );
                assert!(diagnostic.detail.member.is_none() && diagnostic.detail.input.is_none());
                assert_eq!(
                    diagnostic.detail.observed_name,
                    if case == 1 {
                        b"other".as_slice()
                    } else {
                        b"TestIEDLD0/LLN0$replacement".as_slice()
                    }
                );
                assert_eq!(
                    client.state(),
                    openiec61850_mms::client::MmsClientState::Ready
                );
            }
            stop.send(()).unwrap();
            worker.join().unwrap();
        }
    }
}
#[test]
fn live_binding_detects_identity_changes_at_each_actual_attribute_read() {
    for buffered in [false, true] {
        for target in [
            S::DataSetBefore,
            S::ReportIdBefore,
            S::DataSetAfter,
            S::ReportIdAfter,
        ] {
            let xml = binding_source(buffered);
            let plan = plan(&xml, Some(1)).unwrap();
            let (commands, mutations) = mpsc::channel();
            let (address, stop, worker) = start_controlled(xml, Some(mutations), None);
            let clock = SystemMonotonicClock::new();
            let context = OperationContext::new(15_000, &clock, &NeverCancel);
            let mut client =
                IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                    .unwrap();
            let mut operation = plan
                .begin_report_binding_projection(
                    &mut client,
                    "binding",
                    InputProjectionLimits::default(),
                    context.deadline_ms(),
                )
                .unwrap();
            while operation.stage() != target {
                assert!(operation.poll(&mut client, context, clock.now_ms()).is_ok());
                std::thread::sleep(Duration::from_millis(1));
            }
            let data_set = matches!(target, S::DataSetBefore | S::DataSetAfter);
            let (done, completed) = mpsc::channel();
            commands
                .send((
                    if data_set {
                        BindingMutation::DataSet(buffered)
                    } else {
                        BindingMutation::ReportId(buffered)
                    },
                    done,
                ))
                .unwrap();
            completed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(drive(&mut operation, &mut client, context).is_err());
            let diagnostic = operation.diagnostic().unwrap();
            assert_eq!(diagnostic.stage, target);
            assert_eq!(
                diagnostic.reason,
                if data_set {
                    R::DataSetMismatch
                } else {
                    R::ReportIdMismatch
                }
            );
            assert!(
                diagnostic.detail.member.is_none() && diagnostic.detail.observed_revision.is_none()
            );
            stop.send(()).unwrap();
            worker.join().unwrap();
        }
    }
}
#[test]
fn binding_deadline_is_not_extended_by_successful_metadata_reads() {
    let xml = binding_source(false);
    let plan = plan(&xml, Some(1)).unwrap();
    let (address, stop, worker) = start(xml);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut operation = plan
        .begin_report_binding_projection(
            &mut client,
            "binding",
            InputProjectionLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    while operation.stage() != S::ReportIdAfter {
        assert!(operation.poll(&mut client, context, clock.now_ms()).is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        operation
            .poll(&mut client, context, context.deadline_ms())
            .is_err()
    );
    assert_eq!(operation.diagnostic().unwrap().reason, R::Deadline);
    assert!(
        operation
            .poll(&mut client, context, context.now_ms())
            .is_err()
    );
    assert_ne!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    stop.send(()).unwrap();
    worker.join().unwrap();
}
