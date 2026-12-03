//! Shared live schema observation handles SCL FCDA aliases instead of guessed positions.
use super::*;
use openiec61850_mms::{
    data::BorrowedData,
    ied::{DataSetReference, scl_values::InputProjectionLimits},
    runner::ReadResult,
};
#[test]
fn live_diagnostics_preserve_order_count_and_quota_evidence() {
    use openiec61850_mms::ied::{
        scl_inputs::SclInputProjectionEvent,
        scl_values::{ProjectionReason as R, ProjectionStage as S},
    };
    use openiec61850_platform::MonotonicClock;
    let original = r#"<FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/>"#;
    let other = original.replace("stVal", "other");
    for case in 0..3 {
        let xml = source(false)
            .replace(
                "</DOType>",
                r#"<DA name="other" bType="BOOLEAN" fc="ST"/></DOType>"#,
            )
            .replace(original, &format!("{original}{other}"));
        let plan = plan(&xml, Some(1)).unwrap();
        let runtime = match case {
            0 => xml.replace(&format!("{original}{other}"), &format!("{other}{original}")),
            1 => xml.replace(&format!("{original}{other}"), &other),
            _ => xml,
        };
        let (address, stop, worker) = start(runtime);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(15_000, &clock, &NeverCancel);
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                .unwrap();
        let limits = InputProjectionLimits {
            max_schema_octets: if case == 2 { 1 } else { 1024 },
            ..InputProjectionLimits::default()
        };
        let mut operation = plan
            .begin_value_projection(&mut client, limits, context.deadline_ms())
            .unwrap();
        loop {
            match operation.poll(&mut client, context, clock.now_ms()) {
                Err(_) => break,
                Ok(SclInputProjectionEvent::Complete(_)) => panic!("invalid source admitted"),
                Ok(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        let diagnostic = operation.diagnostic().unwrap();
        match case {
            0 => {
                assert_eq!(
                    (diagnostic.stage, diagnostic.reason),
                    (S::MembersBefore, R::MemberMismatch)
                );
                assert_eq!(diagnostic.detail.member, Some(0));
                assert_eq!(diagnostic.detail.expected_name, b"LLN0$ST$Mod$stVal");
                assert_eq!(diagnostic.detail.observed_name, b"LLN0$ST$Mod$other");
            }
            1 => {
                assert_eq!(diagnostic.reason, R::MemberCountMismatch);
                assert_eq!(
                    (
                        diagnostic.detail.expected_count,
                        diagnostic.detail.observed_count
                    ),
                    (Some(2), Some(1))
                );
                assert!(diagnostic.detail.member.is_none());
            }
            _ => {
                assert_eq!(
                    (diagnostic.stage, diagnostic.reason),
                    (S::MemberType, R::Quota)
                );
                assert_eq!(diagnostic.detail.member, Some(0));
            }
        }
        assert!(diagnostic.detail.input.is_none());
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
        stop.send(()).unwrap();
        worker.join().unwrap();
    }
}
#[test]
fn live_diagnostics_identify_each_bracketing_revision_without_partial_admission() {
    use openiec61850_mms::ied::{
        scl_inputs::SclInputProjectionEvent,
        scl_values::{ProjectionReason as R, ProjectionStage as S},
    };
    use openiec61850_platform::MonotonicClock;
    for buffered in [false, true] {
        for target in [
            S::RevisionBeforeAgain,
            S::RevisionAfter,
            S::RevisionAfterAgain,
        ] {
            let xml = source(buffered).replace("<ReportControl", "<DataSet name=\"replacement\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet><ReportControl");
            let plan = plan(&xml, Some(1)).unwrap();
            let (commands, mutations) = mpsc::channel();
            let (address, stop, worker) = start_controlled(xml, Some(mutations), None);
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
            let mut changed = false;
            loop {
                if !changed && operation.stage() == target {
                    let (done, completed) = mpsc::channel();
                    commands
                        .send((BindingMutation::DataSet(buffered), done))
                        .unwrap();
                    completed.recv_timeout(Duration::from_secs(5)).unwrap();
                    changed = true;
                }
                match operation.poll(&mut client, context, clock.now_ms()) {
                    Err(_) => break,
                    Ok(SclInputProjectionEvent::Complete(_)) => panic!("changed source admitted"),
                    Ok(_) => std::thread::sleep(Duration::from_millis(1)),
                }
            }
            assert!(changed);
            let diagnostic = operation.diagnostic().unwrap().clone();
            assert_eq!(
                (diagnostic.stage, diagnostic.reason),
                (target, R::RevisionMismatch)
            );
            assert_eq!(
                (
                    diagnostic.detail.expected_revision,
                    diagnostic.detail.observed_revision
                ),
                (Some(1), Some(2))
            );
            assert!(diagnostic.detail.member.is_none() && diagnostic.detail.input.is_none());
            assert!(
                operation
                    .poll(&mut client, context, clock.now_ms())
                    .is_err()
            );
            assert_eq!(operation.diagnostic(), Some(&diagnostic));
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
fn live_projection_rejects_foreign_and_replaced_associations_without_consuming_original() {
    use openiec61850_mms::{client::MmsClientState, ied::scl_inputs::SclInputProjectionEvent};
    use openiec61850_platform::MonotonicClock;
    let xml = source(false);
    let plan = plan(&xml, Some(1)).unwrap();
    let (address, stop, worker) = start(xml.clone());
    let (other_address, other_stop, other_worker) = start(xml);
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    let mut other =
        IedClient::connect_unsecured_blocking(other_address, IedClientConfig::default(), context)
            .unwrap();
    let mut operation = plan
        .begin_value_projection(
            &mut client,
            InputProjectionLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    assert!(operation.poll(&mut other, context, 0).is_err());
    assert_eq!(
        operation.diagnostic().unwrap().reason,
        openiec61850_mms::ied::scl_values::ProjectionReason::ForeignClient
    );
    assert!(operation.diagnostic().unwrap().detail.member.is_none());
    assert_eq!(other.state(), MmsClientState::Ready);
    core::mem::swap(client.mms_mut(), other.mms_mut());
    assert!(operation.poll(&mut client, context, 0).is_err());
    assert_eq!(client.state(), MmsClientState::Ready);
    core::mem::swap(client.mms_mut(), other.mms_mut());
    let projection = loop {
        match operation
            .poll(&mut client, context, clock.now_ms())
            .unwrap()
        {
            SclInputProjectionEvent::Complete(projection) => break projection,
            SclInputProjectionEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            SclInputProjectionEvent::Progress => {}
            SclInputProjectionEvent::InformationReport(_) => panic!("unsubscribed report"),
        }
    };
    assert!(operation.diagnostic().is_none());
    let admission = projection.admission().unwrap();
    assert_eq!(admission.data_set(), plan.data_set());
    assert_eq!(admission.configuration_revision(), 1);
    assert!(admission.matches_client(&client));
    assert!(!admission.matches_client(&other));
    core::mem::swap(client.mms_mut(), other.mms_mut());
    assert!(!admission.matches_client(&client));
    assert!(!admission.matches_client(&other));
    core::mem::swap(client.mms_mut(), other.mms_mut());
    assert!(admission.matches_client(&client));
    client.disconnect();
    assert!(!admission.matches_client(&client));
    drop(client);
    assert_eq!(projection.schema(0), Some([0x83, 0].as_slice()));
    stop.send(()).unwrap();
    other_stop.send(()).unwrap();
    worker.join().unwrap();
    other_worker.join().unwrap();
}
#[test]
fn scl_live_projection_observes_scalar_and_nested_bda_schemas_for_both_report_classes() {
    for buffered in [false, true] {
        for nested in [false, true] {
            let xml = if nested {
                source(buffered).replace("daName=\"stVal\"", "daName=\"stVal.value\"")
                    .replace("bType=\"BOOLEAN\"", "bType=\"Struct\" type=\"details\"")
                    .replace("<Val>false</Val>", "")
                    .replace("</DataTypeTemplates>", "<DAType id=\"details\"><BDA name=\"value\" bType=\"BOOLEAN\"><Val>true</Val></BDA><BDA name=\"other\" bType=\"INT16\"/></DAType></DataTypeTemplates>")
            } else {
                source(buffered)
            };
            let plan = plan(&xml, Some(1)).unwrap();
            let (address, stop, worker) = start(xml);
            let clock = SystemMonotonicClock::new();
            let context = OperationContext::new(15_000, &clock, &NeverCancel);
            let mut client =
                IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                    .unwrap();
            let mut adapter = client.blocking();
            let projection = plan
                .value_projection(&mut adapter, InputProjectionLimits::default(), context)
                .unwrap();
            let name = DataSetReference::parse("TestIEDLD0/LLN0.events").unwrap();
            let values = adapter.read_data_set(&name, context).unwrap();
            let values = values
                .into_iter()
                .map(|value| {
                    let ReadResult::Success(value) = value else {
                        panic!("data-set read");
                    };
                    value
                })
                .collect::<Vec<_>>();
            assert_eq!(
                projection.project_owned(&values).unwrap(),
                [BorrowedData::Boolean(nested)]
            );
            stop.send(()).unwrap();
            worker.join().unwrap();
        }
    }
}

#[test]
fn scl_indexed_projection_checks_parent_cardinality_before_scalar_selection() {
    use openiec61850_mms::runner::OwnedData;
    use openiec61850_scl::engineering::InputArraySelection;
    for changed in [false, true] {
        let xml = source(false)
            .replace("<DA name=\"stVal\"", "<DA count=\"2\" name=\"stVal\"")
            .replace("fc=\"ST\"/>", "fc=\"ST\" ix=\"1\"/>");
        let plan = SclReportInputs::from_document(
            &graph(&xml),
            &[0],
            &[InputArraySelection { input: 0, index: 1 }],
            Some(1),
            PublisherBindingLimits::default(),
        )
        .unwrap();
        let runtime = if changed {
            xml.replace("count=\"2\"", "count=\"3\"")
        } else {
            xml
        };
        let (address, stop, worker) = start(runtime);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(15_000, &clock, &NeverCancel);
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                .unwrap();
        let result = plan.value_projection(
            &mut client.blocking(),
            InputProjectionLimits::default(),
            context,
        );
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
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
        stop.send(()).unwrap();
        worker.join().unwrap();
    }
}
