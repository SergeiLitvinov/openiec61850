//! ExtRef admission through the same runtime used by replay and injected Ethernet ports.
use super::*;
use openiec61850_ethernet::{
    goose::GooseSubscriberConfig,
    runtime::{Delivery, EthernetRuntime},
    sample_layout::{SampleLayout, SampleType},
    sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_scl::engineering::PublisherBindingLimits;
struct Clock(u64);
impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
fn input_fixture() -> (EngineeringDocument, FixedMmsModel) {
    let (document, model) = fixture();
    let xml = core::str::from_utf8(document.original()).unwrap().replace("<DataSet name=", r#"<Inputs>
<ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="GOOSE" srcCBName="g"/>
<ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="SMV" srcCBName="sv"/>
<ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/>
</Inputs><DataSet name="#);
    (
        EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default(),
        )
        .unwrap(),
        model,
    )
}

#[path = "input_cancellation.rs"]
mod cancellation;
#[path = "sample_projection.rs"]
mod sample_projection;
fn plan(
    document: &EngineeringDocument,
    row: usize,
    endpoint: usize,
) -> Result<SclMulticastInputs, MulticastError> {
    SclMulticastInputs::from_document(
        document,
        &[row],
        &[],
        endpoint,
        PublisherBindingLimits::default(),
    )
}
fn goose_frame(document: &EngineeringDocument, model: &mut FixedMmsModel) -> (Binding, Vec<u8>) {
    let index = document
        .controls
        .iter()
        .position(|control| control.kind == ControlBlockKind::Goose)
        .unwrap();
    let binding = Binding::parse(document, index, ControlBlockKind::Goose).unwrap();
    let mut publisher =
        SclGoosePublisher::from_scl(model, document, index, GoosePublisherConfig::default(), 0)
            .unwrap();
    publisher.set_enabled(model, true).unwrap();
    (
        binding,
        publisher.next_frame(model, SOURCE, 0).unwrap().unwrap(),
    )
}
#[test]
fn multicast_input_endpoints_and_publisher_selection_are_explicit() {
    let (mut document, mut model) = input_fixture();
    let goose = plan(&document, 0, 0).unwrap();
    assert_eq!(goose.kind(), ControlBlockKind::Goose);
    assert_eq!(goose.inputs()[0].member, 0);
    assert_eq!(goose.members(), 1);
    assert_eq!(goose.configuration_revision(), 1);
    assert_eq!(goose.admission().app_id, 1);
    assert_eq!(goose.admission().vlan.unwrap().get(), 100);
    assert!(plan(&document, 0, 1).is_err());
    assert!(plan(&document, 2, 0).is_err());
    assert!(
        SclMulticastInputs::from_document(
            &document,
            &[0, 1],
            &[],
            0,
            PublisherBindingLimits::default()
        )
        .is_err()
    );
    assert!(
        SclMulticastInputs::from_document(
            &document,
            &[0, 0],
            &[],
            0,
            PublisherBindingLimits::default()
        )
        .is_err()
    );
    let backup = COMMUNICATION
        .trim_start_matches("<Communication>")
        .trim_end_matches("</Communication>")
        .replace("name=\"process\"", "name=\"backup\"")
        .replace(">0001<", ">002a<");
    let source = core::str::from_utf8(document.original())
        .unwrap()
        .replace("</Communication>", &format!("{backup}</Communication>"));
    document = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(plan(&document, 0, 1).unwrap().admission().app_id, 42);
    let index = document
        .controls
        .iter()
        .position(|control| control.kind == ControlBlockKind::Goose)
        .unwrap();
    assert!(
        SclGoosePublisher::from_scl(
            &mut model,
            &document,
            index,
            GoosePublisherConfig::default(),
            0
        )
        .is_err()
    );
    let duplicate = document.communication[0].controls[0].clone();
    document.communication[0].controls.push(duplicate);
    assert!(plan(&document, 0, 0).is_err());
}
#[test]
fn goose_inputs_use_shared_admission_freshness_and_backpressure() {
    let (document, mut model) = input_fixture();
    let plan = plan(&document, 0, 0).unwrap();
    let (binding, frame) = goose_frame(&document, &mut model);
    let mut receiver = EthernetRuntime::new(Port::default(), 1, 1522, 0).unwrap();
    let invalid = GooseSubscriberConfig {
        maximum_time_allowed_to_live_ms: 0,
        ..GooseSubscriberConfig::default()
    };
    assert!(
        plan.attach_goose(&mut receiver, Some(7), Some(SOURCE), invalid)
            .is_err()
    );
    assert_eq!(
        plan.attach_goose(
            &mut receiver,
            Some(7),
            Some(SOURCE),
            GooseSubscriberConfig::default()
        )
        .unwrap(),
        0
    );
    assert!(
        plan.attach_goose(
            &mut receiver,
            Some(7),
            Some(SOURCE),
            GooseSubscriberConfig::default()
        )
        .is_err()
    );
    receiver
        .replay(&frame, Some(8), 0, |_, _| {
            panic!("wrong interface admitted")
        })
        .unwrap();
    receiver.replay(&frame, Some(7), 0, |_, _| false).unwrap();
    assert_eq!(receiver.statistics().backpressure, 1);
    let mut pdu = apdu::decode_goose_apdu(
        payload(&frame, ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    pdu.configuration_revision = 2;
    let mut bytes = [0; 1400];
    let length = apdu::encode_goose_apdu(pdu, &mut bytes, ApduLimits::default()).unwrap();
    let wrong = binding
        .frame(SOURCE, &bytes[..length], ethernet::GOOSE_ETHERTYPE)
        .unwrap();
    receiver
        .replay(&wrong, Some(7), 1, |_, _| panic!("wrong ConfRev admitted"))
        .unwrap();
    let mut delivered = 0;
    receiver
        .replay(&frame, Some(7), 2, |index, delivery| {
            assert_eq!(index, 0);
            let Delivery::Goose(pdu, observation) = delivery else {
                panic!("GOOSE delivery");
            };
            assert_eq!(observation, ethernet::goose::GooseObservation::InitialState);
            assert_eq!(pdu.all_data, &[0x83, 1, 0]);
            delivered += 1;
            true
        })
        .unwrap();
    assert_eq!(delivered, 1);
    receiver
        .replay(&frame, Some(7), 3, |_, _| panic!("duplicate delivered"))
        .unwrap();
    assert_eq!(receiver.statistics().stale, 1);
    let expired_at = 2 + u64::from(pdu.time_allowed_to_live_ms);
    let clock = Clock(expired_at);
    let context = openiec61850_platform::OperationContext::new(
        expired_at + 100,
        &clock,
        &openiec61850_platform::NeverCancel,
    );
    let mut expired = 0;
    receiver
        .poll(context, expired_at, |_, delivery| {
            assert!(matches!(delivery, Delivery::Expired));
            expired += 1;
            true
        })
        .unwrap()
        .unwrap();
    receiver
        .poll(context, expired_at, |_, _| panic!("expiry emitted twice"))
        .unwrap()
        .unwrap();
    assert_eq!(expired, 1);
}
#[test]
fn sv_inputs_use_explicit_layout_presence_and_shared_multi_asdu_state() {
    let (document, mut model) = input_fixture();
    let plan = plan(&document, 1, 0).unwrap();
    let index = document
        .controls
        .iter()
        .position(|control| control.kind == ControlBlockKind::SampledValue)
        .unwrap();
    let mut publisher = SclSampledValuesPublisher::from_scl(
        &mut model,
        &document,
        index,
        SampledValuesPublisherConfig::default(),
        0,
    )
    .unwrap();
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(
        publisher
            .next_frame(&model, SOURCE, 0, acquire)
            .unwrap()
            .is_none()
    );
    let frame = publisher
        .next_frame(&model, SOURCE, 250_000, acquire)
        .unwrap()
        .unwrap();
    let layout = SampleLayout::new(&[SampleType::U16], 1400).unwrap();
    let mut receiver = EthernetRuntime::new(Port::default(), 1, 1522, 0).unwrap();
    assert!(
        plan.attach_goose(&mut receiver, None, None, GooseSubscriberConfig::default())
            .is_err()
    );
    assert_eq!(
        plan.attach_sample(
            &mut receiver,
            Some(7),
            Some(SOURCE),
            true,
            layout.clone(),
            SampledValuesSubscriberConfig::default()
        )
        .unwrap(),
        0
    );
    receiver.replay(&frame, Some(7), 0, |_, _| false).unwrap();
    assert_eq!(receiver.statistics().backpressure, 1);
    let mut counts = Vec::new();
    receiver
        .replay(&frame, Some(7), 1, |_, delivery| {
            let Delivery::Sample(asdu, _) = delivery else {
                panic!("SV delivery");
            };
            counts.push(asdu.sample_count);
            true
        })
        .unwrap();
    assert_eq!(counts, [0, 1]);
    receiver
        .replay(&frame, Some(7), 2, |_, _| {
            panic!("duplicate/replayed SV delivered")
        })
        .unwrap();
    let mut absent = EthernetRuntime::new(Port::default(), 1, 1522, 0).unwrap();
    plan.attach_sample(
        &mut absent,
        None,
        None,
        false,
        layout,
        SampledValuesSubscriberConfig::default(),
    )
    .unwrap();
    absent
        .replay(&frame, None, 0, |_, _| {
            panic!("unexpected DataSet admitted")
        })
        .unwrap();
    assert_eq!(absent.statistics().delivered, 0);
}
