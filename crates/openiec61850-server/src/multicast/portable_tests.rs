//! Original project fixture and local injected Ethernet tests; not independent acceptance.
#[path = "portable_tests/goose_timing.rs"]
mod goose_timing;
#[path = "portable_tests/input_bindings.rs"]
mod input_bindings;
use super::*;
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use core::fmt;
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use openiec61850_scl::{
    engineering::EngineeringLimits,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
const SOURCE: MacAddress = MacAddress::new([2, 0, 0, 0, 0, 1]);
#[test]
fn multicast_binding_rejects_crossed_declaration_and_destination_nodes() {
    let (mut document, _) = fixture();
    let goose = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::Goose)
        .unwrap();
    let sv = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::SampledValue)
        .unwrap();
    let original = document.controls[goose].node;
    document.controls[goose].node = document.controls[sv].node;
    assert!(matches!(
        Binding::parse(&document, goose, ControlBlockKind::Goose),
        Err(MulticastError::Configuration(
            "SCL control node does not match its declaration"
        ))
    ));
    document.controls[goose].node = original;
    let destinations = &mut document.communication[0].controls;
    destinations[0].node = destinations[1].node;
    assert!(matches!(
        Binding::parse(&document, goose, ControlBlockKind::Goose),
        Err(MulticastError::Configuration(
            "SCL destination node does not match its declaration"
        ))
    ));
    assert!(Binding::parse(&document, sv, ControlBlockKind::SampledValue).is_ok());
}
#[test]
fn multicast_binding_selects_a_destination_on_the_requested_subnetwork() {
    let (original, _) = fixture();
    let source = core::str::from_utf8(original.original()).unwrap();
    let backup = COMMUNICATION
        .trim_start_matches("<Communication>")
        .trim_end_matches("</Communication>")
        .replace("name=\"process\"", "name=\"backup\"")
        .replace(">0001<", ">0002<")
        .replace(">4001<", ">4002<");
    let source = source.replace("</Communication>", &format!("{backup}</Communication>"));
    let mut document = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    for (kind, app_id) in [
        (ControlBlockKind::Goose, 1),
        (ControlBlockKind::SampledValue, 0x4001),
    ] {
        let control = document
            .controls
            .iter()
            .position(|c| c.kind == kind)
            .unwrap();
        assert!(matches!(
            Binding::parse(&document, control, kind),
            Err(MulticastError::Configuration(
                "ambiguous SCL communication destination"
            ))
        ));
        for (endpoint, expected) in [(0, app_id), (1, app_id + 1)] {
            let binding =
                Binding::parse_selected(&document, control, kind, Some(endpoint)).unwrap();
            assert_eq!(binding.app_id, expected);
        }
        let row = document.communication[0]
            .controls
            .iter()
            .position(|c| c.kind == kind)
            .unwrap();
        document.communication[0].controls[row].node = document.communication[1].controls[row].node;
        assert!(matches!(
            Binding::parse_selected(&document, control, kind, Some(0)),
            Err(MulticastError::Configuration(
                "SCL destination node does not match its declaration"
            ))
        ));
    }
}

#[test]
fn scl_multicast_numbers_reject_signs_and_overflow() {
    let (mut document, _) = fixture();
    let index = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::Goose)
        .unwrap();
    for (field, invalid, diagnostic) in [
        ("APPID", "+1", "invalid APPID"),
        ("APPID", "10000", "invalid APPID"),
        ("VLAN-ID", "+1", "invalid VLAN-ID"),
        ("VLAN-ID", "fff", "invalid VLAN-ID"),
        ("VLAN-ID", "1000", "invalid VLAN-ID"),
        ("VLAN-PRIORITY", "+4", "invalid VLAN-PRIORITY"),
        ("VLAN-PRIORITY", "8", "invalid VLAN-PRIORITY"),
    ] {
        let address = &mut document.communication[0].controls[0].address;
        let original = address.insert(field.into(), invalid.into()).unwrap();
        assert!(
            matches!(Binding::parse(&document, index, ControlBlockKind::Goose),
            Err(MulticastError::Configuration(reason)) if reason == diagnostic)
        );
        document.communication[0].controls[0]
            .address
            .insert(field.into(), original);
    }
    let binding = Binding::parse(&document, index, ControlBlockKind::Goose).unwrap();
    assert_eq!(binding.app_id, 1);
    assert_eq!(binding.vlan.unwrap().priority.get(), 4);
    let address = document.communication[0].controls[0]
        .ethernet_destination()
        .unwrap();
    assert_eq!(address.vlan_id, Some(100));
    document.communication[0].controls[0]
        .address
        .remove("VLAN-ID");
    assert!(
        Binding::parse(&document, index, ControlBlockKind::Goose)
            .unwrap()
            .vlan
            .is_none()
    );
    document.communication[0].controls[0]
        .address
        .insert("VLAN-PRIORITY".into(), "8".into());
    assert!(matches!(
        Binding::parse(&document, index, ControlBlockKind::Goose),
        Err(MulticastError::Configuration("invalid VLAN-PRIORITY"))
    ));
}
#[test]
fn scl_destination_requires_six_unsigned_hex_octets() {
    let (original, _) = fixture();
    let xml = core::str::from_utf8(original.original()).unwrap();
    for (address, expected_error) in [
        ("01:0C:CD:01:00:01", None),
        ("01-0c:cd:01:00:01", Some("invalid MAC-Address")),
        ("01-0c-cd-01-00-+1", Some("invalid MAC-Address")),
        ("01-0c-cd-01-00", Some("invalid MAC length")),
        ("01-0c-cd-01-00-01-02", Some("invalid MAC length")),
    ] {
        let source = xml.replace("01-0c-cd-01-00-01", address);
        let document = EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default(),
        )
        .unwrap();
        let index = document
            .controls
            .iter()
            .position(|c| c.kind == ControlBlockKind::Goose)
            .unwrap();
        match (
            Binding::parse(&document, index, ControlBlockKind::Goose),
            expected_error,
        ) {
            (Ok(binding), None) => {
                assert_eq!(binding.destination, MacAddress::new([1, 12, 205, 1, 0, 1]));
            }
            (Err(MulticastError::Configuration(actual)), Some(expected)) => {
                assert_eq!(actual, expected);
            }
            _ => panic!("unexpected result for {address}"),
        }
    }
}
#[test]
fn direct_publishers_refuse_an_ambiguous_ap_before_installing_model_bindings() {
    let (original, mut model) = fixture();
    let xml = core::str::from_utf8(original.original()).unwrap().replace(
        "</AccessPoint>",
        "</AccessPoint><AccessPoint name=\"AP1\"/>",
    );
    let document = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let goose = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::Goose)
        .unwrap();
    let sv = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::SampledValue)
        .unwrap();
    assert!(matches!(
        SclGoosePublisher::from_scl(
            &mut model,
            &document,
            goose,
            GoosePublisherConfig::default(),
            0
        ),
        Err(MulticastError::Configuration(
            "ambiguous SCL publisher access point"
        ))
    ));
    assert!(matches!(
        SclSampledValuesPublisher::from_scl(
            &mut model,
            &document,
            sv,
            SampledValuesPublisherConfig::default(),
            0
        ),
        Err(MulticastError::Configuration(
            "ambiguous SCL publisher access point"
        ))
    ));
    assert!(
        SclGoosePublisher::from_scl(
            &mut model,
            &original,
            goose,
            GoosePublisherConfig::default(),
            0
        )
        .is_ok()
    );
    assert!(
        SclSampledValuesPublisher::from_scl(
            &mut model,
            &original,
            sv,
            SampledValuesPublisherConfig::default(),
            0
        )
        .is_ok()
    );
}
#[test]
fn sv_numeric_and_boolean_limits_are_checked_before_installation() {
    let (original, mut model) = fixture();
    let control = original
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::SampledValue)
        .unwrap();
    let info = project_scl_sv_control(&original, control, None).unwrap();
    assert_eq!(info.identifier, "sv-id");
    assert_eq!(
        (info.asdu_count, info.sample_rate, info.sample_mode),
        (2, Some(4000), Some(1))
    );
    assert!(project_scl_sv_control(&original, control, Some(usize::MAX)).is_err());
    assert!(project_scl_sv_control(&original, usize::MAX, None).is_err());
    assert!(project_scl_goose_control(&original, control, None).is_err());
    for (name, value, expected) in [
        ("confRev", "4294967296", "invalid confRev"),
        ("nofASDU", "-0", "nofASDU bound is 1..16"),
        ("nofASDU", " +17 ", "nofASDU bound is 1..16"),
        ("smpRate", "65536", "invalid smpRate"),
        ("smpRate", "4 000", "invalid smpRate"),
        ("multicast", "TRUE", "invalid multicast flag"),
    ] {
        let mut document = original.clone();
        let node = &mut document.nodes[document.controls[control].node];
        node.attributes
            .iter_mut()
            .find(|a| a.name == name)
            .unwrap()
            .value = value.into();
        assert!(matches!(project_scl_sv_control(&document, control, None),
            Err(MulticastError::Configuration(reason)) if reason == expected));
        assert!(
            matches!(SclSampledValuesPublisher::from_scl(&mut model, &document, control,
            SampledValuesPublisherConfig::default(), 0), Err(MulticastError::Configuration(reason)) if reason == expected)
        );
    }
    let installed = SclSampledValuesPublisher::from_scl(
        &mut model,
        &original,
        control,
        SampledValuesPublisherConfig::default(),
        0,
    )
    .unwrap()
    .control_info();
    let selected = project_scl_sv_control(&original, control, Some(0)).unwrap();
    assert_eq!(installed.data_set, selected.data_set);
    assert_eq!(installed.destination, selected.destination);
    assert_eq!(installed.revision, selected.revision);
    assert_eq!(installed.asdu_count, selected.asdu_count);
    assert_eq!(installed.sample_rate, selected.sample_rate);
    assert_eq!(installed.sample_mode, selected.sample_mode);
}

const COMMUNICATION: &str = r#"<Communication><SubNetwork name="process" type="8-MMS"><ConnectedAP iedName="TestIED" apName="AP1">
<GSE ldInst="LD0" cbName="g"><Address><P type="MAC-Address">01-0c-cd-01-00-01</P><P type="APPID">0001</P><P type="VLAN-ID">0064</P><P type="VLAN-PRIORITY">4</P></Address></GSE>
<SMV ldInst="LD0" cbName="sv"><Address><P type="MAC-Address">01-0c-cd-04-00-01</P><P type="APPID">4001</P></Address></SMV>
</ConnectedAP></SubNetwork></Communication>"#;
fn fixture() -> (EngineeringDocument, FixedMmsModel) {
    fixture_with_sv_count(2)
}

fn fixture_with_sv_count(count: usize) -> (EngineeringDocument, FixedMmsModel) {
    let xml = include_str!("../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("  <IED", &format!("{COMMUNICATION}  <IED"))
        .replace("      <Private", r#"<GSEControl name="g" type="GOOSE" appID="g-id" datSet="events" confRev="1"/>
<SampledValueControl name="sv" smvID="sv-id" datSet="events" confRev="1" nofASDU="2" smpRate=" +04000 " smpMod="SmpPerSec" multicast="&#x9;1 "/>
      <Private"#)
        .replace("nofASDU=\"2\"", &format!("nofASDU=\" +0{count} \""));
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);
    let document = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy,
        EngineeringLimits::default(),
    )
    .unwrap();
    let model = fixed_model_from_document(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy,
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"portable",
        b"multicast",
        b"0",
        SclBuildLimits::default(),
    )
    .unwrap();
    (document, model)
}
#[derive(Debug)]
struct InjectionFailure;
impl fmt::Display for InjectionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected port failure")
    }
}
impl core::error::Error for InjectionFailure {}
#[derive(Default)]
struct Port {
    reject_next: bool,
    frames: Vec<Vec<u8>>,
}
impl EthernetPort for Port {
    type Error = InjectionFailure;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(
        &mut self,
        _buffer: &'a mut [u8],
    ) -> Result<Option<CapturedFrame<'a>>, InjectionFailure> {
        Ok(None)
    }
    fn transmit(&mut self, frame: &[u8]) -> Result<(), InjectionFailure> {
        if core::mem::take(&mut self.reject_next) {
            return Err(InjectionFailure);
        }
        self.frames.push(frame.to_vec());
        Ok(())
    }
}
fn payload(frame: &[u8], expected: u16, app_id: u16) -> &[u8] {
    let decoded =
        ethernet::decode_ethernet_frame(frame, ethernet::EthernetLimits::default()).unwrap();
    assert_eq!(decoded.ether_type, expected);
    assert_eq!(decoded.source, SOURCE);
    let app = ethernet::decode_application_pdu(decoded.payload, 1492).unwrap();
    assert_eq!(app.app_id, app_id);
    app.apdu
}
#[test]
fn portable_scl_goose_injection_retry_preserves_state_sequence_and_live_value() {
    let (document, mut model) = fixture();
    let index = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::Goose)
        .unwrap();
    let mut publisher = SclGoosePublisher::from_scl(
        &mut model,
        &document,
        index,
        GoosePublisherConfig::default(),
        0,
    )
    .unwrap();
    let mut port = Port {
        reject_next: true,
        frames: Vec::new(),
    };
    assert!(!publisher.publish_to(&model, SOURCE, 0, &mut port).unwrap());
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(publisher.publish_to(&model, SOURCE, 0, &mut port).is_err());
    assert_eq!(port.frames, [] as [std::vec::Vec<u8>; 0]);
    assert!(publisher.publish_to(&model, SOURCE, 0, &mut port).unwrap());
    let first = apdu::decode_goose_apdu(
        payload(&port.frames[0], ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    assert_eq!((first.state_number, first.sequence_number), (1, 0));
    assert_eq!(first.all_data, &[0x83, 1, 0]);
    assert!(!publisher.publish_to(&model, SOURCE, 0, &mut port).unwrap());
    let reference = openiec61850_mms::data_reference::DataReference::parse(
        "TestIEDLD0/LLN0.Mod.stVal",
        "ST".parse().unwrap(),
        255,
    )
    .unwrap();
    model
        .update_local(
            &VariableSpecification {
                name: reference.object_name(),
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
    port.reject_next = true;
    assert!(publisher.publish_to(&model, SOURCE, 1, &mut port).is_err());
    assert!(publisher.publish_to(&model, SOURCE, 1, &mut port).unwrap());
    let second = apdu::decode_goose_apdu(
        payload(&port.frames[1], ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    assert_eq!((second.state_number, second.sequence_number), (2, 0));
    assert_eq!(second.all_data, &[0x83, 1, 0xff]);
}
fn acquire(
    count: u16,
    _time: u64,
    _model: &FixedMmsModel,
    bytes: &mut [u8],
) -> Result<usize, InjectionFailure> {
    bytes
        .get_mut(..2)
        .ok_or(InjectionFailure)?
        .copy_from_slice(&count.to_be_bytes());
    Ok(2)
}
#[test]
fn portable_scl_sv_multi_asdu_retry_does_not_consume_sample_counts() {
    let (document, mut model) = fixture();
    let index = document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::SampledValue)
        .unwrap();
    let mut publisher = SclSampledValuesPublisher::from_scl(
        &mut model,
        &document,
        index,
        SampledValuesPublisherConfig::default(),
        0,
    )
    .unwrap();
    let mut port = Port {
        reject_next: true,
        frames: Vec::new(),
    };
    assert!(
        !publisher
            .publish_to(&model, SOURCE, 0, &mut port, acquire)
            .unwrap()
    );
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(
        !publisher
            .publish_to(&model, SOURCE, 0, &mut port, acquire)
            .unwrap()
    );
    assert!(
        publisher
            .publish_to(&model, SOURCE, 250_000, &mut port, |_, _, _, _| Err::<
                usize,
                _,
            >(
                InjectionFailure
            ))
            .is_err()
    );
    assert!(
        publisher
            .publish_to(&model, SOURCE, 250_000, &mut port, acquire)
            .is_err()
    );
    assert_eq!(port.frames, [] as [std::vec::Vec<u8>; 0]);
    assert!(
        publisher
            .publish_to(&model, SOURCE, 250_000, &mut port, acquire)
            .unwrap()
    );
    let decoded = apdu::decode_sampled_values_apdu(
        payload(&port.frames[0], ethernet::SAMPLED_VALUES_ETHERTYPE, 0x4001),
        ApduLimits::default(),
    )
    .unwrap();
    let samples = decoded.asdus().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(samples.len(), 2);
    assert_eq!((samples[0].sample_count, samples[1].sample_count), (0, 1));
    assert!(
        samples
            .iter()
            .all(|s| s.sample_rate == Some(4000) && s.configuration_revision == 1)
    );
    assert_eq!(
        (samples[0].sample, samples[1].sample),
        (&[0, 0][..], &[0, 1][..])
    );
    assert!(
        !publisher
            .publish_to(&model, SOURCE, 250_000, &mut port, acquire)
            .unwrap()
    );
    assert_eq!(port.frames.len(), 1);
}

#[test]
fn scl_sv_batch_counts_keep_the_exact_acquisition_grid() {
    for (count, rate) in [
        (1, 4_000),
        (8, 12_800),
        (2, 4_800),
        (6, 14_400),
        (8, 15_360),
    ] {
        let (document, mut model) = fixture_with_sv_count(count);
        let index = document
            .controls
            .iter()
            .position(|control| control.kind == ControlBlockKind::SampledValue)
            .unwrap();
        let mut publisher = SclSampledValuesPublisher::from_scl_with_sample_rate_hz(
            &mut model,
            &document,
            index,
            SampledValuesPublisherConfig::default(),
            0,
            rate,
        )
        .unwrap();
        publisher.set_enabled(&mut model, true).unwrap();
        let deadline = |sample: usize| sample as u64 * 1_000_000_000 / u64::from(rate);
        let mut acquired = Vec::new();
        let mut capture = |counter, time, model: &FixedMmsModel, bytes: &mut [u8]| {
            acquired.push((counter, time));
            acquire(counter, time, model, bytes)
        };
        let first = publisher
            .next_frame(&model, SOURCE, 0, &mut capture)
            .unwrap();
        assert_eq!(first.is_some(), count == 1);
        let first_batch = usize::from(count == 1);
        for batch in first_batch..4 {
            let due = deadline((batch + 1) * count - 1);
            assert!(
                publisher
                    .next_frame(&model, SOURCE, due - 1, &mut capture)
                    .unwrap()
                    .is_none()
            );
            let wire = publisher
                .next_frame(&model, SOURCE, due, &mut capture)
                .unwrap()
                .unwrap();
            let pdu = apdu::decode_sampled_values_apdu(
                payload(&wire, ethernet::SAMPLED_VALUES_ETHERTYPE, 0x4001),
                ApduLimits::default(),
            )
            .unwrap();
            assert_eq!(pdu.asdu_count as usize, count);
        }
        assert_eq!(
            acquired,
            (0..4 * count)
                .map(|n| (u16::try_from(n).unwrap(), deadline(n)))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            publisher
                .engine
                .deadline_after(rate - u32::try_from(4 * count).unwrap()),
            Some(1_000_000_000)
        );
    }
}
