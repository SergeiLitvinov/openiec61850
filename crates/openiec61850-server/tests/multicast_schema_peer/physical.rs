//! Authored complete value/q/t packet composition after independent public-API MMS admission.
use super::stream::Port;
use super::*;
use openiec61850_ethernet::{
    apdu::*,
    sample_layout::{SampleLayout, SampleType},
    sampled_values::{SampleSynchronization, SampledValuesSubscriberConfig},
    *,
};
use openiec61850_mms::{
    BitString,
    data::{Data, encode_data},
    iec_values::measurement::{Applicability as A, IntegerPolicy, Mapping, Numeric, Policy, Unit},
};
use openiec61850_scl::engineering::{
    EngineeringWork, InputArrayLocation as L, InputPathArraySelection as Choice,
};
use openiec61850_server::multicast::{
    SampleColumnMapping as M, SclGooseStreamOptions, SclPhysicalDelivery, SclPhysicalIngress,
    SclPhysicalLimits, SclPhysicalSpec, SclPhysicalState, SclSampleStreamOptions,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
const XML: &str = include_str!("../fixtures/physical_array_paths.cid");
const PACKET_TIME: [u8; 8] = [0, 0, 0, 99, 0, 0, 0, 0x80];
fn source(profile: Profile) -> Source {
    let xml = if profile == Profile::Goose {
        XML.to_owned()
    } else {
        XML.replace(
            "serviceType=\"GOOSE\" srcCBName=\"report\"",
            "serviceType=\"SMV\" srcCBName=\"sample\"",
        )
    };
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let choices: Vec<_> = (0..3)
        .flat_map(|input| {
            [
                (L::DataObject(1), 1),
                (L::DataAttribute(0), 2),
                (L::DataAttribute(1), 3),
            ]
            .map(|(location, index)| Choice {
                input,
                location,
                index,
            })
        })
        .collect();
    Source::from_document_paths(
        graph,
        &[0, 1, 2],
        &choices,
        0,
        profile,
        PublisherBindingLimits::default(),
    )
    .unwrap()
}
fn physical(owner: &Source, sample: bool) -> openiec61850_server::multicast::SclPhysicalMapping {
    let mut cancel = || false;
    let mut work = EngineeringWork::new(128_000_000, &mut cancel);
    let roles: Vec<_> = (0..3)
        .map(|i| {
            owner
                .physical_role(owner.document().inputs[i].node, &mut work)
                .unwrap()
        })
        .collect();
    let strict = SclPhysicalSpec {
        value: roles[0].clone(),
        quality: Some(roles[1].clone()),
        utc: Some(roles[2].clone()),
        mapping: Mapping {
            unit: Unit::Ampere,
            exponent: -1,
            scale: 2.0,
            offset: 1.0,
            base: Some(10.0),
            negate: true,
            integers: IntegerPolicy::Exact,
        },
        policy: Policy {
            require_quality: true,
            allowed_validities: 1,
            rejected_quality_flags: 0x1ffc,
            require_utc: true,
            reject_clock_failure: true,
            reject_unsynchronized_utc: true,
            require_leap_known: true,
            maximum_accuracy: 24,
            require_sample_sync: sample,
            allowed_sample_sync: 4,
        },
    };
    let mut optional = strict.clone();
    optional.quality = None;
    optional.utc = None;
    optional.policy.require_quality = false;
    optional.policy.require_utc = false;
    optional.policy.require_sample_sync = false;
    optional.policy.allowed_sample_sync = 7;
    let mut missing = optional.clone();
    missing.policy.require_quality = true;
    owner
        .prepare_physical_mapping(
            &[strict, optional, missing],
            SclPhysicalLimits::default(),
            &mut work,
        )
        .unwrap()
}
fn utc(case: u16) -> [u8; 8] {
    [0, 0, 0, 7, 0, 0, 0, if case == 2 { 0xc0 } else { 0x80 }]
}
fn quality(case: u16) -> [u8; 2] {
    if case == 1 { [0, 0x10] } else { [0, 0] }
}
fn payload(case: u16, bad: bool) -> (Vec<u8>, Vec<u8>) {
    let q = quality(case);
    let time = utc(case);
    let wide = [0; 4];
    let mut raw = Vec::new();
    let mut slot = 0_i32;
    let mut banks = Vec::new();
    for _ in 0..2 {
        let mut settings = Vec::new();
        for _ in 0..3 {
            let mut values = Vec::new();
            for _ in 0..4 {
                let value = 19 + slot;
                values.push(Data::Structure(vec![
                    Data::Integer(i64::from(value)),
                    Data::BitString(BitString {
                        unused_bits: if bad && slot == 0 { 0 } else { 3 },
                        bytes: if bad && slot == 0 { &wide } else { &q },
                    }),
                    Data::UtcTime(&time),
                    Data::Integer(0),
                ]));
                raw.extend_from_slice(&value.to_be_bytes());
                let mut word = u32::from(u16::from_be_bytes(q)) << 16;
                if bad && slot == 0 {
                    word |= 1;
                }
                raw.extend_from_slice(&word.to_be_bytes());
                raw.extend_from_slice(&time);
                raw.extend_from_slice(&0_i32.to_be_bytes());
                slot += 1;
            }
            settings.push(Data::Structure(vec![Data::Array(values)]));
        }
        banks.push(Data::Structure(vec![Data::Array(settings)]));
    }
    let mut forest = Vec::new();
    encode_data(&Data::Structure(vec![Data::Array(banks)]), &mut forest).unwrap();
    (forest, raw)
}
fn wire(profile: Profile, case: u16, bad: bool) -> Vec<u8> {
    let goose = profile == Profile::Goose;
    let (forest, raw) = payload(case, bad);
    let mut apdu = [0; 1492];
    let n = if goose {
        encode_goose_apdu(
            GoosePdu {
                control_block_reference: "TestIEDLD0/LLN0$GO$report",
                data_set: "TestIEDLD0/LLN0$events",
                goose_id: Some("array-goose"),
                time_allowed_to_live_ms: 5000,
                timestamp: &PACKET_TIME,
                state_number: u32::from(case) + 1,
                sequence_number: 0,
                simulation: false,
                configuration_revision: 1,
                needs_commissioning: false,
                data_entry_count: 1,
                all_data: &forest,
                security: None,
            },
            &mut apdu,
            ApduLimits::default(),
        )
        .unwrap()
    } else {
        encode_sampled_values_asdus_with_encoding(
            &[SampledValuesAsdu {
                stream_id: "array-sv",
                data_set: None,
                sample_count: case,
                configuration_revision: 2,
                reference_time: Some(&PACKET_TIME),
                synchronization: if case == 3 {
                    SampleSynchronization::Local
                } else {
                    SampleSynchronization::Global
                },
                sample_rate: None,
                sample: &raw,
                sample_mode: None,
            }],
            &mut apdu,
            ApduLimits::default(),
            SvNumericEncoding::FixedWidth,
        )
        .unwrap()
    };
    let mut payload = [0; 1500];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: if goose { 0x1000 } else { 0x4000 },
            reserved_1: 0,
            reserved_2: 0,
            apdu: &apdu[..n],
        },
        &mut payload,
        1492,
    )
    .unwrap();
    let mut frame = vec![0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new([1, 12, 205, if goose { 1 } else { 4 }, 0, 1]),
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: Some(VlanTag {
                priority: VlanPriority::new(4).unwrap(),
                drop_eligible: false,
                vlan_id: VlanId::new(0).unwrap(),
            }),
            ether_type: if goose {
                GOOSE_ETHERTYPE
            } else {
                SAMPLED_VALUES_ETHERTYPE
            },
            payload: &payload[..n],
        },
        &mut frame,
        EthernetLimits::default(),
    )
    .unwrap();
    frame.truncate(n);
    let decoded = decode_ethernet_frame(&frame, EthernetLimits::default()).unwrap();
    let app = decode_application_pdu(decoded.payload, 1492).unwrap();
    if goose {
        decode_goose_apdu(app.apdu, ApduLimits::default()).unwrap();
    }
    frame
}
fn raw_mapping() -> (Vec<M>, SampleLayout) {
    let mut fields = Vec::new();
    let mut banks = Vec::new();
    for _ in 0..2 {
        let mut settings = Vec::new();
        for _ in 0..3 {
            let mut values = Vec::new();
            for _ in 0..4 {
                let start = fields.len();
                fields.extend([
                    SampleType::I32,
                    SampleType::Quality,
                    SampleType::UtcTime,
                    SampleType::I32,
                ]);
                values.push(M::Structure(vec![
                    M::Field(start),
                    M::Quality13Msb(start + 1),
                    M::Field(start + 2),
                    M::Field(start + 3),
                ]));
            }
            settings.push(M::Structure(vec![M::Array(values)]));
        }
        banks.push(M::Structure(vec![M::Array(settings)]));
    }
    (
        vec![M::Structure(vec![M::Array(banks)])],
        SampleLayout::new(&fields, 1400).unwrap(),
    )
}
fn quality_schema(
    schema: &openiec61850_mms::variable_access::type_description::TypeDescription,
) -> usize {
    use openiec61850_mms::variable_access::type_description::TypeDescription as T;
    match schema {
        T::Array { element, .. } => quality_schema(element),
        T::Structure(fields) => fields
            .iter()
            .map(|field| {
                if field.name.as_deref() == Some(b"q") {
                    assert_eq!(field.description, T::BitString(-13));
                    1
                } else {
                    quality_schema(&field.description)
                }
            })
            .sum(),
        _ => 0,
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "one native-admitted stream exercises whole nested packets, policies, atomic batches and original owner retirement"
)]
pub(super) fn exercise(address: SocketAddr) {
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(60_000, &clock, &NeverCancel);
    for profile in [
        Profile::Goose,
        Profile::MulticastSampledValuesSignedRevision,
    ] {
        let mut client =
            Client::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
        let owner = source(profile);
        let map = physical(&owner, profile != Profile::Goose);
        let data_set =
            openiec61850_mms::ied::DataSetReference::parse("TestIEDLD0/LLN0.events").unwrap();
        let mut snapshot = client
            .begin_data_set_schema_snapshot(
                &data_set,
                openiec61850_mms::ied::schema_snapshot::SchemaSnapshotLimits::default(),
                ctx.deadline_ms(),
            )
            .unwrap();
        loop {
            match snapshot.poll(&mut client, ctx, ctx.now_ms()).unwrap() {
                openiec61850_mms::ied::schema_snapshot::DataSetSchemaEvent::Complete(observed) => {
                    assert_eq!(quality_schema(&observed.schemas()[0]), 1);
                    break;
                }
                openiec61850_mms::ied::schema_snapshot::DataSetSchemaEvent::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                _ => {}
            }
        }
        let admission = observe(&owner, &mut client, ctx);
        let reads = Arc::new(AtomicUsize::new(0));
        let frames = VecDeque::from([
            wire(profile, 0, true),
            wire(profile, 0, false),
            wire(profile, 0, false),
            wire(profile, 0, false),
            wire(profile, 1, false),
            wire(profile, 2, false),
            wire(profile, 3, false),
            wire(profile, 4, false),
        ]);
        let port = Port {
            frames,
            reads: reads.clone(),
        };
        let mut stream = if profile == Profile::Goose {
            admission
                .into_goose_stream(
                    &client,
                    port,
                    SclGooseStreamOptions {
                        interface: Some(7),
                        ..Default::default()
                    },
                    ctx.now_ms(),
                )
                .unwrap()
        } else {
            let (mappings, layout) = raw_mapping();
            admission
                .into_sample_stream(
                    &client,
                    port,
                    SclSampleStreamOptions {
                        maximum_frame: 1522,
                        interface: Some(7),
                        source: None,
                        data_set_present: false,
                        layout,
                        mappings,
                        policy: SampledValuesSubscriberConfig {
                            max_sample_octets: 480,
                            ..Default::default()
                        },
                        encoding: SvNumericEncoding::FixedWidth,
                    },
                    ctx.now_ms(),
                )
                .unwrap()
        };
        let receipt = map
            .bind(
                &stream,
                &client,
                SclPhysicalIngress::CallerDeclaredCurrent,
                ctx,
            )
            .unwrap();
        let mut callbacks = 0;
        for _ in 0..8 {
            assert!(
                receipt
                    .poll(&mut stream, &mut client, ctx, |event| {
                        let SclPhysicalDelivery::Measurements {
                            metadata,
                            assessments,
                            receipt: proof,
                        } = event
                        else {
                            panic!("unexpected physical event")
                        };
                        let case = [0, 0, 1, 2, 3, 4][callbacks];
                        callbacks += 1;
                        assert_eq!(assessments.len(), 3);
                        assert_eq!(metadata.packet_time, Some(PACKET_TIME));
                        assert_eq!(
                            metadata.sample_sync,
                            if profile == Profile::Goose {
                                None
                            } else if case == 3 {
                                Some(1)
                            } else {
                                Some(2)
                            }
                        );
                        let row = &assessments[0];
                        assert_eq!(row.numeric, Some(Numeric::Signed(42)));
                        assert_eq!(row.quality.unwrap().raw_octets(), quality(case));
                        assert_eq!(row.utc.unwrap().raw(), utc(case));
                        assert_eq!(
                            row.quality_state,
                            if case == 1 { A::Rejected } else { A::Allowed }
                        );
                        assert_eq!(
                            row.utc_state,
                            if case == 2 { A::Rejected } else { A::Allowed }
                        );
                        let allowed =
                            case != 1 && case != 2 && (case != 3 || profile == Profile::Goose);
                        assert_eq!(row.physical.is_some(), allowed);
                        if allowed {
                            assert!((row.physical.unwrap() + 83.9).abs() < 1e-12);
                        }
                        assert!(assessments[1].physical.is_some());
                        assert_eq!(assessments[1].quality_state, A::NotSupplied);
                        assert_eq!(assessments[1].utc_state, A::NotSupplied);
                        assert_eq!(assessments[2].quality_state, A::Missing);
                        assert!(assessments[2].physical.is_none());
                        assert_eq!(proof.inputs()[0].projection_arrays.len(), 3);
                        assert_eq!(proof.definitions().len(), 3);
                        callbacks != 1
                    })
                    .unwrap()
            );
        }
        assert_eq!(
            callbacks,
            6,
            "profile={profile:?} rejected={} error={:?} statistics={:?}",
            stream.schema_rejected(),
            stream.projection_error(),
            stream.statistics()
        );
        assert_eq!(stream.schema_rejected(), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 8);
        assert_eq!(receipt.state(&stream, &client), SclPhysicalState::Active);
        owner.retire();
        assert!(
            receipt
                .poll(&mut stream, &mut client, ctx, |_| panic!(
                    "retired callback"
                ))
                .is_err()
        );
        assert_eq!(reads.load(Ordering::SeqCst), 8);
        assert_eq!(receipt.inputs().len(), 3);
    }
    println!(
        "PHYSICAL COMPOSITION PASS families=2 nested=2 batches=12 malformed=2 retry=2 duplicate=2 quality=2 utc=2 sample_sync=1 absent=2 retired=2"
    );
}
