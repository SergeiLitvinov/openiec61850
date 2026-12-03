//! Independent public-API peer acceptance of prepared publisher wire output.
use openiec61850_ethernet::{
    ApplicationPdu, EthernetFrame, EthernetLimits, MacAddress,
    apdu::{
        ApduLimits, SampledValuesAsdu, SvNumericEncoding, decode_sampled_values_apdu_with_encoding,
        encode_goose_apdu, encode_sampled_values_asdus_with_encoding, goose_pdu_from_transmission,
    },
    decode_application_pdu, decode_ethernet_frame, encode_application_pdu, encode_ethernet_frame,
    goose::{GoosePublisher, GoosePublisherConfig, GooseTransmission, ManualGoosePublisher},
    runtime::{Admission, BorrowedEthernetRuntime, BorrowedSubscription, Delivery},
    sample_layout::{BorrowedSampleLayout, SampleType},
    sampled_values::{
        SampleSynchronization, SampledValuesPublisher, SampledValuesPublisherConfig,
        SampledValuesSubscriberConfig,
    },
};
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use std::{
    convert::Infallible,
    fmt::Write as _,
    io::Write as _,
    process::{Command, Stdio},
};

struct ReplayPort;

impl EthernetPort for ReplayPort {
    type Error = Infallible;

    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }

    fn receive<'a>(&mut self, _: &'a mut [u8]) -> Result<Option<CapturedFrame<'a>>, Self::Error> {
        Ok(None)
    }

    fn transmit(&mut self, _: &[u8]) -> Result<(), Self::Error> {
        unreachable!("subscriber replay does not transmit")
    }
}
fn frame(apdu: &[u8], goose: bool) -> Vec<u8> {
    frame_with_vlan(apdu, goose, false)
}
fn frame_with_vlan(apdu: &[u8], goose: bool, tagged: bool) -> Vec<u8> {
    let mut application = [0; 1024];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: if goose { 1 } else { 0x4001 },
            reserved_1: 0,
            reserved_2: 0,
            apdu,
        },
        &mut application,
        1000,
    )
    .unwrap();
    let mut frame = vec![0; 1500];
    let length = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new([1, 12, 205, if goose { 1 } else { 4 }, 0, 1]),
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: tagged.then(|| openiec61850_ethernet::VlanTag {
                vlan_id: openiec61850_ethernet::VlanId::new(37).unwrap(),
                priority: openiec61850_ethernet::VlanPriority::new(4).unwrap(),
                drop_eligible: false,
            }),
            ether_type: if goose { 0x88b8 } else { 0x88ba },
            payload: &application[..n],
        },
        &mut frame,
        EthernetLimits::default(),
    )
    .unwrap();
    frame.truncate(length);
    frame
}
fn append(text: &mut String, kind: char, frame: &[u8]) {
    write!(text, "{kind} ").unwrap();
    for byte in frame {
        write!(text, "{byte:02x}").unwrap();
    }
    text.push('\n');
}
fn goose_frames(text: &mut String) {
    let mut goose = GoosePublisher::new(GoosePublisherConfig::default(), 0).unwrap();
    for (index, now) in [0, 4, 8, 12].into_iter().enumerate() {
        if index == 2 {
            goose.state_changed(now).unwrap();
        }
        let mut expected = None;
        for accept in [false, true] {
            let prepared = goose.prepare(now).unwrap();
            let value = *prepared.transmission().unwrap();
            let data = [0x83, 1, if index >= 2 { 0xff } else { 0 }];
            let utc = if index < 2 {
                [0, 0, 0, 1, 0xff, 0xff, 0xff, 0x93]
            } else {
                [0, 0, 0, 2, 0x80, 0, 0, 0x0a]
            };
            let pdu = goose_pdu_from_transmission(
                "LD/LLN0$GO$tx",
                "LD/LLN0$set",
                Some("txn"),
                &utc,
                value,
                1,
                &data,
            );
            assert!(encode_goose_apdu(pdu, &mut [], ApduLimits::default()).is_err());
            let mut bytes = [0; 1024];
            let n = encode_goose_apdu(pdu, &mut bytes, ApduLimits::default()).unwrap();
            let decoded =
                openiec61850_ethernet::apdu::decode_goose_apdu(&bytes[..n], ApduLimits::default())
                    .unwrap();
            assert_eq!(decoded.timestamp, &utc);
            assert_eq!(
                decoded.timestamp_ns(),
                if index < 2 {
                    1_999_999_940
                } else {
                    2_500_000_000
                }
            );
            let encoded = frame(&bytes[..n], true);
            if let Some(previous) = &expected {
                assert_eq!(previous, &encoded);
            } else {
                expected = Some(encoded.clone());
            }
            if accept {
                let mut captured = encoded.clone();
                if index >= 2 {
                    captured.splice(12..12, [0x81, 0x00, 0x80, 37]);
                }
                if index % 2 == 1 {
                    captured.extend_from_slice(&[0; 8]);
                }
                append(text, 'G', &captured);
                prepared.commit();
            } else {
                prepared.discard();
            }
        }
    }
}

fn policy_frame(text: &mut String, kind: char, value: GooseTransmission) {
    let utc = [0; 8];
    let data = [0x83, 1, 0xff];
    let reference = if kind == 'C' {
        "LD/LLN0$GO$curve"
    } else {
        "LD/LLN0$GO$manual"
    };
    let pdu =
        goose_pdu_from_transmission(reference, "LD/LLN0$set", Some("txn"), &utc, value, 1, &data);
    let mut bytes = [0; 1024];
    let n = encode_goose_apdu(pdu, &mut bytes, ApduLimits::default()).unwrap();
    append(text, kind, &frame(&bytes[..n], true));
}
fn explicit_policy_frames(text: &mut String) {
    let config = GoosePublisherConfig {
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        ..GoosePublisherConfig::default()
    };
    let mut curve = GoosePublisher::with_curve(config, 0, [3, 11, 2, 50]).unwrap();
    for now in [0, 3, 14, 16, 66, 67] {
        if now == 67 {
            curve.state_changed(now).unwrap();
        }
        let value = *curve.prepare(now).unwrap().transmission().unwrap();
        curve.prepare(now).unwrap().discard();
        let prepared = curve.prepare(now).unwrap();
        assert_eq!(prepared.transmission(), Some(&value));
        policy_frame(text, 'C', value);
        prepared.commit();
    }
    let mut manual = ManualGoosePublisher::new(config, 0).unwrap();
    for (now, ttl) in [(0, 7), (0, 19), (5, 1)] {
        if now == 5 {
            manual.state_changed(now).unwrap();
        }
        let value = *manual.prepare(now, ttl).unwrap().transmission().unwrap();
        let prepared = manual.prepare(now, ttl).unwrap();
        assert_eq!(prepared.transmission(), Some(&value));
        policy_frame(text, 'M', value);
        prepared.commit();
    }
}

fn sampled_frames(text: &mut String) {
    let mut sv = SampledValuesPublisher::new(
        SampledValuesPublisherConfig {
            sample_count_wrap: 3,
            ..SampledValuesPublisherConfig::default()
        },
        0,
    )
    .unwrap();
    for now in (0..6).map(|n| n * 250_000) {
        let mut expected = None;
        let mut acquisitions = 0;
        for accept in [false, true] {
            let mut sample = [0; 4];
            let mut source = |count: u16, _: u64, out: &mut [u8]| -> Result<usize, ()> {
                acquisitions += 1;
                out.copy_from_slice(&(100 + i32::from(count)).to_be_bytes());
                Ok(4)
            };
            let prepared = sv.prepare(now, &mut sample, &mut source).unwrap();
            let value = prepared.transmission().unwrap();
            let asdu = SampledValuesAsdu {
                stream_id: "txn",
                data_set: None,
                sample_count: value.sample_count,
                configuration_revision: value.configuration_revision,
                reference_time: None,
                synchronization: value.synchronization,
                sample_rate: None,
                sample: value.sample,
                sample_mode: None,
            };
            assert!(
                encode_sampled_values_asdus_with_encoding(
                    &[asdu],
                    &mut [],
                    ApduLimits::default(),
                    SvNumericEncoding::FixedWidth
                )
                .is_err()
            );
            let mut bytes = [0; 1024];
            let n = encode_sampled_values_asdus_with_encoding(
                &[asdu],
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            let first = frame(&bytes[..n], false);
            let n = encode_sampled_values_asdus_with_encoding(
                &[asdu],
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            assert_eq!(first, frame(&bytes[..n], false));
            if let Some(previous) = &expected {
                assert_eq!(previous, &first);
            } else {
                expected = Some(first.clone());
            }
            if accept {
                append(text, 'S', &first);
                prepared.commit();
            } else {
                prepared.discard();
            }
        }
        assert_eq!(acquisitions, 2);
    }
}

fn sv_batch_frames(text: &mut String) {
    for (count, rate) in [(1, 4000_u16), (2, 4800), (6, 14400), (8, 12800)] {
        for tagged in [false, true] {
            let samples: Vec<_> = (0..count)
                .map(|index| {
                    let mut sample = [0; 8];
                    sample[..4].copy_from_slice(&(-50 - i32::from(index)).to_be_bytes());
                    sample[4..].copy_from_slice(&0x800_u32.to_be_bytes());
                    sample
                })
                .collect();
            let mut asdus: Vec<_> = (0..count)
                .map(|index| SampledValuesAsdu {
                    stream_id: "txn-batch",
                    data_set: None,
                    sample_count: (rate - 1 + index) % rate,
                    configuration_revision: 0x8000_0001,
                    reference_time: None,
                    synchronization:
                        openiec61850_ethernet::sampled_values::SampleSynchronization::None,
                    sample_rate: Some(rate),
                    sample: &samples[usize::from(index)],
                    sample_mode: None,
                })
                .collect();
            let mut bytes = [0; 1024];
            let n = encode_sampled_values_asdus_with_encoding(
                &asdus,
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            let mut packet = frame_with_vlan(&bytes[..n], false, tagged);
            append(text, 'B', &packet);
            packet[if tagged { 19 } else { 15 }] = 2; // APPID 0x4002 must not reach the 0x4001 subscriber.
            append(text, 'X', &packet);
            for asdu in &mut asdus {
                asdu.configuration_revision += 1;
            }
            let n = encode_sampled_values_asdus_with_encoding(
                &asdus,
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            append(text, 'R', &frame_with_vlan(&bytes[..n], false, tagged));
            for asdu in &mut asdus {
                asdu.configuration_revision -= 1;
                asdu.sample_mode = Some(1);
            }
            let n = encode_sampled_values_asdus_with_encoding(
                &asdus,
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            // The pinned receiver refuses the two-byte smpMod used by its own publisher.
            append(text, 'Y', &frame_with_vlan(&bytes[..n], false, tagged));
            let n = encode_sampled_values_asdus_with_encoding(
                &asdus,
                &mut bytes,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidthMode8,
            )
            .unwrap();
            let pdu = decode_sampled_values_apdu_with_encoding(
                &bytes[..n],
                ApduLimits::default(),
                SvNumericEncoding::FixedWidthMode8,
            )
            .unwrap();
            assert!(pdu.asdus().all(|asdu| asdu.unwrap().sample_mode == Some(1)));
            assert!(
                decode_sampled_values_apdu_with_encoding(
                    &bytes[..n],
                    ApduLimits::default(),
                    SvNumericEncoding::FixedWidth,
                )
                .is_err()
            );
            append(text, 'W', &frame_with_vlan(&bytes[..n], false, tagged));
            asdus[0].sample_mode = Some(256);
            assert!(
                encode_sampled_values_asdus_with_encoding(
                    &asdus,
                    &mut bytes,
                    ApduLimits::default(),
                    SvNumericEncoding::FixedWidthMode8,
                )
                .is_err()
            );
        }
    }
}

fn replay_upstream_sv_batch(bytes: &[u8], changed: &[u8], count: u16, rate: u16, tagged: bool) {
    let mut slots = [BorrowedSubscription::empty()];
    let mut scratch = [0; 1522];
    let mut runtime =
        BorrowedEthernetRuntime::new(ReplayPort, &mut slots, &mut scratch, 0).unwrap();
    runtime
        .add_sample_with_encoding(
            Admission {
                interface: Some(7),
                destination: MacAddress::new([1, 12, 205, 4, 0, 1]),
                source: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
                vlan: if tagged {
                    openiec61850_ethernet::VlanId::new(37)
                } else {
                    None
                },
                app_id: 0x4001,
            },
            "txn-batch",
            None,
            BorrowedSampleLayout::new(&[SampleType::I32, SampleType::Quality], 8).unwrap(),
            SampledValuesSubscriberConfig {
                configuration_revision: 0x8000_0001,
                sample_count_wrap: u32::from(rate),
                max_sample_octets: 8,
                accept_unsynchronized: true,
            },
            SvNumericEncoding::FixedWidth,
        )
        .unwrap();

    runtime
        .replay(bytes, Some(8), 0, |_, _| {
            panic!("wrong receiving interface")
        })
        .unwrap();
    for offset in [0, 6, if tagged { 19 } else { 15 }] {
        let mut wrong = bytes.to_vec();
        wrong[offset] ^= 1;
        runtime
            .replay(&wrong, Some(7), 0, |_, _| panic!("wrong Ethernet identity"))
            .unwrap();
    }
    let before = runtime.statistics().rejected;
    runtime
        .replay(changed, Some(7), 0, |_, _| panic!("wrong ConfRev"))
        .unwrap();
    assert_eq!(runtime.statistics().rejected - before, u64::from(count));

    let refused = count / 2;
    let mut accepted = 0;
    let mut refuse_once = true;
    for _ in 0..2 {
        runtime
            .replay(bytes, Some(7), 0, |slot, delivery| {
                assert_eq!(slot, 0);
                let Delivery::Sample(sample, _) = delivery else {
                    panic!("expected SV");
                };
                assert_eq!(sample.sample_count, (rate - 1 + accepted) % rate);
                assert_eq!(sample.configuration_revision, 0x8000_0001);
                assert_eq!(
                    sample.sample[..4],
                    (-50 - i32::from(accepted)).to_be_bytes()
                );
                assert_eq!(sample.sample[4..], 0x800_u32.to_be_bytes());
                if accepted == refused && refuse_once {
                    refuse_once = false;
                    return false;
                }
                accepted += 1;
                true
            })
            .unwrap();
    }
    assert_eq!(accepted, count);
    assert_eq!(runtime.statistics().backpressure, 1);
    runtime
        .replay(bytes, Some(7), 0, |_, _| panic!("duplicate batch"))
        .unwrap();
    assert_eq!(runtime.statistics().delivered, u64::from(count));
}

fn publisher_output(peer: &std::ffi::OsStr, option: &str) -> String {
    let output = Command::new(peer).arg(option).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn accept_upstream_goose_frames(stdout: &str, comparison: &mut String) {
    assert_eq!(stdout.lines().count(), 2);
    for (index, line) in stdout.lines().enumerate() {
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let frame = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
        assert_eq!(frame.vlan.is_some(), index == 1);
        if index == 1 {
            assert_eq!(&bytes[12..16], &[0x81, 0, 0x80, 37]);
        }
        assert_eq!(
            usize::from(u16::from_be_bytes([frame.payload[2], frame.payload[3]])),
            frame.payload.len()
        );
        let mut foreign = bytes.clone();
        foreign[if index == 1 { 19 } else { 15 }] ^= 1;
        append(comparison, 'F', &foreign);
        append(comparison, 'G', &bytes);
        for padding in [0, 8] {
            let mut slots = [BorrowedSubscription::empty()];
            let mut scratch = [0; 1522];
            let mut runtime =
                BorrowedEthernetRuntime::new(ReplayPort, &mut slots, &mut scratch, 0).unwrap();
            runtime
                .add_goose(
                    Admission {
                        interface: Some(7),
                        destination: MacAddress::new([1, 12, 205, 1, 0, 1]),
                        source: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
                        vlan: frame.vlan.map(|tag| tag.vlan_id),
                        app_id: 1,
                    },
                    "LD/LLN0$GO$tx",
                    "LD/LLN0$set",
                    1,
                    Default::default(),
                )
                .unwrap();
            runtime
                .replay(&foreign, Some(7), 0, |_, _| panic!("foreign GOOSE APPID"))
                .unwrap();
            let mut captured = bytes.clone();
            assert!(
                runtime
                    .replay(&captured[..bytes.len() - 1], Some(7), 0, |_, _| panic!(
                        "short capture"
                    ))
                    .is_err()
            );
            captured.push(1);
            assert!(
                runtime
                    .replay(&captured, Some(7), 0, |_, _| panic!("unexpected suffix"))
                    .is_err()
            );
            captured.truncate(bytes.len());
            captured.resize(bytes.len() + padding, 0);
            let mut delivered = 0;
            runtime
                .replay(&captured, Some(7), 0, |_, event| {
                    let Delivery::Goose(pdu, _) = event else {
                        panic!("expected GOOSE")
                    };
                    assert_eq!(pdu.configuration_revision, 1);
                    assert_eq!(pdu.time_allowed_to_live_ms, 250);
                    assert_eq!(pdu.goose_id, Some("txn"));
                    assert_eq!(pdu.data_entry_count, 1);
                    assert_eq!(pdu.all_data.len(), 3);
                    assert_eq!(&pdu.all_data[..2], &[0x83, 1]);
                    assert_ne!(pdu.all_data[2], 0);
                    delivered += 1;
                    true
                })
                .unwrap();
            assert_eq!(delivered, 1);
        }
    }
    println!("GOOSE L2 upstream publisher PASS tagged/untagged x exact/padded");
}

fn check_vlan_profiles(peer: &std::ffi::OsStr) {
    let captured = publisher_output(peer, "--publish-vlan");
    let mut frames = captured.lines();
    let mut encoded = String::new();
    for vid in [0, 4094] {
        for priority in 0..8 {
            for (kind, ether_type) in [('G', 0x88b8), ('B', 0x88ba)] {
                let hex = frames.next().expect("pinned publisher frame");
                let bytes: Vec<_> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                let frame = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
                let tag = frame.vlan.unwrap();
                assert_eq!(
                    (tag.vlan_id.get(), tag.priority.get(), tag.drop_eligible),
                    (vid, priority, false)
                );
                assert_eq!(frame.ether_type, ether_type);
                for drop_eligible in [false, true] {
                    let mut output = vec![0; bytes.len()];
                    let size = encode_ethernet_frame(
                        EthernetFrame {
                            vlan: Some(openiec61850_ethernet::VlanTag {
                                drop_eligible,
                                ..tag
                            }),
                            ..frame
                        },
                        &mut output,
                        EthernetLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(size, bytes.len());
                    let mut expected = bytes.clone();
                    if drop_eligible {
                        expected[14] |= 0x10;
                    }
                    assert_eq!(output, expected);
                    assert_eq!(
                        decode_ethernet_frame(&output, EthernetLimits::default())
                            .unwrap()
                            .vlan
                            .unwrap()
                            .drop_eligible,
                        drop_eligible
                    );
                    append(&mut encoded, kind, &output);
                }
            }
        }
    }
    assert!(frames.next().is_none());
    let result = run_receiver(peer, &["--receive-vlan"], encoded);
    let marker = "UPSTREAM VLAN PASS goose=32 sv=32";
    assert_eq!(result.lines().last(), Some(marker));
    println!("{marker}");
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Bounded field or fixture width. Nonnegative fixture or field"
)]
fn check_nested_goose(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::apdu::{ApduError, decode_goose_apdu};
    use openiec61850_mms::{
        BitString,
        data::{Data, decode_data, encode_data},
    };

    let captured = publisher_output(peer, "--publish-nested");
    let hex = captured.trim();
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
    let app = decode_application_pdu(ethernet.payload, 1500).unwrap();
    let limits = ApduLimits::default();
    let pdu = decode_goose_apdu(app.apdu, limits).unwrap();
    assert_eq!(pdu.data_entry_count, 2);
    let (_, second) = openiec61850_ber::decode_tlv(pdu.all_data).unwrap();
    let record = |a, b, flag| {
        Data::Structure(vec![
            Data::Array(vec![Data::Integer(a), Data::Integer(b)]),
            Data::Boolean(flag),
        ])
    };
    assert_eq!(
        decode_data(&pdu.all_data[..pdu.all_data.len() - second.len()]).unwrap(),
        record(-129, 128, true)
    );
    assert_eq!(
        decode_data(second).unwrap(),
        Data::BitString(BitString {
            unused_bits: 3,
            bytes: &[0, 8]
        })
    );

    let mut replies = String::new();
    for state in 0..2 {
        let mut members = Vec::new();
        encode_data(&record(-300 - state, 400 + state, state != 0), &mut members).unwrap();
        encode_data(
            &Data::BitString(BitString {
                unused_bits: 3,
                bytes: &[0x80 >> state, 0],
            }),
            &mut members,
        )
        .unwrap();
        let reply = openiec61850_ethernet::apdu::GoosePdu {
            all_data: &members,
            state_number: state as u32 + 1,
            sequence_number: 0,
            ..pdu
        };
        let mut output = [0xa5; 1024];
        assert_eq!(
            encode_goose_apdu(
                openiec61850_ethernet::apdu::GoosePdu {
                    data_entry_count: 4,
                    ..reply
                },
                &mut output,
                limits
            ),
            Err(ApduError::EntryCount)
        );
        assert_eq!(output, [0xa5; 1024]);
        let size = encode_goose_apdu(reply, &mut output, limits).unwrap();
        append(&mut replies, 'G', &frame(&output[..size], true));
    }
    let result = run_receiver(peer, &["--receive-nested"], replies);
    assert_eq!(result.lines().last(), Some("UPSTREAM NESTED GOOSE PASS"));
    println!("UPSTREAM NESTED GOOSE PASS");
}

fn check_interleaved_goose(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::apdu::GoosePdu;
    use openiec61850_ethernet::goose::GooseObservation::{
        InitialState, Retransmission, StateChange,
    };

    let captured = publisher_output(peer, "--publish-pair");
    let expected = [
        (1, 0, true, InitialState),
        (1, 0, false, InitialState),
        (2, 0, false, StateChange),
        (1, 1, false, Retransmission),
        (2, 1, false, Retransmission),
        (2, 0, true, StateChange),
    ];
    assert_eq!(captured.lines().count(), expected.len());
    let refs = ["LD/LLN0$GO$tx", "LD/LLN0$GO$curve"];
    let mut replies = String::new();
    let mut slots = [BorrowedSubscription::empty(), BorrowedSubscription::empty()];
    let mut scratch = [0; 1522];
    let mut runtime =
        BorrowedEthernetRuntime::new(ReplayPort, &mut slots, &mut scratch, 0).unwrap();
    for reference in refs.iter().rev() {
        runtime
            .add_goose(
                Admission {
                    interface: Some(7),
                    destination: MacAddress::new([1, 12, 205, 1, 0, 1]),
                    source: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
                    vlan: None,
                    app_id: 1,
                },
                reference,
                "LD/LLN0$set",
                1,
                Default::default(),
            )
            .unwrap();
    }
    for (n, (hex, (state, sequence, value, observation))) in
        captured.lines().zip(expected).enumerate()
    {
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut deliveries = 0;
        runtime
            .replay(&bytes, Some(7), n as u64, |slot, event| {
                let Delivery::Goose(pdu, observed) = event else {
                    panic!("expected GOOSE")
                };
                assert_eq!(slot, 1 - n % 2);
                assert_eq!(pdu.control_block_reference, refs[n % 2]);
                assert_eq!(
                    (pdu.state_number, pdu.sequence_number, observed),
                    (state, sequence, observation)
                );
                assert_eq!(pdu.all_data.len(), 3);
                assert_eq!(pdu.all_data[..2], [0x83, 1]);
                assert_eq!(pdu.all_data[2] != 0, value);
                let members = [0x83, 1, u8::from(!value)];
                let mut out = [0; 512];
                let size = encode_goose_apdu(
                    GoosePdu {
                        all_data: &members,
                        ..pdu
                    },
                    &mut out,
                    ApduLimits::default(),
                )
                .unwrap();
                append(
                    &mut replies,
                    'G',
                    &frame_with_vlan(&out[..size], true, false),
                );
                deliveries += 1;
                true
            })
            .unwrap();
        assert_eq!(deliveries, 1);
        runtime
            .replay(&bytes, Some(7), n as u64, |_, _| {
                panic!("duplicate delivered")
            })
            .unwrap();
    }
    let output = run_receiver(peer, &["--receive-pair"], replies);
    let marker = "UPSTREAM INTERLEAVED GOOSE PASS";
    assert_eq!(output.lines().last(), Some(marker));
    println!("{marker}");
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn check_goose_revision_changes(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::apdu::decode_goose_apdu;
    use openiec61850_ethernet::goose::{
        GooseObservation, GooseReceiveOutcome, GooseRejection, GooseSubscriber,
        GooseSubscriberConfig,
    };
    use openiec61850_mms::data::{Data, decode_data, encode_data};

    let captured = publisher_output(peer, "--publish-revisions");
    let revisions = [1, 2, 2, 3];
    assert_eq!(captured.lines().count(), revisions.len());
    let mut subscribers = [1, 2, 3].map(|configuration_revision| {
        GooseSubscriber::new(
            GooseSubscriberConfig {
                configuration_revision,
                ..Default::default()
            },
            0,
        )
        .unwrap()
    });
    let limits = ApduLimits::default();
    let mut replies = String::new();
    for (tick, (hex, revision)) in captured.lines().zip(revisions).enumerate() {
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
        let app = decode_application_pdu(ethernet.payload, 1500).unwrap();
        let pdu = decode_goose_apdu(app.apdu, limits).unwrap();
        assert_eq!(pdu.configuration_revision, revision);
        assert_eq!(pdu.data_set, "LD/LLN0$set");
        for (index, subscriber) in subscribers.iter_mut().enumerate() {
            let before = subscriber.current();
            let outcome = subscriber.receive(pdu.message(), tick as u64).unwrap();
            if revision == index as u32 + 1 {
                let expected = if tick == 2 {
                    GooseObservation::Retransmission
                } else {
                    GooseObservation::InitialState
                };
                assert_eq!(outcome, GooseReceiveOutcome::Accepted(expected));
            } else {
                assert_eq!(
                    outcome,
                    GooseReceiveOutcome::Rejected(GooseRejection::ConfigurationRevision)
                );
                assert_eq!(subscriber.current(), before);
            }
        }
        let mut members = Vec::new();
        let mut input = pdu.all_data;
        let count = if revision == 2 { 1 } else { 2 };
        assert_eq!(pdu.data_entry_count, count);
        for index in 0..count {
            let (_, rest) = openiec61850_ber::decode_tlv(input).unwrap();
            let value = decode_data(&input[..input.len() - rest.len()]).unwrap();
            if revision == 2 {
                assert_eq!(value, Data::Unsigned(70000));
            } else if index == 0 {
                assert_eq!(
                    value,
                    Data::Structure(vec![
                        Data::Array(vec![Data::Integer(-129), Data::Integer(128)]),
                        Data::Boolean(true)
                    ])
                );
            } else {
                assert_eq!(
                    value,
                    Data::BitString(openiec61850_mms::BitString {
                        unused_bits: 3,
                        bytes: &[0, 8]
                    })
                );
            }
            encode_data(&value, &mut members).unwrap();
            input = rest;
        }
        assert_eq!(input, []);
        let mut output = [0; 1024];
        let size = encode_goose_apdu(
            openiec61850_ethernet::apdu::GoosePdu {
                all_data: &members,
                ..pdu
            },
            &mut output,
            limits,
        )
        .unwrap();
        append(&mut replies, 'G', &frame(&output[..size], true));
    }
    for (mode, marker) in [
        ("--receive-revisions", "UPSTREAM GOOSE REVISIONS PASS"),
        ("--revision-scalar", "UPSTREAM FIXED SCALAR PASS"),
        ("--revision-nested", "UPSTREAM FIXED NESTED PASS"),
    ] {
        let result = run_receiver(peer, &[mode], replies.clone());
        assert_eq!(result.lines().last(), Some(marker));
        println!("{marker}");
    }
}

fn check_goose_identifiers(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::apdu::{ApduError, decode_goose_apdu};

    let captured = publisher_output(peer, "--publish-identifiers");
    let long = "z".repeat(128);
    let control = "LD/LLN0$GO$tx";
    let published = [control, "short", long.as_str(), &long[..127]];
    let replies = [
        None,
        Some("explicit"),
        None,
        Some(long.as_str()),
        None,
        Some(&long[..127]),
        None,
        Some(control),
    ];
    let limits = ApduLimits::default();
    let mut encoded = String::new();
    assert_eq!(captured.lines().count(), replies.len());
    for (index, hex) in captured.lines().enumerate() {
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
        let tagged = index % 2 == 1;
        assert_eq!(ethernet.vlan.is_some(), tagged);
        let app = decode_application_pdu(ethernet.payload, 1500).unwrap();
        let mut pdu = decode_goose_apdu(app.apdu, limits).unwrap();
        assert_eq!(pdu.control_block_reference, control);
        assert_eq!(pdu.goose_id, Some(published[index / 2]));
        pdu.goose_id = replies[index];
        let mut apdu = [0xa5; 1024];
        if pdu.goose_id == Some(long.as_str()) {
            let bounded = ApduLimits {
                max_string_octets: 127,
                ..limits
            };
            assert_eq!(
                encode_goose_apdu(pdu, &mut apdu, bounded),
                Err(ApduError::InvalidString)
            );
            assert_eq!(apdu, [0xa5; 1024]);
        }
        let size = encode_goose_apdu(pdu, &mut apdu, limits).unwrap();
        assert_eq!(
            decode_goose_apdu(&apdu[..size], limits).unwrap().goose_id,
            replies[index]
        );
        append(
            &mut encoded,
            'G',
            &frame_with_vlan(&apdu[..size], true, tagged),
        );
    }
    let result = run_receiver(peer, &["--receive-identifiers"], encoded);
    let marker = "UPSTREAM GOOSE IDENTIFIERS PASS frames=8";
    assert_eq!(result.lines().last(), Some(marker));
    println!("{marker}");
}

fn check_goose_flags(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::apdu::decode_goose_apdu;
    use openiec61850_ethernet::goose::{
        GooseObservation, GooseReceiveOutcome, GooseRejection, GooseSubscriber,
        GooseSubscriberConfig,
    };
    let captured = publisher_output(peer, "--publish-flags");
    assert_eq!(captured.lines().count(), 8);
    let mut baseline = None;
    let mut encoded = String::new();
    for (index, hex) in captured.lines().enumerate() {
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
        let tagged = index % 2 == 1;
        assert_eq!(ethernet.vlan.is_some(), tagged);
        let app = decode_application_pdu(ethernet.payload, 1024).unwrap();
        let mut pdu = decode_goose_apdu(app.apdu, ApduLimits::default()).unwrap();
        let simulation = (index / 2) & 1 != 0;
        let commissioning = (index / 2) & 2 != 0;
        assert_eq!(
            (pdu.simulation, pdu.needs_commissioning),
            (simulation, commissioning)
        );
        if index == 0 {
            baseline = Some(pdu.message());
        }
        for accept_simulation in [false, true] {
            for accept_needs_commissioning in [false, true] {
                let mut subscriber = GooseSubscriber::new(
                    GooseSubscriberConfig {
                        accept_simulation,
                        accept_needs_commissioning,
                        ..Default::default()
                    },
                    0,
                )
                .unwrap();
                let rejection = if simulation && !accept_simulation {
                    Some(GooseRejection::Simulation)
                } else if commissioning && !accept_needs_commissioning {
                    Some(GooseRejection::NeedsCommissioning)
                } else {
                    None
                };
                let initial = GooseReceiveOutcome::Accepted(GooseObservation::InitialState);
                if let Some(reason) = rejection {
                    assert_eq!(subscriber.receive(baseline.unwrap(), 0).unwrap(), initial);
                    let state = subscriber.current();
                    assert_eq!(
                        subscriber.receive(pdu.message(), 249).unwrap(),
                        GooseReceiveOutcome::Rejected(reason)
                    );
                    assert_eq!(subscriber.current(), state);
                    assert!(subscriber.poll_expired(250).unwrap());
                } else {
                    assert_eq!(subscriber.receive(pdu.message(), 0).unwrap(), initial);
                }
            }
        }
        pdu.simulation = !simulation;
        pdu.needs_commissioning = !commissioning;
        let mut apdu = [0; 1024];
        let size = encode_goose_apdu(pdu, &mut apdu, ApduLimits::default()).unwrap();
        append(
            &mut encoded,
            'G',
            &frame_with_vlan(&apdu[..size], true, tagged),
        );
    }
    let result = run_receiver(peer, &["--receive-flags"], encoded);
    let marker = "UPSTREAM GOOSE FLAGS PASS frames=8";
    assert_eq!(result.lines().last(), Some(marker));
    println!("{marker}");
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_sv_scalars(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::sample_layout::{SampleIntegerScale, SampleValue as V};

    let captured = publisher_output(peer, "--publish-sv-scalars");
    let hex = captured.trim();
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
    let app = decode_application_pdu(ethernet.payload, 1500).unwrap();
    let limits = ApduLimits::default();
    let encoding = SvNumericEncoding::FixedWidth;
    let pdu = decode_sampled_values_apdu_with_encoding(app.apdu, limits, encoding).unwrap();
    assert_eq!(pdu.asdu_count, 1);
    let row = pdu.asdus().next().unwrap().unwrap();
    let fields = [
        SampleType::I8,
        SampleType::I32,
        SampleType::I64,
        SampleType::F32,
        SampleType::F64,
        SampleType::UtcTime,
        SampleType::Quality,
        SampleType::I16,
        SampleType::U8,
        SampleType::U16,
        SampleType::U32,
        SampleType::U64,
        SampleType::I24,
        SampleType::U24,
    ];
    let layout = BorrowedSampleLayout::new(&fields, 60).unwrap();
    let mut scales = [None; 14];
    scales[1] = Some(SampleIntegerScale {
        numerator: 3,
        denominator: 2u64.try_into().unwrap(),
    });
    let mut values = [V::Signed(0); 14];
    layout
        .read_scaled_values(row.sample, &mut values, &scales)
        .unwrap();
    assert_eq!(
        values,
        [
            V::Signed(-128),
            V::Signed(-15),
            V::Signed(i64::MIN + 123),
            V::Float32(0x8000_0000),
            V::Float64(0x7ff8_1234_5678_9abc),
            V::UtcTime([1, 2, 3, 4, 5, 6, 7, 0x93]),
            V::Quality(0x1801),
            V::Signed(-32767),
            V::Unsigned(0xab),
            V::Unsigned(0xfedc),
            V::Unsigned(0x89ab_cdef),
            V::Unsigned(0xfedc_ba98_7654_3210),
            V::Signed(-8_388_607),
            V::Unsigned(0xff_ffff)
        ]
    );
    let mut reply = [
        V::Signed(127),
        V::Signed(-20),
        V::Signed(i64::MAX - 321),
        V::Float32(0x7fc0_4321),
        V::Float64(0x8000_0000_0000_0000),
        V::UtcTime([8, 7, 6, 5, 4, 3, 2, 0x51]),
        V::Quality(0x801),
        V::Signed(-32768),
        V::Unsigned(255),
        V::Unsigned(0x8123),
        V::Unsigned(0xfedc_ba98),
        V::Unsigned(0x89ab_cdef_0123_4567),
        V::Signed(8_388_607),
        V::Unsigned(0x81_2345),
    ];
    let mut sample = [0xa5; 60];
    assert!(
        layout
            .write_scaled_values(&mut sample, &reply, &scales)
            .is_err()
    );
    assert_eq!(sample, [0xa5; 60]);
    reply[1] = V::Signed(-21);
    reply[13] = V::Unsigned(0x100_0000);
    assert!(
        layout
            .write_scaled_values(&mut sample, &reply, &scales)
            .is_err()
    );
    assert_eq!(sample, [0xa5; 60]);
    reply[13] = V::Unsigned(0x81_2345);
    layout
        .write_scaled_values(&mut sample, &reply, &scales)
        .unwrap();
    let mut apdu = [0; 1024];
    let size = encode_sampled_values_asdus_with_encoding(
        &[SampledValuesAsdu {
            sample: &sample,
            ..row
        }],
        &mut apdu,
        limits,
        encoding,
    )
    .unwrap();
    let mut encoded = String::new();
    append(&mut encoded, 'S', &frame(&apdu[..size], false));
    let result = run_receiver(peer, &["--receive-sv-scalars"], encoded);
    let marker = "UPSTREAM SV SCALARS PASS fields=14";
    assert_eq!(result.lines().last(), Some(marker));
    println!("{marker}");
}

fn check_mixed_sv(peer: &std::ffi::OsStr) {
    use openiec61850_ethernet::sampled_values::SampledValuesObservation::{
        Initial, Next, Rollover,
    };

    let captured = publisher_output(peer, "--publish-mixed-sv");
    let hex = captured.trim();
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut slots = [BorrowedSubscription::empty(), BorrowedSubscription::empty()];
    let mut scratch = [0; 1522];
    let mut runtime =
        BorrowedEthernetRuntime::new(ReplayPort, &mut slots, &mut scratch, 0).unwrap();
    let streams = ["stream-A", "stream-B"];
    for stream in streams {
        runtime
            .add_sample_with_encoding(
                Admission {
                    interface: Some(7),
                    destination: MacAddress::new([1, 12, 205, 4, 0, 1]),
                    source: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
                    vlan: None,
                    app_id: 0x4001,
                },
                stream,
                Some("LD/LLN0$set"),
                BorrowedSampleLayout::new(&[SampleType::I32], 4).unwrap(),
                SampledValuesSubscriberConfig {
                    configuration_revision: 1,
                    sample_count_wrap: 4000,
                    max_sample_octets: 4,
                    accept_unsynchronized: true,
                },
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
    }
    let mut calls = Vec::new();
    for attempt in 0..3 {
        runtime
            .replay(&bytes, Some(7), attempt, |slot, delivery| {
                let Delivery::Sample(row, observation) = delivery else {
                    panic!("expected SV")
                };
                assert_eq!(row.stream_id, streams[slot]);
                let value = i32::from_be_bytes(row.sample.try_into().unwrap());
                calls.push((attempt, slot, row.sample_count, value, observation));
                !(attempt == 0 && slot == 0)
            })
            .unwrap();
    }
    assert_eq!(
        calls,
        [
            (0, 0, 3999, 20, Initial),
            (0, 1, 100, 21, Initial),
            (0, 1, 101, 23, Next),
            (1, 0, 3999, 20, Initial),
            (1, 0, 0, 22, Rollover),
        ]
    );
    assert_eq!(runtime.statistics().backpressure, 1);
    assert_eq!(runtime.statistics().delivered, 4);

    let eth = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
    let app = decode_application_pdu(eth.payload, 1500).unwrap();
    let limits = ApduLimits::default();
    let encoding = SvNumericEncoding::FixedWidth;
    let pdu = decode_sampled_values_apdu_with_encoding(app.apdu, limits, encoding).unwrap();
    let mut rows = pdu.asdus().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(rows.len(), 4);
    rows.swap(0, 1);
    rows.swap(2, 3);
    let mut out = [0; 512];
    let size =
        encode_sampled_values_asdus_with_encoding(&rows, &mut out, limits, encoding).unwrap();
    let mut reply = String::new();
    append(
        &mut reply,
        'S',
        &frame_with_vlan(&out[..size], false, false),
    );
    let output = run_receiver(peer, &["--receive-mixed-sv"], reply);
    let marker = "UPSTREAM MIXED SV PASS";
    assert_eq!(output.lines().last(), Some(marker));
    println!("{marker}");
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "Bounded field or fixture width. Bounded signed range"
)]
fn check_sv_metadata(peer: &std::ffi::OsStr) {
    let captured = publisher_output(peer, "--publish-sv-metadata");
    assert_eq!(captured.lines().count(), 256);
    let mut encoded = String::new();
    for (hex, code) in captured.lines().zip(0u8..=255) {
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let ethernet = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
        let app = decode_application_pdu(ethernet.payload, 1500).unwrap();
        let limits = ApduLimits::default();
        let encoding = SvNumericEncoding::FixedWidth;
        let decoded = decode_sampled_values_apdu_with_encoding(app.apdu, limits, encoding);
        if matches!(code, 3 | 4 | 255) {
            assert_eq!(
                decoded,
                Err(openiec61850_ethernet::apdu::ApduError::Synchronization)
            );
            continue;
        }
        let expected_sync = SampleSynchronization::from_code(code).unwrap();
        assert_eq!(expected_sync.code(), code);
        assert_eq!(expected_sync.level(), if code > 2 { 1 } else { code });
        let pdu = decoded.unwrap();
        #[cfg(feature = "alloc")]
        if code == 128 {
            clock_delivery::check(&bytes);
        }
        let mut rows = pdu
            .asdus_with_gm_identity()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!((pdu.asdu_count, rows.len()), (4, 4));
        for (i, clock_row) in rows.iter().enumerate() {
            let identity = [0x80, 0, 0, 0, 0, 0, expected_sync.code(), 0xff];
            let expected = match i {
                1 => Some(&[0; 8]),
                3 => Some(&identity),
                _ => None,
            };
            assert_eq!(clock_row.gm_identity, expected);
            let row = &clock_row.asdu;
            let utc = [0, 0, 0, 1, 0x80, 0, 0, 0x10 + i as u8];
            assert_eq!(row.reference_time, (i & 2 != 0).then_some(&utc));
            assert_eq!(row.data_set, (i & 1 != 0).then_some("LD/LLN0$set"));
            assert_eq!(row.synchronization, expected_sync);
            assert_eq!(row.sample_count, i as u16);
            assert_eq!(row.sample, (100 + i as i32).to_be_bytes());
        }
        rows.reverse();
        let mut apdu = [0; 1024];
        let encode = openiec61850_ethernet::apdu::encode_sv_clock_asdus;
        let size = encode(&rows, &mut apdu, limits, encoding).unwrap();
        let mut short = vec![0xa5; size - 1];
        assert!(encode(&rows, &mut short, limits, encoding).is_err());
        assert!(short.iter().all(|&byte| byte == 0xa5));
        let decoded =
            decode_sampled_values_apdu_with_encoding(&apdu[..size], limits, encoding).unwrap();
        assert_eq!(
            decoded
                .asdus_with_gm_identity()
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            rows
        );
        let id_tag = apdu[..size]
            .windows(3)
            .position(|w| w == [0x89, 8, 0x80])
            .unwrap();
        let mut invalid = apdu;
        // Keep the enclosing BER well formed so the ASDU length check is exercised.
        invalid[id_tag + 1] = 6;
        invalid[id_tag + 8..id_tag + 10].copy_from_slice(&[0x80, 0]);
        assert_eq!(
            decode_sampled_values_apdu_with_encoding(&invalid[..size], limits, encoding),
            Err(openiec61850_ethernet::apdu::ApduError::InvalidGmIdentity)
        );
        append(&mut encoded, 'S', &frame(&apdu[..size], false));
    }
    let result = run_receiver(peer, &["--receive-sv-metadata"], encoded);
    let marker = "UPSTREAM SV METADATA PASS frames=253 asdus=1012";
    assert_eq!(result.lines().last(), Some(marker));
    println!("{marker}");
}

fn accept_upstream_sv_batches(stdout: &str, basic: &str, comparison: &mut String) {
    let mut basic_frames = basic.lines();
    let mut frames = stdout.lines();
    let mut total = 0;
    for (count, rate) in [(1, 4000_u16), (2, 4800), (6, 14400), (8, 12800)] {
        for tagged in [false, true] {
            let mut next_packet = || {
                let line = frames.next().expect("upstream SV frame");
                assert_eq!(line.len() % 2, 0);
                (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            };
            let bytes = next_packet();
            let changed = next_packet();
            let basic_pair = ['B', 'R'].map(|kind| {
                let line = basic_frames.next().unwrap();
                let packet: Vec<_> = (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect();
                append(comparison, kind, &packet);
                packet
            });
            replay_upstream_sv_batch(&basic_pair[0], &basic_pair[1], count, rate, tagged);
            append(comparison, 'Y', &bytes);
            append(comparison, 'Y', &changed);
            let parsed = decode_ethernet_frame(&changed, EthernetLimits::default()).unwrap();
            let app = decode_application_pdu(parsed.payload, 1500).unwrap();
            let changed_pdu = decode_sampled_values_apdu_with_encoding(
                app.apdu,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            use openiec61850_ethernet::sampled_values::{
                SampledValuesReceiveOutcome, SampledValuesRejection, SampledValuesSubscriber,
            };
            let policy = |revision| SampledValuesSubscriberConfig {
                configuration_revision: revision,
                sample_count_wrap: u32::from(rate),
                ..Default::default()
            };
            let mut old = SampledValuesSubscriber::new(policy(0x8000_0001)).unwrap();
            let mut new = SampledValuesSubscriber::new(policy(0x8000_0002)).unwrap();
            assert_eq!(changed_pdu.asdu_count, u32::from(count));
            for entry in changed_pdu.asdus() {
                let asdu = entry.unwrap();
                assert_eq!(
                    old.receive(asdu.message()),
                    SampledValuesReceiveOutcome::Rejected(
                        SampledValuesRejection::ConfigurationRevision
                    )
                );
                assert!(matches!(
                    new.receive(asdu.message()),
                    SampledValuesReceiveOutcome::Accepted(_)
                ));
            }
            replay_upstream_sv_batch(&bytes, &changed, count, rate, tagged);
            let mut padded = bytes.clone();
            padded.extend_from_slice(&[0; 8]);
            replay_upstream_sv_batch(&padded, &changed, count, rate, tagged);
            let frame = decode_ethernet_frame(&bytes, EthernetLimits::default()).unwrap();
            assert_eq!(frame.ether_type, 0x88ba);
            assert_eq!(frame.destination, MacAddress::new([1, 12, 205, 4, 0, 1]));
            let application = decode_application_pdu(frame.payload, 1500).unwrap();
            assert_eq!(application.app_id, 0x4001);
            let pdu = decode_sampled_values_apdu_with_encoding(
                application.apdu,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            assert_eq!(pdu.asdu_count, u32::from(count));
            for (index, asdu) in (0..count).zip(pdu.asdus()) {
                let asdu = asdu.unwrap();
                assert_eq!(asdu.stream_id, "txn-batch");
                assert_eq!(asdu.sample_count, (rate - 1 + index) % rate);
                assert_eq!(asdu.configuration_revision, 0x8000_0001);
                assert_eq!(asdu.synchronization, SampleSynchronization::None);
                assert_eq!(asdu.sample_rate, Some(rate));
                assert_eq!(asdu.sample_mode, Some(1));
                assert_eq!(asdu.sample.len(), 8);
                assert_eq!(asdu.sample[..4], (-50 - i32::from(index)).to_be_bytes());
                assert_eq!(asdu.sample[4..], 0x800_u32.to_be_bytes());
                total += 1;
            }
        }
    }
    assert!(frames.next().is_none() && basic_frames.next().is_none());
    assert_eq!(total, 34);
    println!("RUST SV BATCH PASS frames=8 asdus={total} changed=34");
}

#[test]
#[ignore = "Independent pinned C peer; run run-publisher-transactions-peer-test.py"]
fn pinned_upstream_publisher_transactions() {
    let mut text = String::new();
    goose_frames(&mut text);
    sampled_frames(&mut text);
    sv_batch_frames(&mut text);
    explicit_policy_frames(&mut text);
    let peer = std::env::var_os("OPENIEC61850_PUBLISHER_PEER").expect("explicit peer executable");
    let publishers = if std::env::var_os("OPENIEC61850_PINNED_ONLY").is_some() {
        Vec::new()
    } else {
        std::env::split_paths(
            &std::env::var_os("OPENIEC61850_HISTORICAL_PUBLISHERS")
                .expect("historical publisher executables"),
        )
        .collect()
    };
    load::check(&publisher_output(&peer, "--publish-load"));
    check_vlan_profiles(&peer);
    check_goose_flags(&peer);
    check_goose_identifiers(&peer);
    check_nested_goose(&peer);
    check_goose_revision_changes(&peer);
    check_interleaved_goose(&peer);
    check_sv_metadata(&peer);
    check_mixed_sv(&peer);
    check_sv_scalars(&peer);
    for publisher in std::iter::once(std::path::PathBuf::from(&peer)).chain(publishers) {
        let mut comparison = String::new();
        let publisher_path = publisher.as_os_str();
        accept_upstream_goose_frames(
            &publisher_output(publisher_path, "--publish-goose"),
            &mut comparison,
        );
        accept_upstream_sv_batches(
            &publisher_output(publisher_path, "--publish-sv"),
            &publisher_output(publisher_path, "--publish-sv-basic"),
            &mut comparison,
        );
        let observed = run_receiver(&peer, &["--historical"], comparison);
        assert_eq!(observed.lines().last(), Some("HISTORICAL PUBLISHER PASS"));
        println!(
            "Publisher {} passed Rust and pinned C receiver comparison",
            publisher.display()
        );
    }
    let stdout = run_receiver(&peer, &[], text);
    let marker = "UPSTREAM PUBLISHER TRANSACTIONS PASS goose=4 sv=6 curve=6 manual=3";
    assert_eq!(stdout.lines().filter(|line| *line == marker).count(), 1);
    assert_eq!(stdout.lines().last(), Some(marker));
    assert!(stdout.lines().any(|line| line
        == "UPSTREAM SV BATCH PASS frames=8 asdus=34 changed=34 filtered=8 smpmod_refused=8 mode8_asdus=34"));
    println!("{stdout}");
}

#[path = "publisher_peer/load.rs"]
mod load;

#[cfg(feature = "alloc")]
#[path = "publisher_peer/clock_delivery.rs"]
mod clock_delivery;

fn run_receiver(peer: &std::ffi::OsStr, args: &[&str], text: String) -> String {
    let mut child = Command::new(peer)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(text.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
