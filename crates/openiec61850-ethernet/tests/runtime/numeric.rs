//! Explicit immutable per-stream numeric profiles across owned and caller-memory receivers.
use super::*;
#[cfg(feature = "alloc")]
use openiec61850_ethernet::sample_layout::SampleLayout;
use openiec61850_ethernet::sample_layout::{BorrowedSampleLayout, SampleType};
const SAMPLE: [u8; 8] = [0, 0, 0, 42, 0, 0, 0, 0];
fn selected() -> Admission {
    Admission {
        source: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
        vlan: Some(VlanId::new(7).unwrap()),
        ..admission()
    }
}
fn config() -> SampledValuesSubscriberConfig {
    SampledValuesSubscriberConfig {
        configuration_revision: u32::MAX,
        sample_count_wrap: 65536,
        max_sample_octets: 8,
        accept_unsynchronized: false,
    }
}
fn asdu(count: u16) -> SampledValuesAsdu<'static> {
    SampledValuesAsdu {
        stream_id: "stream",
        data_set: Some("LD/set"),
        sample_count: count,
        configuration_revision: u32::MAX,
        reference_time: None,
        synchronization: SampleSynchronization::Global,
        sample_rate: Some(4000),
        sample: SAMPLE.as_slice(),
        sample_mode: Some(1),
    }
}
fn frame(asdus: &[SampledValuesAsdu<'_>], encoding: SvNumericEncoding) -> Vec<u8> {
    let mut apdu = [0; 1492];
    let n = encode_sampled_values_asdus_with_encoding(
        asdus,
        &mut apdu,
        ApduLimits::default(),
        encoding,
    )
    .unwrap();
    let mut payload = [0; 1500];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: 1,
            reserved_1: 0,
            reserved_2: 0,
            apdu: &apdu[..n],
        },
        &mut payload,
        1492,
    )
    .unwrap();
    let mut packet = vec![0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: selected().destination,
            source: selected().source.unwrap(),
            vlan: Some(VlanTag {
                priority: VlanPriority::new(0).unwrap(),
                drop_eligible: false,
                vlan_id: VlanId::new(7).unwrap(),
            }),
            ether_type: SAMPLED_VALUES_ETHERTYPE,
            payload: &payload[..n],
        },
        &mut packet,
        EthernetLimits::default(),
    )
    .unwrap();
    packet.truncate(n);
    packet
}
fn exercise(
    count: u16,
    encoding: SvNumericEncoding,
    mut replay: impl FnMut(
        &[u8],
        Option<u32>,
        &mut dyn FnMut(usize, Delivery<'_>) -> bool,
    ) -> Result<(), RuntimeError>,
) {
    let packet = frame(&[asdu(count)], encoding);
    // Every refusal uses the original counter, followed by a corrected retry below.
    replay(&packet, Some(8), &mut |_, _| panic!("interface")).unwrap();
    for offset in [6, 15, 18] {
        let mut wrong = packet.clone();
        wrong[offset] ^= 1;
        replay(&wrong, Some(7), &mut |_, _| panic!("partition")).unwrap();
    }
    for bad in [
        SampledValuesAsdu {
            configuration_revision: 1,
            ..asdu(count)
        },
        SampledValuesAsdu {
            data_set: None,
            ..asdu(count)
        },
        SampledValuesAsdu {
            synchronization: SampleSynchronization::None,
            ..asdu(count)
        },
        SampledValuesAsdu {
            sample: &SAMPLE[..7],
            ..asdu(count)
        },
    ] {
        replay(&frame(&[bad], encoding), Some(7), &mut |_, _| {
            panic!("policy/layout")
        })
        .unwrap();
    }
    let wrong = if encoding == SvNumericEncoding::FixedWidth {
        SvNumericEncoding::BerInteger
    } else {
        SvNumericEncoding::FixedWidth
    };
    assert!(
        replay(&frame(&[asdu(count)], wrong), Some(7), &mut |_, _| panic!(
            "wrong profile"
        ))
        .is_err()
    );
    // Late malformed Data/width grammar refuses the entire PDU before callback admission.
    let mut truncated = frame(&[asdu(count), asdu(count.wrapping_add(1))], encoding);
    truncated.pop();
    assert!(replay(&truncated, Some(7), &mut |_, _| panic!("late malformed")).is_err());
    replay(&packet, Some(7), &mut |_, _| false).unwrap();
    let mut delivered = Vec::new();
    replay(&packet, Some(7), &mut |id, value| {
        assert_eq!(id, 0);
        let Delivery::Sample(value, _) = value else {
            panic!("SV")
        };
        assert_eq!(value.sample, &SAMPLE);
        assert_eq!(value.configuration_revision, u32::MAX);
        delivered.push(value.sample_count);
        true
    })
    .unwrap();
    assert_eq!(delivered, [count]);
    replay(&packet, Some(7), &mut |_, _| panic!("duplicate")).unwrap();
    let next = count.wrapping_add(1);
    let second = next.wrapping_add(1);
    let third = next.wrapping_add(2);
    let more = frame(&[asdu(next), asdu(second), asdu(third)], encoding);
    let mut attempts = Vec::new();
    replay(&more, Some(7), &mut |_, value| {
        let Delivery::Sample(value, _) = value else {
            panic!("SV")
        };
        attempts.push(value.sample_count);
        if value.sample_count == second {
            return false;
        }
        delivered.push(value.sample_count);
        true
    })
    .unwrap();
    assert_eq!(attempts, [next, second]);
    replay(&more, Some(7), &mut |_, value| {
        let Delivery::Sample(value, _) = value else {
            panic!("SV")
        };
        delivered.push(value.sample_count);
        true
    })
    .unwrap();
    assert_eq!(delivered, [count, next, second, third]);
}
#[cfg(feature = "alloc")]
#[test]
fn owned_numeric_profiles_keep_boundaries_policy_and_refused_counter_retries() {
    for encoding in [SvNumericEncoding::BerInteger, SvNumericEncoding::FixedWidth] {
        for count in [127, 128, 255, 256, 32767, 65535] {
            let mut runtime = EthernetRuntime::new(Port, 1, 1522, 0).unwrap();
            runtime
                .add_sample_with_encoding(
                    selected(),
                    "stream".into(),
                    Some("LD/set".into()),
                    SampleLayout::new(&[SampleType::I32, SampleType::Quality], 8).unwrap(),
                    config(),
                    encoding,
                )
                .unwrap();
            exercise(count, encoding, |packet, interface, callback| {
                runtime.replay(packet, interface, 0, callback)
            });
            assert_eq!(runtime.statistics().delivered, 4);
            assert_eq!(runtime.statistics().backpressure, 2);
        }
    }
}
#[test]
fn borrowed_numeric_profiles_keep_boundaries_policy_and_refused_counter_retries() {
    for encoding in [SvNumericEncoding::BerInteger, SvNumericEncoding::FixedWidth] {
        for count in [127, 128, 255, 256, 32767, 65535] {
            let mut slots = [BorrowedSubscription::empty()];
            let mut bytes = [0; 1522];
            let mut runtime =
                BorrowedEthernetRuntime::new(Port, &mut slots, &mut bytes, 0).unwrap();
            runtime
                .add_sample_with_encoding(
                    selected(),
                    "stream",
                    Some("LD/set"),
                    BorrowedSampleLayout::new(&[SampleType::I32, SampleType::Quality], 8).unwrap(),
                    config(),
                    encoding,
                )
                .unwrap();
            exercise(count, encoding, |packet, interface, callback| {
                runtime.replay(packet, interface, 0, callback)
            });
            assert_eq!(runtime.statistics().delivered, 4);
            assert_eq!(runtime.statistics().backpressure, 2);
        }
    }
}
#[test]
fn multi_asdu_refusal_defers_only_the_refused_subscription() {
    let mut slots = [BorrowedSubscription::empty(), BorrowedSubscription::empty()];
    let mut bytes = [0; 1522];
    let mut runtime = BorrowedEthernetRuntime::new(Port, &mut slots, &mut bytes, 0).unwrap();
    let encoding = SvNumericEncoding::FixedWidth;
    for stream in ["stream", "other"] {
        runtime
            .add_sample_with_encoding(
                selected(),
                stream,
                Some("LD/set"),
                BorrowedSampleLayout::new(&[SampleType::I32, SampleType::Quality], 8).unwrap(),
                config(),
                encoding,
            )
            .unwrap();
    }
    let other = |count| SampledValuesAsdu {
        stream_id: "other",
        ..asdu(count)
    };
    let packet = frame(&[asdu(65535), other(40), asdu(0), other(41)], encoding);
    let mut attempts = Vec::new();
    runtime
        .replay(&packet, Some(7), 0, |id, delivery| {
            let Delivery::Sample(sample, _) = delivery else {
                panic!("SV delivery");
            };
            attempts.push((id, sample.sample_count));
            id != 0
        })
        .unwrap();
    assert_eq!(attempts, [(0, 65535), (1, 40), (1, 41)]);
    attempts.clear();
    runtime
        .replay(&packet, Some(7), 1, |id, delivery| {
            let Delivery::Sample(sample, _) = delivery else {
                panic!("SV retry");
            };
            attempts.push((id, sample.sample_count));
            true
        })
        .unwrap();
    assert_eq!(attempts, [(0, 65535), (0, 0)]);
    assert_eq!(runtime.statistics().delivered, 4);
    assert_eq!(runtime.statistics().backpressure, 1);
}

#[cfg(feature = "alloc")]
#[test]
fn mixed_profile_registry_never_changes_a_subscribers_declared_decoder() {
    let mut runtime = EthernetRuntime::new(Port, 2, 1522, 0).unwrap();
    for (name, encoding) in [
        ("stream", SvNumericEncoding::FixedWidth),
        ("ber", SvNumericEncoding::BerInteger),
    ] {
        runtime
            .add_sample_with_encoding(
                selected(),
                name.into(),
                Some("LD/set".into()),
                SampleLayout::new(&[SampleType::I32, SampleType::Quality], 8).unwrap(),
                config(),
                encoding,
            )
            .unwrap();
    }
    let mut seen = Vec::new();
    for (name, encoding) in [
        ("stream", SvNumericEncoding::FixedWidth),
        ("ber", SvNumericEncoding::BerInteger),
    ] {
        runtime
            .replay(
                &frame(
                    &[SampledValuesAsdu {
                        stream_id: name,
                        ..asdu(65535)
                    }],
                    encoding,
                ),
                Some(7),
                0,
                |id, _| {
                    seen.push(id);
                    true
                },
            )
            .unwrap();
    }
    assert_eq!(seen, [0, 1]);
}
