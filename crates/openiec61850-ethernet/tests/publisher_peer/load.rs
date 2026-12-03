use super::*;
use openiec61850_ethernet::{
    apdu::decode_goose_apdu,
    goose::{GooseObservation, GooseSubscriberConfig},
    sampled_values::SampledValuesObservation,
};
use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext};

struct Clock(u64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    reason = "Bounded field or fixture width. Bounded signed range. Keep the ordered steps together"
)]
pub(super) fn check(stdout: &str) {
    let frames: Vec<Vec<u8>> = stdout
        .lines()
        .map(|line| {
            assert_eq!(line.len() % 2, 0);
            (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect();
    assert_eq!(frames.len(), 2048);
    for (phase, pairs) in frames.as_chunks::<1024>().0.iter().enumerate() {
        let rev = phase as u32 + 1;
        let mut slots = [BorrowedSubscription::empty(), BorrowedSubscription::empty()];
        let mut scratch = [0; 1522];
        let mut rt = BorrowedEthernetRuntime::new(ReplayPort, &mut slots, &mut scratch, 0).unwrap();
        let admission = |family, app_id| Admission {
            interface: Some(7),
            destination: MacAddress::new([1, 12, 205, family, 0, 1]),
            source: None,
            vlan: None,
            app_id,
        };
        rt.add_goose(
            admission(1, 1),
            "LD/LLN0$GO$tx",
            "LD/LLN0$set",
            1,
            GooseSubscriberConfig {
                configuration_revision: rev,
                ..Default::default()
            },
        )
        .unwrap();
        rt.add_sample_with_encoding(
            admission(4, 0x4001),
            "load",
            None,
            BorrowedSampleLayout::new(&[SampleType::I32], 4).unwrap(),
            SampledValuesSubscriberConfig {
                configuration_revision: rev,
                sample_count_wrap: 4000,
                max_sample_octets: 4,
                accept_unsynchronized: true,
            },
            SvNumericEncoding::FixedWidth,
        )
        .unwrap();
        let mut missing = 0;
        for (tick, pair) in pairs.as_chunks::<2>().0.iter().enumerate() {
            let now = tick as u64;
            let clock = Clock(now);
            let context = OperationContext::new(u64::MAX, &clock, &NeverCancel);
            rt.poll(context, now, |slot, event| {
                assert!(slot == 0 && matches!(event, Delivery::Expired) && tick == 103);
                true
            })
            .unwrap()
            .unwrap();
            // Check the publisher independently even when the network drops this frame.
            let eth = decode_ethernet_frame(&pair[0], EthernetLimits::default()).unwrap();
            let app = decode_application_pdu(eth.payload, 1500).unwrap();
            let g = decode_goose_apdu(app.apdu, ApduLimits::default()).unwrap();
            // The upstream publisher captured wall time at construction and at tick 100.
            let seconds = 1_700_000_000 + 10 * rev;
            let millis = if tick < 100 { 500_u64 } else { 601 };
            let fraction = millis * (1 << 24) / 1000;
            assert_eq!(&g.timestamp[..4], &seconds.to_be_bytes());
            assert_eq!(&g.timestamp[4..7], &fraction.to_be_bytes()[5..]);
            assert_eq!(g.timestamp[7], 0x0a);
            assert_eq!(
                g.timestamp_ns(),
                u64::from(seconds) * 1_000_000_000 + ((fraction * 1_000_000_000) >> 24)
            );
            let seq = match tick {
                0..=2 => u32::MAX - 2 + tick as u32,
                3..=99 => tick as u32 - 2,
                _ => tick as u32 - 100,
            };
            assert_eq!(
                (
                    g.state_number,
                    g.sequence_number,
                    g.configuration_revision,
                    g.time_allowed_to_live_ms
                ),
                (if tick < 100 { u32::MAX } else { 1 }, seq, rev, 4)
            );
            if (100..108).contains(&tick) {
                continue;
            }
            let refuse = tick % 64 == 20;
            for bytes in pair {
                rt.replay(bytes, Some(7), now, |_, event| {
                    match event {
                        Delivery::Goose(_, obs) => assert_eq!(
                            obs,
                            match tick {
                                0 => GooseObservation::InitialState,
                                108 => GooseObservation::StateChange,
                                _ => GooseObservation::Retransmission,
                            }
                        ),
                        Delivery::Sample(s, obs) => {
                            assert_eq!(s.sample_count, ((3998 + tick) % 4000) as u16);
                            assert_eq!(s.sample, (tick as i32).to_be_bytes());
                            let expected = match tick {
                                0 => SampledValuesObservation::Initial,
                                2 => SampledValuesObservation::Rollover,
                                108 => SampledValuesObservation::Gap { missing: 8 },
                                _ if tick % 64 == 21 => {
                                    SampledValuesObservation::Gap { missing: 1 }
                                }
                                _ => SampledValuesObservation::Next,
                            };
                            assert_eq!(obs, expected);
                            if let SampledValuesObservation::Gap { missing: n } = obs {
                                missing += n;
                            }
                        }
                        Delivery::Expired => unreachable!(),
                    }
                    !refuse
                })
                .unwrap();
                if tick % 64 == 30 {
                    rt.replay(bytes, Some(7), now, |_, _| panic!("duplicate delivered"))
                        .unwrap();
                }
            }
        }
        // Cross the configuration boundary in both directions; no delivery or history advance.
        for bytes in &frames[(1 - phase) * 1024..(1 - phase) * 1024 + 2] {
            rt.replay(bytes, Some(7), 512, |_, _| {
                panic!("foreign confRev delivered")
            })
            .unwrap();
        }
        let s = rt.statistics();
        assert_eq!(
            (
                s.delivered,
                s.backpressure,
                s.stale,
                s.expired,
                s.rejected,
                s.malformed,
                missing
            ),
            (992, 16, 16, 1, 2, 0, 16)
        );
    }
    println!("PINNED MIXED LOAD PASS frames=2048 revisions=2 ttl_expiries=2");
}
