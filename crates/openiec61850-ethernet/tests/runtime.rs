//! Original regression scenarios; independent peer vectors remain an acceptance requirement.
use openiec61850_ethernet::{apdu::*, goose::*, runtime::*, sampled_values::*, *};
use openiec61850_platform::{
    CapturedFrame, EthernetCapabilities, EthernetPort, MonotonicClock, NeverCancel,
    OperationContext,
};
use std::convert::Infallible;
#[path = "runtime/numeric.rs"]
mod numeric;
struct Port;
impl EthernetPort for Port {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(&mut self, _: &'a mut [u8]) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        Ok(None)
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
        Ok(())
    }
}
struct Clock(u64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
fn admission() -> Admission {
    Admission {
        interface: Some(7),
        destination: MacAddress::new([1, 12, 205, 1, 0, 1]),
        source: None,
        vlan: None,
        app_id: 1,
    }
}
fn frame(sequence: u32, revision: u32) -> Vec<u8> {
    state_frame(1, sequence, revision)
}
fn state_frame(state: u32, sequence: u32, revision: u32) -> Vec<u8> {
    let mut apdu = [0; 1492];
    let n = encode_goose_apdu(
        GoosePdu {
            control_block_reference: "LD/LLN0$GO$g",
            time_allowed_to_live_ms: 10,
            data_set: "LD/LLN0$ds",
            goose_id: None,
            timestamp: &[0; 8],
            state_number: state,
            sequence_number: sequence,
            simulation: false,
            configuration_revision: revision,
            needs_commissioning: false,
            data_entry_count: 1,
            all_data: &[0x83, 1, 1],
            security: None,
        },
        &mut apdu,
        ApduLimits::default(),
    )
    .unwrap();
    let mut payload = [0; 1500];
    let count = encode_application_pdu(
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
    let mut output = vec![0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: admission().destination,
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: None,
            ether_type: GOOSE_ETHERTYPE,
            payload: &payload[..count],
        },
        &mut output,
        EthernetLimits::default(),
    )
    .unwrap();
    output.truncate(n);
    output
}
#[test]
fn borrowed_runtime_reports_ttl_overflow_as_clock_error_for_receive_and_replay() {
    struct SingleFrame(Vec<u8>);
    impl EthernetPort for SingleFrame {
        type Error = Infallible;
        fn capabilities(&self) -> EthernetCapabilities {
            EthernetCapabilities::default()
        }
        fn receive<'a>(
            &mut self,
            buffer: &'a mut [u8],
        ) -> Result<Option<CapturedFrame<'a>>, Infallible> {
            let bytes = &mut buffer[..self.0.len()];
            bytes.copy_from_slice(&self.0);
            Ok(Some(CapturedFrame {
                bytes,
                timestamp: None,
                interface_index: Some(7),
            }))
        }
        fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
            unreachable!("receive-only fixture")
        }
    }
    let packet = frame(0, 1);
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut runtime =
        BorrowedEthernetRuntime::new(SingleFrame(packet.clone()), &mut slots, &mut buffer, 0)
            .unwrap();
    runtime
        .add_goose(
            admission(),
            "LD/LLN0$GO$g",
            "LD/LLN0$ds",
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    let now = u64::MAX - 1;
    let clock = Clock(0);
    assert!(matches!(
        runtime
            .poll(
                OperationContext::new(100, &clock, &NeverCancel),
                now,
                |_, _| panic!("overflowed TTL")
            )
            .unwrap(),
        Err(RuntimeError::Clock)
    ));
    assert!(matches!(
        runtime.replay(&packet, Some(7), now, |_, _| panic!("overflowed TTL")),
        Err(RuntimeError::Clock)
    ));
    assert_eq!(runtime.statistics().received, 2);
    assert_eq!(runtime.statistics().malformed, 0);
    assert_eq!(runtime.statistics().delivered, 0);
}

#[test]
fn borrowed_goose_delivers_new_state_from_retransmission_after_callback_refusal() {
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut runtime = BorrowedEthernetRuntime::new(Port, &mut slots, &mut buffer, 0).unwrap();
    runtime
        .add_goose(
            admission(),
            "LD/LLN0$GO$g",
            "LD/LLN0$ds",
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    runtime
        .replay(&state_frame(7, 4, 1), Some(7), 0, |_, event| {
            assert!(matches!(
                event,
                Delivery::Goose(_, GooseObservation::InitialState)
            ));
            true
        })
        .unwrap();
    for (sequence, now, accepted) in [(2, 8, false), (3, 9, true)] {
        runtime
            .replay(&state_frame(8, sequence, 1), Some(7), now, |_, event| {
                let Delivery::Goose(pdu, GooseObservation::StateChange) = event else {
                    panic!("expected the newly observed state");
                };
                assert_eq!((pdu.state_number, pdu.sequence_number), (8, sequence));
                accepted
            })
            .unwrap();
    }
    runtime
        .replay(&state_frame(8, 0, 1), Some(7), 12, |_, _| {
            panic!("late first frame")
        })
        .unwrap();
    for (now, accepted, expected) in [(18, true, 0), (19, false, 1), (19, true, 1), (20, true, 0)] {
        let mut expirations = 0;
        runtime
            .poll(
                OperationContext::new(100, &Clock(now), &NeverCancel),
                now,
                |_, event| {
                    assert!(matches!(event, Delivery::Expired));
                    expirations += 1;
                    accepted
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(expirations, expected);
        if !accepted {
            runtime
                .replay(&state_frame(9, 1, 2), Some(7), now, |_, _| {
                    panic!("mismatched revision must not replace an expired state")
                })
                .unwrap();
        }
    }
    runtime
        .replay(&state_frame(8, 4, 1), Some(7), 21, |_, event| {
            assert!(matches!(
                event,
                Delivery::Goose(_, GooseObservation::Retransmission)
            ));
            true
        })
        .unwrap();
    let mut second_expiry = 0;
    runtime
        .poll(
            OperationContext::new(100, &Clock(31), &NeverCancel),
            31,
            |_, event| {
                assert!(matches!(event, Delivery::Expired));
                second_expiry += 1;
                true
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(second_expiry, 1);
    assert_eq!(runtime.statistics().delivered, 3);
    assert_eq!(runtime.statistics().backpressure, 2);
    assert_eq!(runtime.statistics().expired, 2);
    assert_eq!(runtime.statistics().rejected, 1);
    assert_eq!(runtime.statistics().stale, 1);
}
#[cfg(feature = "alloc")]
#[test]
fn partition_backpressure_duplicate_revision_and_expiry() {
    let mut runtime = EthernetRuntime::new(Port, 1, 1522, 0).unwrap();
    runtime
        .add_goose(
            admission(),
            "LD/LLN0$GO$g".into(),
            "LD/LLN0$ds".into(),
            1,
            GooseSubscriberConfig {
                configuration_revision: 1,
                maximum_time_allowed_to_live_ms: 100,
                accept_simulation: false,
                accept_needs_commissioning: false,
            },
        )
        .unwrap();
    let packet = frame(0, 1);
    runtime
        .replay(&packet, Some(8), 0, |_, _| panic!("wrong interface"))
        .unwrap();
    assert!(matches!(
        runtime.replay(&packet[..packet.len() - 1], Some(7), 0, |_, _| panic!(
            "truncated GOOSE"
        )),
        Err(RuntimeError::Frame)
    ));
    assert_eq!(runtime.statistics().malformed, 1);
    assert_eq!(runtime.statistics().rejected, 1);
    runtime.replay(&packet, Some(7), 1, |_, _| false).unwrap();
    let mut calls = 0;
    runtime
        .replay(&packet, Some(7), 2, |_, _| {
            calls += 1;
            true
        })
        .unwrap();
    assert_eq!(calls, 1);
    runtime
        .replay(&packet, Some(7), 3, |_, _| panic!("duplicate"))
        .unwrap();
    runtime
        .replay(&frame(1, 2), Some(7), 4, |_, _| panic!("revision"))
        .unwrap();
    let clock = Clock(12);
    let mut expired = 0;
    runtime
        .poll(
            OperationContext::new(100, &clock, &NeverCancel),
            12,
            |_, v| {
                assert!(matches!(v, Delivery::Expired));
                expired += 1;
                true
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(expired, 1);
    assert_eq!(runtime.statistics().delivered, 1);
    assert_eq!(runtime.statistics().backpressure, 1);
    assert!(runtime.replay(&packet, Some(7), 11, |_, _| true).is_err());
}
#[test]
fn borrowed_partition_backpressure_duplicate_revision_and_expiry() {
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut runtime = BorrowedEthernetRuntime::new(Port, &mut slots, &mut buffer, 0).unwrap();
    runtime
        .add_goose(
            admission(),
            "LD/LLN0$GO$g",
            "LD/LLN0$ds",
            1,
            GooseSubscriberConfig {
                configuration_revision: 1,
                maximum_time_allowed_to_live_ms: 100,
                accept_simulation: false,
                accept_needs_commissioning: false,
            },
        )
        .unwrap();
    let packet = frame(0, 1);
    runtime
        .replay(&packet, Some(8), 0, |_, _| panic!("wrong interface"))
        .unwrap();
    runtime.replay(&packet, Some(7), 1, |_, _| false).unwrap();
    let mut calls = 0;
    runtime
        .replay(&packet, Some(7), 2, |_, _| {
            calls += 1;
            true
        })
        .unwrap();
    assert_eq!(calls, 1);
    runtime
        .replay(&packet, Some(7), 3, |_, _| panic!("duplicate"))
        .unwrap();
    runtime
        .replay(&frame(1, 2), Some(7), 4, |_, _| panic!("revision"))
        .unwrap();
    let clock = Clock(12);
    let mut expired = 0;
    runtime
        .poll(
            OperationContext::new(100, &clock, &NeverCancel),
            12,
            |_, v| {
                assert!(matches!(v, Delivery::Expired));
                expired += 1;
                true
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(expired, 1);
    assert_eq!(runtime.statistics().delivered, 1);
    assert_eq!(runtime.statistics().backpressure, 1);
    assert!(runtime.replay(&packet, Some(7), 11, |_, _| true).is_err());
}
#[test]
fn multi_asdu_round_trip_and_output_capacity_are_atomic() {
    let make = |count| SampledValuesAsdu {
        stream_id: "stream",
        data_set: None,
        sample_count: count,
        configuration_revision: 1,
        reference_time: None,
        synchronization: SampleSynchronization::Global,
        sample_rate: Some(4000),
        sample: &[0; 8],
        sample_mode: Some(1),
    };
    let asdus = [make(65535), make(0)];
    let mut output = [0; 1492];
    let count = encode_sampled_values_asdus(&asdus, &mut output, ApduLimits::default()).unwrap();
    let pdu = decode_sampled_values_apdu(&output[..count], ApduLimits::default()).unwrap();
    let counts = pdu
        .asdus()
        .map(|v| v.unwrap().sample_count)
        .collect::<Vec<_>>();
    assert_eq!(counts, [65535, 0]);
    let mut small = [0xaa; 8];
    assert!(encode_sampled_values_asdus(&asdus, &mut small, ApduLimits::default()).is_err());
    assert_eq!(small, [0xaa; 8]);
    assert!(encode_sampled_values_asdus(&[], &mut output, ApduLimits::default()).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One subscription lifecycle checks quota, rollover and retry on the same state"
)]
fn borrowed_registry_quota_sample_rollover_and_retry() {
    use openiec61850_ethernet::sample_layout::{BorrowedSampleLayout, SampleType};
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut runtime = BorrowedEthernetRuntime::new(Port, &mut slots, &mut buffer, 0).unwrap();
    let config = SampledValuesSubscriberConfig {
        configuration_revision: 1,
        max_sample_octets: 8,
        sample_count_wrap: 65536,
        accept_unsynchronized: false,
    };
    let layout = BorrowedSampleLayout::new(&[SampleType::I16], 2).unwrap();
    assert_eq!(
        runtime
            .add_sample(admission(), "stream", None, layout, config)
            .unwrap(),
        0
    );
    assert!(
        runtime
            .add_sample(admission(), "other", None, layout, config)
            .is_err()
    );
    let make = |count| SampledValuesAsdu {
        stream_id: "stream",
        data_set: None,
        sample_count: count,
        configuration_revision: 1,
        reference_time: None,
        synchronization: SampleSynchronization::Global,
        sample_rate: Some(4000),
        sample: &[0, 1],
        sample_mode: Some(1),
    };
    let mut apdu = [0; 1492];
    let n = encode_sampled_values_asdus(&[make(65535), make(0)], &mut apdu, ApduLimits::default())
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
    let mut packet = [0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: admission().destination,
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: None,
            ether_type: SAMPLED_VALUES_ETHERTYPE,
            payload: &payload[..n],
        },
        &mut packet,
        EthernetLimits::default(),
    )
    .unwrap();
    let mut malformed = packet;
    malformed[14 + 8] = 0; // Ethernet header and application header precede the SV APDU.
    assert!(matches!(
        runtime.replay(&malformed[..n], Some(7), 0, |_, _| panic!("malformed SV")),
        Err(RuntimeError::Frame)
    ));
    assert_eq!(runtime.statistics().malformed, 1);
    assert_eq!(runtime.statistics().delivered, 0);
    let rejected = runtime.statistics().rejected;
    runtime
        .replay(&packet[..n], Some(8), 0, |_, _| panic!("wrong interface"))
        .unwrap();
    assert_eq!(runtime.statistics().malformed, 1);
    assert_eq!(runtime.statistics().rejected, rejected + 1);
    runtime
        .replay(&packet[..n], Some(7), 0, |_, _| false)
        .unwrap();
    let mut counts = Vec::new();
    runtime
        .replay(&packet[..n], Some(7), 1, |id, value| {
            assert_eq!(id, 0);
            if let Delivery::Sample(asdu, _) = value {
                counts.push(asdu.sample_count);
            } else {
                panic!("sample expected");
            }
            true
        })
        .unwrap();
    assert_eq!(counts, [65535, 0]);
    assert_eq!(runtime.statistics().backpressure, 1);
    assert_eq!(runtime.statistics().delivered, 2);
    runtime.transmit(&packet[..n]).unwrap();
    assert_eq!(runtime.statistics().transmitted, 1);
    let clock = Clock(2);
    assert!(matches!(
        runtime
            .poll(OperationContext::new(2, &clock, &NeverCancel), 2, |_, _| {
                true
            })
            .unwrap(),
        Err(RuntimeError::Stopped)
    ));
    assert_eq!(runtime.statistics().received, 4);
    let _port = runtime.into_port();
}

#[test]
fn borrowed_poll_uses_caller_buffer_and_keeps_io_failures_typed() {
    #[derive(Debug, PartialEq)]
    struct Failure(&'static str);
    impl core::fmt::Display for Failure {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl core::error::Error for Failure {}
    struct Wire {
        packet: Vec<u8>,
        pending: bool,
    }
    impl EthernetPort for Wire {
        type Error = Failure;
        fn capabilities(&self) -> EthernetCapabilities {
            EthernetCapabilities::default()
        }
        fn receive<'b>(
            &mut self,
            buffer: &'b mut [u8],
        ) -> Result<Option<CapturedFrame<'b>>, Self::Error> {
            if !self.pending {
                return Err(Failure("receive failure"));
            }
            self.pending = false;
            buffer[..self.packet.len()].copy_from_slice(&self.packet);
            Ok(Some(CapturedFrame {
                bytes: &buffer[..self.packet.len()],
                interface_index: Some(7),
                timestamp: None,
            }))
        }
        fn transmit(&mut self, _: &[u8]) -> Result<(), Self::Error> {
            Err(Failure("transmit failure"))
        }
    }
    let mut slots = [BorrowedSubscription::empty(), BorrowedSubscription::empty()];
    let mut buffer = [0xa5; 1522];
    let wire = Wire {
        packet: frame(0, 1),
        pending: true,
    };
    let mut runtime = BorrowedEthernetRuntime::new(wire, &mut slots, &mut buffer, 0).unwrap();
    let config = GooseSubscriberConfig::default();
    assert!(runtime.add_goose(admission(), "", "ds", 1, config).is_err());
    assert_eq!(
        runtime
            .add_goose(admission(), "LD/LLN0$GO$g", "LD/LLN0$ds", 1, config)
            .unwrap(),
        0
    );
    assert!(
        runtime
            .add_goose(admission(), "LD/LLN0$GO$g", "LD/LLN0$ds", 1, config)
            .is_err()
    );
    assert_eq!(
        runtime
            .add_goose(admission(), "other", "ds", 1, config)
            .unwrap(),
        1
    );
    let clock = Clock(0);
    let mut calls = 0;
    assert!(
        runtime
            .poll(
                OperationContext::new(100, &clock, &NeverCancel),
                0,
                |id, value| {
                    assert_eq!(id, 0);
                    assert!(matches!(value, Delivery::Goose(_, _)));
                    calls += 1;
                    true
                }
            )
            .unwrap()
            .unwrap()
    );
    assert_eq!(calls, 1);
    assert_eq!(
        runtime
            .poll(
                OperationContext::new(100, &clock, &NeverCancel),
                1,
                |_, _| true
            )
            .unwrap_err(),
        Failure("receive failure")
    );
    assert_eq!(
        runtime.transmit(&[1, 2]).unwrap_err(),
        Failure("transmit failure")
    );
    assert_eq!(runtime.statistics().received, 1);
    assert_eq!(runtime.statistics().transmitted, 0);
    let _wire = runtime.into_port();
}

#[test]
fn borrowed_storage_can_be_reused_without_old_subscriptions() {
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut first = BorrowedEthernetRuntime::new(Port, &mut slots, &mut buffer, 0).unwrap();
    first
        .add_goose(
            admission(),
            "LD/LLN0$GO$g",
            "LD/LLN0$ds",
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    first.replay(&frame(0, 1), Some(7), 0, |_, _| true).unwrap();
    let port = first.into_port();
    let mut second = BorrowedEthernetRuntime::new(port, &mut slots, &mut buffer, 1).unwrap();
    second
        .replay(&frame(1, 1), Some(7), 1, |_, _| panic!("old subscription"))
        .unwrap();
    assert_eq!(second.statistics().rejected, 1);
    assert_eq!(
        second
            .add_goose(
                admission(),
                "LD/LLN0$GO$g",
                "LD/LLN0$ds",
                1,
                GooseSubscriberConfig::default()
            )
            .unwrap(),
        0
    );
    second
        .replay(&frame(1, 1), Some(7), 2, |_, _| true)
        .unwrap();
    assert_eq!(second.statistics().delivered, 1);
}

#[cfg(feature = "alloc")]
#[test]
fn owned_removal_reuses_only_vacant_slots_without_resetting_neighbours() {
    use openiec61850_ethernet::sample_layout::{SampleLayout, SampleType};
    let mut runtime = EthernetRuntime::new(Port, 2, 1522, 0).unwrap();
    let a = runtime
        .add_goose(
            admission(),
            "other".into(),
            "LD/LLN0$ds".into(),
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    let b = runtime
        .add_goose(
            admission(),
            "LD/LLN0$GO$g".into(),
            "LD/LLN0$ds".into(),
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    assert_eq!((a, b), (0, 1));
    assert!(runtime.remove(a));
    assert!(!runtime.remove(a));
    assert!(!runtime.remove(2));
    let layout = SampleLayout::new(&[SampleType::U8], 1).unwrap();
    let reused = runtime
        .add_sample(
            admission(),
            "stream".into(),
            None,
            layout,
            SampledValuesSubscriberConfig {
                max_sample_octets: 1,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(reused, a);
    let mut calls = 0;
    runtime
        .replay(&frame(0, 1), Some(7), 1, |index, _| {
            assert_eq!(index, b);
            calls += 1;
            true
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert!(runtime.remove(reused));
    assert_eq!(
        runtime
            .add_goose(
                admission(),
                "other".into(),
                "LD/LLN0$ds".into(),
                1,
                GooseSubscriberConfig::default()
            )
            .unwrap(),
        a
    );
    runtime
        .replay(&frame(0, 1), Some(7), 2, |_, _| {
            panic!("neighbour counter reset")
        })
        .unwrap();
    assert_eq!(runtime.statistics().stale, 1);
    assert!(
        runtime
            .add_goose(
                admission(),
                "third".into(),
                "LD/LLN0$ds".into(),
                1,
                GooseSubscriberConfig::default()
            )
            .is_err()
    );
    assert!(runtime.remove(b));
    runtime
        .replay(&frame(1, 1), Some(7), 3, |_, _| {
            panic!("removed subscription delivered")
        })
        .unwrap();
}

#[cfg(feature = "alloc")]
#[path = "runtime/gate.rs"]
mod gate;
#[cfg(feature = "alloc")]
#[test]
fn expiry_receive_gate_covers_owned_and_caller_memory_without_extra_reads() {
    use gate::{CountPort, Gate};
    use std::cell::Cell;
    let reads = Cell::new(0);
    let clock = Clock(100);
    let ctx = OperationContext::new(1000, &clock, &NeverCancel);
    let mut owned = EthernetRuntime::new(CountPort(&reads), 1, 1522, 0).unwrap();
    owned
        .add_goose(
            admission(),
            "LD/LLN0$GO$g".into(),
            "LD/LLN0$ds".into(),
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    owned.replay(&frame(0, 1), Some(7), 0, |_, _| true).unwrap();
    let mut gate = Gate {
        allowed: true,
        expired: 0,
    };
    assert!(
        !owned
            .poll_with_handler(ctx, 100, &mut gate)
            .unwrap()
            .unwrap()
    );
    assert_eq!((reads.get(), gate.expired), (0, 1));
    gate.allowed = true;
    assert!(
        !owned
            .poll_with_handler(ctx, 101, &mut gate)
            .unwrap()
            .unwrap()
    );
    assert_eq!((reads.get(), gate.expired), (1, 1));
    reads.set(0);
    let mut slots = [BorrowedSubscription::empty()];
    let mut buffer = [0; 1522];
    let mut borrowed =
        BorrowedEthernetRuntime::new(CountPort(&reads), &mut slots, &mut buffer, 0).unwrap();
    borrowed
        .add_goose(
            admission(),
            "LD/LLN0$GO$g",
            "LD/LLN0$ds",
            1,
            GooseSubscriberConfig::default(),
        )
        .unwrap();
    borrowed
        .replay(&frame(0, 1), Some(7), 0, |_, _| true)
        .unwrap();
    let mut gate = Gate {
        allowed: true,
        expired: 0,
    };
    assert!(
        !borrowed
            .poll_with_handler(ctx, 100, &mut gate)
            .unwrap()
            .unwrap()
    );
    assert_eq!((reads.get(), gate.expired), (0, 1));
    gate.allowed = true;
    assert!(
        !borrowed
            .poll_with_handler(ctx, 101, &mut gate)
            .unwrap()
            .unwrap()
    );
    assert_eq!((reads.get(), gate.expired), (1, 1));
}
