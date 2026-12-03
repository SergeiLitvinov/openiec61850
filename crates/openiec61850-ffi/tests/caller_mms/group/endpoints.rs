//! Actual IED/typed owners, original invoke fences and fixed-membership quotas.
use super::*;
use openiec61850_mms::CallerIedClient;
use openiec61850_platform::{AdmissionError, AdmissionLimits};
#[test]
fn shared_schedule_skips_empty_slots_and_never_calls_admission_or_owners_after_stop() {
    use openiec61850_platform::AdmissionSnapshot;
    let policy = limits(2, 1, 256);
    assert!(matches!(
        CallerMmsGroupSchedule::with_limits(
            3,
            100,
            policy,
            AdmissionSnapshot {
                connections: 0,
                handshakes: 1,
                buffered_octets: 0
            }
        ),
        Err(AdmissionError::InvalidLimits)
    ));
    let resident = AdmissionSnapshot {
        connections: 2,
        handshakes: 1,
        buffered_octets: 256,
    };
    let mut schedule = CallerMmsGroupSchedule::with_limits(3, 100, policy, resident).unwrap();
    let visits = Cell::new(0);
    no_allocator(|| {
        for expected in [1, 2, 1] {
            let index = schedule
                .select(
                    context(),
                    || Ok(resident),
                    |slot| {
                        visits.set(visits.get() + 1);
                        slot != 0
                    },
                )
                .unwrap();
            assert_eq!(index, Some(expected));
        }
        assert_eq!(visits.get(), 5);
        assert!(matches!(
            schedule.select(
                context(),
                || Err(AdmissionError::BufferedOctetLimit),
                |_| panic!("admission must precede owner selection")
            ),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::BufferedOctetLimit
            ))
        ));
        assert!(matches!(
            schedule.select(
                context(),
                || panic!("a stopped group must not inspect owners"),
                |_| panic!("a stopped group must not select IO")
            ),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::BufferedOctetLimit
            ))
        ));
    });
}

fn answer(peer: &mut BorrowedMmsRunner<'_, '_>, bytes: &[u8], model: &[u8]) -> Wire {
    let mut request = Wire {
        bytes: bytes.to_vec(),
        offset: 0,
        chunk: 1,
    };
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let mut handler = |request: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        Ok(encode_identify_response_into(
            decode_confirmed_request(request).unwrap().invoke_id,
            IdentifyResponse {
                vendor_name: b"group",
                model_name: model,
                revision: b"1",
            },
            output,
        )
        .unwrap())
    };
    peer.dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    drain(peer, 1)
}
fn inject(port: &mut Port, wire: &Wire) {
    port.length = wire.bytes.len();
    port.offset = 0;
    port.input[..port.length].copy_from_slice(&wire.bytes);
}
fn limits(connections: usize, handshakes: usize, bytes: usize) -> AdmissionLimits {
    AdmissionLimits {
        max_connections: connections,
        max_handshakes: handshakes,
        max_buffered_octets: bytes,
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Two IED facades preserve distinct associations, pending metadata, deadlines and invoke sequences through one fair group"
)]
fn ied_facades_preserve_original_operations_and_exact_responses_without_heap() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut ls2, mut rs2, mut lu2, mut ru2) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server(&mut rs, &mut ru, true);
    let mut left2 = client(&mut ls2, &mut lu2, true);
    let mut right2 = server(&mut rs2, &mut ru2, true);
    connect(&mut left, &mut right, true);
    connect(&mut left2, &mut right2, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut operations2 = [MmsOperationSlot::EMPTY; 2];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let typed2 = BorrowedMmsClient::new_with_invoke_sequence(
        left2,
        &mut operations2,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut workspace = [0; 64];
    let mut workspace2 = [0; 64];
    let mut ied = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut workspace);
    let mut ied2 =
        CallerIedClient::from_mms(typed2, VariableAccessLimits::default(), &mut workspace2);
    assert_eq!(no_allocator(|| ied.identify::<Infallible>(90).unwrap()), 7);
    assert_eq!(no_allocator(|| ied2.identify::<Infallible>(90).unwrap()), 7);
    let empty = Wire::default();
    // Synthetic accounting charges exercise admission, not a measured fixture footprint.
    let mut rows = [
        CallerMmsEndpointConnection::with_buffer_budget(ied, Port::new(&empty), 100, 128),
        CallerMmsEndpointConnection::with_buffer_budget(ied2, Port::new(&empty), 100, 128),
    ];
    {
        let mut group = no_allocator(|| {
            CallerMmsEndpointGroup::try_with_limits(&mut rows, 100, limits(2, 1, 256)).unwrap()
        });
        assert_eq!(group.admission_snapshot().unwrap().handshakes, 0);
        no_allocator(|| {
            for _ in 0..300 {
                group.poll_next(context()).unwrap().unwrap().result.unwrap();
            }
        });
        let response = answer(
            &mut right,
            &group.connections()[0].stream().output[..group.connections()[0].stream().written],
            b"first",
        );
        let response2 = answer(
            &mut right2,
            &group.connections()[1].stream().output[..group.connections()[1].stream().written],
            b"second",
        );
        inject(group.connection_mut(0).unwrap().stream_mut(), &response);
        inject(group.connection_mut(1).unwrap().stream_mut(), &response2);
        no_allocator(|| {
            for _ in 0..1000 {
                group.poll_next(context()).unwrap().unwrap().result.unwrap();
                if group
                    .connections()
                    .iter()
                    .all(CallerMmsEndpointConnection::event_pending)
                {
                    break;
                }
            }
            assert!(
                group
                    .connections()
                    .iter()
                    .all(CallerMmsEndpointConnection::event_pending)
            );
            for index in [0, 1] {
                let row = group.connection_mut(index).unwrap();
                assert_eq!(row.endpoint().mms().pending_count(), 1);
                assert_eq!(
                    row.endpoint().mms().invoke_sequence().unwrap().next_id(),
                    Some(8)
                );
                let response = row
                    .endpoint_mut()
                    .accept_response::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap();
                assert_eq!(response.invoke_id, 7);
                let BorrowedMmsResponseValue::Identify(value) = response.value else {
                    panic!("original service changed")
                };
                assert_eq!(
                    value.model_name,
                    if index == 0 {
                        b"first".as_slice()
                    } else {
                        b"second".as_slice()
                    }
                );
                assert_eq!(row.endpoint().mms().pending_count(), 0);
                assert!(row.acknowledge_event());
                if index == 0 {
                    assert_eq!(group.connections()[1].endpoint().mms().pending_count(), 1);
                }
            }
            assert_eq!(
                group
                    .connection_mut(0)
                    .unwrap()
                    .endpoint_mut()
                    .identify::<Infallible>(90)
                    .unwrap(),
                8
            );
        });
    }
    let [first, second] = rows;
    let (mut ied, port) = first.into_parts();
    assert_eq!(ied.mms().pending_count(), 1);
    assert_eq!(ied.mms().invoke_sequence().unwrap().next_id(), Some(9));
    assert_eq!(second.endpoint().mms().pending_count(), 0);
    let before = port.written;
    // The returned facade keeps its queued request and policy; ownership return does not replay.
    assert_eq!(no_allocator(|| ied.identify::<Infallible>(90).unwrap()), 9);
    assert_eq!(port.written, before);
}

#[test]
fn typed_mms_group_keeps_wrong_response_pending_until_original_admission() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server(&mut rs, &mut ru, true);
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    typed
        .queue_next::<Infallible>(
            90,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    let empty = Wire::default();
    let mut rows = [CallerMmsEndpointConnection::new(
        typed,
        Port::new(&empty),
        100,
    )];
    let mut group = CallerMmsEndpointGroup::new(&mut rows, 100);
    no_allocator(|| {
        for _ in 0..300 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
        }
    });
    let port = group.connections()[0].stream();
    let mut response = answer(&mut right, &port.output[..port.written], b"typed");
    // Build an independent protocol-valid reply for another invocation on the same association.
    // Feed it through the original responder queue, retaining the correct reply for later.
    let mut wrong = [0; 128];
    let n = encode_identify_response_into(
        99,
        IdentifyResponse {
            vendor_name: b"group",
            model_name: b"wrong",
            revision: b"1",
        },
        &mut wrong,
    )
    .unwrap();
    right.queue_data::<Infallible>(&wrong[..n]).unwrap();
    let bad = drain(&mut right, 1);
    inject(group.connection_mut(0).unwrap().stream_mut(), &bad);
    no_allocator(|| {
        for _ in 0..500 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
            if group.connections()[0].event_pending() {
                break;
            }
        }
        let row = group.connection_mut(0).unwrap();
        assert!(
            row.endpoint_mut()
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .is_err()
        );
        assert_eq!(row.endpoint().pending_count(), 1);
        assert!(row.acknowledge_event());
    });
    // The correct original response still retires exactly invocation 7.
    response.offset = 0;
    inject(group.connection_mut(0).unwrap().stream_mut(), &response);
    no_allocator(|| {
        for _ in 0..500 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
            if group.connections()[0].event_pending() {
                break;
            }
        }
        let row = group.connection_mut(0).unwrap();
        assert_eq!(
            row.endpoint_mut()
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .unwrap()
                .invoke_id,
            7
        );
        assert_eq!(row.endpoint().pending_count(), 0);
        assert_eq!(row.endpoint().invoke_sequence().unwrap().next_id(), Some(8));
    });
}

#[test]
fn bounded_membership_rejects_atomically_and_rechecks_replaced_owners_without_heap() {
    let (mut rs, mut ru, mut rs2, mut ru2, mut rs3, mut ru3) = (
        Storage::new(),
        Upper::new(),
        Storage::new(),
        Upper::new(),
        Storage::new(),
        Upper::new(),
    );
    let empty = Wire::default();
    let mut rows = [
        CallerMmsConnection::with_buffer_budget(
            server(&mut rs, &mut ru, true),
            Port::new(&empty),
            100,
            128,
        ),
        CallerMmsConnection::with_buffer_budget(
            server(&mut rs2, &mut ru2, true),
            Port::new(&empty),
            100,
            128,
        ),
    ];
    no_allocator(|| {
        for (policy, error) in [
            (limits(1, 1, 256), AdmissionError::ConnectionLimit),
            (limits(2, 1, 256), AdmissionError::HandshakeLimit),
            (limits(2, 2, 255), AdmissionError::BufferedOctetLimit),
            (limits(0, 0, 0), AdmissionError::InvalidLimits),
        ] {
            assert!(
                matches!(CallerMmsPollGroup::try_with_limits(&mut rows,100,policy),Err(e) if e==error)
            );
        }
        assert!(
            rows.iter()
                .all(|row| row.is_running() && row.stream().reads == 0 && row.stream().writes == 0)
        );
    });
    let mut group = CallerMmsPollGroup::try_with_limits(&mut rows, 100, limits(2, 2, 256)).unwrap();
    let usage = group.admission_snapshot().unwrap();
    assert_eq!(
        (usage.connections, usage.handshakes, usage.buffered_octets),
        (2, 2, 256)
    );
    group.connection_mut(0).unwrap().stop();
    assert_eq!(group.admission_snapshot().unwrap(), usage);
    let replacement = CallerMmsConnection::with_buffer_budget(
        server(&mut rs3, &mut ru3, true),
        Port::new(&empty),
        100,
        129,
    );
    no_allocator(|| {
        let old = core::mem::replace(group.connection_mut(0).unwrap(), replacement);
        assert!(matches!(
            group.poll_next(context()),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::BufferedOctetLimit
            ))
        ));
        let rejected = core::mem::replace(group.connection_mut(0).unwrap(), old);
        assert_eq!(rejected.stream().reads, 0);
        assert_eq!(group.admission_snapshot().unwrap(), usage);
        assert!(matches!(
            group.poll_next(context()),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::BufferedOctetLimit
            ))
        ));
    });
}

#[test]
fn unknown_or_overflowing_buffer_charges_cannot_enter_a_budgeted_group() {
    let (mut rs, mut ru, mut rs2, mut ru2) =
        (Storage::new(), Upper::new(), Storage::new(), Upper::new());
    let empty = Wire::default();
    let mut rows = [CallerMmsConnection::new(
        server(&mut rs, &mut ru, true),
        Port::new(&empty),
        100,
    )];
    assert!(matches!(
        CallerMmsPollGroup::try_with_limits(&mut rows, 100, limits(1, 1, usize::MAX)),
        Err(AdmissionError::InvalidLimits)
    ));
    let [row] = rows;
    let (runner, port) = row.into_parts();
    let mut rows = [CallerMmsConnection::with_buffer_budget(
        runner, port, 100, 0,
    )];
    no_allocator(|| {
        assert!(matches!(
            CallerMmsPollGroup::try_with_limits(&mut rows, 100, limits(1, 1, usize::MAX)),
            Err(AdmissionError::InvalidLimits)
        ));
        assert_eq!(rows[0].buffer_budget(), Some(0));
        assert!(rows[0].is_running());
        assert_eq!(rows[0].stream().reads, 0);
    });
    let [row] = rows;
    let (runner, port) = row.into_parts();
    let mut rows = [
        CallerMmsConnection::with_buffer_budget(runner, port, 100, usize::MAX),
        CallerMmsConnection::with_buffer_budget(
            server(&mut rs2, &mut ru2, true),
            Port::new(&empty),
            100,
            1,
        ),
    ];
    no_allocator(|| {
        assert!(matches!(
            CallerMmsPollGroup::try_with_limits(&mut rows, 100, limits(2, 2, usize::MAX)),
            Err(AdmissionError::BufferedOctetLimit)
        ));
        assert!(rows.iter().all(|row| row.stream().reads == 0));
    });
}

#[test]
fn handshake_capacity_follows_original_phases_and_refuses_a_late_new_handshake() {
    let (mut ls, mut lu, mut rs, mut ru, mut rs2, mut ru2, mut rs3, mut ru3) = (
        Storage::new(),
        Upper::new(),
        Storage::new(),
        Upper::new(),
        Storage::new(),
        Upper::new(),
        Storage::new(),
        Upper::new(),
    );
    let empty = Wire::default();
    let mut left = client(&mut ls, &mut lu, true);
    let mut rows = [
        CallerMmsConnection::with_buffer_budget(
            server(&mut rs, &mut ru, true),
            Port::new(&empty),
            100,
            128,
        ),
        CallerMmsConnection::with_buffer_budget(
            server(&mut rs2, &mut ru2, true),
            Port::new(&empty),
            100,
            128,
        ),
    ];
    let mut group = CallerMmsPollGroup::try_with_limits(&mut rows, 100, limits(2, 2, 256)).unwrap();
    assert_eq!(group.admission_snapshot().unwrap().handshakes, 2);
    // Use the original association fixture, not invented phase/accounting metadata.
    connect(
        &mut left,
        group.connection_mut(0).unwrap().runner_mut(),
        true,
    );
    assert_eq!(group.admission_snapshot().unwrap().handshakes, 1);
    let mut group =
        CallerMmsPollGroup::try_with_limits(group.into_connections(), 100, limits(2, 1, 256))
            .unwrap();
    let replacement = CallerMmsConnection::with_buffer_budget(
        server(&mut rs3, &mut ru3, true),
        Port::new(&empty),
        100,
        128,
    );
    no_allocator(|| {
        let old = core::mem::replace(group.connection_mut(0).unwrap(), replacement);
        assert!(matches!(
            group.poll_next(context()),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::HandshakeLimit
            ))
        ));
        assert!(
            group
                .connections()
                .iter()
                .all(|row| row.stream().reads == 0)
        );
        let _rejected = core::mem::replace(group.connection_mut(0).unwrap(), old);
        assert_eq!(group.admission_snapshot().unwrap().handshakes, 1);
        assert!(matches!(
            group.poll_next(context()),
            Err(CallerMmsGroupStop::Admission(
                AdmissionError::HandshakeLimit
            ))
        ));
    });
}
