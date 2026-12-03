//! Withhold one complete real peer response before exposing EOF to the session.
use super::*;

struct LostReply<'a> {
    stream: &'a mut StdTcpStream,
    response: [u8; 4096],
    received: usize,
    required: usize,
    request: [u8; 4096],
    transmitted: usize,
    calls: usize,
}
impl ByteStream for LostReply<'_> {
    type Error = <StdTcpStream as ByteStream>::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.stream.peer_metadata()
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        self.calls += 1;
        // Read the header separately to avoid consuming a subsequent TPKT.
        let status = self
            .stream
            .receive(&mut self.response[self.received..self.required])?;
        match status {
            ReceiveStatus::Data(count) => {
                assert!(count > 0);
                self.received += count;
                if self.received == 4 {
                    assert_eq!(&self.response[..2], &[3, 0]);
                    self.required =
                        usize::from(u16::from_be_bytes([self.response[2], self.response[3]]));
                    assert!((8..=self.response.len()).contains(&self.required));
                }
                if self.received == self.required {
                    assert_eq!(&self.response[4..7], &[2, 0xf0, 0x80]);
                    Ok(ReceiveStatus::EndOfStream)
                } else {
                    Ok(ReceiveStatus::WouldBlock)
                }
            }
            ReceiveStatus::WouldBlock => Ok(ReceiveStatus::WouldBlock),
            ReceiveStatus::EndOfStream => panic!("Peer closed before its reply was withheld"),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.calls += 1;
        let status = self.stream.transmit(input)?;
        if let TransmitStatus::Data(count) = status {
            let end = self.transmitted.checked_add(count).unwrap();
            self.request[self.transmitted..end].copy_from_slice(&input[..count]);
            self.transmitted = end;
        }
        Ok(status)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        panic!("No implicit shutdown after lost acknowledgement")
    }
}

fn mms_payload(packet: &[u8]) -> &[u8] {
    let (data, tail) = decode_data_packet(packet).unwrap();
    assert!(tail.is_empty() && data.end_of_tsd);
    assert!(data.user_data.starts_with(&[1, 0, 1, 0]));
    let spdu = decode_spdu(&data.user_data[2..]).unwrap();
    let session = decode_session_data(&spdu).unwrap();
    assert!(session.enclosure.is_none());
    decode_presentation_data(session.user_information)
        .unwrap()
        .single_asn1_type
}

#[allow(
    clippy::too_many_lines,
    reason = "Lost original acknowledgement, local fencing and explicit independent reconciliation form one acceptance workflow"
)]
pub(super) fn exercise(
    mut original: CallerSettingGroupSession<'_, '_, '_, '_, '_>,
    original_stream: &mut StdTcpStream,
    ctx: OperationContext<'_>,
    address: std::net::SocketAddr,
    mode: &str,
) {
    let commit = mode.ends_with("confirm-ack");
    let aggregate = mode.starts_with("aggregate-");
    let id = if commit {
        original.begin_confirm::<Infallible>(ctx.now_ms()).unwrap()
    } else {
        original
            .begin_release::<Infallible>(ctx.now_ms(), ctx.deadline_ms())
            .unwrap()
    };
    let mut lost = LostReply {
        stream: original_stream,
        response: [0; 4096],
        received: 0,
        required: 4,
        request: [0; 4096],
        transmitted: 0,
        calls: 0,
    };
    loop {
        ctx.checkpoint().unwrap();
        let turn = original.poll_next(&mut lost, ctx).unwrap();
        assert!(
            turn.event.is_none(),
            "No acknowledgement reaches the original session"
        );
        if turn.io.receive == Some(TpktReceiveStatus::EndOfStream) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(lost.received, lost.required);
    assert_eq!(&lost.request[..2], &[3, 0]);
    assert_eq!(
        usize::from(u16::from_be_bytes([lost.request[2], lost.request[3]])),
        lost.transmitted
    );
    let (ack_id, results) = openiec61850_mms::variable_access::decode_write_response_borrowed(
        mms_payload(&lost.response[..lost.received]),
    )
    .unwrap();
    assert_eq!(ack_id, id);
    assert_eq!(results.iter().len(), 1);
    assert_eq!(results.iter().next(), Some(WriteResult::Success));
    let calls = lost.calls;
    assert_eq!(original.recovery().phase, CallerSettingGroupPhase::Failed);
    assert_eq!(original.recovery().pending, Some(id));
    assert!(original.recovery().selection_possible && original.recovery().staged_possible);
    assert_eq!(original.recovery().confirmation_possible, commit);
    assert!(!original.recovery().confirmed);
    assert!(original.poll_next(&mut lost, ctx).is_err());
    original.abandon::<Infallible>().unwrap();
    assert_eq!(lost.calls, calls, "No implicit I/O or command replay");
    let (client, recovery) = original.into_parts();
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(recovery.pending, None);
    assert!(recovery.selection_possible && recovery.staged_possible);
    assert_eq!(recovery.confirmation_possible, commit);
    assert!(!recovery.confirmed);

    // This is a new association, explicitly selected by the application. The old socket
    // remains connected; neither disconnect cleanup nor lease expiry explains EditSG=0.
    let mut stream = StdTcpStream::connect(address, ctx).unwrap();
    macro_rules! wait {
        ($client:expr, $expected:pat) => {
            loop {
                ctx.checkpoint().unwrap();
                let turn = $client.poll_next(&mut stream, ctx).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, $expected), "Unexpected event: {event:?}");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut runner = client_with_deadline(&mut storage, &mut upper, true, ctx.deadline_ms());
    runner
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    wait!(runner, BorrowedMmsEvent::Associated { .. });
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        runner,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0; 512];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut replacement = CallerSettingGroupSession::new(
        client,
        CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
        1,
        true,
        1,
        ctx.deadline_ms(),
    )
    .unwrap();
    for expected in [
        CallerSettingGroupPhase::Selecting,
        CallerSettingGroupPhase::VerifyingSelection,
        CallerSettingGroupPhase::Editing,
    ] {
        replacement.advance::<Infallible>(ctx.now_ms()).unwrap();
        wait!(replacement, BorrowedMmsEvent::Data(_));
        assert_eq!(
            replacement
                .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                .unwrap(),
            expected
        );
        if expected == CallerSettingGroupPhase::Selecting {
            assert_eq!(replacement.recovery().status.unwrap().edit_group, 0);
        }
    }
    replacement
        .begin_read::<Infallible>(
            ctx.now_ms(),
            "PeerLD0/LLN0.Setting.setVal",
            CallerSettingValueClass::Editing,
            None,
        )
        .unwrap();
    wait!(replacement, BorrowedMmsEvent::Data(_));
    assert!(
        replacement
            .accept_read::<Infallible, _>(
                ctx.now_ms(),
                MmsResponseLimits::default(),
                None,
                |value| value == BorrowedData::Integer(if commit && !aggregate { 33 } else { 11 })
            )
            .unwrap()
    );
    if aggregate {
        use openiec61850_mms::data::BorrowedDataValues;
        let vector = if commit {
            [
                BorrowedData::Integer(31),
                BorrowedData::Integer(77),
                BorrowedData::Integer(33),
            ]
        } else {
            [
                BorrowedData::Integer(11),
                BorrowedData::Integer(12),
                BorrowedData::Integer(13),
            ]
        };
        let profile = [
            BorrowedData::Integer(if commit { 8 } else { 5 }),
            BorrowedData::Boolean(false),
        ];
        for (reference, expected) in [
            (
                "PeerLD0/LLN0.Vector.setVal",
                BorrowedData::Array(BorrowedDataValues::from_slice(&vector)),
            ),
            (
                "PeerLD0/LLN0.Profile.setVal",
                BorrowedData::Structure(BorrowedDataValues::from_slice(&profile)),
            ),
        ] {
            replacement
                .begin_read::<Infallible>(
                    ctx.now_ms(),
                    reference,
                    CallerSettingValueClass::Editing,
                    None,
                )
                .unwrap();
            wait!(replacement, BorrowedMmsEvent::Data(_));
            assert!(
                replacement
                    .accept_read::<Infallible, _>(
                        ctx.now_ms(),
                        MmsResponseLimits::default(),
                        None,
                        |value| value == expected
                    )
                    .unwrap()
            );
        }
    }
    replacement
        .begin_stage::<Infallible>(
            ctx.now_ms(),
            "PeerLD0/LLN0.Setting.setVal",
            None,
            BorrowedData::Integer(44),
        )
        .unwrap();
    wait!(replacement, BorrowedMmsEvent::Data(_));
    replacement
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    replacement
        .begin_confirm::<Infallible>(ctx.now_ms())
        .unwrap();
    wait!(replacement, BorrowedMmsEvent::Data(_));
    replacement
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    replacement.advance::<Infallible>(ctx.now_ms()).unwrap();
    wait!(replacement, BorrowedMmsEvent::Data(_));
    assert_eq!(
        replacement
            .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
            .unwrap(),
        CallerSettingGroupPhase::Complete
    );
    let (_, recovered) = replacement.into_parts();
    assert!(recovered.confirmed && !recovered.selection_possible);
    // The old uncertainty record is deliberately not rewritten by observations on another association.
    assert!(!recovery.confirmed && recovery.selection_possible);
    assert_eq!(lost.calls, calls);
}
