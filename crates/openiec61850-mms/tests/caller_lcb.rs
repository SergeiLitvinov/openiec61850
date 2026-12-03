//! Project-authored canonical LG expectations on the original fragmented association.
#![allow(
    dead_code,
    reason = "Shared complete association fixture includes unrelated helpers"
)]
include!("support/borrowed_mms.rs");
#[cfg(feature = "std")]
#[path = "caller_lcb/peer.rs"]
mod peer;
use core::cell::Cell;
use openiec61850_mms::{
    CallerIedClient,
    caller_ied::{lcb::*, rcb::TriggerOptions, settings::*},
    data::BorrowedData,
    variable_access::*,
};
struct Guard(Cell<bool>);
const EVIDENCE: CallerSettingEngineeringEvidence = CallerSettingEngineeringEvidence {
    association_epoch: 4,
    model_version: 8,
};
impl CallerSettingEngineeringGuard for Guard {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        self.0.get().then_some(EVIDENCE)
    }
}
fn profile() -> CallerLcbProfile {
    CallerLcbProfile {
        edition: CallerLcbEdition::TwoOne,
        metadata: false,
        maximum_entry_id: 8,
        time_octets: 6,
        optional_unsupported: None,
    }
}
fn config() -> CallerLcbConfig<'static> {
    CallerLcbConfig {
        data_set: "LD/LLN0$values",
        log_reference: "LD/LLN0$journal",
        triggers: TriggerOptions::from_wire(0x44).unwrap(),
        period: 250,
    }
}
struct TransmitOnly(Wire);
impl ByteStream for TransmitOnly {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        self.0.peer_metadata()
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        Ok(ReceiveStatus::WouldBlock)
    }
    fn transmit(&mut self, b: &[u8]) -> Result<TransmitStatus, Infallible> {
        self.0.transmit(b)
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
fn exchange(
    session: &mut CallerLcbSession<'_, '_, '_, '_, '_>,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    enabled: bool,
    write: bool,
) {
    let mut capture = TransmitOnly(Wire {
        chunk: 1,
        ..Default::default()
    });
    for _ in 0..4096 {
        let turn = session.poll_next(&mut capture, context()).unwrap();
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(bytes) = event(peer, &mut capture.0) else {
        panic!()
    };
    let mut output = [0; 512];
    let n = if write {
        let (actual, q) = decode_write_request_borrowed(bytes).unwrap();
        assert_eq!(actual, id);
        assert!(matches!(q.values.iter().next(),Some(BorrowedData::Boolean(v)) if v==enabled));
        encode_write_response_into(id, &[WriteResult::Success], &mut output).unwrap()
    } else {
        let (actual, q) = decode_read_request_borrowed(bytes).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(v) = q.variables else {
            panic!()
        };
        assert_eq!(v.len(), 5);
        let ok = BorrowedAccessResult::Success;
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[
                ok(BorrowedData::Boolean(enabled)),
                ok(BorrowedData::VisibleString(b"LD/LLN0$values")),
                ok(BorrowedData::VisibleString(b"LD/LLN0$journal")),
                ok(BorrowedData::BitString(openiec61850_mms::BitString {
                    unused_bits: 2,
                    bytes: &[0x44],
                })),
                ok(BorrowedData::Unsigned(250)),
            ]),
            &mut output,
        )
        .unwrap()
    };
    peer.queue_data::<Infallible>(&output[..n]).unwrap();
    let mut reply = drain(peer, 1);
    let mut complete = false;
    for _ in 0..4096 {
        if matches!(
            session.poll_next(&mut reply, context()).unwrap().event,
            Some(BorrowedMmsEvent::Data(_))
        ) {
            complete = true;
            break;
        }
    }
    assert!(complete);
    let accepted = session
        .accept::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(accepted.response.invoke_id, id);
    if !write {
        let obs = accepted.observations().unwrap();
        assert!(
            matches!(obs.field(CallerLcbAttribute::Enabled),CallerLcbField::Value(v) if matches!(v.data(),BorrowedData::Boolean(x) if x==enabled))
        );
        assert!(matches!(
            obs.field(CallerLcbAttribute::NewEntry),
            CallerLcbField::NotRequested
        ));
    }
}
#[test]
fn original_rust_client_requires_explicit_disable_readback_enable_and_source_lease() {
    for stop in 0..3 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0; 64];
        let caller = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let guard = Guard(Cell::new(true));
        let mut session = match CallerLcbSession::new(
            caller,
            CallerLcbReference::new("LD", "LLN0", "events").unwrap(),
            profile(),
            config(),
            CallerSettingEngineeringBinding::new(&guard, EVIDENCE),
            50,
        ) {
            Ok(s) => s,
            Err(e) => panic!("{:?}", e.reason),
        };
        let id = session.next::<Infallible>(1).unwrap();
        exchange(&mut session, &mut right, id, true, false);
        assert_eq!(
            session.command(CallerLcbCommand::Configure, 1),
            Err(CallerLcbError::Enabled)
        );
        session.command(CallerLcbCommand::Disable, 1).unwrap();
        let id = session.next::<Infallible>(1).unwrap();
        assert_eq!(
            (
                session.progress().admitted,
                session.progress().wire_started,
                session.progress().uncertain
            ),
            (32, 0, 32)
        );
        if stop != 0 {
            if stop == 1 {
                guard.0.set(false);
                let mut wire = Wire {
                    chunk: 1,
                    ..Default::default()
                };
                assert!(session.poll_next(&mut wire, context()).is_err());
                assert_eq!(wire.bytes, [] as [u8; 0]);
                assert_eq!(session.progress().failure, Some(CallerLcbError::Source));
            }
            session.cancel::<Infallible>().unwrap();
            let (caller, p) = session.into_recovery();
            assert_eq!((p.pending, p.uncertain, p.wire_started), (None, 32, 0));
            assert_eq!(caller.mms().pending_count(), 0);
            continue;
        }
        exchange(&mut session, &mut right, id, false, true);
        assert_eq!(session.progress().phase, CallerLcbPhase::VerifyDisable);
        let id = session.next::<Infallible>(1).unwrap();
        exchange(&mut session, &mut right, id, false, false);
        session.command(CallerLcbCommand::Enable, 1).unwrap();
        let id = session.next::<Infallible>(1).unwrap();
        exchange(&mut session, &mut right, id, true, true);
        let id = session.next::<Infallible>(1).unwrap();
        exchange(&mut session, &mut right, id, true, false);
        session.command(CallerLcbCommand::Finish, 1).unwrap();
        let (caller, p) = session.into_recovery();
        assert_eq!(
            (p.phase, p.acknowledged, p.succeeded, p.uncertain),
            (CallerLcbPhase::Complete, 48, 48, 0)
        );
        assert_eq!(caller.mms().pending_count(), 0);
    }
}
#[test]
fn typed_profile_rejects_wrong_metadata_width_and_retains_opaque_bytes() {
    let p = profile();
    for width in [4, 6] {
        let selected = CallerLcbProfile {
            time_octets: width,
            ..p
        };
        for attribute in [CallerLcbAttribute::OldTime, CallerLcbAttribute::NewTime] {
            let last_millisecond = [0x05, 0x26, 0x5b, 0xff, 0xff, 0xff];
            let overflow = [0x05, 0x26, 0x5c, 0, 0, 0];
            assert!(
                CallerLcbValue::read(
                    attribute,
                    BorrowedData::BinaryTime(&last_millisecond[..width]),
                    selected
                )
                .is_ok()
            );
            assert_eq!(
                CallerLcbValue::read(
                    attribute,
                    BorrowedData::BinaryTime(&overflow[..width]),
                    selected
                )
                .unwrap_err(),
                CallerLcbError::Value
            );
        }
    }
    assert!(
        CallerLcbValue::read(
            CallerLcbAttribute::OldTime,
            BorrowedData::BinaryTime(&[0; 4]),
            p
        )
        .is_err()
    );
    let value = CallerLcbValue::read(
        CallerLcbAttribute::OldEntry,
        BorrowedData::OctetString(b"opaque"),
        p,
    )
    .unwrap();
    assert!(matches!(value.data(), BorrowedData::OctetString(b"opaque")));
    assert!(CallerLcbValue::write(CallerLcbAttribute::NewEntry, value.data(), p).is_err());
    assert!(
        CallerLcbValue::read(
            CallerLcbAttribute::Triggers,
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 2,
                bytes: &[0xff]
            }),
            p
        )
        .is_err()
    );
}
