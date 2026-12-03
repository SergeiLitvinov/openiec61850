//! Local drain distinguishes passive views from actual queued/undispatched protocol work.
use super::*;
#[path = "engineering/publication.rs"]
mod publication;
struct TxOnly(Wire);
impl ByteStream for TxOnly {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        self.0.peer_metadata()
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        panic!("TX-only pump must not receive");
    }
    fn transmit(&mut self, data: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.0.transmit(data)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
#[test]
fn local_engineering_lease_blocks_partial_transmit_receive_and_original_decisions() {
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        assert!(!right.drain_state().associated);
        connect(&mut left, &mut right, true);
        assert!(left.engineering_lease().unwrap().state().is_drained());
        assert!(right.engineering_lease().unwrap().state().is_drained());
        right.queue_data::<Infallible>(&[0xa3, 0]).unwrap();
        assert!(!right.drain_state().lower_drained);
        let mut output = TxOnly(Wire {
            chunk: 1,
            ..Default::default()
        });
        right.drain_transmit(&mut output, context()).unwrap();
        assert!(right.engineering_lease().is_err());
        for _ in 0..8192 {
            if right.drain_transmit(&mut output, context()).unwrap() == TpktTransmitStatus::Idle {
                break;
            }
        }
        assert!(right.engineering_lease().unwrap().state().is_drained());
        assert_ne!(output.0.bytes, [] as [u8; 0]);
        left.queue_identify::<Infallible>(7, 50).unwrap();
        assert_eq!(left.drain_state().outgoing, 1);
        let mut request = drain(&mut left, 1);
        right
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(&mut request, context())
            .unwrap();
        assert!(right.engineering_lease().is_err());
        assert!(matches!(
            event(&mut right, &mut request),
            BorrowedMmsEvent::Data(_)
        ));
        let state = right.engineering_lease().err().unwrap();
        assert!(state.lower_drained && state.server_decision);
        let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
            let id = decode_confirmed_request(input).unwrap().invoke_id;
            Ok(encode_identify_response_into(
                id,
                IdentifyResponse {
                    vendor_name: b"v",
                    model_name: b"m",
                    revision: b"r",
                },
                output,
            )
            .unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        assert!(!right.drain_state().server_decision);
        assert!(!right.drain_state().lower_drained);
        let mut reply = drain(&mut right, 1);
        assert!(right.engineering_lease().unwrap().state().is_drained());
        assert!(matches!(
            event(&mut left, &mut reply),
            BorrowedMmsEvent::Data(_)
        ));
        assert!(left.engineering_lease().is_err());
        left.accept_received_identify_response::<Infallible>(1)
            .unwrap();
        assert!(left.engineering_lease().unwrap().state().is_drained());
    }
}
