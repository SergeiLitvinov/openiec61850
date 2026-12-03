//! Correlated negatives and unrelated valid replies at the repeated-type boundary.
use super::*;
use crate::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, RejectPdu, RejectReason, ServiceError, encode_confirmed_error,
    encode_reject,
};

fn response(id: u32, mode: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    if mode == 1 {
        encode_reject(
            RejectPdu {
                original_invoke_id: Some(id),
                reason: RejectReason {
                    pdu_type: 1,
                    value: 1,
                },
            },
            &mut bytes,
        )
        .unwrap();
    } else if mode == 3 {
        type_description::encode_response(
            id + 100,
            &VariableAttributes {
                deletable: false,
                description: kind(0, false, false, false),
            },
            TypeLimits::default(),
            &mut bytes,
        )
        .unwrap();
    } else {
        encode_confirmed_error(
            ConfirmedErrorPdu {
                invoke_id: if mode == 2 { id + 100 } else { id },
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass { class: 7, value: 3 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            &mut bytes,
        )
        .unwrap();
    }
    bytes
}
#[test]
fn second_pass_preserves_negative_class_and_rejects_foreign_reply_ownership() {
    for mode in 0..4 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .unwrap();
        let mut directories = 0;
        for _ in 0..3 {
            let wire = request(&mut snapshot, &mut client, &mut server);
            answer(&mut server, &wire, &mut directories, false, false);
        }
        let wire = request(&mut snapshot, &mut client, &mut server);
        let (id, _) = type_description::decode_request(&wire, TypeLimits::default()).unwrap();
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&response(id, mode))
            .unwrap();
        for _ in 0..20000 {
            server.pump(context(), 1).unwrap();
            match snapshot.poll(&mut client, context(), 1) {
                Err(_) => break,
                Ok(DataSetSchemaEvent::Complete(_)) => {
                    panic!("negative/foreign reply published a schema")
                }
                Ok(_) => {}
            }
        }
        let d = snapshot.diagnostic().unwrap();
        assert_eq!(d.stage, ProjectionStage::MemberTypeAfter);
        assert_eq!(d.detail.member, Some(0));
        assert_eq!(
            d.reason,
            match mode {
                0 => ProjectionReason::PeerService,
                1 => ProjectionReason::PeerReject,
                _ => ProjectionReason::Protocol,
            }
        );
        if mode < 2 {
            assert_eq!(d.detail.peer_category, Some(if mode == 0 { 7 } else { 1 }));
            assert_eq!(d.detail.peer_code, Some(if mode == 0 { 3 } else { 1 }));
        }
        assert_eq!(client.state() == MmsClientState::Ready, mode < 2);
        assert_eq!(stats.drops.get(), usize::from(mode >= 2));
        assert!(snapshot.poll(&mut client, context(), 1).is_err());
    }
}
