//! Shared SCL/model paths for explicit curves/manual timing, not normative timing tables.
use super::*;

fn control(document: &EngineeringDocument) -> usize {
    document
        .controls
        .iter()
        .position(|c| c.kind == ControlBlockKind::Goose)
        .unwrap()
}
fn policy() -> GoosePublisherConfig {
    GoosePublisherConfig {
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        time_allowed_to_live_multiplier: 3,
        ..Default::default()
    }
}
fn change(model: &mut FixedMmsModel) {
    let reference = openiec61850_mms::data_reference::DataReference::parse(
        "TestIEDLD0/LLN0.Mod.stVal",
        "ST".parse().unwrap(),
        255,
    )
    .unwrap();
    model
        .update_local(
            &VariableSpecification {
                name: reference.object_name(),
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
}
#[test]
fn explicit_curve_uses_original_data_timestamp_enable_and_injection_transaction() {
    let (document, mut model) = fixture();
    let first_utc = [0, 0, 0, 1, 0, 0, 0, 0];
    let changed_utc = [0, 0, 0, 2, 0, 0, 0, 0];
    model.set_utc_time(first_utc);
    let mut publisher = SclGoosePublisher::from_scl_with_curve(
        &mut model,
        &document,
        control(&document),
        policy(),
        0,
        [3, 11, 2, 50],
    )
    .unwrap();
    let mut port = Port {
        reject_next: true,
        frames: Vec::new(),
    };
    assert!(!publisher.publish_to(&model, SOURCE, 0, &mut port).unwrap());
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(publisher.publish_to(&model, SOURCE, 0, &mut port).is_err());
    for (seq, now, ttl) in [(0, 0, 9), (1, 3, 33), (2, 14, 6)] {
        assert!(
            publisher
                .publish_to(&model, SOURCE, now, &mut port)
                .unwrap()
        );
        let pdu = apdu::decode_goose_apdu(
            payload(port.frames.last().unwrap(), ethernet::GOOSE_ETHERTYPE, 1),
            ApduLimits::default(),
        )
        .unwrap();
        assert_eq!(
            (
                pdu.state_number,
                pdu.sequence_number,
                pdu.time_allowed_to_live_ms
            ),
            (1, seq, ttl)
        );
        assert_eq!(*pdu.timestamp, first_utc);
        model.set_utc_time(changed_utc); // retransmissions retain the state-change timestamp
    }
    change(&mut model);
    port.reject_next = true;
    assert!(publisher.publish_to(&model, SOURCE, 15, &mut port).is_err());
    assert!(publisher.publish_to(&model, SOURCE, 15, &mut port).unwrap());
    let pdu = apdu::decode_goose_apdu(
        payload(port.frames.last().unwrap(), ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    assert_eq!(
        (
            pdu.state_number,
            pdu.sequence_number,
            pdu.time_allowed_to_live_ms
        ),
        (2, 0, 9)
    );
    assert_eq!(*pdu.timestamp, changed_utc);
    assert_eq!(pdu.all_data, [0x83, 1, 0xff]);
    publisher.set_enabled(&mut model, false).unwrap();
    assert!(publisher.next_frame(&model, SOURCE, 16).unwrap().is_none());
    publisher.set_enabled(&mut model, true).unwrap();
    assert!(publisher.publish_to(&model, SOURCE, 17, &mut port).unwrap());
    let pdu = apdu::decode_goose_apdu(
        payload(port.frames.last().unwrap(), ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    assert_eq!(
        (
            pdu.state_number,
            pdu.sequence_number,
            pdu.time_allowed_to_live_ms
        ),
        (3, 0, 9)
    );
}

#[test]
fn delayed_poll_reanchors_curve_without_emitting_a_catch_up_burst() {
    let (document, mut model) = fixture();
    let mut publisher = SclGoosePublisher::from_scl_with_curve(
        &mut model,
        &document,
        control(&document),
        policy(),
        0,
        [3, 11, 2, 50],
    )
    .unwrap();
    publisher.set_enabled(&mut model, true).unwrap();
    let mut port = Port {
        reject_next: false,
        frames: Vec::new(),
    };
    assert!(publisher.publish_to(&model, SOURCE, 0, &mut port).unwrap());
    port.reject_next = true;
    assert!(
        publisher
            .publish_to(&model, SOURCE, 100, &mut port)
            .is_err()
    );
    assert_eq!(port.frames.len(), 1);
    for (now, seq, ttl) in [(101, 1, 33), (112, 2, 6), (114, 3, 150)] {
        assert!(
            publisher
                .publish_to(&model, SOURCE, now, &mut port)
                .unwrap()
        );
        assert!(
            !publisher
                .publish_to(&model, SOURCE, now, &mut port)
                .unwrap()
        );
        let pdu = apdu::decode_goose_apdu(
            payload(port.frames.last().unwrap(), ethernet::GOOSE_ETHERTYPE, 1),
            ApduLimits::default(),
        )
        .unwrap();
        assert_eq!(
            (
                pdu.state_number,
                pdu.sequence_number,
                pdu.time_allowed_to_live_ms
            ),
            (1, seq, ttl)
        );
    }
    assert_eq!(port.frames.len(), 4);
}

#[test]
fn manual_live_model_refusals_and_equal_time_bursts_share_the_same_frame_encoder() {
    let (document, mut model) = fixture();
    let mut publisher =
        SclGoosePublisher::from_scl_manual(&mut model, &document, control(&document), policy(), 0)
            .unwrap();
    assert!(publisher.next_frame(&model, SOURCE, 0).is_err()); // wrong mode even while disabled
    assert!(publisher.next_manual_frame(&model, SOURCE, 0, 0).is_err());
    assert!(
        publisher
            .next_manual_frame(&model, SOURCE, 0, 7)
            .unwrap()
            .is_none()
    );
    publisher.set_enabled(&mut model, true).unwrap();
    let mut port = Port {
        reject_next: true,
        frames: Vec::new(),
    };
    assert!(
        publisher
            .publish_manual_to(&model, SOURCE, 0, 7, &mut port)
            .is_err()
    );
    for (seq, ttl) in [(0, 7), (1, 19)] {
        assert!(
            publisher
                .publish_manual_to(&model, SOURCE, 0, ttl, &mut port)
                .unwrap()
        );
        let pdu = apdu::decode_goose_apdu(
            payload(port.frames.last().unwrap(), ethernet::GOOSE_ETHERTYPE, 1),
            ApduLimits::default(),
        )
        .unwrap();
        assert_eq!(
            (
                pdu.state_number,
                pdu.sequence_number,
                pdu.time_allowed_to_live_ms
            ),
            (1, seq, ttl)
        );
    }
    change(&mut model);
    let frame = publisher
        .next_manual_frame(&model, SOURCE, 1, 3)
        .unwrap()
        .unwrap();
    let pdu = apdu::decode_goose_apdu(
        payload(&frame, ethernet::GOOSE_ETHERTYPE, 1),
        ApduLimits::default(),
    )
    .unwrap();
    assert_eq!(
        (
            pdu.state_number,
            pdu.sequence_number,
            pdu.time_allowed_to_live_ms
        ),
        (2, 0, 3)
    );
    assert!(publisher.next_manual_frame(&model, SOURCE, 0, 3).is_err());
    let frame = publisher
        .next_manual_frame(&model, SOURCE, 1, 3)
        .unwrap()
        .unwrap();
    assert_eq!(
        apdu::decode_goose_apdu(
            payload(&frame, ethernet::GOOSE_ETHERTYPE, 1),
            ApduLimits::default()
        )
        .unwrap()
        .sequence_number,
        1
    );
}

#[test]
fn not_due_poll_keeps_clock_and_wrong_mode_does_not_advance_it() {
    let (document, mut model) = fixture();
    let mut publisher = SclGoosePublisher::from_scl_with_curve(
        &mut model,
        &document,
        control(&document),
        policy(),
        0,
        [10],
    )
    .unwrap();
    publisher.set_enabled(&mut model, true).unwrap();
    publisher.next_frame(&model, SOURCE, 0).unwrap().unwrap();
    assert!(publisher.next_manual_frame(&model, SOURCE, 9, 7).is_err());
    assert!(publisher.next_frame(&model, SOURCE, 8).unwrap().is_none());
    assert!(publisher.next_frame(&model, SOURCE, 7).is_err());
    assert!(publisher.next_frame(&model, SOURCE, 10).unwrap().is_some());
}

#[test]
fn invalid_curve_and_revision_refuse_before_installation() {
    let (document, mut model) = fixture();
    assert!(
        SclGoosePublisher::from_scl_with_curve(
            &mut model,
            &document,
            control(&document),
            policy(),
            0,
            []
        )
        .is_err()
    );
    assert!(
        SclGoosePublisher::from_scl_with_curve(
            &mut model,
            &document,
            control(&document),
            policy(),
            0,
            [0]
        )
        .is_err()
    );
    let mut wrong = policy();
    wrong.configuration_revision = 2;
    assert!(
        SclGoosePublisher::from_scl_manual(&mut model, &document, control(&document), wrong, 0)
            .is_err()
    );
    // A refused constructor must not leave a partially installed enable/data-set binding.
    let valid =
        SclGoosePublisher::from_scl_manual(&mut model, &document, control(&document), policy(), 0)
            .unwrap();
    assert!(!valid.binding.enabled(&model));
}
