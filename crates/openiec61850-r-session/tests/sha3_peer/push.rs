//! Certificate-authenticated GDOI with an independent push-capable authority.
use super::*;
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits, RoutedRole, RoutedService},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use std::io::Read;
const SCL: &str = include_str!("routed.scd");
fn document(xml: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}

pub(super) fn delivered(input: &mut impl Read, receipt: u64) -> ScheduledTrafficKey<Delivered> {
    let mut bytes = [0; 44];
    input
        .read_exact(&mut bytes)
        .expect("GDOI member did not deliver a TEK");
    let word = |n| u32::from_be_bytes(bytes[n..n + 4].try_into().unwrap());
    ScheduledTrafficKey::new(
        Delivered {
            spi: word(0),
            secret: bytes[12..].try_into().unwrap(),
        },
        receipt,
        word(4),
        word(8),
    )
    .unwrap()
}

fn switch(
    sender: &mut SessionSender<'_>,
    receiver: &mut SessionReceiver,
    header: SessionHeader,
    tx: &Delivered,
    rx: &Delivered,
    generation: u8,
) {
    sender
        .rekey(
            SessionHeader {
                key_id: tx.spi,
                ..header
            },
            [generation; 8],
        )
        .unwrap();
    receiver
        .rekey(
            ReplayScope {
                key_id: rx.spi,
                generation: u64::from(generation),
                ..receiver.scope()
            },
            PROFILE,
        )
        .unwrap();
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn exercise(kind: SessionKind, stream: &str) {
    let mut child = Command::new(std::env::var_os("OPENIEC_SIGMA_PUSH_PEER").unwrap())
        .arg(stream)
        .arg("rollover")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdout.take().unwrap();
    let mut control = child.stdin.take().unwrap();
    let tx1 = delivered(&mut input, 0);
    let tx2 = delivered(&mut input, 0);
    let rx1 = delivered(&mut input, 0);
    let rx2 = delivered(&mut input, 0);
    let graph = document(SCL);
    let floors = graph
        .routed_group_floors::<2>(
            "subscriber",
            RoutedRole::Subscriber,
            Default::default(),
            |_| Some(0),
        )
        .unwrap();
    let service = if kind == SessionKind::Goose {
        RoutedService::Goose
    } else {
        RoutedService::SampledValues
    };
    let id = floors
        .iter()
        .find(|(id, _)| id.service == service)
        .unwrap()
        .0;
    assert_eq!(id.data_set, stream);
    assert_eq!(id.destination.octets(), [239, 192, 0, 1]);
    let publishing = graph
        .routed_group_floors::<2>(
            "publisher",
            RoutedRole::Publisher,
            Default::default(),
            |_| Some(0),
        )
        .unwrap();
    let mut publisher = GroupKeyProvider::new(publishing).unwrap();
    publisher.install(&id, 1, tx1, Some(tx2)).unwrap();
    let mut keys = GroupKeyProvider::new(floors).unwrap();
    keys.install(&id, 1, rx1, Some(rx2)).unwrap();
    let header = SessionHeader {
        kind,
        sequence: 0,
        key_id: publisher.key_at(&id, 0).unwrap().spi,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let scope = ReplayScope {
        source: 1,
        generation: 1,
        key_id: keys.key_at(&id, 0).unwrap().spi,
    };
    let mut storage = [0; 1024];
    let wire = SessionWireProfile::PINNED_RECEIVER;
    let mut sender = SessionSender::with_profile(header, [1; 8], wire, &mut storage);
    let mut receiver =
        SessionReceiver::new(kind, scope, PROFILE, wire, SessionLimits::default()).unwrap();
    let mut link = Link::new();
    let mut frame = [0; 256];
    let payload = application_frame(kind, 1, &mut frame);

    let initial = publish(
        &mut link,
        &mut sender,
        publisher.key_at(&id, 49_999).unwrap(),
        payload,
    );
    link.admit(
        &initial,
        &mut receiver,
        keys.key_at(&id, 49_999).unwrap(),
        payload,
        0,
    )
    .unwrap();

    control.write_all(b"activate\n").unwrap();
    let rotation = read_push(&mut input);
    let rotation = openiec61850_r_session::gdoi::PushEnvelope::parse(&rotation).unwrap();
    let tx = publisher.key_at(&id, 50_000).unwrap();
    let rx = keys.key_at(&id, 50_000).unwrap();
    assert_ne!(tx.spi, header.key_id);
    switch(&mut sender, &mut receiver, header, tx, rx, 2);
    let before_revoke = publish(&mut link, &mut sender, tx, payload);
    link.admit(&before_revoke, &mut receiver, rx, payload, 0)
        .unwrap();
    sender
        .prepare(
            &[payload],
            &tx.key(),
            SessionLimits::default(),
            &mut [0; 1024],
        )
        .unwrap();
    let late = sender.pending().unwrap().to_vec();
    control.write_all(b"revoke\n").unwrap();
    let withdrawal = read_push(&mut input);
    let withdrawal = openiec61850_r_session::gdoi::PushEnvelope::parse(&withdrawal).unwrap();
    assert_ne!(withdrawal.rekey_spi(), rotation.rekey_spi());
    let replacement_tx = delivered(&mut input, 50_000);
    let replacement_rx = delivered(&mut input, 50_000);
    let retired_spi = tx.spi;
    keys.withdraw(&id, 2).unwrap();
    assert!(keys.key_at(&id, 50_000).is_none());
    keys.install(&id, 3, replacement_rx, None).unwrap();
    let fresh_rx = keys.key_at(&id, 50_000).unwrap();

    sender.revoke();
    receiver.revoke();
    verify_sender_withdrawn(&mut sender, &mut link.tx, tx, payload);
    publisher.withdraw(&id, 2).unwrap();
    publisher.install(&id, 3, replacement_tx, None).unwrap();
    let fresh_tx = publisher.key_at(&id, 50_000).unwrap();
    assert_ne!(fresh_tx.spi, retired_spi);
    switch(&mut sender, &mut receiver, header, fresh_tx, fresh_rx, 3);
    assert_eq!(
        link.admit(&late, &mut receiver, fresh_rx, payload, 1),
        Err(SessionError::Key)
    );
    assert_eq!(
        link.admit(&initial, &mut receiver, fresh_rx, payload, 0),
        Err(SessionError::Key)
    );
    let after = publish(&mut link, &mut sender, fresh_tx, payload);
    link.admit(&after, &mut receiver, fresh_rx, payload, 0)
        .unwrap();
    println!("SIGMA GDOI {stream} certificates activation push revoke PASS");
    let successor_tx = delivered(&mut input, 50_000);
    let successor_rx = delivered(&mut input, 50_000);
    assert!(child.wait().unwrap().success());
    assert_ne!(successor_tx.key_at(50_000).unwrap().secret, fresh_tx.secret);
    publisher.install(&id, 4, successor_tx, None).unwrap();
    let tx = publisher.key_at(&id, 50_000).unwrap();
    let floors = *keys.revisions();
    let mut keys = GroupKeyProvider::new(floors).unwrap();
    assert!(keys.key_at(&id, 50_000).is_none());
    keys.install(&id, 4, successor_rx, None).unwrap();
    let rx = keys.key_at(&id, 50_000).unwrap();

    switch(&mut sender, &mut receiver, header, tx, rx, 4);
    assert!(matches!(
        link.admit(&after, &mut receiver, rx, payload, 0),
        Err(SessionError::Key | SessionError::Authentication)
    ));
    let after_rollover = publish(&mut link, &mut sender, tx, payload);
    link.admit(&after_rollover, &mut receiver, rx, payload, 0)
        .unwrap();
    println!("SIGMA GDOI {stream} retired CA refused and both members re-enrolled PASS");
}

#[test]
#[ignore = "uses the separately pinned certificate and GROUPKEY-PUSH peer"]
fn certificate_activation_push() {
    exercise(SessionKind::Goose, "goose");
    exercise(SessionKind::SampledValues, "sv");
}

pub(super) fn read_push(input: &mut impl std::io::Read) -> Vec<u8> {
    let mut len = [0; 2];
    input.read_exact(&mut len).unwrap();
    let mut packet = vec![0; usize::from(u16::from_be_bytes(len))];
    input.read_exact(&mut packet).unwrap();
    packet
}

#[test]
fn scl_group_policy_refusals() {
    let limits = Default::default();
    let graph = document(SCL);
    let resolve = |ied, role| graph.routed_group_floors::<2>(ied, role, limits, |_| Some(0));
    assert!(resolve("publisher", RoutedRole::Subscriber).is_err());
    assert!(resolve("subscriber", RoutedRole::Publisher).is_err());
    assert!(
        graph
            .routed_group_floors::<1>("subscriber", RoutedRole::Subscriber, limits, |_| Some(0))
            .is_err()
    );
    assert!(
        graph
            .routed_group_floors::<2>("subscriber", RoutedRole::Subscriber, limits, |_| None)
            .is_err()
    );
    for xml in [
        SCL.replace("239.192.0.1", "192.0.2.1"),
        SCL.replace(">subscriber</IEDName>", ">missing</IEDName>"),
        SCL.replace("srcCBName=\"sv\"", "srcCBName=\"absent\""),
        SCL.replace(
            "smvID=\"stream\"/>",
            "smvID=\"stream\"><IEDName>publisher</IEDName></SampledValueControl>",
        ),
    ] {
        assert!(document(&xml).routed_groups(limits).is_err());
    }
    let l2 = document(&SCL.replace(
        "<P type=\"IP\">239.192.0.1</P>",
        "<P type=\"APPID\">1001</P>",
    ));
    assert!(l2.routed_groups(limits).unwrap().is_empty());
}
