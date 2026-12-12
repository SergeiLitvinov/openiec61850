//! Project-authored interoperability fixtures. Regenerate with tests/interop/check-l2-mac.py.
#![cfg(feature = "rustcrypto")]
use openiec61850_ethernet::apdu::{self, SvNumericEncoding::BerInteger};
use openiec61850_r_session::{
    Encryption, SecurityProfile, Signature, l2::Stream, rustcrypto::RustCryptoKey,
};

fn packet(line: &str) -> Vec<u8> {
    (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn independent_packets_and_strict_rejection() {
    let nonce = core::array::from_fn(|i| u8::try_from(i).unwrap());
    for (i, line) in include_str!("l2.hex").lines().enumerate() {
        let expected = packet(line);
        let sig = [
            Signature::HmacSha256_128,
            Signature::HmacSha256_256,
            Signature::AesGmac128,
            Signature::AesGmac128,
        ][i];
        let profile = SecurityProfile {
            encryption: Encryption::None,
            signature: sig,
        };
        let len = if i % 2 == 0 { 16u8 } else { 32 };
        let secret = vec![len + u8::from(i >= 2); if i >= 2 { usize::from(len) } else { 32 }];
        let key = RustCryptoKey::new(0x0102_0304, profile, &secret).unwrap();
        let other = RustCryptoKey::new(0x0102_0304, profile, &[99; 32]).unwrap();
        let stream = Stream {
            ether_type: if i % 2 == 0 { 0x88b8 } else { 0x88ba },
            app_id: 0x1234,
            current_key_time: 0x6700_0000,
        };
        let message = stream.verify(&key, &expected).unwrap();
        assert_eq!(message.next_key_seconds, -1);
        assert!(stream.verify(&other, &expected).is_err());
        let mut output = [0; 1502];
        let iv = (i >= 2).then_some(&nonce);
        let size = stream
            .protect(&key, -1, iv, message.apdu, &mut output)
            .unwrap();
        assert_eq!(&output[..size], expected);
        assert!(
            stream
                .protect(&key, -1, iv, message.apdu, &mut output[..size - 1])
                .is_err()
        );
        assert!(
            stream
                .protect(
                    &key,
                    -1,
                    (i < 2).then_some(&nonce),
                    message.apdu,
                    &mut output
                )
                .is_err()
        );
        for pos in 0..size {
            assert!(stream.verify(&key, &expected[..pos]).is_err());
            output[pos] ^= 1;
            assert!(
                stream.verify(&key, &output[..size]).is_err(),
                "packet {i} byte {pos}"
            );
            output[pos] ^= 1;
        }
        assert!(stream.verify(&key, &output[..=size]).is_err());
        if i % 2 == 0 {
            let frame = apdu::decode_goose_apdu(message.apdu, Default::default()).unwrap();
            assert_eq!(frame.control_block_reference, "g");
        } else {
            check_sv(message.apdu);
        }
    }
}

fn check_sv(input: &[u8]) {
    let limits = apdu::ApduLimits::default();
    let (time, pdu) = apdu::decode_timestamped_sv(input, limits, BerInteger).unwrap();
    assert_eq!(time, [0x67, 0, 0, 1, 128, 0, 0, 15]);
    let row = pdu.asdus_with_gm_identity().next().unwrap().unwrap();
    let mut buffer = [0; 128];
    let size = apdu::encode_timestamped_sv(&[row], &time, &mut buffer, limits, BerInteger).unwrap();
    assert_eq!(&buffer[..size], input);
    assert!(apdu::decode_sampled_values_apdu(input, limits).is_err());
    let plain = apdu::encode_sv_clock_asdus(&[row], &mut buffer, limits, BerInteger).unwrap();
    assert!(apdu::decode_timestamped_sv(&buffer[..plain], limits, BerInteger).is_err());
}

#[test]
fn freshness_state_is_atomic_and_ignores_quality_as_a_time_increment() {
    use openiec61850_ethernet::replay::{GooseReplay, SvReplay};
    let mut cases = include_str!("l2.hex").lines().map(packet);
    let g = cases.next().unwrap();
    let mut frame = apdu::decode_goose_apdu(&g[10..48], Default::default()).unwrap();
    let mut goose = GooseReplay::new(Default::default(), 0).unwrap();
    assert!(goose.accept(&frame, 0).is_some());
    assert!(goose.accept(&frame, 0).is_none());
    frame.sequence_number += 1;
    assert!(goose.accept(&frame, 0).is_some());
    frame.state_number += 1;
    frame.sequence_number = 0;
    assert!(goose.accept(&frame, 0).is_none());
    frame.timestamp = &[0, 0, 0, 1, 0, 0, 0, 15];
    assert!(goose.accept(&frame, 0).is_some());
    let sv = cases.next().unwrap();
    let limits = apdu::ApduLimits::default();
    let (time, pdu) = apdu::decode_timestamped_sv(&sv[10..49], limits, BerInteger).unwrap();
    let mut replay = SvReplay::new(Default::default()).unwrap();
    assert!(replay.accept(time, pdu));
    assert!(!replay.accept(time, pdu));
    let mut row = pdu.asdus_with_gm_identity().next().unwrap().unwrap();
    row.asdu.sample_count = 1;
    let mut buf = [0; 160];
    let mut later = time;
    later[6] += 1;
    for rows in [&[row, row][..], &[row][..]] {
        let n = apdu::encode_timestamped_sv(rows, &later, &mut buf, limits, BerInteger).unwrap();
        let (_, batch) = apdu::decode_timestamped_sv(&buf[..n], limits, BerInteger).unwrap();
        let mut quality = time;
        quality[7] += 1;
        assert!(!replay.accept(quality, batch));
        assert_eq!(replay.accept(later, batch), rows.len() == 1);
    }
    assert_eq!(replay.subscriber().accepted_samples(), 2);
}

#[test]
fn vlan_and_untagged_frames_use_the_same_inner_pdu() {
    use openiec61850_ethernet::{decode_application_pdu, decode_ethernet_frame};
    let packet = packet(include_str!("l2.hex").lines().next().unwrap());
    let stream = Stream {
        ether_type: 0x88b8,
        app_id: 0x1234,
        current_key_time: 0x6700_0000,
    };
    let profile = SecurityProfile {
        encryption: Encryption::None,
        signature: Signature::HmacSha256_128,
    };
    let key = RustCryptoKey::new(0x0102_0304, profile, &[16; 32]).unwrap();
    let short = RustCryptoKey::new(0x0102_0304, profile, &[16; 16]).unwrap();
    assert_eq!(
        stream.verify(&short, &packet).err(),
        Some(openiec61850_r_session::SessionError::Key)
    );
    for vlan in [&[][..], &[0x81, 0x00, 0x80, 0x64][..]] {
        let wire = [&[0; 12][..], vlan, &packet].concat();
        let frame = decode_ethernet_frame(&wire, Default::default()).unwrap();
        assert!(decode_application_pdu(frame.payload, 1492).is_err());
        let inner = &wire[wire.len() - frame.payload.len() - 2..];
        let verified = stream.verify(&key, inner).unwrap();
        assert_eq!(verified.apdu, &packet[10..48]);
        assert!(
            (Stream {
                app_id: 7,
                ..stream
            })
            .verify(&key, inner)
            .is_err()
        );
        assert!(
            (Stream {
                current_key_time: 7,
                ..stream
            })
            .verify(&key, inner)
            .is_err()
        );
    }
}

#[test]
fn signed_key_schedule_boundaries_and_capacity() {
    let profile = SecurityProfile {
        encryption: Encryption::None,
        signature: Signature::HmacSha256_256,
    };
    let key = RustCryptoKey::new(0x8000_0000, profile, &[42; 32]).unwrap();
    let mut buffer = [0; 1502];
    let goose = packet(include_str!("l2.hex").lines().next().unwrap());
    for start in [0, 127, 128, u32::MAX] {
        let stream = Stream {
            ether_type: 0x88b8,
            app_id: 1,
            current_key_time: start,
        };
        for next in [i32::MIN, -129, -128, -1, 0, 127, 128, i32::MAX] {
            let n = stream
                .protect(&key, next, None, &goose[10..48], &mut buffer)
                .unwrap();
            assert_eq!(
                stream.verify(&key, &buffer[..n]).unwrap().next_key_seconds,
                next
            );
            let mut short = [0xaa; 32];
            assert!(
                stream
                    .protect(&key, next, None, &goose[10..48], &mut short)
                    .is_err()
            );
            assert_eq!(short, [0xaa; 32]);
        }
        assert!(
            stream
                .protect(&key, 0, None, &[0x61; 1492], &mut buffer)
                .is_err()
        );
    }
}

fn clock(ms: u64) -> openiec61850_r_session::l2::ClockSample {
    openiec61850_r_session::l2::ClockSample {
        utc_ms: ms,
        monotonic_ms: ms,
    }
}

fn grant(id: u32, starts: u32, ends: u32) -> openiec61850_r_session::l2::Grant<'static> {
    let profile = SecurityProfile {
        encryption: Encryption::None,
        signature: Signature::HmacSha256_128,
    };
    let secret = if id == 1 { &[0x42; 32] } else { &[0x43; 32] };
    openiec61850_r_session::l2::Grant {
        key: RustCryptoKey::new(id, profile, secret).unwrap(),
        starts,
        ends,
    }
}

#[test]
fn scheduled_rotation_never_falls_back_and_revocation_survives_floor_restore() {
    use openiec61850_r_session::l2::{ManagedStream, ScheduleError};
    let mut keys = ManagedStream::new(0x88b8, 1, 3, clock(0), 10).unwrap();
    let mut buf = [0xaa; 128];
    let goose = packet(include_str!("l2.hex").lines().next().unwrap());
    let apdu = &goose[10..48];
    keys.install(4, grant(1, 1, 20), Some(grant(2, 4, 8)))
        .unwrap();
    assert!(
        keys.install(5, grant(1, 1, 20), Some(grant(1, 4, 8)))
            .is_err()
    );
    assert_eq!(keys.revision(), 4);
    assert_eq!(
        keys.protect(Some(clock(999)), None, apdu, &mut buf),
        Err(ScheduleError::Grant)
    );
    assert_eq!(buf, [0xaa; 128]);
    for (ms, delay) in [(1000, 3), (3999, 1)] {
        let n = keys.protect(Some(clock(ms)), None, apdu, &mut buf).unwrap();
        assert_eq!(
            keys.verify(Some(clock(ms)), &buf[..n])
                .unwrap()
                .next_key_seconds,
            delay
        );
    }
    let n = keys
        .protect(Some(clock(3999)), None, apdu, &mut buf)
        .unwrap();
    assert!(keys.verify(Some(clock(4000)), &buf[..n]).is_err());
    let n = keys
        .protect(Some(clock(4000)), None, apdu, &mut buf)
        .unwrap();
    assert_eq!(
        keys.verify(Some(clock(7999)), &buf[..n])
            .unwrap()
            .next_key_seconds,
        -1
    );
    assert_eq!(
        keys.verify(Some(clock(8000)), &buf[..n]).err(),
        Some(ScheduleError::Grant)
    );
    keys.install(5, grant(2, 8, 15), None).unwrap();
    keys.withdraw(6).unwrap();
    assert!(
        keys.protect(Some(clock(8001)), None, apdu, &mut buf)
            .is_err()
    );
    let mut restored = ManagedStream::new(0x88b8, 1, keys.revision(), clock(0), 10).unwrap();
    assert!(restored.install(5, grant(2, 8, 15), None).is_err());
}

#[test]
fn clock_loss_regression_and_cumulative_drift_latch_failure() {
    use openiec61850_r_session::l2::{ClockSample, ManagedStream, ScheduleError};
    for bad in [
        None,
        Some(clock(1999)),
        Some(ClockSample {
            utc_ms: 2020,
            monotonic_ms: 2009,
        }),
        Some(ClockSample {
            utc_ms: 2000,
            monotonic_ms: 1990,
        }),
    ] {
        let mut keys = ManagedStream::new(0x88ba, 1, 0, clock(0), 10).unwrap();
        keys.install(1, grant(1, 1, 9), None).unwrap();
        assert!(matches!(
            keys.verify(
                Some(ClockSample {
                    utc_ms: 2000,
                    monotonic_ms: 1991
                }),
                &[]
            ),
            Err(ScheduleError::Packet(_))
        ));
        assert_eq!(keys.verify(bad, &[]).err(), Some(ScheduleError::Clock));
        assert_eq!(
            keys.verify(Some(clock(3000)), &[]).err(),
            Some(ScheduleError::Clock)
        );
        assert!(keys.install(2, grant(2, 3, 6), None).is_err());
        keys.withdraw(3).unwrap();
    }
}

#[cfg(all(feature = "host-l2", any(windows, unix)))]
mod durable {
    use super::{BerInteger, Stream, clock, grant, packet};
    use openiec61850_ethernet::goose::GooseObservation;
    use openiec61850_r_session::l2::durable::{Binding, Delivery, Error, Policy, Receiver, Update};
    use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

    #[test]
    fn host_clock_rechecks_trust() {
        let trusted = std::cell::Cell::new(true);
        let mut read = openiec61850_r_session::l2::durable::host_clock(|| trusted.get());
        assert!(read().is_some());
        trusted.set(false);
        assert!(read().is_none());
    }

    fn install() -> Update<'static> {
        Update::Install(grant(1, 1, 9), None)
    }
    fn sign(binding: &Binding<'_>, revision: u64, update: &Update<'_>) -> [u8; 64] {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let proof: Signature = key
            .sign_prehash(&binding.digest(revision, update).unwrap())
            .unwrap();
        proof.to_bytes().into()
    }
    fn protected(kind: u16, advance: bool) -> Vec<u8> {
        protected_step(kind, u8::from(advance))
    }
    fn protected_step(kind: u16, step: u8) -> Vec<u8> {
        let is_sv = kind == 0x88ba;
        let raw = packet(
            include_str!("l2.hex")
                .lines()
                .nth(usize::from(is_sv))
                .unwrap(),
        );
        let mut apdu = raw[10..48 + usize::from(is_sv)].to_vec();
        if step != 0 {
            if is_sv {
                let time = apdu.windows(4).position(|w| w == [0x67, 0, 0, 1]).unwrap();
                apdu[time + 6] += step;
            }
            let field = if is_sv { 0x82 } else { 0x86 };
            let count = apdu.windows(3).position(|w| w == [field, 1, 0]).unwrap();
            apdu[count + 2] = step;
        }
        let stream = Stream {
            ether_type: kind,
            app_id: 1,
            current_key_time: 1,
        };
        let mut buf = vec![0; 128];
        let len = stream
            .protect(&grant(1, 1, 9).key, -1, None, &apdu, &mut buf)
            .unwrap();
        buf.truncate(len);
        buf
    }
    #[test]
    fn write_failure_prevents_sample_delivery() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let public = key.verifying_key().to_sec1_point(true);
        let binding = || Binding {
            scope: [3; 16],
            app_id: 1,
            authority: public.as_bytes().try_into().unwrap(),
            storage_key: &[4; 32],
            policy: Policy::Sv(Default::default(), BerInteger),
        };
        let path = std::env::temp_dir().join(format!("openiec-l2-lock-{}.db", std::process::id()));
        binding().provision(&path).unwrap();
        let mut rx = Receiver::open(&path, binding(), || Some(clock(2000)), 1, 0, 0).unwrap();
        rx.apply(1, install(), &sign(&binding(), 1, &install()))
            .unwrap();
        let first = protected(0x88ba, false);
        let next = protected(0x88ba, true);
        rx.receive(&first, |_, _| true).unwrap();
        rx.receive(&next, |_, _| true).unwrap();
        assert_eq!(rx.floors().unwrap(), (1, 3));
        drop(rx);
        let mut rx = Receiver::open(&path, binding(), || Some(clock(2000)), 1, 1, 3).unwrap();
        rx.apply(2, install(), &sign(&binding(), 2, &install()))
            .unwrap();
        assert!(matches!(
            rx.receive(&next, |_, _| true),
            Err(Error::Rejected)
        ));
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let third = protected_step(0x88ba, 2);
        assert!(matches!(
            rx.receive(&third, |_, _| true),
            Err(Error::Storage(_))
        ));
        db.execute_batch("ROLLBACK").unwrap();
        assert!(matches!(rx.receive(&third, |_, _| true), Err(Error::State)));
        drop(rx);
        drop(db);
        let mut rx = Receiver::open(&path, binding(), || Some(clock(2000)), 1, 2, 4).unwrap();
        assert_eq!(rx.floors().unwrap(), (2, 4));
        rx.apply(3, install(), &sign(&binding(), 3, &install()))
            .unwrap();
        rx.receive(&third, |_, _| true).unwrap();
        drop(rx);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn signed_restart_and_replay() {
        for kind in [0x88b8, 0x88ba] {
            let key = SigningKey::from_slice(&[7; 32]).unwrap();
            let public = key.verifying_key().to_sec1_point(true);
            let binding = || Binding {
                scope: [9; 16],
                app_id: 1,
                authority: public.as_bytes().try_into().unwrap(),
                storage_key: &[5; 32],
                policy: if kind == 0x88b8 {
                    Policy::Goose(Default::default())
                } else {
                    Policy::Sv(Default::default(), BerInteger)
                },
            };
            let path =
                std::env::temp_dir().join(format!("openiec-l2-{}-{kind}.db", std::process::id()));
            let read = || Some(clock(2000));
            let open = |rev, count| Receiver::open(&path, binding(), read, 1, rev, count);
            assert!(open(0, 0).is_err());
            binding().provision(&path).unwrap();
            assert!(binding().provision(&path).is_err());
            let mut rx = open(0, 0).unwrap();
            let mut stale = open(0, 0).unwrap();
            let proof = sign(&binding(), 1, &install());
            assert!(matches!(
                rx.apply(2, install(), &proof),
                Err(Error::Authority)
            ));
            assert!(
                rx.apply(1, Update::Install(grant(2, 1, 9), None), &proof)
                    .is_err()
            );
            assert!(rx.apply(1, Update::Withdraw, &proof).is_err());
            rx.apply(1, install(), &proof).unwrap();
            assert!(matches!(
                stale.apply(1, install(), &proof),
                Err(Error::State)
            ));
            assert!(stale.floors().is_err());
            drop(stale);
            let first = protected(kind, false);
            assert!(rx.receive(&first, |_, _| false).is_err());
            assert!(rx.receive(&first, |_, now| now.utc_ms == 2000).is_ok());
            let floors = rx.floors().unwrap();
            assert_eq!(floors, (1, 2));
            drop(rx);
            assert!(open(2, 2).is_err());
            assert!(open(1, 3).is_err());
            assert!(Receiver::open(&path, binding(), || Some(clock(1999)), 1, 1, 2).is_err());
            let mut other = binding();
            other.scope[0] ^= 1;
            assert!(Receiver::open(&path, other, read, 1, 1, 2).is_err());
            let mut rx = open(1, 2).unwrap();
            assert!(rx.apply(1, install(), &proof).is_err());
            assert!(rx.receive(&first, |_, _| true).is_err());
            rx.apply(2, install(), &sign(&binding(), 2, &install()))
                .unwrap();
            assert!(matches!(
                rx.receive(&first, |_, _| true),
                Err(Error::Rejected)
            ));
            let next = protected(kind, true);
            let expected = if kind == 0x88b8 {
                Delivery::Goose(GooseObservation::Retransmission)
            } else {
                Delivery::Samples
            };
            assert_eq!(rx.receive(&next, |_, _| true).unwrap().0, expected);
            assert_eq!(rx.floors().unwrap(), (2, 4));
            rx.apply(3, Update::Withdraw, &sign(&binding(), 3, &Update::Withdraw))
                .unwrap();
            assert!(rx.receive(&next, |_, _| true).is_err());
            drop(rx);
            let mut rx = open(3, 5).unwrap();
            assert!(
                rx.apply(2, install(), &sign(&binding(), 2, &install()))
                    .is_err()
            );
            let db = rusqlite::Connection::open(&path).unwrap();
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            assert!(matches!(
                rx.apply(4, install(), &sign(&binding(), 4, &install())),
                Err(Error::Storage(_))
            ));
            db.execute_batch("ROLLBACK").unwrap();
            assert!(rx.floors().is_err());
            drop(rx);
            assert_eq!(open(3, 5).unwrap().floors().unwrap(), (3, 5));
            db.execute_batch("UPDATE l2 SET apdu=X''").unwrap();
            drop(db);
            assert!(open(0, 0).is_err());
            std::fs::remove_file(path).unwrap();
        }
    }
}
