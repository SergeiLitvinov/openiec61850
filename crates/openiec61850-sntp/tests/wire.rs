//! Independent byte vectors, era arithmetic and malformed response coverage.
use openiec61850_sntp::{NtpTimestamp as Ts, ProtocolError, Reply, decode_reply, encode_request};
use openiec61850_sntp::{NtpVersion, decode_reply_with_version, encode_request_with_version};
fn put(packet: &mut [u8], index: usize, value: u64) {
    packet[index..index + 8].copy_from_slice(&value.to_be_bytes());
}
fn reply(origin: u64, receive: u64, transmit: u64) -> [u8; 48] {
    let mut p = [0; 48];
    p[0] = 0x24;
    p[1] = 2;
    p[12..16].copy_from_slice(b"TEST");
    put(&mut p, 24, origin);
    put(&mut p, 32, receive);
    put(&mut p, 40, transmit);
    p
}
#[test]
fn exact_request_and_independent_four_timestamp_vector() {
    let mut p = [0xa5; 48];
    encode_request(Ts(100 << 32), &mut p).unwrap();
    assert_eq!(p[0], 0x23);
    assert_eq!(&p[1..40], &[0; 39]);
    assert_eq!(&p[40..48], &[0, 0, 0, 100, 0, 0, 0, 0]);
    let before = p;
    assert_eq!(encode_request(Ts(0), &mut p), Err(ProtocolError::Timestamp));
    assert_eq!(p, before);
    // T1=100, T2=101.5, T3=102, T4=102.5: offset=.5, network delay=2 seconds.
    let mut p = reply(100 << 32, (101 << 32) + (1 << 31), 102 << 32);
    p[4..8].copy_from_slice(&(-65536_i32).to_be_bytes());
    p[8..12].copy_from_slice(&131_072_u32.to_be_bytes());
    let Reply::Sample(s) = decode_reply(&p, Ts(100 << 32), Ts((102 << 32) + (1 << 31))).unwrap()
    else {
        panic!()
    };
    assert_eq!(s.offset_q32, 1 << 31);
    assert_eq!(s.delay_q32, 2 << 32);
    assert_eq!(s.root_delay_q16, -65536);
    assert_eq!(s.root_dispersion_q16, 131_072);
    assert_eq!(s.reference_id, *b"TEST");
    assert_eq!(s.stratum, 2);
}
#[test]
fn explicit_version_has_no_downgrade_or_validation_relaxation() {
    for version in [NtpVersion::V3, NtpVersion::V4] {
        let mut packet = [165; 48];
        encode_request_with_version(Ts(100 << 32), &mut packet, version).unwrap();
        assert_eq!(packet[0], (version.number() << 3) | 3);
        let saved = packet;
        assert_eq!(
            encode_request_with_version(Ts(0), &mut packet, version),
            Err(ProtocolError::Timestamp)
        );
        assert_eq!(packet, saved);
        let mut packet = reply(100 << 32, (100 << 32) + (1 << 30), (100 << 32) + (1 << 31));
        packet[0] = (version.number() << 3) | 4;
        let Reply::Sample(sample) =
            decode_reply_with_version(&packet, Ts(100 << 32), Ts(101 << 32), version).unwrap()
        else {
            panic!("sample");
        };
        assert_eq!(sample.offset_q32, -(1 << 29));
        let mut wrong = packet;
        wrong[0] = (if version == NtpVersion::V3 { 4 } else { 3 } << 3) | 4;
        assert_eq!(
            decode_reply_with_version(&wrong, Ts(100 << 32), Ts(101 << 32), version),
            Err(ProtocolError::Header)
        );
        wrong = packet;
        wrong[31] ^= 1;
        assert_eq!(
            decode_reply_with_version(&wrong, Ts(100 << 32), Ts(101 << 32), version),
            Err(ProtocolError::Origin)
        );
        wrong = packet;
        wrong[0] |= 0xc0;
        assert_eq!(
            decode_reply_with_version(&wrong, Ts(100 << 32), Ts(101 << 32), version),
            Err(ProtocolError::Unsynchronized)
        );
        wrong = packet;
        wrong[40..48].fill(0);
        assert_eq!(
            decode_reply_with_version(&wrong, Ts(100 << 32), Ts(101 << 32), version),
            Err(ProtocolError::Timestamp)
        );
    }
}
#[test]
fn era_rollover_negative_offset_and_negative_delay_are_explicit() {
    let origin = (u64::from(u32::MAX) << 32) + (1 << 31);
    let p = reply(origin, 1 << 30, 1 << 31);
    let Reply::Sample(s) = decode_reply(&p, Ts(origin), Ts(3 << 30)).unwrap() else {
        panic!()
    };
    assert_eq!(s.offset_q32, 1 << 30);
    assert_eq!(s.delay_q32, 1 << 32);
    let p = reply(100 << 32, 99 << 32, (99 << 32) + (1 << 31));
    let Reply::Sample(s) = decode_reply(&p, Ts(100 << 32), Ts((100 << 32) + (1 << 30))).unwrap()
    else {
        panic!()
    };
    assert_eq!(s.offset_q32, -(7 << 29));
    assert_eq!(s.delay_q32, -(1 << 30));
}
#[test]
fn unix_conversion_requires_explicit_era_and_valid_fraction() {
    assert_eq!(Ts::from_unix(0, 0).unwrap(), Ts(2_208_988_800_u64 << 32));
    for seconds in [0, 1, 1_789_000_000, 2_085_978_497, 4_500_000_000] {
        let timestamp = Ts::from_unix(seconds, 500_000_000).unwrap();
        assert_eq!(timestamp.to_unix(seconds).unwrap(), (seconds, 500_000_000));
    }
    assert_eq!(
        Ts::from_unix(0, 1_000_000_000),
        Err(ProtocolError::Timestamp)
    );
    assert_eq!(
        Ts::from_unix(2_085_978_496, 0),
        Err(ProtocolError::Timestamp)
    );
    assert_eq!(Ts(0).to_unix(0), Err(ProtocolError::Timestamp));
    assert_eq!(
        Ts(1 << 32).to_unix(2_085_978_497 + (1 << 31)),
        Err(ProtocolError::Timestamp)
    );
}
#[test]
fn header_origin_length_sync_and_timestamp_validation() {
    let good = reply(100 << 32, 101 << 32, 102 << 32);
    for length in 0..48 {
        assert_eq!(
            decode_reply(&good[..length], Ts(100 << 32), Ts(103 << 32)),
            Err(ProtocolError::Length)
        );
    }
    let mut tail = good.to_vec();
    tail.push(0);
    assert_eq!(
        decode_reply(&tail, Ts(100 << 32), Ts(103 << 32)),
        Err(ProtocolError::Length)
    );
    for header in 0..=255_u8 {
        let mut p = good;
        p[0] = header;
        let result = decode_reply(&p, Ts(100 << 32), Ts(103 << 32));
        if header & 7 != 4 || (header >> 3) & 7 != 4 {
            assert_eq!(result, Err(ProtocolError::Header));
        } else if header >> 6 == 3 {
            assert_eq!(result, Err(ProtocolError::Unsynchronized));
        } else {
            assert!(matches!(result, Ok(Reply::Sample(_))));
        }
    }
    assert_eq!(
        decode_reply(&good, Ts(99 << 32), Ts(103 << 32)),
        Err(ProtocolError::Origin)
    );
    for stratum in 16..=255 {
        let mut p = good;
        p[1] = stratum;
        assert_eq!(
            decode_reply(&p, Ts(100 << 32), Ts(103 << 32)),
            Err(ProtocolError::Unsynchronized)
        );
    }
    for (receive, transmit, destination) in [
        (0, 102 << 32, 103 << 32),
        (101 << 32, 0, 103 << 32),
        (101 << 32, 102 << 32, 0),
        (102 << 32, 101 << 32, 103 << 32),
        (101 << 32, 102 << 32, 99 << 32),
        (101 << 32, 102 << 32, (100 << 32) + (1 << 62)),
    ] {
        let p = reply(100 << 32, receive, transmit);
        assert_eq!(
            decode_reply(&p, Ts(100 << 32), Ts(destination)),
            Err(ProtocolError::Timestamp)
        );
    }
}
#[test]
fn correlated_kiss_does_not_interpret_unsynchronized_timestamps() {
    let mut p = reply(100 << 32, 0, 0);
    p[0] = 0xe4;
    p[1] = 0;
    p[2] = 255;
    p[12..16].copy_from_slice(b"RATE");
    assert_eq!(
        decode_reply(&p, Ts(100 << 32), Ts(0)),
        Ok(Reply::Kiss {
            code: *b"RATE",
            poll: -1
        })
    );
    assert_eq!(
        decode_reply(&p, Ts(99 << 32), Ts(0)),
        Err(ProtocolError::Origin)
    );
}
