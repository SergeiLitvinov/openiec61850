//! Authored lab profile shared by board and host; no device dependencies or allocator.
use openiec61850_ethernet::{
    ApplicationPdu, EthernetFrame, EthernetLimits, GOOSE_ETHERTYPE, MacAddress,
    SAMPLED_VALUES_ETHERTYPE,
    apdu::{
        ApduLimits, SampledValuesAsdu, SvNumericEncoding, decode_goose_apdu,
        decode_sampled_values_apdu_with_encoding, encode_goose_apdu,
        encode_sampled_values_asdus_with_encoding, goose_pdu_from_transmission,
    },
    decode_application_pdu, decode_ethernet_frame, encode_application_pdu, encode_ethernet_frame,
    goose::GooseTransmission,
    sampled_values::SampleSynchronization,
};
pub const BOARD: MacAddress = MacAddress::new([2, 0, 0, 0xf7, 0x46, 1]);
pub const HOST: MacAddress = MacAddress::new([2, 0, 0, 0xf7, 0x46, 2]);
pub const GOOSE: MacAddress = MacAddress::new([1, 0x0c, 0xcd, 1, 0x7f, 1]);
pub const SV: MacAddress = MacAddress::new([1, 0x0c, 0xcd, 4, 0x7f, 1]);
pub const GOOSE_ID: u16 = 0x1000;
pub const SV_ID: u16 = 0x4000;
pub const RATE: u16 = 100;
pub const STREAM: &str = "F746_LAB_SV";
pub const CONTROL: &str = "F746LD/LLN0$GO$lab";
pub const DATASET: &str = "F746LD/LLN0$lab";
const UNKNOWN_TIME: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0x7f];

#[cfg(test)]
#[test]
fn lab_sv_frame_retains_legacy_channel_bytes() {
    let mut output = [0; 256];
    let length = sv(BOARD, 49, &mut output);
    let frame = decode_ethernet_frame(&output[..length], EthernetLimits::default()).unwrap();
    let pdu_length = usize::from(u16::from_be_bytes([frame.payload[2], frame.payload[3]]));
    let pdu = decode_application_pdu(&frame.payload[..pdu_length], 248).unwrap();
    let decoded = decode_sampled_values_apdu_with_encoding(
        pdu.apdu,
        ApduLimits::default(),
        SvNumericEncoding::FixedWidth,
    )
    .unwrap();
    let asdu = decoded.asdus().next().unwrap().unwrap();
    assert_eq!(asdu.sample_count, 49);
    assert_eq!(
        asdu.sample,
        &[
            0xff, 0xff, 0xff, 0xff, 0, 0, 8, 0, 0xff, 0xff, 0xff, 0xfe, 0, 0, 8, 0, 0xff, 0xff,
            0xff, 0xfd, 0, 0, 8, 0, 0xff, 0xff, 0xff, 0xfc, 0, 0, 8, 0,
        ]
    );
}

pub const MAX_SV_ASDUS: usize = 8;
pub const SV_FRAME_CAPACITY: usize = 640;
pub const SV_APDU_CAPACITY: usize = SV_FRAME_CAPACITY - 22;

fn frame<const N: usize>(
    source: MacAddress,
    ether_type: u16,
    apdu: &[u8],
    out: &mut [u8],
) -> usize {
    let mut application = [0; N];
    let app_id = if ether_type == GOOSE_ETHERTYPE {
        GOOSE_ID
    } else {
        SV_ID
    };
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id,
            reserved_1: 0,
            reserved_2: 0,
            apdu,
        },
        &mut application,
        N - 8,
    )
    .unwrap();
    encode_ethernet_frame(
        EthernetFrame {
            destination: if ether_type == GOOSE_ETHERTYPE {
                GOOSE
            } else {
                SV
            },
            source,
            vlan: None,
            ether_type,
            payload: &application[..n],
        },
        out,
        EthernetLimits::default(),
    )
    .unwrap()
}

pub fn goose(source: MacAddress, meta: GooseTransmission, state: bool, out: &mut [u8]) -> usize {
    let mut apdu = [0; 248];
    let data = [0x83, 1, u8::from(state) * 0xff];
    let pdu = goose_pdu_from_transmission(
        CONTROL,
        DATASET,
        Some("F746_LAB"),
        &UNKNOWN_TIME,
        meta,
        1,
        &data,
    );
    let n = encode_goose_apdu(pdu, &mut apdu, ApduLimits::default()).unwrap();
    frame::<256>(source, GOOSE_ETHERTYPE, &apdu[..n], out)
}

pub fn sv(source: MacAddress, count: u16, out: &mut [u8]) -> usize {
    sv_batch::<1>(source, count, out)
}

pub fn sv_batch<const N: usize>(source: MacAddress, count: u16, out: &mut [u8]) -> usize {
    sv_batch_at_rate::<N>(source, count, RATE, out)
}

pub fn sv_batch_at_rate<const N: usize>(
    source: MacAddress,
    count: u16,
    rate: u16,
    out: &mut [u8],
) -> usize {
    assert!((1..=MAX_SV_ASDUS).contains(&N));
    assert!(rate != 0 && (N == 1 || count < rate));
    let counts: [_; N] = core::array::from_fn(|index| {
        if index == 0 {
            count
        } else {
            next_count(count, u16::try_from(index).unwrap(), rate)
        }
    });
    let samples = counts.map(sv_sample);
    let asdus: [_; N] = core::array::from_fn(|index| SampledValuesAsdu {
        stream_id: STREAM,
        data_set: None,
        sample_count: counts[index],
        configuration_revision: 1,
        reference_time: None,
        synchronization: SampleSynchronization::None,
        sample_rate: Some(rate),
        sample: &samples[index],
        sample_mode: Some(1),
    });
    let mut apdu = [0; SV_APDU_CAPACITY];
    let n = encode_sampled_values_asdus_with_encoding(
        &asdus,
        &mut apdu,
        ApduLimits::default(),
        SvNumericEncoding::FixedWidth,
    )
    .unwrap();
    frame::<{ SV_FRAME_CAPACITY - 14 }>(source, SAMPLED_VALUES_ETHERTYPE, &apdu[..n], out)
}

fn sv_sample(count: u16) -> [u8; 32] {
    let mut samples = [0; 32];
    let value = i32::from(count) - 50;
    for (channel, multiplier) in samples.as_chunks_mut::<8>().0.iter_mut().zip(1..=4) {
        channel[..4].copy_from_slice(&(value * multiplier).to_be_bytes());
        // Quality test bit marks this deterministic lab stimulus.
        channel[6] = 8;
    }
    samples
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Goose {
        state: bool,
        number: u32,
        sequence: u32,
    },
    Sv {
        count: u16,
    },
    SvBatch {
        first: u16,
        last: u16,
        count: usize,
    },
}

/// Only the explicitly configured lab stream and complete, untagged frames are admitted.
pub fn receive(bytes: &[u8], source: MacAddress) -> Result<Option<Message>, ()> {
    receive_at_rate(bytes, source, RATE)
}

pub fn next_count(count: u16, increment: u16, rate: u16) -> u16 {
    u16::try_from((u32::from(count) + u32::from(increment)) % u32::from(rate)).unwrap()
}

pub fn receive_at_rate(bytes: &[u8], source: MacAddress, rate: u16) -> Result<Option<Message>, ()> {
    let frame = decode_ethernet_frame(bytes, EthernetLimits::default()).map_err(|_| ())?;
    if frame.source != source || frame.vlan.is_some() {
        return Ok(None);
    }
    let (destination, app_id) = match frame.ether_type {
        GOOSE_ETHERTYPE => (GOOSE, GOOSE_ID),
        SAMPLED_VALUES_ETHERTYPE => (SV, SV_ID),
        _ => return Ok(None),
    };
    if frame.destination != destination {
        return Ok(None);
    }
    let header = frame.payload.get(..8).ok_or(())?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    // Ethernet padding is outside the application PDU, and must not be parsed as BER.
    let max_apdu = if frame.ether_type == GOOSE_ETHERTYPE {
        248
    } else {
        SV_APDU_CAPACITY
    };
    let pdu =
        decode_application_pdu(frame.payload.get(..length).ok_or(())?, max_apdu).map_err(|_| ())?;
    if pdu.app_id != app_id || pdu.reserved_1 != 0 || pdu.reserved_2 != 0 {
        return Err(());
    }
    if frame.ether_type == GOOSE_ETHERTYPE {
        let p = decode_goose_apdu(pdu.apdu, ApduLimits::default()).map_err(|_| ())?;
        if p.control_block_reference != CONTROL
            || p.data_set != DATASET
            || p.configuration_revision != 1
            || p.data_entry_count != 1
            || p.all_data.len() != 3
            || p.all_data[..2] != [0x83, 1]
        {
            return Err(());
        }
        Ok(Some(Message::Goose {
            state: p.all_data[2] != 0,
            number: p.state_number,
            sequence: p.sequence_number,
        }))
    } else {
        let p = decode_sampled_values_apdu_with_encoding(
            pdu.apdu,
            ApduLimits::default(),
            SvNumericEncoding::FixedWidth,
        )
        .map_err(|_| ())?;
        let count = usize::try_from(p.asdu_count).map_err(|_| ())?;
        if !(1..=MAX_SV_ASDUS).contains(&count) {
            return Err(());
        }
        let mut asdus = p.asdus();
        let first = check_sv(asdus.next().ok_or(())?.map_err(|_| ())?, rate)?;
        let mut last = first;
        for asdu in asdus {
            let next = check_sv(asdu.map_err(|_| ())?, rate)?;
            if last >= rate || next != next_count(last, 1, rate) {
                return Err(());
            }
            last = next;
        }
        if count > 1 {
            return Ok(Some(Message::SvBatch { first, last, count }));
        }
        Ok(Some(Message::Sv { count: first }))
    }
}

fn check_sv(asdu: SampledValuesAsdu<'_>, rate: u16) -> Result<u16, ()> {
    if asdu.stream_id != STREAM
        || asdu.data_set.is_some()
        || asdu.configuration_revision != 1
        || asdu.reference_time.is_some()
        || asdu.sample.len() != 32
        || asdu.synchronization != SampleSynchronization::None
        || asdu.sample_rate != Some(rate)
        || asdu.sample_mode != Some(1)
    {
        return Err(());
    }
    // Check the captured wire bytes independently of the publisher's sample codec.
    let value = i32::from(asdu.sample_count) - 50;
    for (channel, multiplier) in asdu.sample.as_chunks::<8>().0.iter().zip(1..=4) {
        if channel[..4] != (value * multiplier).to_be_bytes() || channel[4..] != [0, 0, 8, 0] {
            return Err(());
        }
    }
    Ok(asdu.sample_count)
}
