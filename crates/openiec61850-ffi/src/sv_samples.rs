//! Caller-owned typed SV sample buffers.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID, OPENIEC61850_STATUS_OK as OK,
    OpenIec61850Bytes,
    abi_support::{region, separate},
};
use core::slice;
use openiec61850_ethernet::sample_layout::{SampleType, SampleValue};

pub(crate) fn sample_type(code: u8) -> Option<SampleType> {
    use SampleType as T;
    Some(match code {
        1 => T::I8,
        2 => T::I16,
        3 => T::I32,
        4 => T::I64,
        5 => T::U8,
        6 => T::U16,
        7 => T::U32,
        8 => T::F32,
        9 => T::F64,
        10 => T::Quality,
        11 => T::UtcTime,
        12 => T::U64,
        13 => T::I24,
        14 => T::U24,
        _ => return None,
    })
}

fn shape(codes: &[u8], length: usize) -> bool {
    codes
        .iter()
        .try_fold(0, |size, &code| Some(size + sample_type(code)?.width()))
        == Some(length)
}

fn typed(kind: SampleType, word: u64) -> Option<SampleValue> {
    use SampleType as T;
    use SampleValue as V;
    Some(match kind {
        T::I8 | T::I16 | T::I24 | T::I32 | T::I64 => {
            V::Signed(i64::from_ne_bytes(word.to_ne_bytes()))
        }
        T::U8 | T::U16 | T::U24 | T::U32 | T::U64 => V::Unsigned(word),
        T::F32 => V::Float32(u32::try_from(word).ok()?),
        T::F64 => V::Float64(word),
        T::Quality => V::Quality(u32::try_from(word).ok()?),
        T::UtcTime => V::UtcTime(word.to_be_bytes()),
    })
}

fn valid_regions(
    codes: OpenIec61850Bytes,
    words: *const u64,
    count: usize,
    sample: *const u8,
    length: usize,
) -> bool {
    if !(1..=1024).contains(&count) || codes.length != count || !(1..=8192).contains(&length) {
        return false;
    }
    match (
        region(codes.data, count),
        region(words, count),
        region(sample, length),
    ) {
        (Some(codes), Some(words), Some(sample)) => separate(&[codes, words, sample]),
        _ => false,
    }
}

/// Encode a complete explicit SV layout (field codes 1..14) with one word per field.
/// Signed words are sign-extended two's complement, float and Quality words carry raw bits,
/// and a UTC word carries the eight octets from most to least significant. Errors leave output unchanged.
/// # Safety
/// The three regions are live, pairwise disjoint and aligned. Codes and words are readable;
/// the sample buffer is initialized, writable, and exclusively owned for this call.
#[cfg(feature = "caller-goose")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_sample_encode(
    codes: OpenIec61850Bytes,
    words: *const u64,
    count: usize,
    sample: *mut u8,
    length: usize,
) -> i32 {
    if !valid_regions(codes, words, count, sample, length) {
        return INVALID;
    }
    let codes = unsafe { slice::from_raw_parts(codes.data, count) };
    let words = unsafe { slice::from_raw_parts(words, count) };
    if !shape(codes, length) {
        return INVALID;
    }
    let mut offset = 0;
    for publish in [false, true] {
        for (&code, &word) in codes.iter().zip(words) {
            let Some(kind) = sample_type(code) else {
                return INVALID;
            };
            let Some(value) = typed(kind, word) else {
                return INVALID;
            };
            let width = kind.width();
            let Ok(bytes) = kind.encode_value(value) else {
                return INVALID;
            };
            if publish {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes[8 - width..].as_ptr(),
                        sample.add(offset),
                        width,
                    );
                }
                offset += width;
            }
        }
    }
    OK
}

/// Decode a complete explicit SV sample into caller-owned words (see `openiec61850_sv_sample_encode`).
/// Errors leave the entire output unchanged.
/// # Safety
/// The three regions are live, pairwise disjoint and aligned. Codes and sample are readable;
/// the word array is writable and exclusively owned for this call.
#[cfg(feature = "caller-goose")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_sample_decode(
    codes: OpenIec61850Bytes,
    sample: OpenIec61850Bytes,
    words: *mut u64,
    count: usize,
) -> i32 {
    if !valid_regions(codes, words, count, sample.data, sample.length) {
        return INVALID;
    }
    let codes = unsafe { slice::from_raw_parts(codes.data, count) };
    let mut bytes = unsafe { slice::from_raw_parts(sample.data, sample.length) };
    if !shape(codes, bytes.len()) {
        return INVALID;
    }
    for (index, &code) in codes.iter().enumerate() {
        let Some(kind) = sample_type(code) else {
            return INVALID;
        };
        let Some((field, remaining)) = bytes.split_at_checked(kind.width()) else {
            return INVALID;
        };
        let Ok(value) = kind.decode_value(field) else {
            return INVALID;
        };
        let word = match value {
            SampleValue::Signed(value) => u64::from_ne_bytes(value.to_ne_bytes()),
            SampleValue::Unsigned(value) | SampleValue::Float64(value) => value,
            SampleValue::Float32(value) | SampleValue::Quality(value) => u64::from(value),
            SampleValue::UtcTime(value) => u64::from_be_bytes(value),
        };
        unsafe { words.add(index).write(word) };
        bytes = remaining;
    }
    OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_words_round_trip_and_refuse_late_invalid_values_atomically() {
        let codes = [13, 14, 8, 11, 12];
        let codes = OpenIec61850Bytes {
            data: codes.as_ptr(),
            length: codes.len(),
        };
        let mut values = [
            u64::MAX,
            0x00ff_ffff,
            0x7fc0_1234,
            0x0102_0304_0506_0708,
            u64::MAX,
        ];
        let mut sample = [0xa5; 26];
        let mut decoded = [42; 5];
        unsafe {
            assert_eq!(
                openiec61850_sv_sample_encode(
                    codes,
                    values.as_ptr(),
                    values.len(),
                    sample.as_mut_ptr(),
                    sample.len()
                ),
                OK
            );
            assert_eq!(
                &sample[..10],
                &[255, 255, 255, 255, 255, 255, 0x7f, 0xc0, 0x12, 0x34]
            );
            let wire = OpenIec61850Bytes {
                data: sample.as_ptr(),
                length: sample.len(),
            };
            assert_eq!(
                openiec61850_sv_sample_decode(codes, wire, decoded.as_mut_ptr(), decoded.len()),
                OK
            );
            assert_eq!(decoded, values);
            assert_eq!(
                openiec61850_sv_sample_decode(
                    codes,
                    OpenIec61850Bytes {
                        length: wire.length - 1,
                        ..wire
                    },
                    decoded.as_mut_ptr(),
                    decoded.len()
                ),
                INVALID
            );
            assert_eq!(decoded, values);
            let mut backing = [42_u64; 6];
            let misaligned = backing.as_mut_ptr().map_addr(|address| address + 1);
            assert_eq!(
                openiec61850_sv_sample_decode(codes, wire, misaligned, decoded.len()),
                INVALID
            );
            assert_eq!(backing, [42; 6]);
            let original = sample;
            values[2] = 1 << 32;
            assert_eq!(
                openiec61850_sv_sample_encode(
                    codes,
                    values.as_ptr(),
                    values.len(),
                    sample.as_mut_ptr(),
                    sample.len()
                ),
                INVALID
            );
            assert_eq!(sample, original);
        }
    }
}
