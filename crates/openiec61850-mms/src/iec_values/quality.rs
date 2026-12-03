//! Exact wire positions and explicit-width Quality; extension bits remain uninterpreted.
use super::{IEC_SCALAR_LIMITS, IecValueError};
use crate::data::{BorrowedData, encoded_data_size};
/// Wire two-bit enumeration, not the reversed-position numeric representation of some C APIs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum QualityValidity {
    /// Wire 00, solely the validity field; other flags/source policy remain independent.
    Good = 0,
    /// Wire 01.
    Invalid = 1,
    /// Wire 10; never promoted to Good.
    Reserved = 2,
    /// Wire 11.
    Questionable = 3,
}
/// Known base-profile flag masks: bit n denotes wire position n, counting the first bit as zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum QualityFlag {
    /// Wire position 2.
    Overflow = 1 << 2,
    /// Wire position 3.
    OutOfRange = 1 << 3,
    /// Wire position 4.
    BadReference = 1 << 4,
    /// Wire position 5.
    Oscillatory = 1 << 5,
    /// Wire position 6.
    Failure = 1 << 6,
    /// Wire position 7.
    OldData = 1 << 7,
    /// Wire position 8.
    Inconsistent = 1 << 8,
    /// Wire position 9.
    Inaccurate = 1 << 9,
    /// Wire position 10; clear means the process-source field value.
    Substituted = 1 << 10,
    /// Wire position 11.
    Test = 1 << 11,
    /// Wire position 12.
    OperatorBlocked = 1 << 12,
}
/// Copied exact scalar. No overall is-good/acceptance decision is provided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IecQuality {
    raw: [u8; 4],
    bits: u8,
    flags: u32,
}
impl IecQuality {
    /// Interpret an explicitly selected MMS BitString with exactly expected_bits logical bits.
    /// 13 is the base semantic profile. Explicit widths 14..=32 preserve opaque extension bits;
    /// they are not claimed as supported standard editions and never silently select a profile.
    /// MMS Unsigned/OctetString SV words and BooleanArray are different types and are refused.
    /// # Errors
    /// Invalid explicit width, wrong Data kind, original padding/unused-bit validation or width.
    pub fn from_data(value: BorrowedData<'_>, expected_bits: u8) -> Result<Self, IecValueError> {
        if !(13..=32).contains(&expected_bits) {
            return Err(IecValueError::Profile);
        }
        let BorrowedData::BitString(bits) = value else {
            return Err(IecValueError::Kind);
        };
        encoded_data_size(value, IEC_SCALAR_LIMITS).map_err(IecValueError::Data)?;
        let actual = bits.bytes.len() * 8 - usize::from(bits.unused_bits);
        if actual != usize::from(expected_bits) {
            return Err(IecValueError::QualityWidth {
                expected: expected_bits,
                actual,
            });
        }
        let mut raw = [0; 4];
        raw[..bits.bytes.len()].copy_from_slice(bits.bytes);
        let mut flags = 0;
        for position in 0..expected_bits {
            if raw[usize::from(position / 8)] & (0x80 >> (position % 8)) != 0 {
                flags |= 1_u32 << position;
            }
        }
        Ok(Self {
            raw,
            bits: expected_bits,
            flags,
        })
    }
    /// Explicit logical width; no format is guessed from a payload byte count.
    pub const fn bits(self) -> u8 {
        self.bits
    }
    /// Exact original wire octets; unused low bits in the final octet are zero.
    pub fn raw_octets(&self) -> &[u8] {
        &self.raw[..usize::from(self.bits).div_ceil(8)]
    }
    /// Original unused low-bit count.
    pub const fn unused_bits(self) -> u8 {
        (8 - self.bits % 8) % 8
    }
    /// Exact wire-position mask: bit n is wire position n, including validity/extension bits.
    pub const fn position_flags(self) -> u32 {
        self.flags
    }
    /// Every position beyond the base 13-bit semantics, preserved without assigning meanings.
    pub const fn unknown_flags(self) -> u32 {
        self.flags & !0x1fff
    }
    /// Only the exact 13-bit profile is fully interpreted; even zero-valued extensions are opaque.
    pub const fn base_profile(self) -> bool {
        self.bits == 13
    }
    /// Raw two-bit validity; this is never an overall good/admission decision.
    pub const fn validity(self) -> QualityValidity {
        match self.raw[0] >> 6 {
            0 => QualityValidity::Good,
            1 => QualityValidity::Invalid,
            2 => QualityValidity::Reserved,
            _ => QualityValidity::Questionable,
        }
    }
    /// One known flag; quality/source validity and application policy remain independent.
    pub const fn has_flag(self, flag: QualityFlag) -> bool {
        self.flags & flag as u32 != 0
    }
}
