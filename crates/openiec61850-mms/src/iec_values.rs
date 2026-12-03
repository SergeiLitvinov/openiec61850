//! Allocation-free interpretation of explicitly selected IEC scalars over the shared MMS Data.
//! Mapping is provisional; no source association, event timestamp or admission policy is inferred.
use crate::data::{DataError, DataLimits};
mod binary_time;
pub mod measurement;
mod quality;
mod utc;
pub use binary_time::{BinaryTimeError, MmsBinaryTime};
pub use quality::{IecQuality, QualityFlag, QualityValidity};
pub use utc::{IecUtcTime, UtcConstructionError, UtcRounding};
/// Whole-scalar limits shared by the typed native helpers. No recursive/container work is needed.
pub const IEC_SCALAR_LIMITS: DataLimits = DataLimits {
    max_encoded_size: 16,
    max_depth: 0,
    max_values: 1,
    max_value_octets: 8,
};
/// Typed interpretation refusal, independent of process/source admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IecValueError {
    /// Wrong MMS alternative, including OctetString in place of UTC or Unsigned in place of Quality.
    Kind,
    /// Expected Quality width is outside the explicit 13..=32-bit inspection profile.
    Profile,
    /// Valid MMS BitString has a different logical width from the explicit profile.
    QualityWidth {
        /// Caller-selected exact width.
        expected: u8,
        /// Actual logical bits, after validating unused-bit/padding rules.
        actual: usize,
    },
    /// Original shared Data validation failure.
    Data(DataError),
}
impl core::fmt::Display for IecValueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IEC scalar: {self:?}")
    }
}
impl core::error::Error for IecValueError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}
