//! Pure caller-mapped measurement assessment. No CDC inference, source trust or live admission.
use super::{IecQuality, IecUtcTime, QualityValidity};
use crate::data::BorrowedData;

/// Library-local unit labels, not IEC unit enumeration numbers or inferred dimensions.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unit {
    /// Explicit dimensionless quantity.
    Dimensionless = 0,
    /// Ampere.
    Ampere = 1,
    /// Volt.
    Volt = 2,
    /// Watt.
    Watt = 3,
    /// Reactive volt-ampere.
    Var = 4,
    /// Apparent volt-ampere.
    VoltAmpere = 5,
    /// Hertz.
    Hertz = 6,
    /// Radian.
    Radian = 7,
    /// Degree.
    Degree = 8,
    /// Ohm.
    Ohm = 9,
    /// Degree Celsius; no implicit offset conversion.
    Celsius = 10,
}
/// Exact original numeric representation; conversions never replace it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Numeric {
    /// Signed MMS integer.
    Signed(i64),
    /// Unsigned MMS integer.
    Unsigned(u64),
    /// Original IEEE binary32 bits.
    Float32(u32),
    /// Original IEEE binary64 bits, including NaN payload and negative zero.
    Float64(u64),
}
/// Explicit integer-to-binary64 policy, independent of the subsequent affine arithmetic.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegerPolicy {
    /// Refuse integers not exactly representable in binary64.
    Exact = 0,
    /// Permit rounding and mark that numeric conversion rounded the integer.
    AllowRounding = 1,
}
/// Caller-supplied physical metadata. No adjacent field, CDC, unit or base is guessed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mapping {
    /// Explicit library-local unit label.
    pub unit: Unit,
    /// Decimal multiplier -24..=24; applies to the entire affine result.
    pub exponent: i8,
    /// Positive finite scale; direction inversion has its own explicit flag.
    pub scale: f64,
    /// Finite additive offset in the pre-multiplier unit.
    pub offset: f64,
    /// Explicit per-unit base, positive finite when present; None means absolute input.
    pub base: Option<f64>,
    /// Reverse declared direction before offset; never inferred from a signed integer type.
    pub negate: bool,
    /// Explicit integer precision policy.
    pub integers: IntegerPolicy,
}
/// Application-selected quality/time rules; flags retain independent meanings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent explicit role and clock policies are orthogonal, not mutually exclusive states"
)]
pub struct Policy {
    /// Missing Quality prevents an explicit-only physical result when true.
    pub require_quality: bool,
    /// Bit n allows wire validity n; only Good/Invalid/Questionable are interpretable.
    pub allowed_validities: u8,
    /// Rejected base-profile wire-position flags (bits 2..=12 only), including source/test/blocked.
    pub rejected_quality_flags: u32,
    /// Missing UTC prevents a physical result when true.
    pub require_utc: bool,
    /// Reject source-declared clock failure.
    pub reject_clock_failure: bool,
    /// Reject source-declared UTC not-synchronized; independent of sample synchronization.
    pub reject_unsynchronized_utc: bool,
    /// Require leap-seconds-known, without applying a leap table.
    pub require_leap_known: bool,
    /// Largest accepted defined UTC accuracy code, 0..=24. Reserved/unknown always unsupported.
    pub maximum_accuracy: u8,
    /// Require an independently supplied sample-sync field.
    pub require_sample_sync: bool,
    /// Bit n allows sample-sync code n, 0..=2. Other codes are unsupported.
    pub allowed_sample_sync: u8,
}
/// Separately selected raw roles; caller mapping is the only provenance in this pure API.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Selected raw numeric scalar.
    pub value: BorrowedData<'a>,
    /// Selected Quality scalar; no neighboring field is selected implicitly.
    pub quality: Option<BorrowedData<'a>>,
    /// Selected UTC scalar; packet time is not automatically a value timestamp.
    pub utc: Option<BorrowedData<'a>>,
    /// Original sample-sync code, independently supplied; None for an absent/inapplicable field.
    pub sample_sync: Option<u8>,
}
/// Independent role applicability. A rejected flag is never rewritten to good/synchronized.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applicability {
    /// Optional role not supplied.
    NotSupplied = 0,
    /// Explicit policy permits the interpreted role.
    Allowed = 1,
    /// Required role absent.
    Missing = 2,
    /// Known role rejected by policy.
    Rejected = 3,
    /// Uninterpreted kind/profile/reserved meaning.
    Unsupported = 4,
    /// Malformed role representation.
    Invalid = 5,
}
/// Assessment outcome, never live/source-verified admission.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Permitted only under explicit caller mapping/policy, with no normative/source claim.
    ExplicitOnly = 1,
    /// A required role is absent.
    Missing = 2,
    /// A representation or meaning is outside this profile.
    Unsupported = 3,
    /// Invalid scalar, rejected policy flag, arithmetic overflow or forbidden precision loss.
    Invalid = 4,
}
/// Complete pure assessment; raw numeric/Quality/UTC evidence remains available on policy refusal.
#[derive(Clone, Copy, Debug)]
pub struct Assessment {
    /// Explicit-only or qualified refusal, never Verified.
    pub state: State,
    /// Exact numeric bits/value when the input numeric representation is supported.
    pub numeric: Option<Numeric>,
    /// Derived binary64 only when every supplied/required role and arithmetic rule is permitted.
    pub physical: Option<f64>,
    /// Whether the explicitly permitted integer-to-binary64 conversion rounded.
    pub integer_rounded: bool,
    /// Interpreted original Quality including opaque extensions, not an admission decision.
    pub quality: Option<IecQuality>,
    /// Exact original UTC, retaining failure/unspecified bits.
    pub utc: Option<IecUtcTime>,
    /// Independent Quality applicability.
    pub quality_state: Applicability,
    /// Independent UTC applicability.
    pub utc_state: Applicability,
    /// Independent sample-sync applicability.
    pub sample_sync_state: Applicability,
}
/// Invalid caller configuration; no input assessment is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigurationError;
impl core::fmt::Display for ConfigurationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid explicit measurement mapping/policy")
    }
}
impl core::error::Error for ConfigurationError {}
impl Mapping {
    /// Validate explicit finite affine/base metadata, without deriving a physical interpretation.
    /// # Errors
    /// Exponent, nonfinite/zero/negative scale/base or nonfinite offset.
    pub fn validate(self) -> Result<(), ConfigurationError> {
        if !(-24..=24).contains(&self.exponent)
            || !self.scale.is_finite()
            || self.scale <= 0.0
            || !self.offset.is_finite()
            || self.base.is_some_and(|v| !v.is_finite() || v <= 0.0)
        {
            return Err(ConfigurationError);
        }
        Ok(())
    }
}
impl Policy {
    /// Validate explicit masks/accuracy; no permissive defaults are inserted.
    /// # Errors
    /// Unknown mask bits or undefined maximum accuracy.
    pub fn validate(self) -> Result<(), ConfigurationError> {
        if self.allowed_validities & !0x0f != 0
            || self.rejected_quality_flags & !0x1ffc != 0
            || self.maximum_accuracy > 24
            || self.allowed_sample_sync & !7 != 0
        {
            return Err(ConfigurationError);
        }
        Ok(())
    }
}
fn numeric(value: BorrowedData<'_>) -> Option<Numeric> {
    Some(match value {
        BorrowedData::Integer(value) => Numeric::Signed(value),
        BorrowedData::Unsigned(value) => Numeric::Unsigned(value),
        BorrowedData::FloatingPoint(bytes) => {
            let (&format, bytes) = bytes.split_first()?;
            match format {
                8 => Numeric::Float32(u32::from_be_bytes(bytes.try_into().ok()?)),
                11 => Numeric::Float64(u64::from_be_bytes(bytes.try_into().ok()?)),
                _ => return None,
            }
        }
        _ => return None,
    })
}
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "wide integer round trips detect binary64 precision loss, including u64::MAX rounding to 2^64"
)]
fn number(value: Numeric) -> (f64, bool) {
    match value {
        Numeric::Signed(v) => {
            let converted = v as f64;
            (converted, converted as i128 != i128::from(v))
        }
        Numeric::Unsigned(v) => {
            let converted = v as f64;
            (converted, converted as u128 != u128::from(v))
        }
        Numeric::Float32(bits) => (f64::from(f32::from_bits(bits)), false),
        Numeric::Float64(bits) => (f64::from_bits(bits), false),
    }
}
fn quality(value: Option<BorrowedData<'_>>, policy: Policy) -> (Option<IecQuality>, Applicability) {
    let Some(value) = value else {
        return (
            None,
            if policy.require_quality {
                Applicability::Missing
            } else {
                Applicability::NotSupplied
            },
        );
    };
    let BorrowedData::BitString(bits) = value else {
        return (None, Applicability::Unsupported);
    };
    let width = bits
        .bytes
        .len()
        .checked_mul(8)
        .and_then(|n| n.checked_sub(usize::from(bits.unused_bits)))
        .and_then(|n| u8::try_from(n).ok());
    let Some(width) = width.filter(|width| (13..=32).contains(width)) else {
        return (None, Applicability::Unsupported);
    };
    let Ok(q) = IecQuality::from_data(value, width) else {
        return (None, Applicability::Invalid);
    };
    let state = if !q.base_profile() || q.validity() == QualityValidity::Reserved {
        Applicability::Unsupported
    } else if policy.allowed_validities & (1 << q.validity() as u8) == 0
        || q.position_flags() & policy.rejected_quality_flags != 0
    {
        Applicability::Rejected
    } else {
        Applicability::Allowed
    };
    (Some(q), state)
}
fn utc(value: Option<BorrowedData<'_>>, policy: Policy) -> (Option<IecUtcTime>, Applicability) {
    let Some(value) = value else {
        return (
            None,
            if policy.require_utc {
                Applicability::Missing
            } else {
                Applicability::NotSupplied
            },
        );
    };
    if !matches!(value, BorrowedData::UtcTime(_)) {
        return (None, Applicability::Unsupported);
    }
    let Ok(t) = IecUtcTime::from_data(value) else {
        return (None, Applicability::Invalid);
    };
    let state = if t.accuracy() > 24 {
        Applicability::Unsupported
    } else if (policy.reject_clock_failure && t.clock_failure())
        || (policy.reject_unsynchronized_utc && t.clock_not_synchronized())
        || (policy.require_leap_known && !t.leap_seconds_known())
        || t.accuracy() > policy.maximum_accuracy
    {
        Applicability::Rejected
    } else {
        Applicability::Allowed
    };
    (Some(t), state)
}
/// Assess caller-selected value/q/t with independent sample synchronization and explicit arithmetic:
/// `((numeric * base_or_one * scale * direction) + offset) * 10^exponent`.
/// Every arithmetic step must remain finite; no saturation, zero substitution or implicit rounding
/// permission. This pure no-allocation/no-I/O function does not bind model/mapping/schema/association
/// owners, verify CDC/phase/RMS semantics, establish freshness or grant live physical admission.
/// # Errors
/// Invalid caller mapping/policy. Scalar/profile/policy refusals are complete typed assessments.
pub fn assess(
    input: Input<'_>,
    mapping: Mapping,
    policy: Policy,
) -> Result<Assessment, ConfigurationError> {
    mapping.validate()?;
    policy.validate()?;
    let (quality, quality_state) = quality(input.quality, policy);
    let (utc, utc_state) = utc(input.utc, policy);
    let sample_sync_state = match input.sample_sync {
        None => {
            if policy.require_sample_sync {
                Applicability::Missing
            } else {
                Applicability::NotSupplied
            }
        }
        Some(3 | 4 | 255) => Applicability::Unsupported,
        Some(5..=254) if policy.allowed_sample_sync & 2 == 0 => Applicability::Rejected,
        Some(5..=254) => Applicability::Allowed,
        Some(code) if policy.allowed_sample_sync & (1 << code) == 0 => Applicability::Rejected,
        Some(_) => Applicability::Allowed,
    };
    let numeric = numeric(input.value);
    let mut result = Assessment {
        state: State::ExplicitOnly,
        numeric,
        physical: None,
        integer_rounded: false,
        quality,
        utc,
        quality_state,
        utc_state,
        sample_sync_state,
    };
    let Some(raw) = numeric else {
        result.state = State::Unsupported;
        return Ok(result);
    };
    let (value, rounded) = number(raw);
    result.integer_rounded = rounded;
    let mut transformed = value * mapping.base.unwrap_or(1.0);
    let mut finite =
        value.is_finite() && transformed.is_finite() && !(value != 0.0 && transformed == 0.0);
    let before = transformed;
    transformed *= mapping.scale;
    finite &= transformed.is_finite() && !(before != 0.0 && transformed == 0.0);
    if mapping.negate {
        transformed = -transformed;
    }
    transformed += mapping.offset;
    finite &= transformed.is_finite();
    let mut multiplier = 1.0;
    for _ in 0..mapping.exponent.unsigned_abs() {
        multiplier *= 10.0;
    }
    let before = transformed;
    if mapping.exponent < 0 {
        transformed /= multiplier;
    } else {
        transformed *= multiplier;
    }
    finite &= transformed.is_finite() && !(before != 0.0 && transformed == 0.0);
    let roles = [quality_state, utc_state, sample_sync_state];
    result.state = if !finite
        || (rounded && mapping.integers == IntegerPolicy::Exact)
        || roles
            .iter()
            .any(|s| matches!(s, Applicability::Invalid | Applicability::Rejected))
    {
        State::Invalid
    } else if roles.contains(&Applicability::Unsupported) {
        State::Unsupported
    } else if roles.contains(&Applicability::Missing) {
        State::Missing
    } else {
        State::ExplicitOnly
    };
    if result.state == State::ExplicitOnly {
        result.physical = Some(transformed);
    }
    Ok(result)
}
