//! Shared bounded value validation for hosted and caller-memory client/server schemas.
#[cfg(feature = "alloc")]
use super::TypeDescription;
use super::{BorrowedType, BorrowedTypeDescription, TypeLimits, VariableAccessError};
#[cfg(feature = "alloc")]
use crate::data::Data;
use crate::data::{BorrowedData, DataLimits};
impl BorrowedType<'_> {
    /// Check a value with default type/Data quotas, without allocating.
    /// Malformed values/schemas, exceeded quotas or type mismatch return false.
    pub fn accepts_value(self, value: BorrowedData<'_>) -> bool {
        self.check_value(value, TypeLimits::default(), DataLimits::default())
            .unwrap_or(false)
    }
    /// Validate the entire type and Data tree, then compare precision, sizes and structure.
    /// A well-formed value of the wrong type returns Ok(false); no bytes/state are mutated.
    /// ```
    /// use openiec61850_mms::{data::{BorrowedData, DataLimits},
    ///     variable_access::type_description::*};
    /// let node = BorrowedTypeDescription::Integer(8);
    /// let schema = BorrowedType::from_node(&node);
    /// assert!(schema.check_value(BorrowedData::Integer(-128),
    ///     TypeLimits::default(), DataLimits::default())?);
    /// assert!(!schema.accepts_value(BorrowedData::Integer(128)));
    /// # Ok::<(), openiec61850_mms::variable_access::VariableAccessError>(())
    /// ```
    /// # Errors
    /// Invalid schema/Data, exceeded type/Data quotas or encoded size overflow.
    pub fn check_value(
        self,
        value: BorrowedData<'_>,
        types: TypeLimits,
        data: DataLimits,
    ) -> Result<bool, VariableAccessError> {
        super::borrowed::validate_tree(self, types)?;
        crate::data::validate_borrowed_data(value, data)?;
        Ok(conforms(self, value))
    }
}
#[cfg(feature = "alloc")]
impl TypeDescription {
    /// Check a value against this resolved type without temporary allocation.
    /// Invalid encodings and trees beyond the default type/Data budgets return false.
    pub fn accepts_value(&self, value: &Data<'_>) -> bool {
        BorrowedType::from_owned(self).accepts_value(BorrowedData::from_owned(value))
    }
}
fn decimal_digits(mut value: u64) -> usize {
    let mut count = 1;
    while value >= 10 {
        value /= 10;
        count += 1;
    }
    count
}
fn sized(size: i32, len: usize) -> bool {
    let Ok(len) = u32::try_from(len) else {
        return false;
    };
    if size >= 0 {
        len == size.unsigned_abs()
    } else {
        len <= size.unsigned_abs()
    }
}
pub(super) fn conforms(kind: BorrowedType<'_>, value: BorrowedData<'_>) -> bool {
    match (kind.node(), value) {
        (BorrowedTypeDescription::Array { count, element }, BorrowedData::Array(values)) => {
            usize::try_from(count) == Ok(values.len())
                && values.iter().all(|value| conforms(element, value))
        }
        (BorrowedTypeDescription::Structure(components), BorrowedData::Structure(values)) => {
            components.len() == values.len()
                && components
                    .iter()
                    .zip(values.iter())
                    .all(|(kind, value)| conforms(kind.description, value))
        }
        (BorrowedTypeDescription::Boolean, BorrowedData::Boolean(_))
        | (BorrowedTypeDescription::GeneralizedTime, BorrowedData::GeneralizedTime(_))
        | (BorrowedTypeDescription::ObjectIdentifier, BorrowedData::ObjectIdentifier(_))
        | (BorrowedTypeDescription::UtcTime, BorrowedData::UtcTime(_)) => true,
        (BorrowedTypeDescription::Integer(width), BorrowedData::Integer(value)) => {
            width >= 64
                || (width > 0 && {
                    let bound = 1_i64 << (width - 1);
                    value >= -bound && value < bound
                })
        }
        (BorrowedTypeDescription::Unsigned(width), BorrowedData::Unsigned(value)) => {
            width >= 64 || (width > 0 && value < (1_u64 << width))
        }
        (BorrowedTypeDescription::BitString(size), BorrowedData::BitString(bits)) => {
            bits.unused_bits <= 7
                && bits
                    .bytes
                    .len()
                    .checked_mul(8)
                    .and_then(|len| len.checked_sub(usize::from(bits.unused_bits)))
                    .is_some_and(|len| sized(size, len))
        }
        (BorrowedTypeDescription::MmsString(size), BorrowedData::MmsString(bytes)) => {
            core::str::from_utf8(bytes).is_ok_and(|value| sized(size, value.chars().count()))
        }
        (BorrowedTypeDescription::OctetString(size), BorrowedData::OctetString(bytes))
        | (BorrowedTypeDescription::VisibleString(size), BorrowedData::VisibleString(bytes)) => {
            sized(size, bytes.len())
        }
        (
            BorrowedTypeDescription::FloatingPoint {
                format_width,
                exponent_width,
            },
            BorrowedData::FloatingPoint(bytes),
        ) => {
            bytes.first() == Some(&exponent_width)
                && bytes.len().saturating_sub(1).checked_mul(8) == Some(usize::from(format_width))
        }
        (BorrowedTypeDescription::BinaryTime(date), BorrowedData::BinaryTime(bytes)) => {
            bytes.len() == if date { 6 } else { 4 }
        }
        (BorrowedTypeDescription::Bcd(width), BorrowedData::Bcd(value)) => {
            value >= 0 && decimal_digits(value.unsigned_abs()) <= usize::from(width)
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    #[test]
    fn invalid_bit_padding_and_out_of_range_control_values_are_rejected() {
        assert!(
            !TypeDescription::BitString(2).accepts_value(&Data::BitString(crate::BitString {
                unused_bits: 6,
                bytes: &[0x81],
            }))
        );
        assert!(!TypeDescription::Integer(8).accepts_value(&Data::Integer(128)));
        assert!(TypeDescription::Integer(8).accepts_value(&Data::Integer(-128)));
        assert!(
            !TypeDescription::BitString(0).accepts_value(&Data::BitString(crate::BitString {
                unused_bits: 7,
                bytes: &[],
            }))
        );
    }
}
