//! Selected source basic-type compatibility with the current bounded MMS mapping.
use super::{T, TypeDescription};
use crate::variable_access::type_description::BorrowedType;
use openiec61850_scl::lexical::{bit_string_width, visible_string_max};

/// Named fields in the library's L2 PhyComAddr MMS profile, in server encoding order.
pub const PHYCOMADDR_FIELDS: [(&[u8], TypeDescription); 4] = [
    (b"Addr", TypeDescription::OctetString(6)),
    (b"PRIORITY", TypeDescription::Unsigned(8)),
    (b"VID", TypeDescription::Unsigned(16)),
    (b"APPID", TypeDescription::Unsigned(16)),
];
pub(super) fn matches_basic(name: Option<&str>, kind: T<'_>) -> Option<bool> {
    if let Some(name) = name {
        if let Some(width) = bit_string_width(name) {
            let width = i32::from(width);
            return Some(
                kind == T::BitString(width) || (name == "Quality" && kind == T::BitString(-width)),
            );
        }
        if let Some(max) = visible_string_max(name) {
            return Some(kind == T::VisibleString(-i32::from(max)));
        }
    }
    Some(match name {
        None | Some("Struct") => matches!(kind, T::Structure(_)),
        Some("PhyComAddr") => physical_address(kind),
        Some("BOOLEAN") => kind == T::Boolean,
        Some("INT8") => kind == T::Integer(8),
        Some("INT16") => kind == T::Integer(16),
        Some("INT24") => kind == T::Integer(24),
        Some("INT32") => kind == T::Integer(32),
        Some("INT64") => kind == T::Integer(64),
        Some("INT8U") => kind == T::Unsigned(8),
        Some("INT16U") => kind == T::Unsigned(16),
        Some("INT24U") => kind == T::Unsigned(24),
        Some("INT32U") => kind == T::Unsigned(32),
        Some("Enum") => matches!(kind, T::Integer(8 | 16 | 32)),
        Some("Timestamp") => kind == T::UtcTime,
        Some("EntryTime") => kind == T::BinaryTime(true),
        Some("EntryID") => kind == T::OctetString(8),
        Some("Octet64") => kind == T::OctetString(-64),
        Some("Unicode255") => kind == T::MmsString(-255),
        Some("ObjRef") => kind == T::VisibleString(-129),
        Some("Currency") => kind == T::VisibleString(-3),
        Some("FLOAT32") => {
            kind == T::FloatingPoint {
                format_width: 32,
                exponent_width: 8,
            }
        }
        Some("FLOAT64") => {
            kind == T::FloatingPoint {
                format_width: 64,
                exponent_width: 11,
            }
        }
        _ => return None,
    })
}
pub(super) fn enum_ordinal_fits(kind: T<'_>, ordinal: i32) -> bool {
    match kind {
        T::Integer(8) => i8::try_from(ordinal).is_ok(),
        T::Integer(16) => i16::try_from(ordinal).is_ok(),
        T::Integer(32) => true,
        _ => false,
    }
}

fn physical_address(kind: T<'_>) -> bool {
    let T::Structure(fields) = kind else {
        return false;
    };
    if fields.len() != PHYCOMADDR_FIELDS.len() {
        return false;
    }
    PHYCOMADDR_FIELDS.iter().all(|(name, kind)| {
        let mut matching = fields.iter().filter(|field| field.name == Some(*name));
        let Some(field) = matching.next() else {
            return false;
        };
        matching.next().is_none()
            && field.description.node() == BorrowedType::from_owned(kind).node()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::BorrowedData;
    use openiec61850_scl::type_model::{
        LexicalValueStatus, TypeProfile, lexical_scalar_value_status,
    };

    #[test]
    fn unicode_limit_counts_characters_in_scl_and_mms() {
        let kind = T::MmsString(-255);
        assert_eq!(matches_basic(Some("Unicode255"), kind), Some(true));
        let schema = BorrowedType::from_node(&kind);
        for (length, valid) in [(255, true), (256, false)] {
            let value = "Ж".repeat(length);
            assert_eq!(
                lexical_scalar_value_status(TypeProfile::Supported, "Unicode255", &value)
                    == LexicalValueStatus::Valid,
                valid
            );
            assert_eq!(
                schema.accepts_value(BorrowedData::MmsString(value.as_bytes())),
                valid
            );
        }
    }
}
