//! Bounded IEC data-reference to MMS variable-name mapping.
//!
//! Baseline: IEC 61850-7-2:2010+A1:2020 and IEC 61850-8-1:2011+A1:2020,
//! Edition 2.1; verification PROVISIONAL. Only scalar/structured data paths are
//! mapped. Array selectors, control-block references and model/FC existence
//! validation are not provided. The supplied LD name is the exact MMS domain.

#[cfg(feature = "alloc")]
use crate::variable_access::ObjectName;
#[cfg(feature = "alloc")]
use alloc::borrow::ToOwned;
#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(all(test, feature = "alloc"))]
use alloc::string::ToString;
#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(all(test, feature = "alloc"))]
use alloc::vec::Vec;
use core::{error::Error, fmt, str::FromStr};

/// Data functional constraint supported by the current SCL data-template subset.
/// Control-block classes and wildcard selectors are deliberately excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FunctionalConstraint(&'static str);

impl FunctionalConstraint {
    /// Setpoint functional constraint, including the current SP SGCB mapping.
    pub const SETPOINT: Self = Self("SP");
    /// Committed setting-group values.
    pub const SETTING_GROUP: Self = Self("SG");
    /// Explicit selected setting-group edit values.
    pub const SETTING_EDIT: Self = Self("SE");
    /// Control functional constraint.
    pub const CONTROL: Self = Self("CO");
    /// Configuration functional constraint.
    pub const CONFIGURATION: Self = Self("CF");
    /// Exact, case-sensitive IEC spelling.
    pub fn as_str(self) -> &'static str {
        self.0
    }
}

impl FromStr for FunctionalConstraint {
    type Err = ReferenceError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const VALUES: [&str; 13] = [
            "ST", "MX", "CO", "SP", "SG", "SE", "SV", "CF", "DC", "EX", "SR", "BL", "OR",
        ];
        VALUES
            .into_iter()
            .find(|known| *known == value)
            .map(Self)
            .ok_or(ReferenceError::UnsupportedFunctionalConstraint)
    }
}

impl fmt::Display for FunctionalConstraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Invalid syntax or a caller-selected mapping limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceError {
    /// Only the documented data FC subset is accepted.
    UnsupportedFunctionalConstraint,
    /// Expected LD/LN.DO[.component...] using nonempty ASCII identifiers.
    InvalidSyntax,
    /// Domain or resulting MMS item exceeds the supplied byte limit.
    IdentifierTooLong,
}

impl fmt::Display for ReferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedFunctionalConstraint => "unsupported data functional constraint",
            Self::InvalidSyntax => "invalid or unsupported IEC data reference",
            Self::IdentifierTooLong => "mapped MMS identifier exceeds limit",
        })
    }
}
impl Error for ReferenceError {}

mod caller;
#[cfg(feature = "alloc")]
pub(crate) use caller::data_set_parts;
pub use caller::{CallerDataReference, CallerDataSetReference, ReferenceSliceError};

/// Owned name usable in existing MMS Read/Write variable lists.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataReference {
    domain: String,
    item: String,
}

#[cfg(feature = "alloc")]
impl DataReference {
    /// Map LD/LN.DO[.component...] and a separate FC to a domain-specific name.
    ///
    /// Each component must start with an ASCII letter or underscore, followed by
    /// ASCII letters, digits or underscores. This is a conservative supported
    /// syntax, not a full IEC model validator. No IED-name concatenation is inferred.
    /// Both output identifiers are bounded before allocation; nested path length
    /// is consequently bounded too. Arrays must use the explicit alternate-access API.
    ///
    /// # Errors
    /// Returns invalid syntax or an exceeded output identifier limit before allocating.
    pub fn parse(
        reference: &str,
        fc: FunctionalConstraint,
        max_identifier_length: usize,
    ) -> Result<Self, ReferenceError> {
        let parts = caller::data_parts(reference, max_identifier_length)?;
        let mut item = alloc::vec![0; parts.item_len];
        parts.write(fc, &mut item);
        let item = String::from_utf8(item).map_err(|_| ReferenceError::InvalidSyntax)?;
        let domain = parts.domain;

        Ok(Self {
            domain: domain.to_owned(),
            item,
        })
    }

    /// Borrow the mapped name without allocating, for Read or Write requests.
    pub fn object_name(&self) -> ObjectName<'_> {
        ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: self.item.as_bytes(),
        }
    }

    /// Exact logical-device/MMS domain name.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Full MMS item identifier including FC.
    pub fn item(&self) -> &str {
        &self.item
    }
}

fn identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::variable_access::{
        ReadRequest, VariableAccess, VariableAccessLimits, decode_read_request,
        encode_read_request_with_limits,
    };

    #[test]
    fn maps_nested_path_into_real_read_codec() {
        let mapped = DataReference::parse(
            "ReaderIEDLD1/LLN0.Cfg.pair.first",
            "CF".parse().unwrap(),
            64,
        )
        .unwrap();
        assert_eq!(mapped.domain(), "ReaderIEDLD1");
        assert_eq!(mapped.item(), "LLN0$CF$Cfg$pair$first");
        let request = ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![mapped.object_name()]),
        };
        let mut wire = Vec::new();
        encode_read_request_with_limits(7, &request, VariableAccessLimits::default(), &mut wire)
            .unwrap();
        assert_eq!(decode_read_request(&wire).unwrap(), (7, request));
    }

    #[test]
    fn accepts_only_explicit_data_constraints() {
        for value in [
            "ST", "MX", "CO", "SP", "SG", "SE", "SV", "CF", "DC", "EX", "SR", "BL", "OR",
        ] {
            assert_eq!(
                value.parse::<FunctionalConstraint>().unwrap().to_string(),
                value
            );
        }
        for value in ["", "cf", "ALL", "RP", "BR", "CF ", "ZZ"] {
            assert_eq!(
                value.parse::<FunctionalConstraint>(),
                Err(ReferenceError::UnsupportedFunctionalConstraint)
            );
        }
    }

    #[test]
    fn rejects_ambiguous_paths_and_array_selectors() {
        for value in [
            "",
            "LD",
            "/LN.DO",
            "LD/.DO",
            "LD/LN",
            "LD/LN.",
            "LD/LN..DA",
            "LD/LN.DO.",
            "LD/LN.DO/DA",
            "LD/LN$CF$DO",
            "LD/LN.DO(0)",
            "LD/LN.DO[0]",
            "LD/LN.DO DA",
            "LD/LN.Имя",
            "1LD/LN.DO",
            "LD/LN.1DO",
        ] {
            assert_eq!(
                DataReference::parse(value, "ST".parse().unwrap(), 256),
                Err(ReferenceError::InvalidSyntax),
                "{value}"
            );
        }
    }

    #[test]
    fn checks_exact_output_limits_before_allocation() {
        let fc = "MX".parse().unwrap();
        assert_eq!(
            DataReference::parse("LD/LN.DO", fc, 8).unwrap().item(),
            "LN$MX$DO"
        );
        assert_eq!(
            DataReference::parse("LD/LN.DO", fc, 7),
            Err(ReferenceError::IdentifierTooLong)
        );
        assert_eq!(
            DataReference::parse("LongDomain/LN.DO", fc, 8),
            Err(ReferenceError::IdentifierTooLong)
        );
        assert_eq!(
            DataReference::parse("LD/LN.DO", fc, 0),
            Err(ReferenceError::IdentifierTooLong)
        );
        assert!(DataReference::parse("LD/LN.DO", fc, usize::MAX).is_ok());
    }
}
