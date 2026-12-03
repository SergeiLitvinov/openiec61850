//! SCL numeric and Boolean values mapped to their MMS representation.
use crate::data::{BorrowedData, Data};
use core::fmt::{self, Write};
use openiec61850_scl::lexical::{decode_float32, decode_float64};
use openiec61850_scl::type_model::{LexicalValueStatus, TypeProfile, lexical_scalar_value_status};

/// Parse BOOLEAN or a supported fixed-width SCL integer into an MMS value.
pub fn parse_discrete_val(kind: &str, text: &str) -> Option<Data<'static>> {
    let text = openiec61850_scl::lexical::normalize_value(kind, text);
    let value = match kind {
        "BOOLEAN" => {
            return Some(Data::Boolean(match text {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return None,
            }));
        }
        "INT8" | "INT16" | "INT24" | "INT32" | "INT64" => Data::Integer(text.parse().ok()?),
        "INT8U" | "INT16U" | "INT24U" | "INT32U" => Data::Unsigned(text.parse().ok()?),
        _ => return None,
    };
    (lexical_scalar_value_status(TypeProfile::Supported, kind, text) == LexicalValueStatus::Valid)
        .then_some(value)
}

/// Parse a FLOAT32 Val into its five MMS content octets.
pub fn parse_float32_val(text: &str) -> Option<[u8; 5]> {
    let [a, b, c, d] = decode_float32(text)?.to_be_bytes();
    Some([8, a, b, c, d])
}

/// Parse a FLOAT64 Val into its nine MMS content octets.
pub fn parse_float64_val(text: &str) -> Option<[u8; 9]> {
    let mut bytes = [0; 9];
    bytes[0] = 11;
    bytes[1..].copy_from_slice(&decode_float64(text)?.to_be_bytes());
    Some(bytes)
}

// Stage the short scientific spelling so a capacity failure never writes a prefix.
#[derive(Default)]
struct Decimal {
    bytes: [u8; 32],
    len: usize,
}

impl Write for Decimal {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub(super) fn write_float_val<'a>(
    kind: &str,
    bytes: &[u8],
    output: &'a mut [u8],
) -> Option<&'a str> {
    let mut decimal = Decimal::default();
    match (kind, bytes) {
        ("FLOAT32", [8, payload @ ..]) => {
            let value = f32::from_be_bytes(payload.try_into().ok()?);
            if !value.is_finite() {
                return None;
            }
            write!(decimal, "{value:e}").ok()?;
        }
        ("FLOAT64", [11, payload @ ..]) => {
            let value = f64::from_be_bytes(payload.try_into().ok()?);
            if !value.is_finite() {
                return None;
            }
            write!(decimal, "{value:e}").ok()?;
        }
        _ => return None,
    }
    decimal.copy_into(output)
}

impl Decimal {
    fn copy_into<'a>(&self, output: &'a mut [u8]) -> Option<&'a str> {
        let result = output.get_mut(..self.len)?;
        result.copy_from_slice(&self.bytes[..self.len]);
        core::str::from_utf8(result).ok()
    }
}

pub(super) fn write_discrete_val<'a>(
    kind: &str,
    value: BorrowedData<'_>,
    output: &'a mut [u8],
) -> Option<&'a str> {
    let mut decimal = Decimal::default();
    match value {
        BorrowedData::Integer(n) => write!(decimal, "{n}").ok()?,
        BorrowedData::Unsigned(n) => write!(decimal, "{n}").ok()?,
        BorrowedData::Boolean(b) => decimal.write_str(if b { "true" } else { "false" }).ok()?,
        _ => return None,
    }
    let text = core::str::from_utf8(&decimal.bytes[..decimal.len]).ok()?;
    let parsed = parse_discrete_val(kind, text)?;
    if BorrowedData::from_owned(&parsed) != value {
        return None;
    }
    decimal.copy_into(output)
}
