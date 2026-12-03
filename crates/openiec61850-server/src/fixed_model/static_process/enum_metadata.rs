//! Versioned static seed type metadata. Legacy rows contain a bare MMS type.
use super::{FixedModelError, StaticProcessError, TypeLimits, decode_type, encode_type};
use crate::scl_model::EnumRule;
use alloc::{boxed::Box, vec::Vec};
use openiec61850_mms::variable_access::type_description::TypeDescription as Type;

// The zero prefix is not a valid MMS TypeDescription tag.
const HEADER: &[u8] = b"\0ENUM\x01";
const MAX_BYTES: usize = 65536;

fn invalid() -> StaticProcessError {
    FixedModelError::InvalidComponentSchema.into()
}

fn number(out: &mut Vec<u8>, n: usize) -> Result<(), StaticProcessError> {
    out.extend_from_slice(&u32::try_from(n).map_err(|_| invalid())?.to_be_bytes());
    Ok(())
}

fn encode_rule(rule: &EnumRule, out: &mut Vec<u8>) -> Result<(), StaticProcessError> {
    match rule {
        EnumRule::Ordinals(values) => {
            number(out, values.len())?;
            if values.len() > MAX_BYTES.saturating_sub(out.len()) / 4 {
                return Err(FixedModelError::ResourceLimit("static Enum metadata").into());
            }
            for n in values {
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        EnumRule::Elements(child) => encode_rule(child, out)?,
        EnumRule::Fields(fields) => {
            number(out, fields.len())?;
            for (index, child) in fields {
                number(out, *index)?;
                encode_rule(child, out)?;
            }
        }
    }
    Ok(())
}

pub(super) fn encode(kind: &Type, rule: Option<&EnumRule>) -> Result<Vec<u8>, StaticProcessError> {
    let mut bytes = Vec::new();
    encode_type(kind, TypeLimits::default(), &mut bytes)
        .map_err(FixedModelError::VariableAccess)?;
    let Some(rule) = rule else { return Ok(bytes) };
    let mut out = HEADER.to_vec();
    number(&mut out, bytes.len())?;
    out.extend_from_slice(&bytes);
    encode_rule(rule, &mut out)?;
    Ok(out)
}

fn word(input: &mut &[u8]) -> Result<[u8; 4], StaticProcessError> {
    let (bytes, rest) = input.split_first_chunk::<4>().ok_or_else(invalid)?;
    *input = rest;
    Ok(*bytes)
}

// Recursion is bounded by the previously decoded type tree. Array counts never
// expand the rule. Catalog counts are checked against the remaining buffer.
fn decode_rule(kind: &Type, input: &mut &[u8]) -> Result<EnumRule, StaticProcessError> {
    match kind {
        Type::Integer(width @ (8 | 16 | 32)) => {
            let count = u32::from_be_bytes(word(input)?) as usize;
            if count == 0 || count > input.len() / 4 {
                return Err(invalid());
            }
            let mut ordinals = Vec::with_capacity(count);
            for _ in 0..count {
                let n = i32::from_be_bytes(word(input)?);
                if (*width == 8 && i8::try_from(n).is_err())
                    || (*width == 16 && i16::try_from(n).is_err())
                    || ordinals.last().is_some_and(|prev| *prev >= n)
                {
                    return Err(invalid());
                }
                ordinals.push(n);
            }
            Ok(EnumRule::Ordinals(ordinals))
        }
        Type::Array { element, .. } => {
            Ok(EnumRule::Elements(Box::new(decode_rule(element, input)?)))
        }
        Type::Structure(components) => {
            let count = u32::from_be_bytes(word(input)?) as usize;
            if count == 0 || count > components.len() {
                return Err(invalid());
            }
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let index = u32::from_be_bytes(word(input)?) as usize;
                let field = components.get(index).ok_or_else(invalid)?;
                if fields.last().is_some_and(|(prev, _)| *prev >= index) {
                    return Err(invalid());
                }
                fields.push((index, decode_rule(&field.description, input)?));
            }
            Ok(EnumRule::Fields(fields))
        }
        _ => Err(invalid()),
    }
}

pub(super) fn decode(bytes: &[u8]) -> Result<(Type, Option<EnumRule>), StaticProcessError> {
    let Some(mut input) = bytes.strip_prefix(HEADER) else {
        let kind =
            decode_type(bytes, TypeLimits::default()).map_err(FixedModelError::VariableAccess)?;
        return Ok((kind, None));
    };
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let len = u32::from_be_bytes(word(&mut input)?) as usize;
    let (ty, mut rules) = input.split_at_checked(len).ok_or_else(invalid)?;
    let kind = decode_type(ty, TypeLimits::default()).map_err(FixedModelError::VariableAccess)?;
    let rule = decode_rule(&kind, &mut rules)?;
    if !rules.is_empty() {
        return Err(invalid());
    }
    Ok((kind, Some(rule)))
}
