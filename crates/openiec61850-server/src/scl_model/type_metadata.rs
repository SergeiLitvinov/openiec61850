//! Declaration-derived metadata for the existing bounded SCL value subset.
//! Enum precision is a provisional 8/16/32-bit profile fitted to all declared ordinals.
use super::{DataAttribute, FixedModelError, FixedModelLimits, SclModelError, TypeModel};
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::vec::Vec;
use openiec61850_mms::ied::scl_values::PHYCOMADDR_FIELDS;
use openiec61850_mms::variable_access::type_description::{
    TypeComponent, TypeDescription, TypeLimits,
};

struct Budget {
    remaining: usize,
    limits: TypeLimits,
}
impl Budget {
    fn claim(&mut self, depth: usize) -> Result<(), SclModelError> {
        if depth > self.limits.max_depth || self.remaining == 0 {
            return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                "SCL type tree",
            )));
        }
        self.remaining -= 1;
        Ok(())
    }
}
pub(super) fn describe(
    types: &TypeModel,
    attribute: &DataAttribute,
    instance: Option<&super::DataObjectInstance>,
    path: &mut Vec<super::PathComponent>,
    limits: FixedModelLimits,
) -> Result<TypeDescription, SclModelError> {
    let limits = TypeLimits {
        max_identifier_length: limits
            .max_identifier_length
            .min(TypeLimits::default().max_identifier_length),
        ..TypeLimits::default()
    };
    let mut budget = Budget {
        remaining: limits.max_nodes,
        limits,
    };
    declaration(types, attribute, instance, path, 1, &mut budget)
}
fn declaration(
    types: &TypeModel,
    attribute: &DataAttribute,
    instance: Option<&super::DataObjectInstance>,
    path: &mut Vec<super::PathComponent>,
    depth: usize,
    budget: &mut Budget,
) -> Result<TypeDescription, SclModelError> {
    budget.claim(depth)?;
    let size = instance.map_or(attribute.count, |o| {
        o.member_count(&path[..path.len() - 1], &attribute.name, attribute.count)
    });
    if size != 0 {
        // The schema stores one element, independently of the number of runtime values.
        budget.claim(depth + 1)?;
        path.last_mut().unwrap().index = Some(0);
        let child = element(types, attribute, instance, path, depth + 1, budget)?;
        path.last_mut().unwrap().index = None;
        Ok(TypeDescription::Array {
            count: size,
            element: Box::new(child),
        })
    } else {
        element(types, attribute, instance, path, depth, budget)
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "one exhaustive SCL basic-type mapping keeps value and metadata cases auditable"
)]
fn element(
    types: &TypeModel,
    attribute: &DataAttribute,
    instance: Option<&super::DataObjectInstance>,
    path: &mut Vec<super::PathComponent>,
    depth: usize,
    budget: &mut Budget,
) -> Result<TypeDescription, SclModelError> {
    if let Some(width) = openiec61850_scl::lexical::bit_string_width(&attribute.basic_type) {
        return Ok(TypeDescription::BitString(i32::from(width)));
    }
    if let Some(max) = openiec61850_scl::lexical::visible_string_max(&attribute.basic_type) {
        return Ok(TypeDescription::VisibleString(-i32::from(max)));
    }
    Ok(match attribute.basic_type.as_str() {
        "Struct" => {
            let kind = attribute
                .type_id
                .as_ref()
                .and_then(|id| {
                    types
                        .data_attribute_types
                        .iter()
                        .find(|kind| &kind.id == id)
                })
                .ok_or_else(|| SclModelError::UnsupportedShape(attribute.name.clone()))?;
            if kind.attributes.is_empty() || kind.attributes.len() > budget.remaining {
                return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                    "SCL type components",
                )));
            }
            let mut components = Vec::new();
            for member in &kind.attributes {
                if member.name.len() > budget.limits.max_identifier_length {
                    return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                        "SCL type component name",
                    )));
                }
                path.push(super::PathComponent {
                    name: member.name.clone(),
                    index: None,
                });
                let description = declaration(types, member, instance, path, depth + 1, budget)?;
                path.pop();
                components.push(TypeComponent {
                    name: Some(member.name.as_bytes().to_vec()),
                    description,
                });
            }
            TypeDescription::Structure(components)
        }
        "PhyComAddr" => {
            let mut components = Vec::with_capacity(PHYCOMADDR_FIELDS.len());
            for (name, description) in PHYCOMADDR_FIELDS {
                budget.claim(depth + 1)?;
                if name.len() > budget.limits.max_identifier_length {
                    return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                        "SCL type component name",
                    )));
                }
                components.push(TypeComponent {
                    name: Some(name.to_vec()),
                    description,
                });
            }
            TypeDescription::Structure(components)
        }
        "BOOLEAN" => TypeDescription::Boolean,
        "Timestamp" => TypeDescription::UtcTime,
        "EntryTime" => TypeDescription::BinaryTime(true),
        "EntryID" => TypeDescription::OctetString(8),
        "Unicode255" => TypeDescription::MmsString(-255),
        "ObjRef" => TypeDescription::VisibleString(-129),
        "Currency" => TypeDescription::VisibleString(-3),
        "Octet64" => TypeDescription::OctetString(-64),
        "FLOAT32" => TypeDescription::FloatingPoint {
            format_width: 32,
            exponent_width: 8,
        },
        "FLOAT64" => TypeDescription::FloatingPoint {
            format_width: 64,
            exponent_width: 11,
        },
        "INT8" => TypeDescription::Integer(8),
        "INT16" => TypeDescription::Integer(16),
        "INT24" => TypeDescription::Integer(24),
        "INT32" => TypeDescription::Integer(32),
        "INT64" => TypeDescription::Integer(64),
        "INT8U" => TypeDescription::Unsigned(8),
        "INT16U" => TypeDescription::Unsigned(16),
        "INT24U" => TypeDescription::Unsigned(24),
        "INT32U" => TypeDescription::Unsigned(32),
        "Enum" => {
            let (min, max) = openiec61850_scl::type_model::checked_enum(types, attribute)
                .and_then(openiec61850_scl::type_model::EnumType::ordinal_range)
                .ok_or_else(|| SclModelError::UnsupportedShape(attribute.name.clone()))?;
            let width = if i8::try_from(min).is_ok() && i8::try_from(max).is_ok() {
                8
            } else if i16::try_from(min).is_ok() && i16::try_from(max).is_ok() {
                16
            } else {
                32
            };
            TypeDescription::Integer(width)
        }
        unsupported => return Err(SclModelError::UnsupportedBasicType(unsupported.to_owned())),
    })
}

#[cfg(test)]
mod tests;
