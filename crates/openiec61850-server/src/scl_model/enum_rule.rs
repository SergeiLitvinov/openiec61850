//! SCL-only restrictions on values that share an MMS Integer representation.
use super::{Data, DataAttribute, DataObjectMember, SclModelError, TypeDescription, TypeModel};
use alloc::{boxed::Box, vec::Vec};
use openiec61850_scl::type_model::DataObjectType;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum EnumRule {
    Ordinals(Vec<i32>),
    Elements(Box<Self>),
    Fields(Vec<(usize, Self)>),
}

impl EnumRule {
    pub(crate) fn accepts(&self, value: &Data<'_>) -> bool {
        match (self, value) {
            (Self::Ordinals(ordinals), Data::Integer(n)) => {
                i32::try_from(*n).is_ok_and(|ordinal| ordinals.binary_search(&ordinal).is_ok())
            }
            (Self::Elements(rule), Data::Array(values)) => values.iter().all(|v| rule.accepts(v)),
            (Self::Fields(fields), Data::Structure(values)) => fields
                .iter()
                .all(|(i, rule)| values.get(*i).is_some_and(|v| rule.accepts(v))),
            _ => false,
        }
    }
}

pub(super) enum Declaration<'a> {
    Attribute(&'a DataAttribute),
    Object(&'a DataObjectType),
}

impl Declaration<'_> {
    /// Follow the already bounded MMS schema, including only fields projected into this FC.
    pub(super) fn rule(
        self,
        types: &TypeModel,
        schema: &TypeDescription,
    ) -> Result<Option<EnumRule>, SclModelError> {
        if let TypeDescription::Array { element, .. } = schema {
            return Ok(self
                .rule(types, element)?
                .map(|rule| EnumRule::Elements(Box::new(rule))));
        }
        if let Self::Attribute(a) = &self {
            if a.basic_type == "Enum" {
                let catalog = openiec61850_scl::type_model::checked_enum(types, a)
                    .ok_or_else(|| SclModelError::UnsupportedShape(a.name.clone()))?;
                let mut ordinals: Vec<_> = catalog.values.iter().map(|v| v.ordinal).collect();
                ordinals.sort_unstable();
                return Ok(Some(EnumRule::Ordinals(ordinals)));
            }
            if a.basic_type != "Struct" {
                return Ok(None);
            }
        }
        let TypeDescription::Structure(fields) = schema else {
            return Err(SclModelError::UnsupportedShape(
                "expected SCL structure".into(),
            ));
        };
        let mut rules = Vec::new();
        for (index, field) in fields.iter().enumerate() {
            let name = field
                .name
                .as_deref()
                .and_then(|n| core::str::from_utf8(n).ok())
                .ok_or_else(|| SclModelError::UnsupportedShape("unnamed SCL field".into()))?;
            let child = match &self {
                Self::Attribute(a) => types
                    .data_attribute_types
                    .iter()
                    .find(|t| Some(t.id.as_str()) == a.type_id.as_deref())
                    .and_then(|t| t.attributes.iter().find(|b| b.name == name))
                    .map(Declaration::Attribute),
                Self::Object(o) => o.members.iter().find_map(|member| match member {
                    DataObjectMember::Attribute(a) if a.name == name => {
                        Some(Declaration::Attribute(a))
                    }
                    DataObjectMember::Structured(r, _) if r.name == name => types
                        .data_object_types
                        .iter()
                        .find(|t| t.id == r.type_id)
                        .map(Declaration::Object),
                    _ => None,
                }),
            }
            .ok_or_else(|| SclModelError::UnsupportedShape(name.into()))?;
            if let Some(rule) = child.rule(types, &field.description)? {
                rules.push((index, rule));
            }
        }
        Ok((!rules.is_empty()).then_some(EnumRule::Fields(rules)))
    }
}
