//! Bind MMS/SCL conversion to an exact DA or BDA declaration.
use super::{
    enum_val_label, parse_enum_val, parse_special_val, parse_string_val, string_val_text,
    write_special_val,
};
use crate::data::{BorrowedData, Data};
use crate::variable_access::type_description::BorrowedType;
use alloc::collections::BTreeMap;
use openiec61850_scl::{
    instance_model::{InstanceErrorKind, InstanceModel, PathComponent},
    lexical::{bit_string_width, visible_string_max},
    type_model::{CheckedEnum, DataAttribute, TypeModel},
};

enum Conversion<'m> {
    Enum(CheckedEnum<'m>),
    String(&'m str),
    Special(&'m str),
}

/// Reusable scalar converter for one DA or BDA in an immutable SCL model.
pub struct ScalarVal<'m>(Conversion<'m>);

/// A complete, reversible interpretation of one selected SCL Enum.
/// The binding borrows its model and indexes the application values once.
pub struct DomainEnum<'m, T> {
    leaf: ScalarVal<'m>,
    values: BTreeMap<i32, T>,
    ordinals: BTreeMap<T, i32>,
}

impl<T: Copy + Ord> DomainEnum<'_, T> {
    /// Check the remote schema against the entire bound catalog.
    pub fn matches_schema(&self, schema: BorrowedType<'_>) -> bool {
        self.leaf.matches_schema(schema)
    }

    /// Interpret a signed MMS Read or report value without allocating.
    pub fn decode(&self, value: BorrowedData<'_>) -> Option<T> {
        let BorrowedData::Integer(ordinal) = value else {
            return None;
        };
        self.values.get(&i32::try_from(ordinal).ok()?).copied()
    }

    /// Prepare the declared signed MMS value for a mapped application value.
    pub fn encode(&self, value: T) -> Option<Data<'static>> {
        Some(Data::Integer(i64::from(*self.ordinals.get(&value)?)))
    }
}

impl<'m> ScalarVal<'m> {
    /// Bind application meanings by declared label, independent of LN class and ordinal.
    /// Returns None for a different type ID, a non-Enum, missing or extra labels,
    /// repeated normalized labels or duplicate application values.
    pub fn interpret_enum<T: Copy + Ord>(
        self,
        type_id: &str,
        meanings: &[(&str, T)],
    ) -> Option<DomainEnum<'m, T>> {
        let catalog = self.enum_catalog()?;
        let declaration = catalog.declaration();
        if declaration.id != type_id || declaration.values.len() != meanings.len() {
            return None;
        }
        let mut values = BTreeMap::new();
        let mut ordinals = BTreeMap::new();
        for &(label, meaning) in meanings {
            let ordinal = catalog.entry(label)?.ordinal;
            if values.insert(ordinal, meaning).is_some()
                || ordinals.insert(meaning, ordinal).is_some()
            {
                return None;
            }
        }
        Some(DomainEnum {
            leaf: self,
            values,
            ordinals,
        })
    }

    /// Resolve the path and bind its basic type and, for Enum, its own validated catalog.
    ///
    /// # Errors
    /// Invalid selection, ambiguous catalog or unsupported scalar representation.
    pub fn bind(
        model: &'m InstanceModel,
        node: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<Self, InstanceErrorKind> {
        let leaf = model.attribute_at(node, object, path)?;
        Self::from_declaration(&model.types, leaf)
    }

    /// Bind the scalar representation of a supplied DA or BDA in a template set.
    /// Array declarations describe one element. Use bind for instance path and index checks.
    /// The caller must select the declaration from the intended model.
    /// # Errors
    /// Missing or ambiguous Enum catalog, structure or unsupported scalar type.
    pub fn from_declaration(
        model: &'m TypeModel,
        leaf: &'m DataAttribute,
    ) -> Result<Self, InstanceErrorKind> {
        let kind = leaf.basic_type.as_str();
        let conversion = match kind {
            "Enum" => Conversion::Enum(model.enum_catalog(leaf)?),
            "Unicode255" | "Currency" | "ObjRef" => Conversion::String(kind),
            name if visible_string_max(name).is_some() => Conversion::String(kind),
            "BOOLEAN" | "INT8" | "INT16" | "INT24" | "INT32" | "INT64" | "INT8U" | "INT16U"
            | "INT24U" | "INT32U" | "FLOAT32" | "FLOAT64" | "Timestamp" | "EntryTime"
            | "EntryID" | "Octet64" => Conversion::Special(kind),
            name if bit_string_width(name).is_some() => Conversion::Special(kind),
            _ => return Err(InstanceErrorKind::UnsupportedValue(kind.into())),
        };
        Ok(Self(conversion))
    }

    /// Borrow the selected Enum's indexed catalog, including labels, signed ordinals
    /// and declaration order. Other scalar types return None.
    pub fn enum_catalog(&self) -> Option<&CheckedEnum<'m>> {
        match &self.0 {
            Conversion::Enum(catalog) => Some(catalog),
            _ => None,
        }
    }

    /// Check the selected leaf against the corresponding MMS attribute schema.
    /// An Enum accepts signed 8-, 16- or 32-bit schemas covering its full catalog.
    pub fn matches_schema(&self, schema: BorrowedType<'_>) -> bool {
        let node = schema.node();
        match &self.0 {
            Conversion::Enum(catalog) => {
                // The validated catalog is nonempty and the ordinal index is sorted.
                let mut ordinals = catalog.ordinals();
                ordinals
                    .next()
                    .is_some_and(|min| super::basic_type::enum_ordinal_fits(node, min))
                    && ordinals
                        .next_back()
                        .is_none_or(|max| super::basic_type::enum_ordinal_fits(node, max))
            }
            Conversion::String(kind) | Conversion::Special(kind) => {
                super::matches_basic(Some(kind), node) == Some(true)
            }
        }
    }

    /// Convert decoded Val text for MMS Write. Up to 64 scratch bytes suffice.
    pub fn parse<'a>(&self, text: &'a str, scratch: &'a mut [u8]) -> Option<Data<'a>> {
        match &self.0 {
            Conversion::Enum(catalog) => parse_enum_val(catalog, text),
            Conversion::String(kind) => parse_string_val(kind, text),
            Conversion::Special(kind) => parse_special_val(kind, text, scratch),
        }
    }

    /// Convert MMS data into Val character data. The result borrows the catalog,
    /// the MMS payload or the scratch buffer (up to 88 bytes).
    pub fn text<'a>(&'a self, value: BorrowedData<'a>, scratch: &'a mut [u8]) -> Option<&'a str> {
        match &self.0 {
            Conversion::Enum(catalog) => enum_val_label(catalog, value),
            Conversion::String(kind) => string_val_text(kind, value),
            Conversion::Special(kind) => write_special_val(kind, value, scratch),
        }
    }
}
