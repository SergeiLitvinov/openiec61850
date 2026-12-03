//! Owned application references and bounded AlternateAccess selections.
use crate::data_reference::{DataReference, ReferenceError};
use crate::variable_access::{
    AlternateAccess, AlternateAccessStep, ObjectName, VariableSpecification,
};
use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Step {
    Component(String),
    Index(u32),
    Range(u32, u32),
    All,
}

/// Failure to resolve an SCL selection or map it to the supported MMS address syntax.
#[cfg(feature = "scl")]
#[derive(Debug)]
pub enum SclSelectionError {
    /// Invalid instance owner, path or index.
    Model(openiec61850_scl::instance_model::InstanceErrorKind),
    /// Unsupported FC, identifier or selection size.
    Reference(ReferenceError),
}
#[cfg(feature = "scl")]
impl From<ReferenceError> for SclSelectionError {
    fn from(error: ReferenceError) -> Self {
        Self::Reference(error)
    }
}
/// Reference with an explicit ordered selection path, independent of MMS wire storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataSelection {
    reference: DataReference,
    steps: Vec<Step>,
}
impl DataSelection {
    /// Build a selection using the owning LD domain and the DA's declared FC.
    /// The root item includes the first indexed member. Its index and all
    /// following components form AlternateAccess. Unindexed paths use a direct item.
    ///
    /// # Errors
    /// Invalid model path, unsupported FC or identifier, or selection limit exceeded.
    #[cfg(feature = "scl")]
    pub fn from_scl(
        model: &openiec61850_scl::instance_model::InstanceModel,
        node: usize,
        object: &str,
        path: &[openiec61850_scl::instance_model::PathComponent],
    ) -> Result<Self, SclSelectionError> {
        Self::resolve_scl(model, node, object, path, None)
    }

    /// Address a grouped setting through its committed SG or editable SE view.
    /// Edit access still depends on the server's SGCB and association state.
    ///
    /// # Errors
    /// As for `from_scl`, or if the owning DA declares neither SG nor SE.
    #[cfg(feature = "scl")]
    pub fn from_scl_setting(
        model: &openiec61850_scl::instance_model::InstanceModel,
        node: usize,
        object: &str,
        path: &[openiec61850_scl::instance_model::PathComponent],
        class: crate::caller_ied::settings::CallerSettingValueClass,
    ) -> Result<Self, SclSelectionError> {
        Self::resolve_scl(model, node, object, path, Some(class))
    }

    #[cfg(feature = "scl")]
    fn resolve_scl(
        model: &openiec61850_scl::instance_model::InstanceModel,
        node: usize,
        object: &str,
        path: &[openiec61850_scl::instance_model::PathComponent],
        class: Option<crate::caller_ied::settings::CallerSettingValueClass>,
    ) -> Result<Self, SclSelectionError> {
        let owner = model
            .node_identity(node)
            .map_err(SclSelectionError::Model)?;
        let declared = model
            .functional_constraint_at(node, object, path)
            .map_err(SclSelectionError::Model)?;
        let fc = match class {
            None => declared.parse()?,
            Some(class) if matches!(declared, "SG" | "SE") => class.constraint(),
            Some(_) => return Err(ReferenceError::UnsupportedFunctionalConstraint.into()),
        };
        let domain = owner.domain();
        for part in [domain.as_str(), &owner.logical_node, object] {
            identifier(part)?;
        }
        let mut address = alloc::format!("{domain}/{}.{object}", owner.logical_node);
        let mut parts = path.iter();
        let mut first_index = None;
        for part in parts.by_ref() {
            identifier(&part.name)?;
            address.push('.');
            address.push_str(&part.name);
            if part.index.is_some() {
                first_index = part.index;
                break;
            }
        }
        let mut selection = Self::new(DataReference::parse(&address, fc, 256)?);
        if let Some(index) = first_index {
            selection = selection.index(index)?;
        }
        for part in parts {
            selection = selection.component(&part.name)?;
            if let Some(index) = part.index {
                selection = selection.index(index)?;
            }
        }
        Ok(selection)
    }

    /// Select the whole referenced variable.
    pub fn new(reference: DataReference) -> Self {
        Self {
            reference,
            steps: Vec::new(),
        }
    }
    fn push(mut self, step: Step) -> Result<Self, ReferenceError> {
        if self.steps.len() >= 32 {
            return Err(ReferenceError::IdentifierTooLong);
        }
        self.steps.push(step);
        Ok(self)
    }
    /// Append a zero-based array index.
    /// # Errors
    /// More than 32 selection steps.
    pub fn index(self, index: u32) -> Result<Self, ReferenceError> {
        self.push(Step::Index(index))
    }
    /// Append a consecutive array range.
    /// # Errors
    /// Empty/overflowing range or more than 32 selection steps.
    pub fn range(self, first: u32, count: u32) -> Result<Self, ReferenceError> {
        if count == 0 || first.checked_add(count - 1).is_none() {
            return Err(ReferenceError::InvalidSyntax);
        }
        self.push(Step::Range(first, count))
    }
    /// Select every array element, preserving its array shape.
    /// # Errors
    /// More than 32 selection steps.
    pub fn all(self) -> Result<Self, ReferenceError> {
        self.push(Step::All)
    }
    /// Select a named component after a previous array/structure selection.
    /// # Errors
    /// Invalid/oversized identifier or more than 32 steps.
    pub fn component(self, name: &str) -> Result<Self, ReferenceError> {
        identifier(name)?;
        self.push(Step::Component(name.to_owned()))
    }
    /// Underlying IEC reference.
    pub fn reference(&self) -> &DataReference {
        &self.reference
    }
    /// Resolve this selection against the root schema returned for its MMS item.
    /// A range or all-elements selection has no single selected node.
    ///
    /// # Errors
    /// Malformed schema or selection, or exceeded validation limits.
    pub fn selected_schema<'a>(
        &self,
        root: crate::variable_access::type_description::BorrowedType<'a>,
        types: crate::variable_access::type_description::TypeLimits,
        access: crate::variable_access::VariableAccessLimits,
    ) -> Result<
        Option<crate::variable_access::type_description::BorrowedType<'a>>,
        crate::variable_access::VariableAccessError,
    > {
        use crate::variable_access::{BorrowedAccessPath, BorrowedAlternateAccess};
        let steps = self.selection_steps();
        let selection = match steps.as_slice() {
            [] => None,
            [step] => Some(BorrowedAlternateAccess::Selection(*step)),
            path => Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(path),
            )),
        };
        root.selected_node(selection, types, access)
    }
    /// Borrow a typed selection; no encoded BER is exposed.
    pub fn specification(&self) -> VariableSpecification<'_> {
        let steps = self.selection_steps();
        let alternate_access = match steps.as_slice() {
            [] => None,
            [AlternateAccessStep::Component(s)] => Some(AlternateAccess::Component(s)),
            [AlternateAccessStep::Index(i)] => Some(AlternateAccess::Index(*i)),
            [
                AlternateAccessStep::IndexRange {
                    low_index,
                    number_of_elements,
                },
            ] => Some(AlternateAccess::IndexRange {
                low_index: *low_index,
                number_of_elements: *number_of_elements,
            }),
            [AlternateAccessStep::AllElements] => Some(AlternateAccess::AllElements),
            _ => Some(AlternateAccess::Path(steps)),
        };
        VariableSpecification {
            name: self.reference.object_name(),
            alternate_access,
        }
    }
    pub(crate) fn selection_steps(&self) -> Vec<AlternateAccessStep<'_>> {
        self.steps
            .iter()
            .map(|step| match step {
                Step::Component(s) => AlternateAccessStep::Component(s.as_bytes()),
                Step::Index(i) => AlternateAccessStep::Index(*i),
                Step::Range(first, count) => AlternateAccessStep::IndexRange {
                    low_index: *first,
                    number_of_elements: *count,
                },
                Step::All => AlternateAccessStep::AllElements,
            })
            .collect()
    }
}
/// Owned domain or association-specific data-set reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataSetReference {
    domain: Option<String>,
    item: String,
}
impl DataSetReference {
    /// Parse `LD/LN.dataset` or `@association_dataset` without inferring an IED prefix.
    /// # Errors
    /// Invalid grammar or identifiers exceeding 256 octets.
    pub fn parse(reference: &str) -> Result<Self, ReferenceError> {
        let parts = crate::data_reference::data_set_parts(reference, 256)?;
        let mut item = alloc::vec![0; parts.item_len];
        parts.write(&mut item);
        Ok(Self {
            domain: parts.domain.map(ToOwned::to_owned),
            item: String::from_utf8(item).map_err(|_| ReferenceError::InvalidSyntax)?,
        })
    }

    /// Borrow the validated named-list identifier.
    pub fn object_name(&self) -> ObjectName<'_> {
        match &self.domain {
            Some(domain) => ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: self.item.as_bytes(),
            },
            None => ObjectName::AssociationSpecific(self.item.as_bytes()),
        }
    }
}
fn identifier(s: &str) -> Result<(), ReferenceError> {
    if s.len() > 256 {
        return Err(ReferenceError::IdentifierTooLong);
    }
    let mut bytes = s.bytes();
    if !bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        || !bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(ReferenceError::InvalidSyntax);
    }
    Ok(())
}
