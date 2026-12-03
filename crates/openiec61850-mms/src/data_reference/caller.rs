//! Shared bounded reference grammar and caller-buffer mappings.
use super::{FunctionalConstraint, ReferenceError, identifier};
use crate::variable_access::ObjectName;
use core::{error::Error, fmt};

/// Mapping failure; output remains unchanged on every failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceSliceError {
    /// Unsupported grammar, FC or declared identifier bound.
    Reference(ReferenceError),
    /// Complete mapped item storage is required before any bytes are written.
    BufferTooSmall {
        /// Required item octets; the domain borrows the input reference.
        required: usize,
        /// Supplied item-buffer octets.
        available: usize,
    },
}
impl From<ReferenceError> for ReferenceSliceError {
    fn from(value: ReferenceError) -> Self {
        Self::Reference(value)
    }
}
impl fmt::Display for ReferenceSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reference(error) => error.fmt(f),
            Self::BufferTooSmall {
                required,
                available,
            } => write!(
                f,
                "reference requires {required} item bytes; {available} available"
            ),
        }
    }
}
impl Error for ReferenceSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reference(error) => Some(error),
            Self::BufferTooSmall { .. } => None,
        }
    }
}
pub(super) struct DataParts<'a> {
    pub domain: &'a str,
    node: &'a str,
    data: &'a str,
    pub item_len: usize,
}
pub(super) fn data_parts(reference: &str, max: usize) -> Result<DataParts<'_>, ReferenceError> {
    let (domain, path) = reference
        .split_once('/')
        .ok_or(ReferenceError::InvalidSyntax)?;
    let item_len = path
        .len()
        .checked_add(3)
        .ok_or(ReferenceError::IdentifierTooLong)?;
    if domain.len() > max || item_len > max {
        return Err(ReferenceError::IdentifierTooLong);
    }
    let (node, data) = path.split_once('.').ok_or(ReferenceError::InvalidSyntax)?;
    if !identifier(domain) || !identifier(node) || !data.split('.').all(identifier) {
        return Err(ReferenceError::InvalidSyntax);
    }
    Ok(DataParts {
        domain,
        node,
        data,
        item_len,
    })
}
impl DataParts<'_> {
    pub(super) fn write(&self, fc: FunctionalConstraint, output: &mut [u8]) {
        let n = self.node.len();
        output[..n].copy_from_slice(self.node.as_bytes());
        output[n] = b'$';
        output[n + 1..n + 3].copy_from_slice(fc.as_str().as_bytes());
        output[n + 3] = b'$';
        for (target, byte) in output[n + 4..self.item_len]
            .iter_mut()
            .zip(self.data.bytes())
        {
            *target = if byte == b'.' { b'$' } else { byte };
        }
    }
}
fn reserve(output: &mut [u8], required: usize) -> Result<&mut [u8], ReferenceSliceError> {
    let available = output.len();
    output
        .get_mut(..required)
        .ok_or(ReferenceSliceError::BufferTooSmall {
            required,
            available,
        })
}

/// IEC data reference whose domain borrows the input and whose mapped item borrows caller memory.
/// No model/FC existence check or IED prefix inference is performed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerDataReference<'a> {
    domain: &'a str,
    item: &'a str,
}
impl<'a> CallerDataReference<'a> {
    /// Validate the reference and measure the complete mapped item without touching memory.
    /// The domain borrows the reference; the two-character FC has a fixed encoded width.
    /// This shares the conservative grammar and identifier quotas of `parse_into`.
    /// # Errors
    /// Invalid syntax or identifier quota; no model/FC existence check is performed.
    pub fn required_item_bytes(
        reference: &str,
        max_identifier_length: usize,
    ) -> Result<usize, ReferenceError> {
        data_parts(reference, max_identifier_length).map(|parts| parts.item_len)
    }
    /// Map the same conservative grammar as the owned `DataReference` API.
    /// Arrays use explicit AlternateAccess instead of inline selectors.
    /// The untouched tail is outside the returned mapped item.
    /// # Errors
    /// Invalid syntax, identifier quota or insufficient complete item storage; no writes.
    pub fn parse_into(
        reference: &'a str,
        fc: FunctionalConstraint,
        max_identifier_length: usize,
        item: &'a mut [u8],
    ) -> Result<Self, ReferenceSliceError> {
        let parts = data_parts(reference, max_identifier_length)?;
        let output = reserve(item, parts.item_len)?;
        parts.write(fc, output);
        Ok(Self {
            domain: parts.domain,
            item: core::str::from_utf8(output).map_err(|_| ReferenceError::InvalidSyntax)?,
        })
    }
    /// Append a fixed internal attribute suffix after complete capacity/grammar admission.
    pub(crate) fn attribute_into(
        reference: &'a str,
        fc: FunctionalConstraint,
        suffix: &str,
        max_identifier_length: usize,
        item: &'a mut [u8],
    ) -> Result<Self, ReferenceSliceError> {
        let parts = data_parts(reference, max_identifier_length)?;
        let length = parts
            .item_len
            .checked_add(1)
            .and_then(|n| n.checked_add(suffix.len()))
            .ok_or(ReferenceError::IdentifierTooLong)?;
        if length > max_identifier_length {
            return Err(ReferenceError::IdentifierTooLong.into());
        }
        let output = reserve(item, length)?;
        parts.write(fc, &mut output[..parts.item_len]);
        output[parts.item_len] = b'$';
        output[parts.item_len + 1..].copy_from_slice(suffix.as_bytes());
        Ok(Self {
            domain: parts.domain,
            item: core::str::from_utf8(output).map_err(|_| ReferenceError::InvalidSyntax)?,
        })
    }
    /// Exact logical-device/MMS domain name.
    pub const fn domain(self) -> &'a str {
        self.domain
    }
    /// Full mapped item including FC.
    pub const fn item(self) -> &'a str {
        self.item
    }
    /// Use with existing caller-owned Read, Write, discovery and server model APIs.
    pub const fn object_name(self) -> ObjectName<'a> {
        ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: self.item.as_bytes(),
        }
    }
}

pub(crate) struct DataSetParts<'a> {
    pub domain: Option<&'a str>,
    node: Option<&'a str>,
    name: &'a str,
    pub item_len: usize,
}
pub(crate) fn data_set_parts(
    reference: &str,
    max: usize,
) -> Result<DataSetParts<'_>, ReferenceError> {
    let (domain, node, name) = if let Some(name) = reference.strip_prefix('@') {
        (None, None, name)
    } else {
        let (domain, path) = reference
            .split_once('/')
            .ok_or(ReferenceError::InvalidSyntax)?;
        let (node, name) = path.split_once('.').ok_or(ReferenceError::InvalidSyntax)?;
        (Some(domain), Some(node), name)
    };
    for part in domain.into_iter().chain(node).chain(core::iter::once(name)) {
        if part.len() > max {
            return Err(ReferenceError::IdentifierTooLong);
        }
        if !identifier(part) {
            return Err(ReferenceError::InvalidSyntax);
        }
    }
    let item_len = node
        .map_or(Some(name.len()), |n| {
            n.len().checked_add(1)?.checked_add(name.len())
        })
        .ok_or(ReferenceError::IdentifierTooLong)?;
    if item_len > max {
        return Err(ReferenceError::IdentifierTooLong);
    }
    Ok(DataSetParts {
        domain,
        node,
        name,
        item_len,
    })
}
impl DataSetParts<'_> {
    pub(crate) fn write(&self, output: &mut [u8]) {
        let offset = if let Some(node) = self.node {
            output[..node.len()].copy_from_slice(node.as_bytes());
            output[node.len()] = b'$';
            node.len() + 1
        } else {
            0
        };
        output[offset..self.item_len].copy_from_slice(self.name.as_bytes());
    }
}
/// Domain or association-specific IEC data-set reference in caller memory.
/// The mapped item is copied even for `@name`; all input lifetimes remain explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerDataSetReference<'a> {
    domain: Option<&'a str>,
    item: &'a str,
}
impl<'a> CallerDataSetReference<'a> {
    /// Parse `LD/LN.dataset` or `@association_dataset` using explicit identifier bounds.
    /// # Errors
    /// Invalid syntax, identifier quota or insufficient complete item storage; no writes.
    pub fn parse_into(
        reference: &'a str,
        max_identifier_length: usize,
        item: &'a mut [u8],
    ) -> Result<Self, ReferenceSliceError> {
        let parts = data_set_parts(reference, max_identifier_length)?;
        let output = reserve(item, parts.item_len)?;
        parts.write(output);
        Ok(Self {
            domain: parts.domain,
            item: core::str::from_utf8(output).map_err(|_| ReferenceError::InvalidSyntax)?,
        })
    }
    /// Exact MMS scope; association-specific references have no domain.
    pub const fn domain(self) -> Option<&'a str> {
        self.domain
    }
    /// Mapped named-list identifier.
    pub const fn item(self) -> &'a str {
        self.item
    }
    /// Use with existing caller-owned named-list services and named Read/Write.
    pub const fn object_name(self) -> ObjectName<'a> {
        match self.domain {
            Some(domain) => ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: self.item.as_bytes(),
            },
            None => ObjectName::AssociationSpecific(self.item.as_bytes()),
        }
    }
}
