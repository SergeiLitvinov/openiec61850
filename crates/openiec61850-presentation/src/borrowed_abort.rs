//! Normal-mode ARU over the shared core writer and borrowed active contexts.
use crate::borrowed::{Writer, encode_into, encode_single, measured};
use crate::{
    CONTEXT_IDENTIFIER_LIST, DecodeLimits, FULLY_ENCODED_DATA, PresentationData, PresentationError,
    PresentationSliceError, UNIVERSAL_INTEGER, UNIVERSAL_OBJECT_IDENTIFIER, UNIVERSAL_SEQUENCE,
    USER_ABORT_NORMAL_MODE, decode_user_data, enforce_limit, enforce_pdu_limit, expect_tag,
};
use core::fmt;
use openiec61850_ber::{ObjectIdentifierRef, decode_i64, decode_tlv};

/// Active presentation context and transfer syntax during UserAbort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedContextIdentifierMapping<'a> {
    /// Positive context ID.
    pub context_identifier: i64,
    /// Validated syntax OID.
    pub transfer_syntax: ObjectIdentifierRef<'a>,
}
#[derive(Clone, Copy)]
enum MappingSource<'a> {
    Slice(&'a [BorrowedContextIdentifierMapping<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [crate::ContextIdentifierMapping]),
}
/// Borrowed active-context list, preserving wire/caller order without allocation.
#[derive(Clone, Copy)]
pub struct BorrowedContextMappings<'a> {
    source: MappingSource<'a>,
}
impl fmt::Debug for BorrowedContextMappings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextMappings")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl PartialEq for BorrowedContextMappings<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedContextMappings<'_> {}
impl<'a> BorrowedContextMappings<'a> {
    /// Borrow caller descriptors. The enclosing encoder validates IDs/duplicates.
    pub const fn from_slice(contexts: &'a [BorrowedContextIdentifierMapping<'a>]) -> Self {
        Self {
            source: MappingSource::Slice(contexts),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(contexts: &'a [crate::ContextIdentifierMapping]) -> Self {
        Self {
            source: MappingSource::Owned(contexts),
        }
    }
    /// Number of active contexts.
    pub const fn len(self) -> usize {
        match self.source {
            MappingSource::Slice(values) => values.len(),
            MappingSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            MappingSource::Owned(values) => values.len(),
        }
    }
    /// Whether no active contexts were supplied.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused traversal of descriptors and borrowed OIDs.
    pub const fn iter(self) -> BorrowedContextMappingsIter<'a> {
        BorrowedContextMappingsIter {
            source: self.source,
            position: 0,
            remaining: self.len(),
        }
    }
    fn from_wire(input: &'a [u8], limits: DecodeLimits) -> Result<Self, PresentationError> {
        let mut remaining = input;
        let mut count = 0;
        while !remaining.is_empty() {
            enforce_limit(count + 1, limits.max_contexts, "context count")?;
            let (mapping, tail) = decode_tlv(remaining)?;
            let mapping = expect_tag(mapping, UNIVERSAL_SEQUENCE)?;
            let identifier = context_identifier(mapping.value)?.0;
            let prior = Self {
                source: MappingSource::Wire(&input[..input.len() - remaining.len()], count),
            };
            if prior
                .iter()
                .any(|context| context.context_identifier == identifier)
            {
                return Err(PresentationError::DuplicateContextIdentifier(identifier));
            }
            decode_mapping(mapping.value)?;
            remaining = tail;
            count += 1;
        }
        Ok(Self {
            source: MappingSource::Wire(input, count),
        })
    }
}
/// Iterator over validated active-context descriptors.
#[derive(Clone)]
pub struct BorrowedContextMappingsIter<'a> {
    source: MappingSource<'a>,
    position: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedContextMappingsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextMappingsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedContextMappingsIter<'a> {
    type Item = BorrowedContextIdentifierMapping<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            MappingSource::Slice(values) => *values.get(self.position)?,
            #[cfg(feature = "alloc")]
            MappingSource::Owned(values) => {
                let value = values.get(self.position)?;
                BorrowedContextIdentifierMapping {
                    context_identifier: value.context_identifier,
                    transfer_syntax: value.transfer_syntax.as_borrowed(),
                }
            }
            MappingSource::Wire(bytes, _) => {
                let (mapping, tail) = decode_tlv(&bytes[self.position..]).ok()?;
                self.position = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_mapping(mapping.value).ok();
            }
        };
        self.position += 1;
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedContextMappingsIter<'_> {}
impl core::iter::FusedIterator for BorrowedContextMappingsIter<'_> {}
/// Borrowed inputs for the supported normal-mode UserAbort codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedUserAbort<'a> {
    /// Optional active context list.
    pub contexts: BorrowedContextMappings<'a>,
    /// Optional upper-layer payload.
    pub user_data: Option<PresentationData<'a>>,
}
/// Complete validated UserAbort borrowing input context/OID/payload storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedBorrowedUserAbort<'a> {
    /// Validated active contexts.
    pub contexts: BorrowedContextMappings<'a>,
    /// Upper-layer abort payload.
    pub user_data: Option<PresentationData<'a>>,
}
fn context_identifier(input: &[u8]) -> Result<(i64, &[u8]), PresentationError> {
    let (identifier, fields) = decode_tlv(input)?;
    let identifier = decode_i64(expect_tag(identifier, UNIVERSAL_INTEGER)?.value)?;
    if identifier <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(identifier));
    }
    Ok((identifier, fields))
}
fn decode_mapping(input: &[u8]) -> Result<BorrowedContextIdentifierMapping<'_>, PresentationError> {
    let (context_identifier, fields) = context_identifier(input)?;
    let (syntax, fields) = decode_tlv(fields)?;
    if !fields.is_empty() {
        return Err(PresentationError::MissingField(
            "end of presentation context identifier mapping",
        ));
    }
    let syntax = expect_tag(syntax, UNIVERSAL_OBJECT_IDENTIFIER)?;
    let transfer_syntax = ObjectIdentifierRef::from_ber_contents(syntax.value)?;
    Ok(BorrowedContextIdentifierMapping {
        context_identifier,
        transfer_syntax,
    })
}
fn encode_mapping(
    mapping: BorrowedContextIdentifierMapping<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    let fields = |writer: &mut Writer<'_>| {
        writer.integer(UNIVERSAL_INTEGER, mapping.context_identifier)?;
        writer.oid(mapping.transfer_syntax)
    };
    let length = measured(fields)?;
    writer.header(UNIVERSAL_SEQUENCE, length)?;
    fields(writer)
}
pub(crate) fn encode_abort(
    abort: BorrowedUserAbort<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    let contents = |writer: &mut Writer<'_>| {
        for (index, mapping) in abort.contexts.iter().enumerate() {
            if mapping.context_identifier <= 0 {
                return Err(PresentationError::InvalidContextIdentifier(
                    mapping.context_identifier,
                )
                .into());
            }
            if abort
                .contexts
                .iter()
                .take(index)
                .any(|prior| prior.context_identifier == mapping.context_identifier)
            {
                return Err(PresentationError::DuplicateContextIdentifier(
                    mapping.context_identifier,
                )
                .into());
            }
        }
        if !abort.contexts.is_empty() {
            let length = measured(|writer| {
                for mapping in abort.contexts.iter() {
                    encode_mapping(mapping, writer)?;
                }
                Ok(())
            })?;
            writer.header(CONTEXT_IDENTIFIER_LIST, length)?;
            for mapping in abort.contexts.iter() {
                encode_mapping(mapping, writer)?;
            }
        }
        if let Some(data) = abort.user_data {
            encode_single(data, writer)?;
        }
        Ok(())
    };
    let length = measured(contents)?;
    writer.header(USER_ABORT_NORMAL_MODE, length)?;
    contents(writer)
}
/// Encode supported normal-mode ARU into caller storage with validation/size/capacity preflight.
/// # Errors
/// Invalid/duplicate IDs, invalid user data, encoded size or exact complete capacity.
pub fn encode_user_abort_into(
    abort: BorrowedUserAbort<'_>,
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| encode_abort(abort, writer))
}
/// Decode the complete supported ARU profile without allocation or partial list publication.
/// # Errors
/// BER, duplicate fields/IDs, invalid syntax/user data or PDU/context quotas.
pub fn decode_user_abort_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedBorrowedUserAbort<'_>, PresentationError> {
    enforce_pdu_limit(input, limits)?;
    let (abort, remainder) = decode_tlv(input)?;
    let abort = expect_tag(abort, USER_ABORT_NORMAL_MODE)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField("single ARU-PPDU"));
    }
    let mut contexts = BorrowedContextMappings::from_slice(&[]);
    let mut seen_contexts = false;
    let mut user_data = None;
    let mut fields = abort.value;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            CONTEXT_IDENTIFIER_LIST => {
                if seen_contexts {
                    return Err(PresentationError::DuplicateField("context identifier list"));
                }
                contexts = BorrowedContextMappings::from_wire(field.value, limits)?;
                seen_contexts = true;
            }
            FULLY_ENCODED_DATA => {
                if user_data.is_some() {
                    return Err(PresentationError::DuplicateField("user data"));
                }
                user_data = Some(decode_user_data(field.value)?);
            }
            _ => {
                return Err(PresentationError::UnexpectedTag {
                    expected: USER_ABORT_NORMAL_MODE,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    Ok(DecodedBorrowedUserAbort {
        contexts,
        user_data,
    })
}
