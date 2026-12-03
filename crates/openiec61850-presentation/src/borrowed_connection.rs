//! Core normal-mode CP/CPA and bounded borrowed context/result lists.
use crate::borrowed::{Writer, encode_into, encode_single, measured, sum};
use crate::{
    CALLED_SELECTOR, CALLING_SELECTOR, CONTEXT_DEFINITION_LIST, CONTEXT_RESULT,
    CONTEXT_RESULT_LIST, ContextResultKind, DecodeLimits, FULLY_ENCODED_DATA,
    NORMAL_MODE_PARAMETERS, PROVIDER_REASON, PresentationData, PresentationError,
    PresentationSliceError, RESPONDING_SELECTOR, TRANSFER_SYNTAX_NAME, UNIVERSAL_INTEGER,
    UNIVERSAL_OBJECT_IDENTIFIER, UNIVERSAL_SEQUENCE, UNIVERSAL_SET, decode_mode, decode_user_data,
    enforce_limit, enforce_pdu_limit, expect_tag,
};
use core::fmt;
use openiec61850_ber::{ObjectIdentifierRef, Tag, decode_i64, decode_tlv, encoded_tlv_len};

#[derive(Clone, Copy)]
enum SyntaxSource<'a> {
    Slice(&'a [ObjectIdentifierRef<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [openiec61850_ber::ObjectIdentifier]),
}
/// Transfer-syntax view over caller descriptors or validated BER, without allocation.
#[derive(Clone, Copy)]
pub struct BorrowedTransferSyntaxes<'a> {
    source: SyntaxSource<'a>,
}
impl PartialEq for BorrowedTransferSyntaxes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedTransferSyntaxes<'_> {}
impl fmt::Debug for BorrowedTransferSyntaxes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedTransferSyntaxes")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedTransferSyntaxes<'a> {
    /// Borrow caller OID descriptors; enclosing encoder validates emptiness/duplicates.
    pub const fn from_slice(syntaxes: &'a [ObjectIdentifierRef<'a>]) -> Self {
        Self {
            source: SyntaxSource::Slice(syntaxes),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(syntaxes: &'a [openiec61850_ber::ObjectIdentifier]) -> Self {
        Self {
            source: SyntaxSource::Owned(syntaxes),
        }
    }
    /// Number of syntax descriptors.
    pub const fn len(self) -> usize {
        match self.source {
            SyntaxSource::Slice(values) => values.len(),
            SyntaxSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            SyntaxSource::Owned(values) => values.len(),
        }
    }
    /// Whether no syntax was supplied.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable, exact-size/fused syntax traversal.
    pub const fn iter(self) -> BorrowedTransferSyntaxesIter<'a> {
        BorrowedTransferSyntaxesIter {
            source: self.source,
            position: 0,
            remaining: self.len(),
        }
    }
    fn from_wire(input: &'a [u8], limits: DecodeLimits) -> Result<Self, PresentationError> {
        let mut remaining = input;
        let mut count = 0;
        while !remaining.is_empty() {
            enforce_limit(
                count + 1,
                limits.max_transfer_syntaxes_per_context,
                "transfer syntax count",
            )?;
            let (oid, tail) = decode_tlv(remaining)?;
            let syntax = decode_oid(oid)?;
            let prefix = &input[..input.len() - remaining.len()];
            let prior = Self {
                source: SyntaxSource::Wire(prefix, count),
            };
            if prior.iter().any(|value| value == syntax) {
                return Err(PresentationError::DuplicateField("transfer syntax"));
            }
            remaining = tail;
            count += 1;
        }
        if count == 0 {
            return Err(PresentationError::MissingTransferSyntax);
        }
        Ok(Self {
            source: SyntaxSource::Wire(input, count),
        })
    }
}
/// Iterator over borrowed validated syntax descriptors.
#[derive(Clone)]
pub struct BorrowedTransferSyntaxesIter<'a> {
    source: SyntaxSource<'a>,
    position: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedTransferSyntaxesIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedTransferSyntaxesIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedTransferSyntaxesIter<'a> {
    type Item = ObjectIdentifierRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            SyntaxSource::Slice(values) => *values.get(self.position)?,
            #[cfg(feature = "alloc")]
            SyntaxSource::Owned(values) => values.get(self.position)?.as_borrowed(),
            SyntaxSource::Wire(bytes, _) => {
                let (oid, tail) = decode_tlv(&bytes[self.position..]).ok()?;
                self.position = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_oid(oid).ok();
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
impl ExactSizeIterator for BorrowedTransferSyntaxesIter<'_> {}
impl core::iter::FusedIterator for BorrowedTransferSyntaxesIter<'_> {}

/// Borrowed presentation context definition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedContextDefinition<'a> {
    /// Positive context identifier.
    pub identifier: i64,
    /// Validated abstract syntax OID.
    pub abstract_syntax: ObjectIdentifierRef<'a>,
    /// Proposed transfer syntaxes.
    pub transfer_syntaxes: BorrowedTransferSyntaxes<'a>,
}
#[derive(Clone, Copy)]
enum ContextSource<'a> {
    Slice(&'a [BorrowedContextDefinition<'a>]),
    Wire(&'a [u8], usize, DecodeLimits),
    #[cfg(feature = "alloc")]
    Owned(&'a [crate::ContextDefinition]),
}
/// Context-list view borrowing caller descriptors or fully validated input bytes.
#[derive(Clone, Copy)]
pub struct BorrowedContexts<'a> {
    source: ContextSource<'a>,
}
impl PartialEq for BorrowedContexts<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedContexts<'_> {}
impl fmt::Debug for BorrowedContexts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContexts")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedContexts<'a> {
    /// Borrow descriptors. CP encoding validates IDs, duplicate IDs/OIDs and nonempty syntax lists.
    pub const fn from_slice(contexts: &'a [BorrowedContextDefinition<'a>]) -> Self {
        Self {
            source: ContextSource::Slice(contexts),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(contexts: &'a [crate::ContextDefinition]) -> Self {
        Self {
            source: ContextSource::Owned(contexts),
        }
    }
    /// Number of context entries.
    pub const fn len(self) -> usize {
        match self.source {
            ContextSource::Slice(values) => values.len(),
            ContextSource::Wire(_, count, _) => count,
            #[cfg(feature = "alloc")]
            ContextSource::Owned(values) => values.len(),
        }
    }
    /// Whether no contexts were supplied.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused context traversal.
    pub const fn iter(self) -> BorrowedContextsIter<'a> {
        BorrowedContextsIter {
            source: self.source,
            position: 0,
            remaining: self.len(),
        }
    }
    fn from_wire(input: &'a [u8], limits: DecodeLimits) -> Result<Self, PresentationError> {
        let mut remainder = input;
        let mut count = 0;
        while !remainder.is_empty() {
            enforce_limit(count + 1, limits.max_contexts, "context count")?;
            let (definition, tail) = decode_tlv(remainder)?;
            let definition = expect_tag(definition, UNIVERSAL_SEQUENCE)?;
            let identifier = context_identifier(definition.value)?.0;
            let prefix = &input[..input.len() - remainder.len()];
            if (Self {
                source: ContextSource::Wire(prefix, count, limits),
            })
            .iter()
            .any(|entry| entry.identifier == identifier)
            {
                return Err(PresentationError::DuplicateContextIdentifier(identifier));
            }
            decode_context(definition.value, limits)?;
            remainder = tail;
            count += 1;
        }
        Ok(Self {
            source: ContextSource::Wire(input, count, limits),
        })
    }
}
/// Iterator over borrowed contexts, including borrowed transfer-syntax lists.
#[derive(Clone)]
pub struct BorrowedContextsIter<'a> {
    source: ContextSource<'a>,
    position: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedContextsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedContextsIter<'a> {
    type Item = BorrowedContextDefinition<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            ContextSource::Slice(values) => *values.get(self.position)?,
            #[cfg(feature = "alloc")]
            ContextSource::Owned(values) => {
                let value = values.get(self.position)?;
                BorrowedContextDefinition {
                    identifier: value.identifier,
                    abstract_syntax: value.abstract_syntax.as_borrowed(),
                    transfer_syntaxes: BorrowedTransferSyntaxes::from_owned(
                        &value.transfer_syntaxes,
                    ),
                }
            }
            ContextSource::Wire(bytes, _, limits) => {
                let (definition, tail) = decode_tlv(&bytes[self.position..]).ok()?;
                self.position = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_context(definition.value, limits).ok();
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
impl ExactSizeIterator for BorrowedContextsIter<'_> {}
impl core::iter::FusedIterator for BorrowedContextsIter<'_> {}

/// One borrowed CPA context result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedContextResult<'a> {
    /// Acceptance/rejection kind.
    pub result: ContextResultKind,
    /// Selected transfer syntax, required on acceptance.
    pub transfer_syntax: Option<ObjectIdentifierRef<'a>>,
    /// Optional provider reason; retains the existing i64 profile.
    pub provider_reason: Option<i64>,
}
#[derive(Clone, Copy)]
enum ResultSource<'a> {
    Slice(&'a [BorrowedContextResult<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [crate::ContextResult]),
}
/// Borrowed context-result list, validating complete wire input before publication.
#[derive(Clone, Copy)]
pub struct BorrowedContextResults<'a> {
    source: ResultSource<'a>,
}
impl PartialEq for BorrowedContextResults<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedContextResults<'_> {}
impl fmt::Debug for BorrowedContextResults<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextResults")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedContextResults<'a> {
    /// Borrow caller descriptors; CPA encoding validates accepted syntax presence.
    pub const fn from_slice(results: &'a [BorrowedContextResult<'a>]) -> Self {
        Self {
            source: ResultSource::Slice(results),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(results: &'a [crate::ContextResult]) -> Self {
        Self {
            source: ResultSource::Owned(results),
        }
    }
    /// Number of results, preserving CP positional order.
    pub const fn len(self) -> usize {
        match self.source {
            ResultSource::Slice(values) => values.len(),
            ResultSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            ResultSource::Owned(values) => values.len(),
        }
    }
    /// Whether no results were supplied.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused result traversal.
    pub const fn iter(self) -> BorrowedContextResultsIter<'a> {
        BorrowedContextResultsIter {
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
            let (result, tail) = decode_tlv(remaining)?;
            decode_result(expect_tag(result, UNIVERSAL_SEQUENCE)?.value)?;
            remaining = tail;
            count += 1;
        }
        Ok(Self {
            source: ResultSource::Wire(input, count),
        })
    }
}
/// Iterator over validated borrowed CPA results.
#[derive(Clone)]
pub struct BorrowedContextResultsIter<'a> {
    source: ResultSource<'a>,
    position: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedContextResultsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextResultsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedContextResultsIter<'a> {
    type Item = BorrowedContextResult<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            ResultSource::Slice(values) => *values.get(self.position)?,
            #[cfg(feature = "alloc")]
            ResultSource::Owned(values) => {
                let result = values.get(self.position)?;
                BorrowedContextResult {
                    result: result.result,
                    transfer_syntax: result
                        .transfer_syntax
                        .as_ref()
                        .map(openiec61850_ber::ObjectIdentifier::as_borrowed),
                    provider_reason: result.provider_reason,
                }
            }
            ResultSource::Wire(bytes, _) => {
                let (result, tail) = decode_tlv(&bytes[self.position..]).ok()?;
                self.position = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_result(result.value).ok();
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
impl ExactSizeIterator for BorrowedContextResultsIter<'_> {}
impl core::iter::FusedIterator for BorrowedContextResultsIter<'_> {}

/// Borrowed values for normal-mode CP encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedConnectRequest<'a> {
    /// Optional nonempty calling selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Optional nonempty called selector.
    pub called_selector: Option<&'a [u8]>,
    /// Proposed context descriptors or a previously validated wire view.
    pub contexts: BorrowedContexts<'a>,
    /// Optional initial ACSE payload.
    pub user_data: Option<PresentationData<'a>>,
}
/// Fully decoded CP borrowing selectors, contexts/OIDs and upper payload.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DecodedBorrowedConnectRequest<'a> {
    /// Calling selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Called selector.
    pub called_selector: Option<&'a [u8]>,
    /// Validated context list.
    pub contexts: BorrowedContexts<'a>,
    /// Initial ACSE payload.
    pub user_data: Option<PresentationData<'a>>,
}

impl core::fmt::Debug for DecodedBorrowedConnectRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecodedBorrowedConnectRequest")
            .field("context_count", &self.contexts.len())
            .field("user_data", &self.user_data)
            .finish_non_exhaustive()
    }
}
/// Borrowed values for normal-mode CPA encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedConnectAccept<'a> {
    /// Optional nonempty responding selector.
    pub responding_selector: Option<&'a [u8]>,
    /// Positional context results.
    pub context_results: BorrowedContextResults<'a>,
    /// Optional ACSE response payload.
    pub user_data: Option<PresentationData<'a>>,
}
/// Fully decoded CPA borrowing selector, result OIDs and upper payload.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DecodedBorrowedConnectAccept<'a> {
    /// Responding selector.
    pub responding_selector: Option<&'a [u8]>,
    /// Validated results.
    pub context_results: BorrowedContextResults<'a>,
    /// ACSE response payload.
    pub user_data: Option<PresentationData<'a>>,
}

impl core::fmt::Debug for DecodedBorrowedConnectAccept<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecodedBorrowedConnectAccept")
            .field("context_count", &self.context_results.len())
            .field("user_data", &self.user_data)
            .finish_non_exhaustive()
    }
}
fn decode_oid(
    tlv: openiec61850_ber::Tlv<'_>,
) -> Result<ObjectIdentifierRef<'_>, PresentationError> {
    Ok(ObjectIdentifierRef::from_ber_contents(
        expect_tag(tlv, UNIVERSAL_OBJECT_IDENTIFIER)?.value,
    )?)
}
fn context_identifier(input: &[u8]) -> Result<(i64, &[u8]), PresentationError> {
    let (identifier, fields) = decode_tlv(input)?;
    let identifier = decode_i64(expect_tag(identifier, UNIVERSAL_INTEGER)?.value)?;
    if identifier <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(identifier));
    }
    Ok((identifier, fields))
}
fn decode_context(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<BorrowedContextDefinition<'_>, PresentationError> {
    let (identifier, fields) = context_identifier(input)?;
    let (abstract_syntax, fields) = decode_tlv(fields)?;
    let abstract_syntax = decode_oid(abstract_syntax)?;
    let (syntaxes, fields) = decode_tlv(fields)?;
    let syntaxes = expect_tag(syntaxes, UNIVERSAL_SEQUENCE)?;
    if !fields.is_empty() {
        return Err(PresentationError::MissingField("end of context definition"));
    }
    let transfer_syntaxes = BorrowedTransferSyntaxes::from_wire(syntaxes.value, limits)?;
    Ok(BorrowedContextDefinition {
        identifier,
        abstract_syntax,
        transfer_syntaxes,
    })
}
fn decode_result(input: &[u8]) -> Result<BorrowedContextResult<'_>, PresentationError> {
    let (kind, mut fields) = decode_tlv(input)?;
    let result = ContextResultKind::try_from(decode_i64(expect_tag(kind, CONTEXT_RESULT)?.value)?)?;
    let mut transfer_syntax = None;
    let mut provider_reason = None;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            TRANSFER_SYNTAX_NAME => {
                if transfer_syntax.is_some() {
                    return Err(PresentationError::DuplicateField("transfer syntax name"));
                }
                transfer_syntax = Some(ObjectIdentifierRef::from_ber_contents(field.value)?);
            }
            PROVIDER_REASON => {
                if provider_reason.is_some() {
                    return Err(PresentationError::DuplicateField("provider reason"));
                }
                provider_reason = Some(decode_i64(field.value)?);
            }
            _ => {
                return Err(PresentationError::UnexpectedTag {
                    expected: CONTEXT_RESULT,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    if result == ContextResultKind::Acceptance && transfer_syntax.is_none() {
        return Err(PresentationError::AcceptedContextWithoutTransferSyntax);
    }
    Ok(BorrowedContextResult {
        result,
        transfer_syntax,
        provider_reason,
    })
}
fn encode_definition(
    context: BorrowedContextDefinition<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    let encode_fields = |writer: &mut Writer<'_>| {
        writer.integer(UNIVERSAL_INTEGER, context.identifier)?;
        writer.oid(context.abstract_syntax)?;
        let length = measured(|writer| {
            for syntax in context.transfer_syntaxes.iter() {
                writer.oid(syntax)?;
            }
            Ok(())
        })?;
        writer.header(UNIVERSAL_SEQUENCE, length)?;
        for syntax in context.transfer_syntaxes.iter() {
            writer.oid(syntax)?;
        }
        Ok(())
    };
    let length = measured(encode_fields)?;
    writer.header(UNIVERSAL_SEQUENCE, length)?;
    encode_fields(writer)
}
fn encode_contexts(
    contexts: BorrowedContexts<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    for (index, context) in contexts.iter().enumerate() {
        if context.identifier <= 0 {
            return Err(PresentationError::InvalidContextIdentifier(context.identifier).into());
        }
        if context.transfer_syntaxes.is_empty() {
            return Err(PresentationError::MissingTransferSyntax.into());
        }
        if contexts
            .iter()
            .take(index)
            .any(|prior| prior.identifier == context.identifier)
        {
            return Err(PresentationError::DuplicateContextIdentifier(context.identifier).into());
        }
        for (index, syntax) in context.transfer_syntaxes.iter().enumerate() {
            if context
                .transfer_syntaxes
                .iter()
                .take(index)
                .any(|prior| prior == syntax)
            {
                return Err(PresentationError::DuplicateField("transfer syntax").into());
            }
        }
    }
    if !contexts.is_empty() {
        let length = measured(|writer| {
            for context in contexts.iter() {
                encode_definition(context, writer)?;
            }
            Ok(())
        })?;
        writer.header(CONTEXT_DEFINITION_LIST, length)?;
        for context in contexts.iter() {
            encode_definition(context, writer)?;
        }
    }
    Ok(())
}
fn encode_result(
    result: BorrowedContextResult<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    if result.result == ContextResultKind::Acceptance && result.transfer_syntax.is_none() {
        return Err(PresentationError::AcceptedContextWithoutTransferSyntax.into());
    }
    let fields = |writer: &mut Writer<'_>| {
        writer.integer(CONTEXT_RESULT, result.result as i64)?;
        if let Some(syntax) = result.transfer_syntax {
            writer.oid_tag(TRANSFER_SYNTAX_NAME, syntax)?;
        }
        if let Some(reason) = result.provider_reason {
            writer.integer(PROVIDER_REASON, reason)?;
        }
        Ok(())
    };
    let length = measured(fields)?;
    writer.header(UNIVERSAL_SEQUENCE, length)?;
    fields(writer)
}
fn encode_results(
    results: BorrowedContextResults<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    if !results.is_empty() {
        let length = measured(|writer| {
            for result in results.iter() {
                encode_result(result, writer)?;
            }
            Ok(())
        })?;
        writer.header(CONTEXT_RESULT_LIST, length)?;
        for result in results.iter() {
            encode_result(result, writer)?;
        }
    }
    Ok(())
}
fn encode_selector(
    writer: &mut Writer<'_>,
    tag: Tag,
    selector: Option<&[u8]>,
) -> Result<(), PresentationSliceError> {
    if let Some(selector) = selector {
        if selector.is_empty() {
            return Err(PresentationError::EmptySelector.into());
        }
        writer.tlv(tag, selector)?;
    }
    Ok(())
}
pub(crate) fn encode_request(
    request: BorrowedConnectRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    encode_normal(writer, |writer| {
        encode_selector(writer, CALLING_SELECTOR, request.calling_selector)?;
        encode_selector(writer, CALLED_SELECTOR, request.called_selector)?;
        encode_contexts(request.contexts, writer)?;
        if let Some(data) = request.user_data {
            encode_single(data, writer)?;
        }
        Ok(())
    })
}
pub(crate) fn encode_accept(
    accept: BorrowedConnectAccept<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    encode_normal(writer, |writer| {
        encode_selector(writer, RESPONDING_SELECTOR, accept.responding_selector)?;
        encode_results(accept.context_results, writer)?;
        if let Some(data) = accept.user_data {
            encode_single(data, writer)?;
        }
        Ok(())
    })
}
fn encode_normal(
    writer: &mut Writer<'_>,
    normal: impl Fn(&mut Writer<'_>) -> Result<(), PresentationSliceError>,
) -> Result<(), PresentationSliceError> {
    let length = measured(&normal)?;
    writer.header(
        UNIVERSAL_SET,
        sum(5, encoded_tlv_len(NORMAL_MODE_PARAMETERS, length)?)?,
    )?;
    writer.raw(&[0xa0, 3, 0x80, 1, 1])?;
    writer.header(NORMAL_MODE_PARAMETERS, length)?;
    normal(writer)
}
/// Encode normal-mode CP directly into caller storage, preserving bytes on validation/capacity error.
/// # Errors
/// Invalid selectors/contexts/syntaxes/user data, encoded size or exact complete capacity.
/// ```
/// use openiec61850_ber::ObjectIdentifierRef;
/// use openiec61850_presentation::{BorrowedContextDefinition, BorrowedTransferSyntaxes,
///     BorrowedContexts, BorrowedConnectRequest, DecodeLimits, encode_connect_request_into,
///     decode_connect_request_borrowed};
/// let syntaxes = [ObjectIdentifierRef::from_arcs(&[2, 1, 1]).unwrap()];
/// let contexts = [BorrowedContextDefinition { identifier: 3,
///     abstract_syntax: ObjectIdentifierRef::from_arcs(&[1, 0, 9506, 2, 1]).unwrap(),
///     transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes) }];
/// let mut output = [0; 128];
/// let length = encode_connect_request_into(BorrowedConnectRequest {
///     calling_selector: None, called_selector: None,
///     contexts: BorrowedContexts::from_slice(&contexts), user_data: None
/// }, &mut output).unwrap();
/// let cp = decode_connect_request_borrowed(&output[..length], DecodeLimits::default()).unwrap();
/// assert_eq!(cp.contexts, BorrowedContexts::from_slice(&contexts));
/// ```
pub fn encode_connect_request_into(
    request: BorrowedConnectRequest<'_>,
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| encode_request(request, writer))
}
/// Encode normal-mode CPA in caller memory, preserving all bytes on error and trailing capacity on success.
/// # Errors
/// Invalid selector, accepted result without syntax, invalid user data, size or capacity.
pub fn encode_connect_accept_into(
    accept: BorrowedConnectAccept<'_>,
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| encode_accept(accept, writer))
}
fn decode_normal<'a>(
    input: &'a [u8],
    limits: DecodeLimits,
    single: &'static str,
    end: &'static str,
) -> Result<&'a [u8], PresentationError> {
    enforce_pdu_limit(input, limits)?;
    let (pdu, remainder) = decode_tlv(input)?;
    let pdu = expect_tag(pdu, UNIVERSAL_SET)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField(single));
    }
    let (mode, fields) = decode_tlv(pdu.value)?;
    decode_mode(mode)?;
    let (normal, fields) = decode_tlv(fields)?;
    let normal = expect_tag(normal, NORMAL_MODE_PARAMETERS)?;
    if !fields.is_empty() {
        return Err(PresentationError::MissingField(end));
    }
    Ok(normal.value)
}
fn selector<'a>(
    slot: &mut Option<&'a [u8]>,
    value: &'a [u8],
    name: &'static str,
) -> Result<(), PresentationError> {
    if slot.is_some() {
        return Err(PresentationError::DuplicateField(name));
    }
    if value.is_empty() {
        return Err(PresentationError::EmptySelector);
    }
    *slot = Some(value);
    Ok(())
}
/// Decode the complete supported CP profile without allocation; all lists validate before publication.
/// # Errors
/// BER, mode, duplicate/empty fields, invalid contexts/OIDs or explicit resource quotas.
pub fn decode_connect_request_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedBorrowedConnectRequest<'_>, PresentationError> {
    let mut fields = decode_normal(input, limits, "single CP-type", "end of CP-type")?;
    let mut calling_selector = None;
    let mut called_selector = None;
    let mut contexts = BorrowedContexts::from_slice(&[]);
    let mut seen_contexts = false;
    let mut user_data = None;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            CALLING_SELECTOR => selector(&mut calling_selector, field.value, "calling selector")?,
            CALLED_SELECTOR => selector(&mut called_selector, field.value, "called selector")?,
            CONTEXT_DEFINITION_LIST => {
                if seen_contexts {
                    return Err(PresentationError::DuplicateField("context definition list"));
                }
                contexts = BorrowedContexts::from_wire(field.value, limits)?;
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
                    expected: NORMAL_MODE_PARAMETERS,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    Ok(DecodedBorrowedConnectRequest {
        calling_selector,
        called_selector,
        contexts,
        user_data,
    })
}
/// Decode the complete supported CPA profile into borrowed, fully validated result/OID views.
/// # Errors
/// BER/mode/duplicates, invalid results/OIDs, missing accepted syntax or explicit quotas.
pub fn decode_connect_accept_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedBorrowedConnectAccept<'_>, PresentationError> {
    let mut fields = decode_normal(input, limits, "single CPA-type", "end of CPA-type")?;
    let mut responding_selector = None;
    let mut context_results = BorrowedContextResults::from_slice(&[]);
    let mut seen_results = false;
    let mut user_data = None;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            RESPONDING_SELECTOR => {
                selector(&mut responding_selector, field.value, "responding selector")?;
            }
            CONTEXT_RESULT_LIST => {
                if seen_results {
                    return Err(PresentationError::DuplicateField("context result list"));
                }
                context_results = BorrowedContextResults::from_wire(field.value, limits)?;
                seen_results = true;
            }
            FULLY_ENCODED_DATA => {
                if user_data.is_some() {
                    return Err(PresentationError::DuplicateField("user data"));
                }
                user_data = Some(decode_user_data(field.value)?);
            }
            _ => {
                return Err(PresentationError::UnexpectedTag {
                    expected: NORMAL_MODE_PARAMETERS,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    Ok(DecodedBorrowedConnectAccept {
        responding_selector,
        context_results,
        user_data,
    })
}
