//! Caller-memory ReadJournal codecs for the existing explicit journal profile.
use super::{
    Error, JournalLimits, JournalStart, JournalStop, JournalVariableEncoding, SEQ, TEXT, bound,
    finished, invalid, tag, take, text, time,
};
use crate::{
    confirmed::{decode_confirmed_request, decode_confirmed_response, encode_confirmed_with},
    data::{BorrowedData, decode_data_borrowed_with_limits},
    variable_access::{ObjectName, VariableAccessLimits, decode_object_name},
    writer::{Writer, encode_into, measured},
};
use core::iter::FusedIterator;
use openiec61850_ber::{Class, Tag, decode_i64, decode_tlv};

/// Exclusive continuation borrowing time and opaque identity together.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedJournalCursor<'a> {
    /// Four/six-octet MMS TimeOfDay.
    pub time: &'a [u8],
    /// Opaque entry identifier.
    pub entry_id: &'a [u8],
}

impl core::fmt::Debug for BorrowedJournalCursor<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalCursor")
            .field("time_len", &self.time.len())
            .field("entry_id_len", &self.entry_id.len())
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Copy, Debug)]
enum FilterSource<'a> {
    Slice(&'a [&'a [u8]]),
    Wire(&'a [u8]),
}
/// Application filter slices or a fully validated wire filter list.
#[derive(Clone, Copy)]
pub struct BorrowedJournalFilters<'a> {
    source: FilterSource<'a>,
    count: usize,
}

impl core::fmt::Debug for BorrowedJournalFilters<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalFilters")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedJournalFilters<'a> {
    /// Reference application tags; encoding validates the whole list before writing.
    pub const fn from_slice(tags: &'a [&'a [u8]]) -> Self {
        Self {
            source: FilterSource::Slice(tags),
            count: tags.len(),
        }
    }
    /// Number of filters.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether there are no filters.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused filter traversal.
    pub const fn iter(self) -> BorrowedJournalFilterIter<'a> {
        BorrowedJournalFilterIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedJournalFilters<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedJournalFilters<'_> {}
/// Exact-size, fused journal filter iterator.
#[derive(Clone)]
pub struct BorrowedJournalFilterIter<'a> {
    source: FilterSource<'a>,
    remaining: usize,
}

impl core::fmt::Debug for BorrowedJournalFilterIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalFilterIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedJournalFilterIter<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            FilterSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = FilterSource::Slice(rest);
                *value
            }
            FilterSource::Wire(bytes) => {
                let (value, rest) = decode_tlv(bytes).expect("validated journal filters");
                self.source = FilterSource::Wire(rest);
                value.value
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedJournalFilterIter<'_> {}
impl FusedIterator for BorrowedJournalFilterIter<'_> {}
/// One borrowed query page; the application owns storage and continuation policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedJournalQuery<'a> {
    /// Journal object name.
    pub name: ObjectName<'a>,
    /// Inclusive start.
    pub start: Option<JournalStart<'a>>,
    /// End time or nonzero signed entry count.
    pub stop: Option<JournalStop<'a>>,
    /// Variable-tag filters.
    pub variables: BorrowedJournalFilters<'a>,
    /// Exclusive continuation tuple.
    pub after: Option<BorrowedJournalCursor<'a>>,
}

impl core::fmt::Debug for BorrowedJournalQuery<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalQuery")
            .field("has_start", &self.start.is_some())
            .field("has_stop", &self.stop.is_some())
            .field("filter_count", &self.variables.len())
            .field("has_after", &self.after.is_some())
            .finish_non_exhaustive()
    }
}
fn name_limits(limits: JournalLimits) -> VariableAccessLimits {
    VariableAccessLimits {
        max_identifier_length: limits.max_text,
        ..VariableAccessLimits::default()
    }
}
fn bytes(writer: &mut Writer<'_>, field: Tag, value: &[u8]) -> Result<(), Error> {
    writer.header(field, value.len())?;
    Ok(writer.raw(value)?)
}
fn wrap(
    writer: &mut Writer<'_>,
    field: Tag,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    writer.tlv_with(field, encode)
}
fn start(
    value: JournalStart<'_>,
    writer: &mut Writer<'_>,
    limits: JournalLimits,
) -> Result<(), Error> {
    match value {
        JournalStart::Time(value) => {
            time(value)?;
            bytes(writer, tag(0, false), value)
        }
        JournalStart::Entry(value) => {
            bound(value.len(), limits.max_entry_id)?;
            bytes(writer, tag(1, false), value)
        }
    }
}
fn stop(value: JournalStop<'_>, writer: &mut Writer<'_>) -> Result<(), Error> {
    match value {
        JournalStop::Time(value) => {
            time(value)?;
            bytes(writer, tag(0, false), value)
        }
        JournalStop::Entries(value) => {
            if value == 0 {
                return Err(invalid());
            }
            Ok(writer.integer(tag(1, false), i64::from(value))?)
        }
    }
}
fn cursor(
    value: BorrowedJournalCursor<'_>,
    writer: &mut Writer<'_>,
    limits: JournalLimits,
) -> Result<(), Error> {
    time(value.time)?;
    bound(value.entry_id.len(), limits.max_entry_id)?;
    bytes(writer, tag(0, false), value.time)?;
    bytes(writer, tag(1, false), value.entry_id)
}
fn query_body(
    query: BorrowedJournalQuery<'_>,
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    wrap(writer, tag(0, true), |writer| {
        crate::variable_access::borrowed::encode_object_name(
            query.name,
            name_limits(limits),
            writer,
        )
    })?;
    if let Some(value) = query.start {
        wrap(writer, tag(1, true), |writer| start(value, writer, limits))?;
    }
    if let Some(value) = query.stop {
        wrap(writer, tag(2, true), |writer| stop(value, writer))?;
    }
    bound(query.variables.len(), limits.max_variables)?;
    if !query.variables.is_empty() {
        wrap(writer, tag(4, true), |writer| {
            for value in query.variables.iter() {
                text(value, limits)?;
                bytes(writer, TEXT, value)?;
            }
            Ok(())
        })?;
    }
    if let Some(value) = query.after {
        wrap(writer, tag(5, true), |writer| cursor(value, writer, limits))?;
    }
    Ok(())
}
pub(super) fn encode_request(
    id: u32,
    query: BorrowedJournalQuery<'_>,
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    let encode = |writer: &mut Writer<'_>| {
        encode_confirmed_with(
            tag(0, true),
            id,
            tag(65, true),
            |writer| query_body(query, limits, writer),
            writer,
        )
    };
    bound(measured(encode)?, limits.max_pdu_size)?;
    encode(writer)
}
/// Encode one complete request into caller storage, preserving output on all validation/capacity failures.
/// # Errors
/// Malformed fields, exceeded limits or insufficient output.
pub fn encode_read_journal_into(
    id: u32,
    query: BorrowedJournalQuery<'_>,
    limits: JournalLimits,
    output: &mut [u8],
) -> Result<usize, Error> {
    encode_into(output, |writer| encode_request(id, query, limits, writer))
}
fn decode_start(bytes: &[u8], limits: JournalLimits) -> Result<JournalStart<'_>, Error> {
    let (choice, rest) = decode_tlv(bytes)?;
    finished(rest)?;
    if choice.tag == tag(0, false) {
        time(choice.value)?;
        Ok(JournalStart::Time(choice.value))
    } else if choice.tag == tag(1, false) {
        bound(choice.value.len(), limits.max_entry_id)?;
        Ok(JournalStart::Entry(choice.value))
    } else {
        Err(invalid())
    }
}
fn decode_stop(bytes: &[u8]) -> Result<JournalStop<'_>, Error> {
    let (choice, rest) = decode_tlv(bytes)?;
    finished(rest)?;
    if choice.tag == tag(0, false) {
        time(choice.value)?;
        Ok(JournalStop::Time(choice.value))
    } else if choice.tag == tag(1, false) {
        let count = i32::try_from(decode_i64(choice.value)?).map_err(|_| invalid())?;
        if count == 0 {
            return Err(invalid());
        }
        Ok(JournalStop::Entries(count))
    } else {
        Err(invalid())
    }
}
fn decode_cursor(
    mut bytes: &[u8],
    limits: JournalLimits,
) -> Result<BorrowedJournalCursor<'_>, Error> {
    let timestamp = take(&mut bytes, tag(0, false))?;
    time(timestamp)?;
    let entry_id = take(&mut bytes, tag(1, false))?;
    bound(entry_id.len(), limits.max_entry_id)?;
    finished(bytes)?;
    Ok(BorrowedJournalCursor {
        time: timestamp,
        entry_id,
    })
}
fn filters(bytes: &[u8], limits: JournalLimits) -> Result<BorrowedJournalFilters<'_>, Error> {
    let mut rest = bytes;
    let mut count: usize = 0;
    while !rest.is_empty() {
        bound(count.saturating_add(1), limits.max_variables)?;
        text(take(&mut rest, TEXT)?, limits)?;
        count += 1;
    }
    Ok(BorrowedJournalFilters {
        source: FilterSource::Wire(bytes),
        count,
    })
}
/// Validate a whole request before exposing borrowed filters and continuation.
/// # Errors
/// Wrong service, invalid field order/choices, malformed fields or exceeded quotas.
pub fn decode_read_journal_request_borrowed(
    input: &[u8],
    limits: JournalLimits,
) -> Result<(u32, BorrowedJournalQuery<'_>), Error> {
    bound(input.len(), limits.max_pdu_size)?;
    let pdu = decode_confirmed_request(input)?;
    if pdu.service.tag_number != 65 || !pdu.service.constructed {
        return Err(invalid());
    }
    let mut fields = pdu.service.contents;
    let name = decode_object_name(take(&mut fields, tag(0, true))?, name_limits(limits))?;
    let mut query = BorrowedJournalQuery {
        name,
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    let mut previous = 0;
    while !fields.is_empty() {
        let (field, rest) = decode_tlv(fields)?;
        fields = rest;
        if field.tag.class != Class::ContextSpecific
            || !field.tag.constructed
            || field.tag.number <= previous
        {
            return Err(invalid());
        }
        previous = field.tag.number;
        match previous {
            1 => query.start = Some(decode_start(field.value, limits)?),
            2 => query.stop = Some(decode_stop(field.value)?),
            4 => query.variables = filters(field.value, limits)?,
            5 => query.after = Some(decode_cursor(field.value, limits)?),
            _ => return Err(invalid()),
        }
    }
    Ok((pdu.invoke_id, query))
}

/// One journal variable referencing its complete, validated MMS Data value.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedJournalVariable<'a> {
    /// Printable tag in the selected explicit profile.
    pub tag: &'a [u8],
    /// Complete borrowed value, including bounded children.
    pub value: BorrowedData<'a>,
}

impl core::fmt::Debug for BorrowedJournalVariable<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalVariable")
            .finish_non_exhaustive()
    }
}
/// Fully validated wire variable list.
#[derive(Clone, Copy)]
pub struct BorrowedJournalVariables<'a> {
    bytes: &'a [u8],
    count: usize,
    limits: JournalLimits,
}

impl core::fmt::Debug for BorrowedJournalVariables<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalVariables")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedJournalVariables<'a> {
    /// Number of variables.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether the list is empty.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused traversal of previously validated values.
    pub const fn iter(self) -> BorrowedJournalVariableIter<'a> {
        BorrowedJournalVariableIter { remaining: self }
    }
}
impl PartialEq for BorrowedJournalVariables<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedJournalVariables<'_> {}
/// Exact-size, fused journal variable iterator.
#[derive(Clone, Debug)]
pub struct BorrowedJournalVariableIter<'a> {
    remaining: BorrowedJournalVariables<'a>,
}
impl<'a> Iterator for BorrowedJournalVariableIter<'a> {
    type Item = BorrowedJournalVariable<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.count == 0 {
            return None;
        }
        let bytes = take(&mut self.remaining.bytes, SEQ).expect("validated journal variable list");
        let value = variable(bytes, self.remaining.limits).expect("validated journal variable");
        self.remaining.count -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining.count, Some(self.remaining.count))
    }
}
impl ExactSizeIterator for BorrowedJournalVariableIter<'_> {}
impl FusedIterator for BorrowedJournalVariableIter<'_> {}
fn variable(mut bytes: &[u8], limits: JournalLimits) -> Result<BorrowedJournalVariable<'_>, Error> {
    let label = take(
        &mut bytes,
        if limits.encoding == JournalVariableEncoding::Untagged {
            TEXT
        } else {
            tag(0, false)
        },
    )?;
    text(label, limits)?;
    let encoded = if limits.encoding == JournalVariableEncoding::Untagged {
        let value = bytes;
        bytes = &[];
        value
    } else {
        take(&mut bytes, tag(1, true))?
    };
    let value = decode_data_borrowed_with_limits(encoded, limits.data)?;
    finished(bytes)?;
    Ok(BorrowedJournalVariable { tag: label, value })
}
fn variables(bytes: &[u8], limits: JournalLimits) -> Result<BorrowedJournalVariables<'_>, Error> {
    let mut rest = bytes;
    let mut count: usize = 0;
    while !rest.is_empty() {
        bound(count.saturating_add(1), limits.max_variables)?;
        variable(take(&mut rest, SEQ)?, limits)?;
        count += 1;
    }
    Ok(BorrowedJournalVariables {
        bytes,
        count,
        limits,
    })
}
/// Borrowed data/annotation entry. ApplicationReference contents remain opaque.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedJournalEntry<'a> {
    /// Identity and occurrence time.
    pub cursor: BorrowedJournalCursor<'a>,
    /// Complete bounded BER SEQUENCE without semantic application-name interpretation.
    pub originating_application: &'a [u8],
    /// Optional event condition and state in 0..=2.
    pub event: Option<(ObjectName<'a>, i64)>,
    /// Fully validated ordered variables.
    pub variables: BorrowedJournalVariables<'a>,
    /// Annotation, for annotation-form entries.
    pub annotation: Option<&'a [u8]>,
}

impl core::fmt::Debug for BorrowedJournalEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalEntry")
            .field("event_state", &self.event.map(|(_, state)| state))
            .field("variable_count", &self.variables.len())
            .field("has_annotation", &self.annotation.is_some())
            .finish_non_exhaustive()
    }
}
fn event(mut bytes: &[u8], limits: JournalLimits) -> Result<(ObjectName<'_>, i64), Error> {
    let name = decode_object_name(take(&mut bytes, tag(0, true))?, name_limits(limits))?;
    let state = decode_i64(take(&mut bytes, tag(1, false))?)?;
    if !(0..=2).contains(&state) {
        return Err(invalid());
    }
    finished(bytes)?;
    Ok((name, state))
}
fn entry_prefix(mut fields: &[u8]) -> Result<(BorrowedJournalCursor<'_>, &[u8], &[u8]), Error> {
    let id = take(&mut fields, tag(0, false))?;
    let application = take(&mut fields, tag(1, true))?;
    let mut content = take(&mut fields, tag(2, true))?;
    finished(fields)?;
    let time = take(&mut content, tag(0, false))?;
    Ok((
        BorrowedJournalCursor { time, entry_id: id },
        application,
        content,
    ))
}
pub(super) fn entry(
    fields: &[u8],
    limits: JournalLimits,
) -> Result<BorrowedJournalEntry<'_>, Error> {
    let (cursor, application, content) = entry_prefix(fields)?;
    bound(cursor.entry_id.len(), limits.max_entry_id)?;
    bound(application.len(), limits.max_text)?;
    let mut app = application;
    take(&mut app, SEQ)?;
    finished(app)?;
    time(cursor.time)?;
    let mut result = BorrowedJournalEntry {
        cursor,
        originating_application: application,
        event: None,
        variables: variables(&[], limits)?,
        annotation: None,
    };
    let (form, rest) = decode_tlv(content)?;
    finished(rest)?;
    if form.tag == tag(3, true) {
        let mut annotation = form.value;
        let bytes = take(&mut annotation, TEXT)?;
        text(bytes, limits)?;
        finished(annotation)?;
        result.annotation = Some(bytes);
        return Ok(result);
    }
    if form.tag != tag(2, true) {
        return Err(invalid());
    }
    let mut data = form.value;
    if !data.is_empty() && decode_tlv(data)?.0.tag == tag(0, true) {
        result.event = Some(event(take(&mut data, tag(0, true))?, limits)?);
    }
    if !data.is_empty() {
        result.variables = variables(take(&mut data, tag(1, true))?, limits)?;
        finished(data)?;
    }
    Ok(result)
}
/// Fully validated wire entry list.
#[derive(Clone, Copy)]
pub struct BorrowedJournalEntries<'a> {
    bytes: &'a [u8],
    count: usize,
    limits: JournalLimits,
}

impl core::fmt::Debug for BorrowedJournalEntries<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalEntries")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedJournalEntries<'a> {
    /// Traverse the cursor fields of entries already validated by the page decoder.
    pub(crate) fn cursors(self) -> impl ExactSizeIterator<Item = BorrowedJournalCursor<'a>> {
        let mut bytes = self.bytes;
        (0..self.count).map(move |_| {
            let fields = take(&mut bytes, SEQ).expect("validated journal entry list");
            entry_prefix(fields).expect("validated journal entry").0
        })
    }
    pub(super) const fn encoded(self) -> &'a [u8] {
        self.bytes
    }
    /// Number of entries in the current page.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether the page has no entries.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused traversal; every entry was validated before exposing the page.
    pub const fn iter(self) -> BorrowedJournalEntryIter<'a> {
        BorrowedJournalEntryIter { remaining: self }
    }
}
impl PartialEq for BorrowedJournalEntries<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedJournalEntries<'_> {}
/// Exact-size, fused journal entry iterator.
#[derive(Clone, Debug)]
pub struct BorrowedJournalEntryIter<'a> {
    remaining: BorrowedJournalEntries<'a>,
}
impl<'a> Iterator for BorrowedJournalEntryIter<'a> {
    type Item = BorrowedJournalEntry<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.count == 0 {
            return None;
        }
        let bytes = take(&mut self.remaining.bytes, SEQ).expect("validated journal entry list");
        let value = entry(bytes, self.remaining.limits).expect("validated journal entry");
        self.remaining.count -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining.count, Some(self.remaining.count))
    }
}
impl ExactSizeIterator for BorrowedJournalEntryIter<'_> {}
impl FusedIterator for BorrowedJournalEntryIter<'_> {}
/// Complete validated page referencing the receive buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedJournalPage<'a> {
    /// Entries in peer order.
    pub entries: BorrowedJournalEntries<'a>,
    /// Another application-controlled query with exclusive continuation is needed.
    pub more_follows: bool,
    /// Complete response size for application whole-query accounting.
    pub encoded_size: usize,
}
/// Validate the whole response and every nested Data value before exposing a page.
/// # Errors
/// Invalid service/fields/tagging/time, non-progressing continuation or exceeded quotas.
pub fn decode_read_journal_borrowed(
    input: &[u8],
    limits: JournalLimits,
) -> Result<(u32, BorrowedJournalPage<'_>), Error> {
    bound(input.len(), limits.max_pdu_size)?;
    let pdu = decode_confirmed_response(input)?;
    if pdu.service.tag_number != 65 || !pdu.service.constructed {
        return Err(invalid());
    }
    let mut fields = pdu.service.contents;
    let bytes = take(&mut fields, tag(0, true))?;
    let more_follows = if fields.is_empty() {
        false
    } else {
        let value = take(&mut fields, tag(1, false))?;
        if value.len() != 1 {
            return Err(invalid());
        }
        value[0] != 0
    };
    finished(fields)?;
    let mut rest = bytes;
    let mut count: usize = 0;
    while !rest.is_empty() {
        bound(count.saturating_add(1), limits.max_entries)?;
        entry(take(&mut rest, SEQ)?, limits)?;
        count += 1;
    }
    if more_follows && count == 0 {
        return Err(Error::MissingField("nonempty continued journal page"));
    }
    Ok((
        pdu.invoke_id,
        BorrowedJournalPage {
            entries: BorrowedJournalEntries {
                bytes,
                count,
                limits,
            },
            more_follows,
            encoded_size: input.len(),
        },
    ))
}

#[derive(Clone, Copy, Debug)]
enum EncodedSource<'a> {
    Slice(&'a [(&'a [u8], &'a [u8])]),
    #[cfg(feature = "alloc")]
    Owned(&'a [(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)]),
}
/// Application-owned variable tags and complete MMS Data encodings.
/// Encoding validates values but preserves the original valid BER bytes.
#[derive(Clone, Copy)]
pub struct BorrowedJournalEncodedVariables<'a> {
    source: EncodedSource<'a>,
}

impl core::fmt::Debug for BorrowedJournalEncodedVariables<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalEncodedVariables")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedJournalEncodedVariables<'a> {
    /// Reference caller tag/value pairs without copying.
    pub const fn from_slice(values: &'a [(&'a [u8], &'a [u8])]) -> Self {
        Self {
            source: EncodedSource::Slice(values),
        }
    }
    #[cfg(feature = "alloc")]
    pub(super) const fn from_owned(
        values: &'a [(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)],
    ) -> Self {
        Self {
            source: EncodedSource::Owned(values),
        }
    }
    /// Number of encoded variables.
    pub const fn len(self) -> usize {
        match self.source {
            EncodedSource::Slice(v) => v.len(),
            #[cfg(feature = "alloc")]
            EncodedSource::Owned(v) => v.len(),
        }
    }
    /// Whether no variables were supplied.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Exact-size, fused traversal of caller pairs; values are validated during encoding.
    pub const fn iter(self) -> BorrowedJournalEncodedVariableIter<'a> {
        BorrowedJournalEncodedVariableIter {
            source: self.source,
        }
    }
}
/// Exact-size, fused application tag/encoded-value iterator.
#[derive(Clone)]
pub struct BorrowedJournalEncodedVariableIter<'a> {
    source: EncodedSource<'a>,
}

impl core::fmt::Debug for BorrowedJournalEncodedVariableIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalEncodedVariableIter")
            .field("remaining", &self.len())
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedJournalEncodedVariableIter<'a> {
    type Item = (&'a [u8], &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        match self.source {
            EncodedSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = EncodedSource::Slice(rest);
                Some(*value)
            }
            #[cfg(feature = "alloc")]
            EncodedSource::Owned(values) => {
                let (value, rest) = values.split_first()?;
                self.source = EncodedSource::Owned(rest);
                Some((&value.0, &value.1))
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = BorrowedJournalEncodedVariables {
            source: self.source,
        }
        .len();
        (count, Some(count))
    }
}
impl ExactSizeIterator for BorrowedJournalEncodedVariableIter<'_> {}
impl FusedIterator for BorrowedJournalEncodedVariableIter<'_> {}
/// Server data-form entry referencing caller storage; originating application is unspecified.
#[derive(Clone, Copy)]
pub struct BorrowedJournalDataEntry<'a> {
    /// Opaque entry ID.
    pub entry_id: &'a [u8],
    /// Four/six-octet TimeOfDay.
    pub time: &'a [u8],
    /// Complete encoded values, validated before any output is written.
    pub variables: BorrowedJournalEncodedVariables<'a>,
}

impl core::fmt::Debug for BorrowedJournalDataEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedJournalDataEntry")
            .field("variable_count", &self.variables.len())
            .finish_non_exhaustive()
    }
}
fn encode_variables<'a>(
    values: &(impl Iterator<Item = (&'a [u8], &'a [u8], Option<u8>)> + Clone),
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    for (index, _) in values.clone().enumerate() {
        bound(index.saturating_add(1), limits.max_variables)?;
    }
    for (label, data, reason) in values.clone() {
        text(label, limits)?;
        let value = decode_data_borrowed_with_limits(data, limits.data)?;
        let write_value = |writer: &mut Writer<'_>| -> Result<(), Error> {
            if let Some(bits) = reason {
                let octet = [bits];
                let fields = [
                    value,
                    BorrowedData::BitString(crate::BitString {
                        unused_bits: 2,
                        bytes: &octet,
                    }),
                ];
                let structure =
                    BorrowedData::Structure(crate::data::BorrowedDataValues::from_slice(&fields));
                crate::data::encode_borrowed_data(structure, limits.data, writer)?;
            } else {
                writer.raw(data)?;
            }
            Ok(())
        };
        wrap(writer, SEQ, |writer| {
            if limits.encoding == JournalVariableEncoding::Untagged {
                bytes(writer, TEXT, label)?;
                write_value(writer)?;
            } else {
                bytes(writer, tag(0, false), label)?;
                wrap(writer, tag(1, true), write_value)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}
pub(super) fn encode_entry(
    value: BorrowedJournalDataEntry<'_>,
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    encode_data_entry(
        value.entry_id,
        value.time,
        &value.variables.iter().map(|(tag, data)| (tag, data, None)),
        limits,
        writer,
    )
}

/// Measure an encoded ReadJournal entry, including the entry SEQUENCE header.
///
/// # Errors
/// Invalid entry fields, MMS Data, quotas or encoded size overflow.
pub fn measure_read_journal_entry(
    entry: BorrowedJournalDataEntry<'_>,
    limits: JournalLimits,
) -> Result<usize, Error> {
    measured(|writer| encode_entry(entry, limits, writer))
}

/// Measure the complete ReadJournal response given the sum of measured entry sizes.
/// The caller applies the page count limit and supplies a nonempty page for continuation.
///
/// # Errors
/// The encoded length exceeds the addressable size.
pub fn measure_read_journal_pdu(
    id: u32,
    entries_bytes: usize,
    more_follows: bool,
) -> Result<usize, Error> {
    use openiec61850_ber::{SliceEncodeError, encoded_tlv_len};

    let list = encoded_tlv_len(tag(0, true), entries_bytes)?;
    let more = if more_follows {
        encoded_tlv_len(tag(1, false), 1)?
    } else {
        0
    };
    let contents = list
        .checked_add(more)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    let service = encoded_tlv_len(tag(65, true), contents)?;
    let invoke =
        measured(|writer| writer.integer(Tag::new(Class::Universal, false, 2), i64::from(id)))?;
    let body = invoke
        .checked_add(service)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    Ok(encoded_tlv_len(tag(1, true), body)?)
}

pub(crate) fn encode_data_entry<'a>(
    id: &[u8],
    occurrence: &[u8],
    values: &(impl Iterator<Item = (&'a [u8], &'a [u8], Option<u8>)> + Clone),
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    bound(id.len(), limits.max_entry_id)?;
    time(occurrence)?;
    // Preserve the existing data-form response profile, including empty variable lists.
    wrap(writer, SEQ, |writer| {
        bytes(writer, tag(0, false), id)?;
        bytes(writer, tag(1, true), &[0x30, 0])?;
        wrap(writer, tag(2, true), |writer| {
            bytes(writer, tag(0, false), occurrence)?;
            wrap(writer, tag(2, true), |writer| {
                wrap(writer, tag(1, true), |writer| {
                    encode_variables(values, limits, writer)
                })
            })
        })
    })
}
pub(super) fn encode_filtered_entry(
    value: BorrowedJournalEntry<'_>,
    filters: BorrowedJournalFilters<'_>,
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    bound(value.cursor.entry_id.len(), limits.max_entry_id)?;
    bound(value.originating_application.len(), limits.max_text)?;
    time(value.cursor.time)?;
    wrap(writer, SEQ, |writer| {
        bytes(writer, tag(0, false), value.cursor.entry_id)?;
        bytes(writer, tag(1, true), value.originating_application)?;
        wrap(writer, tag(2, true), |writer| {
            bytes(writer, tag(0, false), value.cursor.time)?;
            if let Some(annotation) = value.annotation {
                text(annotation, limits)?;
                return wrap(writer, tag(3, true), |writer| {
                    bytes(writer, TEXT, annotation)
                });
            }
            wrap(writer, tag(2, true), |writer| {
                if let Some((name, state)) = value.event {
                    wrap(writer, tag(0, true), |writer| {
                        wrap(writer, tag(0, true), |writer| {
                            crate::variable_access::borrowed::encode_object_name(
                                name,
                                name_limits(limits),
                                writer,
                            )
                        })?;
                        Ok(writer.integer(tag(1, false), state)?)
                    })?;
                }
                wrap(writer, tag(1, true), |writer| {
                    let mut count = 0;
                    for variable in value
                        .variables
                        .iter()
                        .filter(|variable| filters.iter().any(|tag| tag == variable.tag))
                    {
                        count += 1;
                        bound(count, limits.max_variables)?;
                        text(variable.tag, limits)?;
                        wrap(writer, SEQ, |writer| {
                            if limits.encoding == JournalVariableEncoding::Untagged {
                                bytes(writer, TEXT, variable.tag)?;
                                crate::data::encode_borrowed_data(
                                    variable.value,
                                    limits.data,
                                    writer,
                                )?;
                            } else {
                                bytes(writer, tag(0, false), variable.tag)?;
                                wrap(writer, tag(1, true), |writer| {
                                    crate::data::encode_borrowed_data(
                                        variable.value,
                                        limits.data,
                                        writer,
                                    )
                                    .map_err(Error::from)
                                })?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })
        })
    })
}
pub(super) fn encode_response<'a>(
    id: u32,
    entries: &(impl Iterator<Item = BorrowedJournalDataEntry<'a>> + Clone),
    more: bool,
    limits: JournalLimits,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    // Bound iterator traversal before measuring nested BER lengths.
    let mut count: usize = 0;
    for _ in entries.clone() {
        bound(count.saturating_add(1), limits.max_entries)?;
        count += 1;
    }
    if more && count == 0 {
        return Err(Error::MissingField("nonempty continued journal page"));
    }
    let encode = |writer: &mut Writer<'_>| {
        encode_response_with_entries(id, more, writer, |writer| {
            for value in entries.clone() {
                encode_entry(value, limits, writer)?;
            }
            Ok(())
        })
    };
    bound(measured(encode)?, limits.max_pdu_size)?;
    encode(writer)
}

pub(super) fn encode_response_with_entries(
    id: u32,
    more: bool,
    writer: &mut Writer<'_>,
    entries: impl Fn(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    encode_confirmed_with(
        tag(1, true),
        id,
        tag(65, true),
        |writer| {
            wrap(writer, tag(0, true), &entries)?;
            if more {
                bytes(writer, tag(1, false), &[0xff])?;
            }
            Ok(())
        },
        writer,
    )
}

/// Encode a bounded data-form page atomically into caller storage.
/// No journal store, selection, clock or pagination state is created.
/// # Errors
/// Invalid fields/Data, non-progressing continuation, exceeded quotas or insufficient output.
pub fn encode_read_journal_response_into(
    id: u32,
    entries: &[BorrowedJournalDataEntry<'_>],
    more: bool,
    limits: JournalLimits,
    output: &mut [u8],
) -> Result<usize, Error> {
    encode_into(output, |writer| {
        encode_response(id, &entries.iter().copied(), more, limits, writer)
    })
}
