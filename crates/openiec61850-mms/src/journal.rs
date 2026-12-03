//! Bounded caller-memory ReadJournal codecs with optional owned log entries.
//! Standard baseline: ISO 9506-2:2003 Ed.2, clauses 23.2/23.8; IEC 61850-8-1 Ed.2.1.
//! Verification: PROVISIONAL. Request/entry framing cross-checked against GOST R ISO 9506-2-2014:
//! <https://allgosts.ru/25/040/gost_r_iso_9506-2-2014>.
//! Journal variable tagging is explicitly selected; no peer-detection or silent fallback.
#[cfg(feature = "alloc")]
use crate::runner::{OwnedData, try_copy_octets};
#[cfg(feature = "alloc")]
use crate::variable_access::ObjectName;
use crate::{data::DataLimits, variable_access::VariableAccessError as Error};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use openiec61850_ber::{Class, Tag, decode_tlv};
mod borrowed;
pub use borrowed::*;
mod traversal;
pub use traversal::*;
mod history;
pub use history::*;
mod store;
pub use store::*;

/// Explicit variable-field encoding selected for this journal profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JournalVariableEncoding {
    /// Unwrapped MMSString then Data.
    #[default]
    Untagged,
    /// Explicit legacy context `[0]` string, `[1]` Data wrapper.
    ContextTagged,
}
/// Limits checked before copying entry payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalLimits {
    /// Complete response/request PDU limit.
    pub max_pdu_size: usize,
    /// Entries in one page.
    pub max_entries: usize,
    /// Variables in each entry or request filter.
    pub max_variables: usize,
    /// Entry identifier bound.
    pub max_entry_id: usize,
    /// String and opaque originating-application encoding bound.
    pub max_text: usize,
    /// Bounded nested Data decoding.
    pub data: DataLimits,
    /// Selected variable-field encoding; no automatic fallback.
    pub encoding: JournalVariableEncoding,
}
impl Default for JournalLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 65_536,
            max_entries: 256,
            max_variables: 256,
            max_entry_id: 64,
            max_text: 256,
            data: DataLimits::default(),
            encoding: JournalVariableEncoding::Untagged,
        }
    }
}
/// Exclusive continuation token: occurrence time and opaque entry identity together.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct JournalCursor {
    /// Four/six-octet MMS TimeOfDay.
    pub time: Vec<u8>,
    /// Opaque peer entry identifier, not numerically interpreted.
    pub entry_id: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalCursor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalCursor")
            .field("time_len", &self.time.len())
            .field("entry_id_len", &self.entry_id.len())
            .finish_non_exhaustive()
    }
}
/// Inclusive start selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalStart<'a> {
    /// Four/six-octet TimeOfDay.
    Time(&'a [u8]),
    /// Opaque initial entry identifier.
    Entry(&'a [u8]),
}
/// Stop selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalStop<'a> {
    /// Four/six-octet TimeOfDay.
    Time(&'a [u8]),
    /// Signed number of entries (direction is a protocol choice).
    Entries(i32),
}
/// One query page with explicit fixed range and exclusive continuation.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
pub struct JournalQuery<'a> {
    /// Named peer journal.
    pub name: ObjectName<'a>,
    /// Optional start time/entry.
    pub start: Option<JournalStart<'a>>,
    /// Optional end time/count.
    pub stop: Option<JournalStop<'a>>,
    /// Optional variable-tag filter.
    pub variables: &'a [&'a [u8]],
    /// Resume strictly after this time/entry tuple.
    pub after: Option<&'a JournalCursor>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalQuery<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalQuery")
            .field("has_start", &self.start.is_some())
            .field("has_stop", &self.stop.is_some())
            .field("filter_count", &self.variables.len())
            .field("has_after", &self.after.is_some())
            .finish_non_exhaustive()
    }
}
/// Owned journal condition name in wire scope.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JournalName {
    /// VMD-specific name.
    Vmd(Vec<u8>),
    /// Domain and item.
    Domain(Vec<u8>, Vec<u8>),
    /// Association-specific name.
    Association(Vec<u8>),
}
/// One typed journal variable.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct JournalVariable {
    /// Opaque validated variable tag.
    pub tag: Vec<u8>,
    /// Detached typed value.
    pub value: OwnedData,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalVariable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalVariable").finish_non_exhaustive()
    }
}
/// Owned log data/annotation without a receive-buffer lifetime.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct JournalEntry {
    /// Identity and occurrence time, reusable as an exclusive continuation.
    pub cursor: JournalCursor,
    /// Bounded BER ApplicationReference, retained without claiming semantic validation.
    pub originating_application: Vec<u8>,
    /// Optional event condition and state.
    pub event: Option<(JournalName, i64)>,
    /// Ordered variable-tag/value pairs.
    pub variables: Vec<JournalVariable>,
    /// Annotation text for annotation-form entries.
    pub annotation: Option<Vec<u8>>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalEntry")
            .field("event_state", &self.event.as_ref().map(|(_, state)| *state))
            .field("variable_count", &self.variables.len())
            .field("has_annotation", &self.annotation.is_some())
            .finish_non_exhaustive()
    }
}
/// One validated page.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct JournalPage {
    /// Entries in peer order.
    pub entries: Vec<JournalEntry>,
    /// Another request with exclusive continuation is required.
    pub more_follows: bool,
    /// Complete encoded response size for whole-query accounting.
    pub encoded_size: usize,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalPage")
            .field("entry_count", &self.entries.len())
            .field("more_follows", &self.more_follows)
            .field("encoded_size", &self.encoded_size)
            .finish_non_exhaustive()
    }
}
const SEQ: Tag = Tag::new(Class::Universal, true, 16);
const TEXT: Tag = Tag::new(Class::Universal, false, 26);
const fn tag(n: u32, c: bool) -> Tag {
    Tag::new(Class::ContextSpecific, c, n)
}
fn invalid() -> Error {
    Error::MissingField("valid bounded journal field")
}
fn bound(size: usize, max: usize) -> Result<(), Error> {
    if size > max {
        Err(Error::ResourceLimitExceeded {
            resource: "journal",
            limit: max,
        })
    } else {
        Ok(())
    }
}
fn text(value: &[u8], limits: JournalLimits) -> Result<(), Error> {
    bound(value.len(), limits.max_text)?;
    if !value.iter().all(|c| (0x20..=0x7e).contains(c)) {
        return Err(invalid());
    }
    Ok(())
}
fn time(value: &[u8]) -> Result<(), Error> {
    crate::iec_values::MmsBinaryTime::from_octets(value)
        .map(|_| ())
        .map_err(|_| invalid())
}
fn take<'a>(input: &mut &'a [u8], expected: Tag) -> Result<&'a [u8], Error> {
    let (tlv, rest) = decode_tlv(input)?;
    if tlv.tag != expected {
        return Err(Error::UnexpectedTag {
            expected,
            actual: tlv.tag,
        });
    }
    *input = rest;
    Ok(tlv.value)
}
fn finished(input: &[u8]) -> Result<(), Error> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(invalid())
    }
}
/// Encode one request atomically with bounded names, ranges, filters and continuation.
/// # Errors
/// Invalid time/identifier, zero count, exceeded output/field bounds or allocation failure.
#[cfg(feature = "alloc")]
pub fn encode_read_journal(
    id: u32,
    query: JournalQuery<'_>,
    limits: JournalLimits,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    crate::writer::try_append(output, |writer| {
        borrowed::encode_request(id, query.borrowed(), limits, writer)
    })
}

#[cfg(feature = "alloc")]
impl<'a> JournalQuery<'a> {
    fn borrowed(self) -> BorrowedJournalQuery<'a> {
        BorrowedJournalQuery {
            name: self.name,
            start: self.start,
            stop: self.stop,
            variables: BorrowedJournalFilters::from_slice(self.variables),
            after: self.after.map(|cursor| BorrowedJournalCursor {
                time: &cursor.time,
                entry_id: &cursor.entry_id,
            }),
        }
    }

    pub(crate) fn encoded_size(self, id: u32, limits: JournalLimits) -> Result<usize, Error> {
        crate::writer::measured(|writer| {
            borrowed::encode_request(id, self.borrowed(), limits, writer)
        })
    }
}
/// Decode one bounded ReadJournal response into owned entries.
/// # Errors
/// Wrong service, malformed/duplicate fields, unsupported tagging, exceeded limits or
/// failure to allocate the owned page.
#[cfg(feature = "alloc")]
pub fn decode_read_journal(
    input: &[u8],
    limits: JournalLimits,
) -> Result<(u32, JournalPage), Error> {
    let (id, page) = decode_read_journal_borrowed(input, limits)?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(page.entries.len())
        .map_err(|_| Error::AllocationFailed)?;
    let copy = |bytes: &[u8]| try_copy_octets(bytes).map_err(|_| Error::AllocationFailed);
    for entry in page.entries.iter() {
        let event = if let Some((name, state)) = entry.event {
            let name = match name {
                ObjectName::VmdSpecific(value) => JournalName::Vmd(copy(value)?),
                ObjectName::AssociationSpecific(value) => JournalName::Association(copy(value)?),
                ObjectName::DomainSpecific { domain_id, item_id } => {
                    JournalName::Domain(copy(domain_id)?, copy(item_id)?)
                }
            };
            Some((name, state))
        } else {
            None
        };
        let mut variables = Vec::new();
        variables
            .try_reserve_exact(entry.variables.len())
            .map_err(|_| Error::AllocationFailed)?;
        for variable in entry.variables.iter() {
            variables.push(JournalVariable {
                tag: copy(variable.tag)?,
                value: OwnedData::try_from_core(variable.value)
                    .map_err(|_| Error::AllocationFailed)?,
            });
        }
        entries.push(JournalEntry {
            cursor: JournalCursor {
                time: copy(entry.cursor.time)?,
                entry_id: copy(entry.cursor.entry_id)?,
            },
            originating_application: copy(entry.originating_application)?,
            event,
            variables,
            annotation: entry.annotation.map(copy).transpose()?,
        });
    }
    Ok((
        id,
        JournalPage {
            entries,
            more_follows: page.more_follows,
            encoded_size: page.encoded_size,
        },
    ))
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    #[test]
    fn owned_journal_encoding_preserves_the_existing_output_on_allocation_failure() {
        use openiec61850_alloc_profile::fail_after;
        let query = JournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: None,
            stop: Some(JournalStop::Entries(1)),
            variables: &[b"reading"],
            after: None,
        };
        let mut output = Vec::from([0xa5]);
        let limits = JournalLimits::default();
        assert_eq!(
            fail_after(0, || encode_read_journal(1, query, limits, &mut output)),
            Err(Error::AllocationFailed)
        );
        assert_eq!(
            fail_after(0, || encode_read_journal_response(
                1,
                &[],
                false,
                limits,
                &mut output
            )),
            Err(Error::AllocationFailed)
        );
        assert_eq!(output, [0xa5]);
        encode_read_journal(1, query, limits, &mut output).unwrap();
        assert_eq!(
            decode_read_journal_request(&output[1..], limits).unwrap().0,
            1
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn owned_journal_decoding_reports_each_allocation_failure() {
        use crate::data::{Data, encode_data};
        use openiec61850_alloc_profile::{fail_after, measure};
        let mut value = Vec::new();
        encode_data(
            &Data::Structure(alloc::vec![
                Data::OctetString(b"payload"),
                Data::ObjectIdentifier(openiec61850_ber::ObjectIdentifier::new([1, 2, 3]).unwrap()),
            ]),
            &mut value,
        )
        .unwrap();
        let entry = JournalDataEntry {
            entry_id: alloc::vec![7],
            time: alloc::vec![0, 0, 0, 1],
            variables: alloc::vec![(b"reading".to_vec(), value)],
        };
        let mut wire = Vec::new();
        let limits = JournalLimits::default();
        encode_read_journal_response(1, &[entry], false, limits, &mut wire).unwrap();
        let decode = || decode_read_journal(&wire, limits);
        let (expected, _, allocations, _) = measure(decode);
        let expected = expected.unwrap();
        assert!(allocations > 1);
        for allowed in 0..allocations {
            assert_eq!(fail_after(allowed, decode), Err(Error::AllocationFailed));
        }
        assert_eq!(fail_after(allocations, decode), Ok(expected));
    }

    #[test]
    fn explicit_journal_name_and_empty_response_vectors() {
        let mut encoded = Vec::new();
        encode_read_journal(
            1,
            JournalQuery {
                name: ObjectName::VmdSpecific(b"log"),
                start: None,
                stop: None,
                variables: &[],
                after: None,
            },
            JournalLimits::default(),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(
            encoded,
            b"\xa0\x0d\x02\x01\x01\xbf\x41\x07\xa0\x05\x80\x03log"
        );
        let (_, page) = decode_read_journal(
            b"\xa1\x08\x02\x01\x01\xbf\x41\x02\xa0\x00",
            JournalLimits::default(),
        )
        .unwrap();
        assert_eq!(page.entries, [] as [crate::journal::JournalEntry; 0]);
        assert!(!page.more_follows);
        assert!(
            decode_read_journal(
                b"\xa1\x0b\x02\x01\x01\xbf\x41\x05\xa0\x00\x81\x01\xff",
                JournalLimits::default()
            )
            .is_err()
        );
    }
    #[test]
    fn variable_tagging_profiles_are_explicit_not_auto_detected() {
        // Hand-constructed ASN.1 vectors, not independent-peer acceptance evidence.
        let ordinary = b"\xa1\x25\x02\x01\x01\xbf\x41\x1f\xa0\x1d\x30\x1b\x80\x01\x01\xa1\x02\x30\x00\xa2\x12\x80\x04\x00\x00\x00\x01\xa2\x0a\xa1\x08\x30\x06\x1a\x01x\x83\x01\xff";
        let tagged = b"\xa1\x27\x02\x01\x01\xbf\x41\x21\xa0\x1f\x30\x1d\x80\x01\x01\xa1\x02\x30\x00\xa2\x14\x80\x04\x00\x00\x00\x01\xa2\x0c\xa1\x0a\x30\x08\x80\x01x\xa1\x03\x83\x01\xff";
        let limits = JournalLimits::default();
        let page = decode_read_journal(ordinary, limits).unwrap().1;
        assert_eq!(
            page.entries[0].variables[0].value,
            crate::runner::OwnedData::Boolean(true)
        );
        assert_eq!(page.entries[0].variables[0].tag, b"x");
        let borrowed = decode_read_journal_borrowed(ordinary, limits).unwrap().1;
        let entry = borrowed.entries.iter().next().unwrap();
        let debug = std::format!(
            "{page:?} {borrowed:#?} {entry:?} {:?} {:?}",
            page.entries[0].variables[0],
            entry.variables.iter().next().unwrap(),
        );
        assert!(debug.contains("entry_count: 1"));
        assert!(debug.contains("variable_count: 1"));
        for field in ["Boolean", "tag:", "bytes:", "originating_application:"] {
            assert!(!debug.contains(field), "{debug}");
        }
        assert!(decode_read_journal(tagged, limits).is_err());
        let limits = JournalLimits {
            encoding: JournalVariableEncoding::ContextTagged,
            ..limits
        };
        assert!(decode_read_journal(ordinary, limits).is_err());
        assert_eq!(
            decode_read_journal(tagged, limits).unwrap().1.entries,
            page.entries
        );
    }

    #[test]
    fn journal_diagnostics_omit_names_and_caller_storage() {
        let mut storage = [241, 242, 243];
        let mut slots = [CallerJournalRecordSlot::new(&mut storage)];
        let debug = std::format!("{:?}", slots[0]);
        assert!(debug.contains("capacity: 3"));
        assert!(!debug.contains("241"));
        let name = ObjectName::VmdSpecific(b"private-log");
        let journal =
            CallerJournalStore::attach(name, &mut slots, CallerJournalStoreLimits::default())
                .unwrap();
        let query = BorrowedJournalQuery {
            name,
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[b"private-filter"]),
            after: None,
        };
        let debug = std::format!("{journal:#?} {query:?}");
        assert!(debug.contains("filter_count: 1"));
        for field in ["name:", "slots:", "source:", "241"] {
            assert!(!debug.contains(field), "{debug}");
        }
    }
}

/// Borrowed request with owned filter containers and continuation metadata.
#[cfg(feature = "alloc")]
#[derive(Clone)]
pub struct ReadJournalRequest<'a> {
    /// Journal object name.
    pub name: ObjectName<'a>,
    /// Inclusive start selector.
    pub start: Option<JournalStart<'a>>,
    /// End selector.
    pub stop: Option<JournalStop<'a>>,
    /// Variable tags selected by the caller.
    pub variables: Vec<&'a [u8]>,
    /// Exclusive continuation.
    pub after: Option<JournalCursor>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for ReadJournalRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReadJournalRequest")
            .field("has_start", &self.start.is_some())
            .field("has_stop", &self.stop.is_some())
            .field("filter_count", &self.variables.len())
            .field("has_after", &self.after.is_some())
            .finish_non_exhaustive()
    }
}
/// Decode a bounded request without allocating data values.
/// # Errors
/// Malformed choices/order, invalid times/identifiers or resource limits.
#[cfg(feature = "alloc")]
pub fn decode_read_journal_request(
    input: &[u8],
    limits: JournalLimits,
) -> Result<(u32, ReadJournalRequest<'_>), Error> {
    let (id, query) = decode_read_journal_request_borrowed(input, limits)?;
    Ok((
        id,
        ReadJournalRequest {
            name: query.name,
            start: query.start,
            stop: query.stop,
            variables: query.variables.iter().collect(),
            after: query.after.map(|cursor| JournalCursor {
                time: cursor.time.to_vec(),
                entry_id: cursor.entry_id.to_vec(),
            }),
        },
    ))
}
/// One server journal data-form entry; every encoded value is validated before publication.
#[cfg(feature = "alloc")]
#[derive(Clone)]
pub struct JournalDataEntry {
    /// Opaque entry ID.
    pub entry_id: Vec<u8>,
    /// MMS binary time.
    pub time: Vec<u8>,
    /// Ordered variable tags and complete MMS Data encodings.
    pub variables: Vec<(Vec<u8>, Vec<u8>)>,
}

#[cfg(feature = "alloc")]
impl JournalDataEntry {
    /// Borrow the fields for caller-memory sizing and encoding.
    #[must_use]
    pub fn as_borrowed(&self) -> BorrowedJournalDataEntry<'_> {
        BorrowedJournalDataEntry {
            entry_id: &self.entry_id,
            time: &self.time,
            variables: BorrowedJournalEncodedVariables::from_owned(&self.variables),
        }
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for JournalDataEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JournalDataEntry")
            .field("variable_count", &self.variables.len())
            .finish_non_exhaustive()
    }
}
/// Encode a bounded data-form journal page atomically. Originating application is unspecified.
/// # Errors
/// Invalid fields/values, non-progressing continuation, oversized page or allocation failure.
#[cfg(feature = "alloc")]
pub fn encode_read_journal_response(
    id: u32,
    entries: &[JournalDataEntry],
    more: bool,
    limits: JournalLimits,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    let entries = entries.iter().map(JournalDataEntry::as_borrowed);
    crate::writer::try_append(output, |writer| {
        borrowed::encode_response(id, &entries, more, limits, writer)
    })
}
