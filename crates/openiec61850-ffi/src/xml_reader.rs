//! Bounded XML event ABI over the library reader; raw entities and qualified names are preserved.
//! This is lexical XML inspection, not SCL semantic validation or a DOM.
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_OK as OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850FrameSpan, ranges_overlap,
    valid_byte_range,
};
use openiec61850_scl::{Event, Reader, Spanned, XmlError, XmlErrorKind, XmlLimits};
use std::{mem::size_of, slice};

/// Explicit limits for incremental XML reading; every field must be nonzero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850XmlLimits {
    /// Maximum complete UTF-8 input bytes.
    pub max_document_octets: usize,
    /// Maximum nested element depth.
    pub max_depth: usize,
    /// Maximum attributes on one element.
    pub max_attributes: usize,
    /// Maximum qualified-name bytes.
    pub max_name_octets: usize,
    /// Maximum text, CDATA or attribute-value bytes.
    pub max_text_octets: usize,
    /// Maximum number of start/empty elements across the document.
    pub max_elements: usize,
}
/// Stable XML diagnostic codes: 0=none, 1=UTF-8, 2=malformed, 3=DOCTYPE,
/// 4=mismatched end, 5=unclosed element, 6=resource limit.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850XmlDiagnostic {
    /// Diagnostic code.
    pub code: u32,
    /// Byte offset at or immediately after the error.
    pub offset: usize,
}
/// Attribute raw name/value spans into the original input.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850XmlAttribute {
    /// Qualified attribute name span.
    pub name: OpenIec61850FrameSpan,
    /// Raw value span without quotes; entities are not expanded.
    pub value: OpenIec61850FrameSpan,
}
/// One pull event. Kind: 0=EOF, 1=start, 2=empty, 3=end, 4=text, 5=CDATA.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850XmlEvent {
    /// Event discriminator.
    pub kind: u32,
    /// Complete source event range.
    pub source: OpenIec61850FrameSpan,
    /// Element qualified name or raw text/CDATA contents.
    pub value: OpenIec61850FrameSpan,
    /// Required number of attribute output slots.
    pub attribute_count: usize,
}
/// Opaque lexical XML reader. Borrows immutable input until destroy; not thread safe.
/// Bounded heap storage holds nesting and the pending event; caller owns output arrays.
pub struct OpenIec61850XmlReader {
    reader: Reader<'static>,
    input: &'static [u8],
    pending: Option<Spanned<Event<'static>>>,
    failure: Option<XmlError>,
    elements: usize,
    max_elements: usize,
}
fn region<T>(pointer: *const T, count: usize) -> Option<(*const u8, usize)> {
    let length = count.checked_mul(size_of::<T>())?;
    ((count == 0 || pointer.is_aligned()) && valid_byte_range(pointer.cast(), length))
        .then_some((pointer.cast(), length))
}
fn separate(regions: &[(*const u8, usize)]) -> bool {
    regions.iter().enumerate().all(|(i, a)| {
        regions[i + 1..]
            .iter()
            .all(|b| !ranges_overlap(a.0, a.1, b.0, b.1))
    })
}
fn diagnostic(error: &XmlError) -> (i32, OpenIec61850XmlDiagnostic) {
    let code = match error.kind {
        XmlErrorKind::InvalidUtf8 => 1,
        XmlErrorKind::Malformed(_) => 2,
        XmlErrorKind::DoctypeForbidden => 3,
        XmlErrorKind::MismatchedEndTag => 4,
        XmlErrorKind::UnclosedElement => 5,
        XmlErrorKind::ResourceLimitExceeded { .. } => 6,
    };
    (
        if code == 6 { LIMIT } else { MALFORMED },
        OpenIec61850XmlDiagnostic {
            code,
            offset: error.offset,
        },
    )
}
fn span(input: &[u8], text: &str) -> OpenIec61850FrameSpan {
    OpenIec61850FrameSpan {
        offset: text.as_ptr().addr() - input.as_ptr().addr(),
        length: text.len(),
    }
}
/// Create a lexical XML reader. Output handle is unchanged on error; diagnostic records XML errors.
/// Limits/pointer errors write nothing. No complete-document copy is made.
/// # Safety
/// Input must remain readable and immutable until destroy. Output and diagnostic must be aligned,
/// writable and disjoint from input and one another. Do not overwrite an existing live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_xml_reader_create(
    input: *const u8,
    length: usize,
    limits: OpenIec61850XmlLimits,
    output: *mut *mut OpenIec61850XmlReader,
    error: *mut OpenIec61850XmlDiagnostic,
) -> i32 {
    let (Some(a), Some(b), Some(c)) = (region(input, length), region(output, 1), region(error, 1))
    else {
        return INVALID;
    };
    if !separate(&[a, b, c])
        || [
            limits.max_document_octets,
            limits.max_depth,
            limits.max_attributes,
            limits.max_name_octets,
            limits.max_text_octets,
            limits.max_elements,
        ]
        .contains(&0)
    {
        return INVALID;
    }
    // SAFETY: caller keeps this immutable allocation alive for the entire handle lifetime.
    let input = if length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input, length) }
    };
    let reader = match Reader::with_limits(
        input,
        XmlLimits {
            max_document_size: limits.max_document_octets,
            max_depth: limits.max_depth,
            max_attributes: limits.max_attributes,
            max_name_length: limits.max_name_octets,
            max_text_length: limits.max_text_octets,
        },
    ) {
        Ok(reader) => reader,
        Err(e) => {
            let (status, value) = diagnostic(&e);
            // SAFETY: checked writable aligned diagnostic, disjoint from borrowed input.
            unsafe { error.write(value) };
            return status;
        }
    };
    let handle = Box::new(OpenIec61850XmlReader {
        reader,
        input,
        pending: None,
        failure: None,
        elements: 0,
        max_elements: limits.max_elements,
    });
    // SAFETY: validated writable disjoint outputs; ownership transfers to the caller.
    unsafe {
        output.write(Box::into_raw(handle));
        error.write(OpenIec61850XmlDiagnostic::default());
    };
    OK
}
/// Pull one XML event. EOF returns OK with kind=0. SMALL writes event.attribute_count and
/// preserves the pending event for retry, without changing the attribute array.
/// XML errors leave event/attributes unchanged and poison the reader with a repeatable diagnostic.
/// Caller can cancel between calls by destroying the handle; no background work occurs.
/// # Safety
/// Reader must be a live exclusive handle. Input remains immutable and alive.
/// Event, attributes and error must be valid aligned writable disjoint storage, also disjoint
/// from the reader and its original input. No concurrent/reentrant use or destroy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_xml_reader_next(
    handle: *mut OpenIec61850XmlReader,
    attributes: *mut OpenIec61850XmlAttribute,
    capacity: usize,
    event: *mut OpenIec61850XmlEvent,
    error: *mut OpenIec61850XmlDiagnostic,
) -> i32 {
    let (Some(h), Some(a), Some(e), Some(d)) = (
        region(handle, 1),
        region(attributes, capacity),
        region(event, 1),
        region(error, 1),
    ) else {
        return INVALID;
    };
    if !separate(&[h, a, e, d]) {
        return INVALID;
    }
    // SAFETY: caller supplied a live exclusive handle, disjoint from writable output extents.
    let reader = unsafe { &mut *handle };
    if !separate(&[(reader.input.as_ptr(), reader.input.len()), a, e, d]) {
        return INVALID;
    }
    if reader.pending.is_none() && reader.failure.is_none() {
        match reader.reader.next_spanned_event() {
            Ok(pending) => {
                if pending.as_ref().is_some_and(|v| {
                    matches!(
                        v.value,
                        Event::StartElement { .. } | Event::EmptyElement { .. }
                    )
                }) {
                    if reader.elements == reader.max_elements {
                        reader.failure = Some(XmlError {
                            offset: reader.reader.offset(),
                            kind: XmlErrorKind::ResourceLimitExceeded {
                                resource: "elements",
                                limit: reader.max_elements,
                            },
                        });
                    } else {
                        reader.elements += 1;
                    }
                }
                if reader.failure.is_none() {
                    reader.pending = pending;
                }
            }
            Err(e) => reader.failure = Some(e),
        }
    }
    if let Some(failure) = &reader.failure {
        let (status, value) = diagnostic(failure);
        // SAFETY: validated writable diagnostic output.
        unsafe { error.write(value) };
        return status;
    }
    let mut value = OpenIec61850XmlEvent::default();
    let mut attrs = &[][..];
    if let Some(pending) = &reader.pending {
        value.source = OpenIec61850FrameSpan {
            offset: pending.span.start,
            length: pending.span.end - pending.span.start,
        };
        let text = match &pending.value {
            Event::StartElement { name, attributes } => {
                value.kind = 1;
                attrs = attributes;
                *name
            }
            Event::EmptyElement { name, attributes } => {
                value.kind = 2;
                attrs = attributes;
                *name
            }
            Event::EndElement { name } => {
                value.kind = 3;
                *name
            }
            Event::Text(text) => {
                value.kind = 4;
                *text
            }
            Event::Cdata(text) => {
                value.kind = 5;
                *text
            }
        };
        value.value = span(reader.input, text);
        value.attribute_count = attrs.len();
    }
    // SAFETY: validated disjoint writable metadata.
    unsafe {
        event.write(value);
        error.write(OpenIec61850XmlDiagnostic::default());
    };
    if capacity < attrs.len() {
        return SMALL;
    }
    for (index, attr) in attrs.iter().enumerate() {
        // SAFETY: checked array capacity covers all pending attributes.
        unsafe {
            attributes.add(index).write(OpenIec61850XmlAttribute {
                name: span(reader.input, attr.name),
                value: span(reader.input, attr.value),
            });
        };
    }
    reader.pending = None;
    OK
}
/// Destroy the reader; null is a no-op. No input memory is freed.
/// # Safety
/// Handle must be null or an exclusively owned live handle returned by create; destroy exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_xml_reader_destroy(handle: *mut OpenIec61850XmlReader) {
    if !handle.is_null() {
        // SAFETY: caller transfers exclusive ownership of this live Box allocation.
        unsafe { drop(Box::from_raw(handle)) };
    }
}

#[cfg(test)]
mod tests;
