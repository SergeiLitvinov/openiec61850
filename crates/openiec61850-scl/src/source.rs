//! Original-source coordinates, independent of XML normalization and editor tab width.
use crate::{Event, Reader, SourceSpan, XmlLimits};
/// One original UTF-8 source position. Line and columns are one-based; offsets are bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourcePosition {
    /// Original byte offset, including a leading UTF-8 BOM.
    pub offset: usize,
    /// One-based line; CRLF is one break, lone CR/LF are breaks.
    pub line: usize,
    /// One-based byte column, including original BOM bytes.
    pub byte_column: usize,
    /// One-based Unicode scalar column; leading BOM is ignored, tabs count as one scalar.
    pub scalar_column: usize,
    /// One-based UTF-16 code-unit column for editor integrations; leading BOM is ignored.
    pub utf16_column: usize,
}
/// Located half-open range in the exact original UTF-8 source, including zero-width EOF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRange {
    /// First source position.
    pub start: SourcePosition,
    /// First position after the range.
    pub end: SourcePosition,
}
impl SourceSpan {
    /// Locate both endpoints in one allocation-free prefix scan. No XML parsing, escaping,
    /// text normalization or display tab expansion is performed. CR starts the next line;
    /// a following LF adds no break, including a position between the two bytes.
    /// Returns None for reversed/out-of-range or non-UTF-8-character-boundary endpoints.
    pub fn locate(self, source: &str) -> Option<SourceRange> {
        if self.start > self.end
            || !source.is_char_boundary(self.start)
            || !source.is_char_boundary(self.end)
        {
            return None;
        }
        let mut position = SourcePosition {
            offset: 0,
            line: 1,
            byte_column: 1,
            scalar_column: 1,
            utf16_column: 1,
        };
        let mut start = None;
        let mut previous_cr = false;
        for (offset, character) in source[..self.end].char_indices() {
            if offset == self.start {
                start = Some(position);
            }
            if offset == 0 && character == '\u{feff}' {
                position.byte_column += character.len_utf8();
            } else if character == '\r' || (character == '\n' && !previous_cr) {
                position.line += 1;
                position.byte_column = 1;
                position.scalar_column = 1;
                position.utf16_column = 1;
            } else if character != '\n' {
                position.byte_column += character.len_utf8();
                position.scalar_column += 1;
                position.utf16_column += character.len_utf16();
            }
            position.offset = offset + character.len_utf8();
            previous_cr = character == '\r';
        }
        if self.start == self.end {
            start = Some(position);
        }
        Some(SourceRange {
            start: start?,
            end: position,
        })
    }
}
/// Narrow an existing element diagnostic to a raw unqualified attribute value when present.
/// Bounds/parsing failure preserves the caller's existing span. No document-wide search,
/// namespace inference or first-match lookup across unrelated elements is performed.
pub(crate) fn attribute_span(
    source: &[u8],
    span: SourceSpan,
    name: &str,
    limits: XmlLimits,
) -> Option<SourceSpan> {
    let fragment = source.get(span.start..span.end)?;
    let mut reader = Reader::with_limits(fragment, limits).ok()?;
    let (Event::StartElement { attributes, .. } | Event::EmptyElement { attributes, .. }) =
        reader.next_event().ok()??
    else {
        return None;
    };
    let value = attributes
        .iter()
        .find(|attribute| attribute.name == name)?
        .value
        .as_bytes();
    let start = (value.as_ptr() as usize).checked_sub(source.as_ptr() as usize)?;
    let end = start.checked_add(value.len())?;
    (start >= span.start && end <= span.end).then_some(SourceSpan { start, end })
}
/// Raw contents of the identified Val/EnumVal only. Preserve whitespace, comments and
/// CDATA spelling; refuse nested elements/parse failure instead of guessing a text fragment.
pub(crate) fn value_span(
    source: &[u8],
    opening: SourceSpan,
    limits: XmlLimits,
) -> Option<SourceSpan> {
    let mut reader = Reader::with_limits(source.get(opening.start..)?, limits).ok()?;
    let first = reader.next_spanned_event().ok()??;
    if first.span.start != 0 || first.span.end != opening.end.checked_sub(opening.start)? {
        return None;
    }
    let name = match first.value {
        Event::StartElement { name, .. } => name,
        Event::EmptyElement { name, .. }
            if matches!(name.rsplit(':').next(), Some("Val" | "EnumVal")) =>
        {
            return Some(SourceSpan {
                start: opening.end,
                end: opening.end,
            });
        }
        _ => return None,
    };
    if !matches!(name.rsplit(':').next(), Some("Val" | "EnumVal")) {
        return None;
    }
    while let Some(event) = reader.next_spanned_event().ok()? {
        match event.value {
            Event::Text(_) | Event::Cdata(_) => {}
            Event::EndElement { name: end } if end == name => {
                return Some(SourceSpan {
                    start: opening.end,
                    end: opening.start.checked_add(event.span.start)?,
                });
            }
            _ => return None,
        }
    }
    None
}
