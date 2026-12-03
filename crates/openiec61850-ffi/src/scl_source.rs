//! Allocation-free original-source coordinate conversion shared with Rust SCL diagnostics.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OpenIec61850Bytes, OpenIec61850FrameSpan,
    ranges_overlap, valid_byte_range,
};
#[cfg(test)]
mod tests;
/// One original UTF-8 source position, copied without retaining any pointer.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct OpenIec61850SourcePosition {
    /// Original zero-based byte offset, including UTF-8 BOM bytes.
    pub offset: usize,
    /// One-based line, folding CRLF into one break; lone CR/LF are breaks.
    pub line: usize,
    /// One-based original byte column.
    pub byte_column: usize,
    /// One-based Unicode scalar column, ignoring leading BOM; tabs count as one scalar.
    pub scalar_column: usize,
    /// One-based UTF-16 code-unit column, ignoring leading BOM; subtract one for LSP columns.
    pub utf16_column: usize,
}
/// Original half-open byte range converted to two editor positions.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct OpenIec61850SourceRange {
    /// First position.
    pub start: OpenIec61850SourcePosition,
    /// First position after the range; may be EOF.
    pub end: OpenIec61850SourcePosition,
}
impl From<openiec61850_scl::SourcePosition> for OpenIec61850SourcePosition {
    fn from(value: openiec61850_scl::SourcePosition) -> Self {
        Self {
            offset: value.offset,
            line: value.line,
            byte_column: value.byte_column,
            scalar_column: value.scalar_column,
            utf16_column: value.utf16_column,
        }
    }
}
/// Locate an XML/SCL diagnostic byte range in the exact original UTF-8 input. Maximum
/// input is 64 MiB. No allocation, XML parsing, normalization or I/O. Tabs are not expanded.
/// Accepts empty/EOF spans; offsets must be character boundaries. Invalid argument/range or
/// invalid UTF-8 leaves output untouched. Existing byte diagnostics remain independently valid.
/// # Safety
/// Readable immutable input for this call; aligned initialized writable output disjoint
/// from input. No pointers are retained or returned; exclusive access to output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_locate_source(
    input: OpenIec61850Bytes,
    source: OpenIec61850FrameSpan,
    out: *mut OpenIec61850SourceRange,
) -> i32 {
    crate::application::boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || input.length > 64 * 1024 * 1024
            || !valid_byte_range(input.data, input.length)
            || ranges_overlap(
                input.data,
                input.length,
                out.cast(),
                std::mem::size_of::<OpenIec61850SourceRange>(),
            )
        {
            return Err(INVALID);
        }
        let end = source
            .offset
            .checked_add(source.length)
            .filter(|end| *end <= input.length)
            .ok_or(INVALID)?;
        let bytes = if input.length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(input.data, input.length) }
        };
        let text = std::str::from_utf8(bytes).map_err(|_| MALFORMED)?;
        let located = openiec61850_scl::SourceSpan {
            start: source.offset,
            end,
        }
        .locate(text)
        .ok_or(INVALID)?;
        unsafe {
            out.write(OpenIec61850SourceRange {
                start: located.start.into(),
                end: located.end.into(),
            });
        }
        Ok(())
    })
}
