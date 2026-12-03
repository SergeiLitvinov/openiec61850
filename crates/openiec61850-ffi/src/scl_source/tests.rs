//! Source coordinate ABI fixtures; no source pointer or text is retained in outputs.
use super::*;
#[test]
fn c_locations_preserve_unicode_offsets_and_failed_outputs() {
    let source = "\u{feff}<x>é😀\r\n</x>";
    let input = OpenIec61850Bytes {
        data: source.as_ptr(),
        length: source.len(),
    };
    let offset = source.find('😀').unwrap();
    let span = OpenIec61850FrameSpan { offset, length: 4 };
    let mut range = OpenIec61850SourceRange::default();
    unsafe {
        assert_eq!(
            openiec61850_scl_locate_source(input, span, &raw mut range),
            0
        );
        assert_eq!(
            (
                range.start.offset,
                range.start.line,
                range.start.byte_column,
                range.start.scalar_column,
                range.start.utf16_column
            ),
            (offset, 1, 9, 5, 5)
        );
        assert_eq!((range.end.scalar_column, range.end.utf16_column), (6, 7));
        let before = range;
        for span in [
            OpenIec61850FrameSpan {
                offset: offset + 1,
                length: 1,
            },
            OpenIec61850FrameSpan {
                offset: usize::MAX,
                length: 1,
            },
            OpenIec61850FrameSpan {
                offset: source.len() + 1,
                length: 0,
            },
        ] {
            assert_eq!(
                openiec61850_scl_locate_source(input, span, &raw mut range),
                INVALID
            );
            assert_eq!(range, before);
        }
        assert_eq!(
            openiec61850_scl_locate_source(
                OpenIec61850Bytes {
                    data: [0xff].as_ptr(),
                    length: 1
                },
                OpenIec61850FrameSpan {
                    offset: 0,
                    length: 0
                },
                &raw mut range
            ),
            MALFORMED
        );
        assert_eq!(range, before);
        assert_eq!(
            openiec61850_scl_locate_source(input, span, source.as_ptr().cast_mut().cast()),
            INVALID
        );
        assert_eq!(
            openiec61850_scl_locate_source(
                OpenIec61850Bytes {
                    data: std::ptr::null(),
                    length: 0
                },
                OpenIec61850FrameSpan {
                    offset: 0,
                    length: 0
                },
                &raw mut range
            ),
            0
        );
        assert_eq!(
            (
                range.start.line,
                range.start.byte_column,
                range.start.utf16_column
            ),
            (1, 1, 1)
        );
    }
}
