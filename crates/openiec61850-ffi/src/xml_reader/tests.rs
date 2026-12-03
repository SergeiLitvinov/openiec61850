use super::*;
use std::ptr;
fn limits() -> OpenIec61850XmlLimits {
    OpenIec61850XmlLimits {
        max_document_octets: 4096,
        max_depth: 8,
        max_attributes: 4,
        max_name_octets: 64,
        max_text_octets: 256,
        max_elements: 8,
    }
}
#[test]
fn pull_reader_retries_without_losing_events_and_preserves_raw_spans() {
    let input = br#"<SCL a="x&amp;y"><!--skip--><IED/><![CDATA[raw]]>text</SCL>"#;
    let mut reader = ptr::null_mut();
    let mut error = OpenIec61850XmlDiagnostic::default();
    let mut event = OpenIec61850XmlEvent::default();
    let mut attr = OpenIec61850XmlAttribute::default();
    // SAFETY: input outlives handle, all outputs are separate live aligned objects.
    unsafe {
        assert_eq!(
            openiec61850_xml_reader_create(
                input.as_ptr(),
                input.len(),
                limits(),
                &raw mut reader,
                &raw mut error
            ),
            OK
        );
        for _ in 0..2 {
            assert_eq!(
                openiec61850_xml_reader_next(
                    reader,
                    ptr::null_mut(),
                    0,
                    &raw mut event,
                    &raw mut error
                ),
                SMALL
            );
            assert_eq!(event.kind, 1);
            assert_eq!(event.attribute_count, 1);
        }
        assert_eq!(
            openiec61850_xml_reader_next(reader, &raw mut attr, 1, &raw mut event, &raw mut error),
            OK
        );
        assert_eq!(
            &input[attr.value.offset..attr.value.offset + attr.value.length],
            b"x&amp;y"
        );
        for kind in [2, 5, 4, 3, 0, 0] {
            assert_eq!(
                openiec61850_xml_reader_next(
                    reader,
                    &raw mut attr,
                    1,
                    &raw mut event,
                    &raw mut error
                ),
                OK
            );
            assert_eq!(event.kind, kind);
        }
        openiec61850_xml_reader_destroy(reader);
    }
}
#[test]
fn lexical_errors_and_element_limit_are_repeatable_and_outputs_atomic() {
    for input in [b"<!DOCTYPE x><x/>".as_slice(), b"<a></b>", b"<a><b/></a>"] {
        let mut reader = ptr::null_mut();
        let mut error = OpenIec61850XmlDiagnostic::default();
        let mut event = OpenIec61850XmlEvent::default();
        let mut config = limits();
        config.max_elements = 1;
        // SAFETY: live input and exclusive handle; no aliases with outputs.
        unsafe {
            assert_eq!(
                openiec61850_xml_reader_create(
                    input.as_ptr(),
                    input.len(),
                    config,
                    &raw mut reader,
                    &raw mut error
                ),
                OK
            );
            let code = loop {
                let code = openiec61850_xml_reader_next(
                    reader,
                    ptr::null_mut(),
                    0,
                    &raw mut event,
                    &raw mut error,
                );
                if code != OK {
                    break code;
                }
            };
            let offset = error.offset;
            event.kind = 99;
            assert_eq!(
                openiec61850_xml_reader_next(
                    reader,
                    ptr::null_mut(),
                    0,
                    &raw mut event,
                    &raw mut error
                ),
                code
            );
            assert_eq!(event.kind, 99);
            assert_eq!(error.offset, offset);
            openiec61850_xml_reader_destroy(reader);
        }
    }
}
