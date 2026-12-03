#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_scl::{Reader, XmlLimits};

fuzz_target!(|input: &[u8]| {
    let limits = XmlLimits {
        max_document_size: 64 * 1024,
        max_depth: 64,
        max_attributes: 64,
        max_name_length: 512,
        max_text_length: 16 * 1024,
    };
    if let Ok(mut reader) = Reader::with_limits(input, limits) {
        while reader
            .next_spanned_event()
            .is_ok_and(|event| event.is_some())
        {}
    }
});
