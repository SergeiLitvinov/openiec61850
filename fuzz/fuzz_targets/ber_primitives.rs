#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_ber::{
    ObjectIdentifier, decode_bit_string, decode_bool, decode_i64, decode_identifier, decode_length,
    decode_null, encode_bit_string, encode_i64,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_bool(data);
    let _ = decode_null(data);
    let _ = decode_identifier(data);
    let _ = decode_length(data);

    if let Ok(value) = decode_i64(data) {
        let mut canonical = Vec::new();
        encode_i64(value, &mut canonical);
        assert_eq!(decode_i64(&canonical), Ok(value));
    }
    if let Ok(value) = decode_bit_string(data) {
        let mut canonical = Vec::new();
        encode_bit_string(value, &mut canonical).expect("decoded bit string must re-encode");
        assert_eq!(decode_bit_string(&canonical), Ok(value));
    }
    if let Ok(value) = ObjectIdentifier::from_ber_contents(data) {
        let mut canonical = Vec::new();
        value
            .encode_ber_contents(&mut canonical)
            .expect("decoded object identifier must re-encode");
        assert_eq!(ObjectIdentifier::from_ber_contents(&canonical), Ok(value));
    }
});
