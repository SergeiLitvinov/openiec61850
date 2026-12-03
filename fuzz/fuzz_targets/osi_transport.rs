#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_osi::{
    decode_connection_packet, decode_connection_tpdu, decode_data_packet, decode_data_tpdu,
    decode_session_connection, decode_session_data, decode_spdu, decode_tpkt,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_tpkt(data);
    let _ = decode_data_tpdu(data);
    let _ = decode_connection_tpdu(data);
    let _ = decode_data_packet(data);
    let _ = decode_connection_packet(data);

    if let Ok(spdu) = decode_spdu(data) {
        let _ = decode_session_connection(&spdu);
        let _ = decode_session_data(&spdu);
    }
});
