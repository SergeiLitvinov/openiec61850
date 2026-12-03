#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_ethernet::{
    EthernetLimits,
    apdu::{ApduLimits, decode_goose_apdu, decode_sampled_values_apdu},
    decode_application_pdu, decode_ethernet_frame,
};

fuzz_target!(|input: &[u8]| {
    let ethernet_limits = EthernetLimits {
        max_frame_octets: 9 * 1024,
        max_payload_octets: 8 * 1024,
    };
    let apdu_limits = ApduLimits {
        max_apdu_octets: 8 * 1024,
        max_string_octets: 512,
        max_entries: 256,
        max_data_octets: 8 * 1024,
    };

    let _ = decode_ethernet_frame(input, ethernet_limits);
    if let Ok(application) = decode_application_pdu(input, apdu_limits.max_apdu_octets) {
        let _ = decode_goose_apdu(application.apdu, apdu_limits);
        let _ = decode_sampled_values_apdu(application.apdu, apdu_limits);
    }
    let _ = decode_goose_apdu(input, apdu_limits);
    let _ = decode_sampled_values_apdu(input, apdu_limits);
});
