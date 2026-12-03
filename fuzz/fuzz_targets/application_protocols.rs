#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_acse::{
    DecodeLimits as AcseLimits, decode_abort_with_limits, decode_associate_request_with_limits,
    decode_associate_response_with_limits, decode_release_request_with_limits,
    decode_release_response_with_limits,
};
use openiec61850_mms::{
    DecodeLimits as MmsLimits, confirmed, data, decode_initiate_request_with_limits,
    decode_initiate_response_with_limits, error_pdu, file_service, journal,
    variable_access::ObjectName,
};
use openiec61850_presentation::{
    DecodeLimits as PresentationLimits, decode_connect_accept_with_limits,
    decode_connect_request_with_limits, decode_fully_encoded_data_with_limits,
    decode_presentation_data_with_limits, decode_provider_abort_with_limits,
    decode_simply_encoded_data_with_limits, decode_user_abort_with_limits,
};

fuzz_target!(|input: &[u8]| {
    let presentation_limits = PresentationLimits {
        max_pdu_size: 64 * 1024,
        max_contexts: 32,
        max_transfer_syntaxes_per_context: 8,
        max_pdvs: 32,
    };
    let _ = decode_simply_encoded_data_with_limits(input, presentation_limits);
    let _ = decode_fully_encoded_data_with_limits(input, presentation_limits);
    let _ = decode_presentation_data_with_limits(input, presentation_limits);
    let _ = decode_user_abort_with_limits(input, presentation_limits);
    let _ = decode_provider_abort_with_limits(input, presentation_limits);
    let _ = decode_connect_request_with_limits(input, presentation_limits);
    let _ = decode_connect_accept_with_limits(input, presentation_limits);

    let acse_limits = AcseLimits {
        max_apdu_size: 64 * 1024,
        max_user_information_values: 16,
        max_application_context_names: 16,
        ..AcseLimits::default()
    };
    let _ = decode_associate_request_with_limits(input, acse_limits);
    let _ = decode_associate_response_with_limits(input, acse_limits);
    let _ = decode_release_request_with_limits(input, acse_limits);
    let _ = decode_release_response_with_limits(input, acse_limits);
    let _ = decode_abort_with_limits(input, acse_limits);

    let mms_limits = MmsLimits {
        max_pdu_size: 64 * 1024,
        max_capability_octets: 128,
    };
    let _ = decode_initiate_request_with_limits(input, mms_limits);
    let _ = decode_initiate_response_with_limits(input, mms_limits);
    let _ = data::decode_data_with_limits(
        input,
        data::DataLimits {
            max_encoded_size: 64 * 1024,
            max_depth: 16,
            max_values: 256,
            max_value_octets: 64 * 1024,
        },
    );
    let _ = confirmed::decode_confirmed_request(input);
    let _ = confirmed::decode_confirmed_response(input);
    let _ = error_pdu::decode_confirmed_error(input);
    let _ = error_pdu::decode_reject(input);
    let _ = error_pdu::decode_conclude_error(
        input,
        error_pdu::ErrorPduLimits {
            max_pdu_size: 4096,
            max_description_length: 256,
            max_service_specific_length: 1024,
        },
    );
    let _ = file_service::decode_file_request_borrowed(input, file_service::FileLimits::default());
    let _ = file_service::decode_file_response_borrowed(input, file_service::FileLimits::default());
    for encoding in [
        journal::JournalVariableEncoding::Untagged,
        journal::JournalVariableEncoding::ContextTagged,
    ] {
        fuzz_journal(input, encoding);
    }
});

fn fuzz_journal(input: &[u8], encoding: journal::JournalVariableEncoding) {
    use journal::*;

    let page = JournalLimits {
        encoding,
        max_pdu_size: 4096,
        max_entries: 16,
        max_variables: 8,
        max_entry_id: 32,
        data: data::DataLimits {
            max_depth: 8,
            max_values: 64,
            ..Default::default()
        },
        ..Default::default()
    };
    let _ = decode_read_journal_request_borrowed(input, page);
    check_journal_page(input, page);

    // Keep traversal admission reachable even before the fuzzer finds valid BER.
    let mut entries = [BorrowedJournalDataEntry {
        entry_id: &[],
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&[]),
    }; 16];
    let count = input.len().min(entries.len());
    for (entry, id) in entries[..count].iter_mut().zip(input) {
        entry.entry_id = core::slice::from_ref(id);
    }
    let mut wire = [0; 1024];
    let used = encode_read_journal_response_into(1, &entries[..count], false, page, &mut wire)
        .expect("bounded generated journal page");
    check_journal_page(&wire[..used], page);
}

fn check_journal_page(input: &[u8], page: journal::JournalLimits) {
    use journal::*;

    let Ok((id, decoded)) = decode_read_journal_borrowed(input, page) else {
        return;
    };
    let mut memory = [[0xa5; 38]; 16];
    let mut slots = memory
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let mut traversal = CallerJournalTraversal::new(
        BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        CallerJournalTraversalLimits {
            page,
            max_pages: 2,
            max_entries: 16,
            max_bytes: 4096,
            max_cursor_comparisons: 64,
        },
        2,
        &mut slots,
    )
    .unwrap();
    let before = traversal.usage();
    match traversal.accept_response(id, 1, input) {
        Ok(page) => {
            assert_eq!(page, decoded);
            assert_eq!(traversal.usage().entries, page.entries.len());
            assert_eq!(traversal.history_len(), page.entries.len());
        }
        Err(_) => {
            assert_eq!(traversal.usage(), before);
            assert_eq!(traversal.history_len(), 0);
            assert_eq!(traversal.state(), CallerJournalTraversalState::Active);
            let _ = traversal.into_slots();
            assert_eq!(memory, [[0xa5; 38]; 16]);
        }
    }
}
