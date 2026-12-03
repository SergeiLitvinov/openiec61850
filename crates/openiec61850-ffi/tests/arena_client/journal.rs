//! Allocation-counted native pages, exact correlation and continuation on one association.
use super::*;
use openiec61850_mms::journal::*;
#[path = "journal/scan.rs"]
mod scan;
pub(super) use scan::scan_config;
fn config(encoding: u32) -> OpenIec61850ArenaJournalConfig {
    OpenIec61850ArenaJournalConfig {
        encoding,
        maximum_entries: 4,
        maximum_variables: 4,
        maximum_entry_id: 64,
        maximum_text: 256,
    }
}
fn query() -> OpenIec61850ArenaJournalQuery {
    OpenIec61850ArenaJournalQuery {
        name: OpenIec61850ArenaListName {
            scope: 2,
            domain: b"LD".as_ptr(),
            domain_length: 2,
            item: b"LLN0$Log".as_ptr(),
            item_length: 8,
        },
        start_kind: 1,
        start: [0u8; 4].as_ptr(),
        start_length: 4,
        stop_kind: 2,
        stop: core::ptr::null(),
        stop_length: 0,
        stop_entries: -3,
        filters: core::ptr::null(),
        filter_count: 0,
        after_time: core::ptr::null(),
        after_time_length: 0,
        after_id: core::ptr::null(),
        after_id_length: 0,
    }
}
fn sent(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    q: OpenIec61850ArenaJournalQuery,
    c: OpenIec61850ArenaJournalConfig,
) {
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_journal_request(arena, len, id, 50, c, q) }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (actual, decoded) =
        decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
    assert_eq!(actual, id);
    assert_eq!(
        decoded.name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$Log"
        }
    );
    assert_eq!(decoded.stop, Some(JournalStop::Entries(-3)));
    if q.after_time_length != 0 {
        assert_eq!(decoded.after.unwrap().entry_id, b"opaque");
    }
}
fn held(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    data: &[u8],
) {
    peer.queue_data::<Infallible>(data).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
}
fn tlv(number: u32, constructed: bool, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    openiec61850_ber::encode_tlv(
        openiec61850_ber::Tag::new(
            openiec61850_ber::Class::ContextSpecific,
            constructed,
            number,
        ),
        contents,
        &mut out,
    );
    out
}
fn special_page(id: u32) -> Vec<u8> {
    // Independently assembled local BER covers forms absent from the shared data-form encoder.
    let mut name = [0; 64];
    let n = encode_object_name_into(
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"Alarm",
        },
        VariableAccessLimits::default(),
        &mut name,
    )
    .unwrap();
    let event = [tlv(0, true, &name[..n]), tlv(1, false, &[2])].concat();
    let data_form = tlv(2, true, &tlv(0, true, &event));
    let annotation_form = tlv(3, true, &[0x1a, 0]);
    let mut entries = Vec::new();
    for (index, form) in [data_form, annotation_form].iter().enumerate() {
        let content = [tlv(0, false, &[0, 0, 0, 2]), form.clone()].concat();
        let fields = [
            tlv(0, false, &[u8::try_from(index).unwrap()]),
            tlv(1, true, &[0x30, 0]),
            tlv(2, true, &content),
        ]
        .concat();
        openiec61850_ber::encode_tlv(
            openiec61850_ber::Tag::new(openiec61850_ber::Class::Universal, true, 16),
            &fields,
            &mut entries,
        );
    }
    let body = tlv(0, true, &entries);
    let mut out = Vec::new();
    openiec61850_mms::confirmed::encode_confirmed_response(
        openiec61850_mms::confirmed::ConfirmedPdu {
            invoke_id: id,
            service: openiec61850_mms::confirmed::ConfirmedService {
                tag_number: 65,
                constructed: true,
                contents: &body,
            },
        },
        &mut out,
    );
    out
}
fn special(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let c = config(0);
    sent(arena, len, backend, peer, 15100, query(), c);
    let data = special_page(15100);
    held(arena, len, backend, peer, &data);
    let mut entries = [core::mem::MaybeUninit::<OpenIec61850ArenaJournalEntry>::uninit(); 2];
    let mut bytes = [0; 128];
    let mut meta = OpenIec61850ArenaJournalPage::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_journal(
                arena,
                len,
                1,
                c,
                entries.as_mut_ptr().cast(),
                2,
                core::ptr::null_mut(),
                0,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut meta,
            )
        }),
        0
    );
    let event = unsafe { entries[0].assume_init() };
    let annotation = unsafe { entries[1].assume_init() };
    assert_eq!(
        (event.has_event, event.event_state, event.event_name.scope),
        (1, 2, 2)
    );
    assert_eq!(
        unsafe { core::slice::from_raw_parts(event.event_name.item, event.event_name.item_length) },
        b"Alarm"
    );
    assert_eq!(
        (
            annotation.has_annotation,
            annotation.annotation.length,
            annotation.variable_count
        ),
        (1, 0, 0)
    );
    assert!(annotation.annotation.bytes.is_null());
    assert_eq!(meta.variables, 0);
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized allocation-counted association regression"
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for encoding in 0..=1 {
        let id = 15000 + encoding * 10;
        let c = config(encoding);
        let mut q = query();
        q.start_length = 3;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_journal_request(arena, len, id, 50, c, q)
            }),
            1
        );
        q = query();
        let filters = [OpenIec61850ArenaIdentifier {
            bytes: b"stVal".as_ptr(),
            length: 5,
        }];
        q.filters = filters.as_ptr();
        q.filter_count = 1;
        sent(arena, len, backend, peer, id, q, c);
        let mut value = [0; 128];
        let fields = [BorrowedData::Boolean(true), BorrowedData::Integer(-4)];
        let n = encode_data_into_with_limits(
            BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
            DataLimits::default(),
            &mut value,
        )
        .unwrap();
        let values = [(b"stVal".as_slice(), &value[..n])];
        let entries = [BorrowedJournalDataEntry {
            entry_id: b"opaque",
            time: &[0, 0, 0, 1, 0, 1],
            variables: BorrowedJournalEncodedVariables::from_slice(&values),
        }];
        let limits = JournalLimits {
            encoding: if encoding == 0 {
                JournalVariableEncoding::Untagged
            } else {
                JournalVariableEncoding::ContextTagged
            },
            ..JournalLimits::default()
        };
        let mut response = [0; 512];
        let n = encode_read_journal_response_into(id + 1, &entries, true, limits, &mut response)
            .unwrap();
        held(arena, len, backend, peer, &response[..n]);
        let mut meta = OpenIec61850ArenaJournalPage::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    c,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            8
        );
        assert_eq!(
            unsafe { openiec61850_arena_client_discard_data(arena, len) },
            0
        );
        let n =
            encode_read_journal_response_into(id, &entries, true, limits, &mut response).unwrap();
        held(arena, len, backend, peer, &response[..n]);
        let wrong = config(1 - encoding);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    wrong,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            8
        );
        let mut quota = c;
        quota.maximum_variables = 1;
        quota.maximum_entry_id = 1;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    quota,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            8
        );
        let mut bytes = [0xaa; 256];
        let mut out_entries =
            [core::mem::MaybeUninit::<OpenIec61850ArenaJournalEntry>::uninit(); 4];
        let mut out_variables =
            [core::mem::MaybeUninit::<OpenIec61850ArenaJournalVariable>::uninit(); 4];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    c,
                    out_entries.as_mut_ptr().cast(),
                    0,
                    out_variables.as_mut_ptr().cast(),
                    4,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &raw mut meta,
                )
            }),
            5
        );
        assert_eq!(bytes, [0xaa; 256]);
        assert_eq!(
            (
                meta.invoke_id,
                meta.entries,
                meta.variables,
                meta.more_follows
            ),
            (id, 1, 1, 1)
        );
        assert_eq!(meta.encoded_size, n);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    c,
                    out_entries.as_mut_ptr().cast(),
                    4,
                    out_variables.as_mut_ptr().cast(),
                    4,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &raw mut meta,
                )
            }),
            0
        );
        let entry = unsafe { out_entries[0].assume_init() };
        let variable = unsafe { out_variables[0].assume_init() };
        assert_eq!(
            (
                entry.variable_count,
                entry.first_variable,
                entry.has_event,
                entry.has_annotation
            ),
            (1, 0, 0, 0)
        );
        assert_eq!(
            unsafe { core::slice::from_raw_parts(entry.entry_id.bytes, entry.entry_id.length) },
            b"opaque"
        );
        assert_eq!(variable.value.kind, 2);
        assert_eq!(
            unsafe { core::slice::from_raw_parts(variable.value.bytes, variable.value.length) },
            &value[..values[0].1.len()]
        );
        q.after_time = entry.time.bytes;
        q.after_time_length = entry.time.length;
        q.after_id = entry.entry_id.bytes;
        q.after_id_length = entry.entry_id.length;
        sent(arena, len, backend, peer, id + 2, q, c);
        let [high, low] = u16::try_from(id + 2).unwrap().to_be_bytes();
        // ReadJournal with zero entries and moreFollows=TRUE, rejected by the normal encoder.
        let no_progress = [
            0xa1, 12, 2, 2, high, low, 0xbf, 0x41, 5, 0xa0, 0, 0x81, 1, 0xff,
        ];
        held(arena, len, backend, peer, &no_progress);
        meta.invoke_id = u32::MAX;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    c,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            OPENIEC61850_STATUS_OPERATION_FAILED
        );
        assert_eq!(meta.invoke_id, u32::MAX);
        assert_eq!(
            unsafe { openiec61850_arena_client_discard_data(arena, len) },
            0
        );
        let n =
            encode_read_journal_response_into(id + 2, &[], false, limits, &mut response).unwrap();
        held(arena, len, backend, peer, &response[..n]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_journal(
                    arena,
                    len,
                    1,
                    c,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!(
            (meta.entries, meta.variables, meta.bytes, meta.more_follows),
            (0, 0, 0, 0)
        );
    }
    special(arena, len, backend, peer);
    scan::profile(arena, len, backend, peer);
}
