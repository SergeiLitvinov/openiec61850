//! Persistent native catalog selection drives the real original producer plan and history.
use super::super::super::model_api::journal_api;
use super::*;
use openiec61850_mms::journal::*;

pub(super) fn selected(arena: *mut c_void, length: usize) -> usize {
    let mut index = usize::MAX;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_selected(arena, length, &raw mut index)
        }),
        0
    );
    index
}
#[test]
fn native_catalog_wire_rebind_routes_original_events_and_history_without_allocating() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let (mut first, first_length) = journal_api::named_domain_journal(b"first");
    let (mut second, second_length) = journal_api::named_domain_journal(b"second");
    let first_store = first.as_mut_ptr().cast();
    let second_store = second.as_mut_ptr().cast();
    let (mut logs, ll) = group_api::log_workspace();
    let log = logs.as_mut_ptr().cast();
    let (mut lg, gl) = lcb_api::workspace_lg();
    let lg_arena = lg.as_mut_ptr().cast();
    let (mut event_memory, event_length) = workspace();
    let event_arena = event_memory.as_mut_ptr().cast();
    let mut declarations = bindings();
    declarations[0].declaration = 0;
    declarations[1].member.index = 2;
    declarations[1].member.source = 0;
    let events = |bindings| OpenIec61850ArenaEventStaging {
        arena: event_arena,
        length: event_length,
        bindings,
        count: 1,
    };
    let mut inputs = [
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(first_store, first_length),
            events: events(declarations.as_ptr()),
        },
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(second_store, second_length),
            events: events(unsafe { declarations.as_ptr().add(1) }),
        },
    ];
    let profiles = [
        OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 8,
            includes_date: 0,
            permissions: 3,
        },
        OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 16,
            includes_date: 1,
            permissions: 3,
        },
    ];
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_metadata(lg_arena, gl, profiles[0]) }),
        0
    );
    let mut source_ds = b"LD/alternate".to_vec();
    let configs = [
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"LD/set"),
            log_reference: span(b"LD/first"),
            members: 2,
            metadata: profiles[0],
        },
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(&source_ds),
            log_reference: span(b"LD/second"),
            members: 3,
            metadata: profiles[1],
        },
    ];
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_layout(2, &raw mut layout) }),
        0
    );
    let mut catalog_memory = vec![0u128; layout.bytes.div_ceil(16)];
    let catalog_arena = catalog_memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_init(
                catalog_arena,
                layout.bytes - 1,
                configs.as_ptr(),
                2,
                0,
            )
        }),
        1
    );
    let duplicates = [configs[0], configs[0]];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_init(
                catalog_arena,
                layout.bytes,
                duplicates.as_ptr(),
                2,
                0,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_init(catalog_arena, layout.bytes, configs.as_ptr(), 2, 0)
        }),
        0
    );
    source_ds.fill(b'?');
    source_ds.clear();
    let catalog = OpenIec61850ArenaLcbCatalog {
        arena: catalog_arena,
        length: layout.bytes,
        inputs: inputs.as_ptr(),
        count: 2,
    };
    assert_eq!(selected(catalog_arena, layout.bytes), 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_selected(
                catalog_arena,
                layout.bytes,
                catalog_arena.cast(),
            )
        }),
        1
    );
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg_arena,
        length: gl,
        log: OpenIec61850ArenaLogBinding {
            arena: log,
            length: ll,
            events: inputs[0].events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"events"),
        // Catalog mode never dereferences the base fixed-engineering references.
        data_set: span(&[]),
        log_reference: span(&[]),
        policy: OpenIec61850ArenaServerRcbPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 11,
                generation: 1,
            },
            permissions: 7,
            has_error: 1,
            error_class: 7,
            error_value: 3,
        },
    };
    let (mut rcb_memory, rl) = rcb(rcb_config());
    let mut e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: Some(catalog),
        lcb_group: None,
        lcb: Some(endpoint),
        association: 11,
        journal: None,
        group: None,
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb: rcb_memory.as_mut_ptr().cast(),
        rcb_length: rl,
        events: inputs[0].events,
    };
    reject_ambiguous_aliases(&e, configs, &inputs, layout);
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let enable = lcb_api::lg_write(
        100,
        &[b"LLN0$LG$events$LogEna"],
        &[BorrowedData::Boolean(true)],
    );
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &enable, 0, true)).unwrap();
    let active_edit = lcb_api::lg_write(
        101,
        &[b"LLN0$LG$events$LogRef"],
        &[BorrowedData::VisibleString(b"LD/second")],
    );
    assert_eq!(
        decode_confirmed_error(&exchange(&e, &mut driver, &mut peer, &active_edit, 0, true))
            .unwrap()
            .invoke_id,
        101
    );
    assert_eq!(selected(catalog_arena, layout.bytes), 0);
    // The first actual plan suppresses events even for a changed process value: no record required.
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(102, false),
        2,
        true,
    ))
    .unwrap();
    assert!(!current(&e));
    assert_eq!(journal_api::usage(first_store, first_length), 0);
    assert_eq!(journal_api::usage(second_store, second_length), 0);
    let rebind = lcb_api::lg_write(
        103,
        &[
            b"LLN0$LG$events$LogEna",
            b"LLN0$LG$events$DatSet",
            b"LLN0$LG$events$LogRef",
            b"LLN0$LG$events$LogEna",
        ],
        &[
            BorrowedData::Boolean(false),
            BorrowedData::VisibleString(b"LD/alternate"),
            BorrowedData::VisibleString(b"LD/second"),
            BorrowedData::Boolean(true),
        ],
    );
    e.lcb.as_mut().unwrap().policy.permissions = 3;
    assert_eq!(
        decode_confirmed_error(&exchange(&e, &mut driver, &mut peer, &rebind, 0, true))
            .unwrap()
            .invoke_id,
        103
    );
    assert_eq!(selected(catalog_arena, layout.bytes), 0);
    assert_eq!(group_api::log_state(log, ll).members, 2);
    assert_eq!(group_api::log_state(log, ll).enabled, 1);
    e.lcb.as_mut().unwrap().policy.permissions = 7;
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &rebind, 0, true)).unwrap();
    assert_eq!(selected(catalog_arena, layout.bytes), 1);
    assert_eq!(group_api::log_state(log, ll).members, 3);
    let tags = [span(b"selected")];
    inputs[1].journal.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"new"),
        time: span(&[0, 0, 0, 1, 0, 1]),
        tags: tags.as_ptr(),
        count: 1,
    };
    let updated_inputs = inputs;
    e.lcb_catalog.as_mut().unwrap().inputs = updated_inputs.as_ptr();
    // The selected plan uses member index 2, outside the old bound, and actually logs the new value.
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(104, true),
        2,
        true,
    ))
    .unwrap();
    assert!(current(&e));
    assert_eq!(journal_api::usage(first_store, first_length), 0);
    assert_eq!(journal_api::usage(second_store, second_length), 1);
    assert_eq!(group_api::log_state(log, ll).entries, 1);
    let read = lcb_api::read_lg(
        105,
        &[
            b"LLN0$LG$events$DatSet",
            b"LLN0$LG$events$OldEntr",
            b"LLN0$LG$events$OldEntrTm",
        ],
    );
    let reply = exchange(&e, &mut driver, &mut peer, &read, 0, true);
    let (_, read) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    assert_eq!(
        read.results.iter().collect::<Vec<_>>(),
        [
            BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/alternate")),
            BorrowedAccessResult::Success(BorrowedData::OctetString(b"new")),
            BorrowedAccessResult::Success(BorrowedData::BinaryTime(&[0, 0, 0, 1, 0, 1]))
        ]
    );
    // Rebinding does not erase or hide the old destination's retained history.
    let back = lcb_api::lg_write(
        106,
        &[
            b"LLN0$LG$events$LogEna",
            b"LLN0$LG$events$DatSet",
            b"LLN0$LG$events$LogRef",
        ],
        &[
            BorrowedData::Boolean(false),
            BorrowedData::VisibleString(b"LD/set"),
            BorrowedData::VisibleString(b"LD/first"),
        ],
    );
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &back, 0, true)).unwrap();
    assert_eq!(selected(catalog_arena, layout.bytes), 0);
    read_history(&e, &mut driver, &mut peer, b"second", Some(b"new"));
    read_history(&e, &mut driver, &mut peer, b"first", None);
    assert_eq!(group_api::log_state(log, ll).entries, 1);
    for (arena, length) in [(first_store, first_length), (second_store, second_length)] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(arena, length) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(catalog_arena, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(catalog_arena, layout.bytes) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(event_arena, event_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(lg_arena, gl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(e.rcb, rl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}

fn reject_ambiguous_aliases(
    e: &Endpoints,
    mut configs: [OpenIec61850ArenaLcbDestinationConfig; 2],
    inputs: &[OpenIec61850ArenaLcbDestinationInput; 2],
    layout: OpenIec61850ArenaReportOutboxLayout,
) {
    configs[1].log_reference = configs[0].log_reference;
    // The original alternate source string was cleared; supply live engineering for this test.
    configs[1].data_set = span(b"LD/alternate");
    for mode in 0..3 {
        let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
        let arena = bytes.as_mut_ptr().cast();
        let mut choices = *inputs;
        let mut options = configs;
        if mode != 0 {
            choices[1].journal = choices[0].journal;
        }
        if mode != 2 {
            options[1].metadata = options[0].metadata;
        }
        if mode == 1 {
            choices[1].journal.read.allow_read = 0;
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_init(arena, layout.bytes, options.as_ptr(), 2, 0)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_model(
                    e.server,
                    e.server_length,
                    0,
                    e.model,
                    e.model_length,
                    OpenIec61850ArenaModelPolicy {
                        association: 11,
                        ..Default::default()
                    },
                    e.lcb.unwrap(),
                    OpenIec61850ArenaLcbCatalog {
                        arena,
                        length: layout.bytes,
                        inputs: choices.as_ptr(),
                        count: 2,
                    },
                )
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(arena, layout.bytes) }),
            0
        );
    }
}
pub(super) fn read_history(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    item: &[u8],
    expected: Option<&[u8]>,
) {
    let mut request = [0; 256];
    let n = encode_read_journal_into(
        210,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        JournalLimits::default(),
        &mut request,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &request[..n], 0, true);
    let (_, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
    assert_eq!(
        page.entries
            .iter()
            .next()
            .map(|entry| entry.cursor.entry_id),
        expected
    );
}
