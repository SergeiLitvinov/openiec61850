//! Counted common C publication with source-specific plans and shared actual histories.
use super::super::publication as report;
use super::*;
#[path = "peer.rs"]
mod peer;

#[test]
#[ignore = "Requires run-setting-events-peer-test.py and the pinned public upstream client"]
fn pinned_upstream_native_setting_events() {
    run(10, false);
    run(11, false);
}

#[test]
#[ignore = "Requires run-setting-events-peer-test.py --history and the pinned upstream client"]
fn pinned_upstream_native_setting_history() {
    run(12, false);
    run(13, false);
}

#[test]
#[ignore = "Requires run-setting-events-peer-test.py --qualified and the pinned public client"]
fn pinned_upstream_native_named_setting_history() {
    run(14, false);
    run(15, false);
}

#[test]
#[ignore = "Requires run-setting-events-peer-test.py --reengineer and pinned upstream client"]
fn pinned_upstream_native_reengineered_setting_history() {
    run(18, false);
    run(19, false);
}

#[test]
fn native_named_setting_sources_refuse_late_identity_mapping_and_alias_without_mutation() {
    run(16, false);
}

fn journal(
    item: &[u8],
    capacity: usize,
    context_tagged: bool,
    page_entries: usize,
) -> (Vec<u128>, usize) {
    let c = OpenIec61850ArenaJournalStoreConfig {
        maximum_records: capacity,
        maximum_record_bytes: 1024,
        maximum_total_bytes: capacity * 1024,
        maximum_pdu: 4096,
        page: OpenIec61850ArenaJournalConfig {
            encoding: u32::from(context_tagged),
            maximum_entries: page_entries,
            maximum_variables: 8,
            maximum_entry_id: 16,
            maximum_text: 64,
        },
        maximum_value_bytes: 128,
        maximum_depth: 8,
        maximum_nodes: 64,
    };
    let mut l = OpenIec61850ArenaJournalStoreLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_layout(c, &raw mut l) }),
        0
    );
    let mut data = poisoned(l.bytes);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_init(
                data.as_mut_ptr().cast(),
                l.bytes,
                c,
                OpenIec61850ArenaListName {
                    scope: 2,
                    domain: b"LD".as_ptr(),
                    domain_length: 2,
                    item: item.as_ptr(),
                    item_length: item.len(),
                },
                0,
            )
        }),
        0
    );
    (data, l.bytes)
}
fn invoke(
    r: &mut Router,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    publication: OpenIec61850ArenaIedSettingLogs,
    request: &[u8],
    capacity: usize,
) -> (i32, usize, [u8; 4096]) {
    let mut output = [0xa5; 4096];
    let mut used = 999;
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_ied_handle_settings_logs(
            r.runtime.model.as_mut_ptr().cast(),
            r.runtime.model_length,
            r.controls.as_mut_ptr().cast(),
            r.control_length,
            r.work.as_mut_ptr().cast(),
            r.work_length,
            reports,
            settings,
            logs,
            publication,
            policy(),
            1,
            span(request),
            output.as_mut_ptr(),
            capacity,
            &raw mut used,
        )
    });
    (status, used, output)
}
fn commands() -> Vec<u8> {
    write(
        &[
            name(b"A", b"LLN0$SP$SGCB$EditSG"),
            name(b"A", b"LLN0$SE$Setting$setVal"),
            name(b"A", b"LLN0$SP$SGCB$CnfEdit"),
            name(b"A", b"LLN0$SP$SGCB$ActSG"),
            name(b"B", b"LLN0$SP$SGCB$EditSG"),
            name(b"B", b"LLN0$SE$Other$setVal"),
            name(b"B", b"LLN0$SP$SGCB$CnfEdit"),
            name(b"B", b"LLN0$SP$SGCB$ActSG"),
            name(b"LD", b"LLN0$LG$first$LogEna"),
        ],
        &[
            BorrowedData::Unsigned(2),
            BorrowedData::Integer(31),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(3),
            BorrowedData::Integer(241),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(3),
            BorrowedData::Boolean(false),
        ],
    )
}
#[test]
fn native_shared_setting_publication_admits_all_histories_reports_and_physical_outcomes() {
    for mode in 0..10 {
        run(mode, false);
    }
}
#[test]
fn native_shared_setting_publication_retained_reply_owns_no_views_and_never_replays() {
    for mode in [0, 2, 3] {
        run(mode, true);
    }
}
fn run(mode: usize, retained: bool) {
    let mut r = report::router_with_version((mode >= 14).then_some(7001));
    let mut l = Logs::with_catalogs(64, 4);
    if mode >= 18 {
        for control in &mut l.controls {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_deinit(control.0.as_mut_ptr().cast(), control.1)
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_init(
                        control.0.as_mut_ptr().cast(),
                        control.1,
                        2,
                        0x40,
                    )
                }),
                0
            );
        }
    }
    for j in &mut l.journals {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(j.0.as_mut_ptr().cast(), j.1)
            }),
            0
        );
    }
    l.journals = [
        journal(
            b"firstlog",
            if mode == 1 {
                1
            } else if mode == 2 {
                2
            } else {
                4
            },
            mode >= 10,
            8,
        ),
        journal(
            b"secondlog",
            4,
            mode >= 10,
            if matches!(mode, 12..=15 | 18..=19) {
                2
            } else {
                8
            },
        ),
    ];
    let paired = std::env::var_os("OPENIEC_EVENT_OBSERVER").is_some();
    let mut rp = report::Publication::new(if mode == 4 { 1 } else { 64 });
    let mut lp = report::Publication::new(if mode == 5 { 1 } else { 64 });
    if mode < 10 {
        report::enable(&mut r);
    }
    let se = r.entries();
    let settings = r.table(&se, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = if mode == 7 {
        unsafe { core::mem::zeroed() }
    } else {
        r.report_table(&re)
    };
    let entries = l.entries();
    let mut logs = l.table(&entries);
    let plan = core::array::from_fn::<_, 2, _>(|i| {
        core::array::from_fn::<_, 2, _>(|j| OpenIec61850ArenaLcbDestinationInput {
            journal: {
                let mut journal =
                    journal_api::binding(l.journals[j].0.as_mut_ptr().cast(), l.journals[j].1);
                if mode >= 10 {
                    journal.read.time_key = Some(peer::time_key);
                }
                journal
            },
            events: entries[i].endpoint.log.events,
        })
    });
    let config = core::array::from_fn::<_, 2, _>(|j| OpenIec61850ArenaLcbDestinationConfig {
        data_set: span(b"GRID/LLN0$values"),
        log_reference: span(if j == 0 {
            b"LD/firstlog"
        } else {
            b"LD/secondlog"
        }),
        members: if mode >= 18 { 2 } else { 1 },
        metadata: OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 8,
            includes_date: u32::from(paired),
            permissions: 3,
        },
    });
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_layout(2, &raw mut layout) }),
        0
    );
    let mut memories = [poisoned(layout.bytes), poisoned(layout.bytes)];
    let catalogs = core::array::from_fn::<_, 2, _>(|i| {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_init(
                    memories[i].as_mut_ptr().cast(),
                    layout.bytes,
                    config.as_ptr(),
                    2,
                    0,
                )
            }),
            0
        );
        OpenIec61850ArenaLcbCatalog {
            arena: memories[i].as_mut_ptr().cast(),
            length: layout.bytes,
            inputs: plan[i].as_ptr(),
            count: 2,
        }
    });
    logs.catalogs = catalogs.as_ptr();
    let b = report::bindings();
    let report_streams = rp.streams(&re, &b);
    let mut report_profile = rp.table(&report_streams);
    if mode == 7 {
        report_profile.streams = ptr::null();
        report_profile.count = 0;
    }
    let mut lb = report::bindings();
    for entry in &mut lb {
        if mode < 18 {
            entry.member.index = 0;
        }
    }
    let log_streams = lp.streams(&re, &lb);
    let tags_a = [span(b"value"), span(b"active"), span(b"utc")];
    let tags_b = [
        span(b"value"),
        span(b"other"),
        span(b"active"),
        span(b"utc"),
    ];
    let source_endpoints = core::array::from_fn::<_, 2, _>(|source| {
        core::array::from_fn::<_, 2, _>(|i| {
            let mut e = entries[i];
            e.endpoint.log.events = log_streams[source * 2 + i].events;
            e
        })
    });
    let source_inputs = core::array::from_fn::<_, 2, _>(|source| {
        core::array::from_fn::<_, 2, _>(|i| {
            core::array::from_fn::<_, 2, _>(|j| {
                let mut entry = plan[i][j];
                entry.events = log_streams[source * 2 + i].events;
                let tags = if source == 0 {
                    &tags_a[..]
                } else {
                    &tags_b[..]
                };
                entry.journal.record = OpenIec61850ArenaJournalRecordInput {
                    present: 1,
                    time_key: source as u64,
                    entry_id: span(match (source, i) {
                        (0, 0) if paired => b"000000A0",
                        (0, _) if paired => b"000000A1",
                        (_, 0) if paired => b"000000B0",
                        _ if paired => b"000000B1",
                        (0, 0) => b"A0",
                        (0, _) => b"A1",
                        (_, 0) => b"B0",
                        _ => b"B1",
                    }),
                    time: span(if paired && source == 1 {
                        &[0, 0, 0, 1, 0, 0]
                    } else if paired {
                        &[0; 6]
                    } else if mode >= 10 && source == 1 {
                        &[0, 0, 0, 1]
                    } else {
                        &[0, 0, 0, 0]
                    }),
                    tags: tags.as_ptr(),
                    count: tags.len(),
                };
                entry
            })
        })
    });
    let source_catalogs = core::array::from_fn::<_, 2, _>(|source| {
        core::array::from_fn::<_, 2, _>(|i| {
            let mut c = catalogs[i];
            c.inputs = source_inputs[source][i].as_ptr();
            c
        })
    });
    let rows = core::array::from_fn::<_, 2, _>(|source| {
        let mut row = logs;
        row.group.endpoints = source_endpoints[source].as_ptr();
        row.catalogs = source_catalogs[source].as_ptr();
        row
    });
    let publication = OpenIec61850ArenaIedSettingLogs {
        reports: report_profile,
        logs: rows.as_ptr(),
        count: 2,
    };
    if mode == 16 {
        let mut identity = OpenIec61850ArenaNamedListIdentity::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_named_list_identity(
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    OpenIec61850ArenaListName {
                        scope: 2,
                        domain: b"GRID".as_ptr(),
                        domain_length: 4,
                        item: b"LLN0$values".as_ptr(),
                        item_length: 11,
                    },
                    17,
                    &raw mut identity,
                )
            }),
            0
        );
        peer::probe_named(
            &mut r,
            &mut l,
            logs,
            settings,
            reports,
            publication,
            identity,
        );
        for catalog in catalogs {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_catalog_deinit(catalog.arena, catalog.length)
                }),
                0
            );
        }
        lp.clear();
        rp.clear();
        l.clear();
        r.clear();
        return;
    }
    if mode >= 10 {
        peer::run(
            &mut r,
            &mut l,
            logs,
            settings,
            reports,
            publication,
            mode % 2 == 1,
            mode >= 12,
            mode >= 14,
            mode >= 18,
        );
        for catalog in catalogs {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_catalog_deinit(catalog.arena, catalog.length)
                }),
                0
            );
        }
        lp.clear();
        rp.clear();
        l.clear();
        r.clear();
        return;
    }
    if mode == 0 {
        // Every source row and inactive destination must be admitted before the first command.
        for refusal in 0..8 {
            let mut endpoints = source_endpoints;
            let mut inputs = source_inputs;
            let mut catalogs = source_catalogs;
            let mut candidate = rows;
            let mut bad = publication;
            match refusal {
                0 => bad.count = 1,
                1 => candidate[1].group.arena = r.work.as_mut_ptr().cast(),
                2 => catalogs[1].swap(0, 1),
                3 => inputs[1][1][1].journal.read.allow_read = 0,
                4 => inputs[1][1][1].events.arena = report_streams[0].events.arena,
                5 => {
                    inputs[1][1][1].journal.record.entry_id = OpenIec61850Bytes {
                        data: r.runtime.model.as_ptr().cast(),
                        length: 2,
                    }
                }
                6 => endpoints[1][1].endpoint.name = span(b"foreign"),
                _ => bad.reports.workspace = l.group.as_mut_ptr().cast(),
            }
            for source in 0..2 {
                for producer in 0..2 {
                    catalogs[source][producer].inputs = inputs[source][producer].as_ptr();
                }
                candidate[source].catalogs = catalogs[source].as_ptr();
                candidate[source].group.endpoints = endpoints[source].as_ptr();
            }
            bad.logs = candidate.as_ptr();
            let out = invoke(&mut r, logs, settings, reports, bad, &commands(), 4096);
            assert_ne!(out.0, 0, "refusal {refusal}");
            assert_eq!(out.1, 999);
            assert_eq!(out.2, [0xa5; 4096]);
            assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
            assert_eq!(
                journal_api::usage(l.journals[0].0.as_mut_ptr().cast(), l.journals[0].1),
                0
            );
        }
    }
    if mode == 8 {
        let switched = call(
            &mut r,
            logs,
            settings,
            reports,
            &write(
                &[name(b"LD", b"LLN0$LG$first$LogRef")],
                &[BorrowedData::VisibleString(b"LD/secondlog")],
            ),
            4096,
        );
        assert_eq!(switched.0, 0);
        assert_eq!(
            decode_write_response_borrowed(&switched.2[..switched.1])
                .unwrap()
                .1
                .iter()
                .next(),
            Some(WriteResult::Success)
        );
    }
    let out = call(
        &mut r,
        logs,
        settings,
        reports,
        &write(
            &[
                name(b"LD", b"LLN0$LG$first$LogEna"),
                name(b"LD", b"LLN0$LG$second$LogEna"),
            ],
            &[BorrowedData::Boolean(true), BorrowedData::Boolean(true)],
        ),
        4096,
    );
    assert_eq!(out.0, 0);
    if mode == 3 {
        r.callbacks[1].refuse = 19;
    }
    let expected_calls = match mode {
        1 | 6 => (0, 0),
        2 | 4 | 5 => (1, 0),
        _ => (1, 1),
    };
    let expected_records = match mode {
        1 | 6 => 0,
        2..=5 => 2,
        _ => 4,
    };
    let expected_pending = if mode == 7 { 0 } else { expected_records / 2 };
    let request = if mode == 9 {
        write(
            &[
                name(b"A", b"LLN0$SP$SGCB$EditSG"),
                name(b"A", b"LLN0$SE$Setting$setVal"),
                name(b"A", b"LLN0$SP$SGCB$CnfEdit"),
                name(b"A", b"LLN0$SP$SGCB$ActSG"),
                name(b"LD", b"LLN0$LG$first$LogEna"),
                name(b"LD", b"LLN0$LG$first$LogRef"),
                name(b"LD", b"LLN0$LG$first$LogEna"),
                name(b"B", b"LLN0$SP$SGCB$EditSG"),
                name(b"B", b"LLN0$SE$Other$setVal"),
                name(b"B", b"LLN0$SP$SGCB$CnfEdit"),
                name(b"B", b"LLN0$SP$SGCB$ActSG"),
                name(b"LD", b"LLN0$LG$first$LogEna"),
            ],
            &[
                BorrowedData::Unsigned(2),
                BorrowedData::Integer(31),
                BorrowedData::Boolean(true),
                BorrowedData::Unsigned(2),
                BorrowedData::Boolean(false),
                BorrowedData::VisibleString(b"LD/secondlog"),
                BorrowedData::Boolean(true),
                BorrowedData::Unsigned(3),
                BorrowedData::Integer(241),
                BorrowedData::Boolean(true),
                BorrowedData::Unsigned(3),
                BorrowedData::Boolean(false),
            ],
        )
    } else {
        commands()
    };
    let result = if retained {
        let (mut connection, length) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, length, &mut driver, &mut peer, true);
        peer.queue_data::<Infallible>(&request).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, length, &mut driver, 2);
        driver.blocked = true;
        let dispatch = |r: &mut Router| {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_ied_settings_logs(
                    server,
                    length,
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    r.controls.as_mut_ptr().cast(),
                    r.control_length,
                    r.work.as_mut_ptr().cast(),
                    r.work_length,
                    reports,
                    settings,
                    logs,
                    publication,
                    policy(),
                    1,
                )
            })
        };
        let status = dispatch(&mut r);
        assert!(status == 0 || status == 4, "mode {mode}, status {status}");
        for _ in 0..3 {
            poll(server, length, &mut driver);
            assert_eq!(dispatch(&mut r), OPENIEC61850_STATUS_INVALID_STATE);
        }
        assert_eq!(
            (r.callbacks[0].calls, r.callbacks[1].calls),
            expected_calls,
            "mode {mode}"
        );
        assert_eq!(
            journal_api::usage(l.journals[0].0.as_mut_ptr().cast(), l.journals[0].1),
            expected_records
        );
        assert_eq!(
            r.reports.each_mut().map(report::pending),
            [expected_pending; 2]
        );
        // Save the reply, then retire/free every original model/log/publication owner before draining.
        for c in catalogs {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(c.arena, c.length) }),
                0
            );
        }
        lp.clear();
        rp.clear();
        l.clear();
        r.clear();
        drop((lp, rp, l, r, memories));
        driver.blocked = false;
        let mut wire = drain_server(server, length, &mut driver);
        let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
            panic!("shared publication reply")
        };
        let result = decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
            0
        );
        result
    } else {
        let out = invoke(
            &mut r,
            logs,
            settings,
            reports,
            publication,
            &request,
            if mode == 6 { 1 } else { 4096 },
        );
        if mode == 6 {
            assert_ne!(out.0, 0);
            assert_eq!(out.1, 999);
            assert_eq!(out.2, [0xa5; 4096]);
        } else {
            assert_eq!(out.0, 0, "mode {mode}");
        }
        assert_eq!(
            (r.callbacks[0].calls, r.callbacks[1].calls),
            expected_calls,
            "mode {mode}"
        );
        assert_eq!(
            journal_api::usage(l.journals[0].0.as_mut_ptr().cast(), l.journals[0].1),
            if mode == 8 {
                2
            } else if mode == 9 {
                3
            } else {
                expected_records
            },
            "mode {mode}"
        );
        assert_eq!(
            r.reports.each_mut().map(report::pending),
            [expected_pending; 2]
        );
        let result = if mode == 6 {
            Vec::new()
        } else {
            decode_write_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>()
        };
        let metadata = call(
            &mut r,
            logs,
            settings,
            reports,
            &read(&[
                name(b"LD", b"LLN0$LG$first$NewEntr"),
                name(b"LD", b"LLN0$LG$second$NewEntr"),
            ]),
            4096,
        );
        assert_eq!(metadata.0, 0);
        let expected = if expected_records == 4 {
            &b"B1"[..]
        } else if expected_records == 2 {
            &b"A1"[..]
        } else {
            &b""[..]
        };
        let expected_first = if mode >= 8 { &b"B0"[..] } else { expected };
        assert_eq!(
            decode_read_response_borrowed(&metadata.2[..metadata.1])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            [
                BorrowedAccessResult::Success(BorrowedData::OctetString(expected_first)),
                BorrowedAccessResult::Success(BorrowedData::OctetString(expected)),
            ]
        );
        assert_eq!(
            journal_api::usage(l.journals[1].0.as_mut_ptr().cast(), l.journals[1].1),
            if mode == 8 { 2 } else { usize::from(mode == 9) }
        );
        if mode == 4 || mode == 5 {
            // Replace only refused event scratch and retry the same original SGCB/history owners.
            let mut repaired_reports = report::Publication::new(64);
            let mut repaired_logs = report::Publication::new(64);
            let streams = repaired_reports.streams(&re, &b);
            let log_streams = repaired_logs.streams(&re, &lb);
            let mut inputs = source_inputs;
            let mut endpoints = source_endpoints;
            for source in 0..2 {
                for producer in 0..2 {
                    endpoints[source][producer].endpoint.log.events =
                        log_streams[source * 2 + producer].events;
                    for destination in &mut inputs[source][producer] {
                        destination.events = log_streams[source * 2 + producer].events;
                    }
                }
            }
            let catalogs_by_source = core::array::from_fn::<_, 2, _>(|source| {
                core::array::from_fn::<_, 2, _>(|producer| {
                    let mut catalog = catalogs[producer];
                    catalog.inputs = inputs[source][producer].as_ptr();
                    catalog
                })
            });
            let rows = core::array::from_fn::<_, 2, _>(|source| {
                let mut row = logs;
                row.group.endpoints = endpoints[source].as_ptr();
                row.catalogs = catalogs_by_source[source].as_ptr();
                row
            });
            let repaired = OpenIec61850ArenaIedSettingLogs {
                reports: repaired_reports.table(&streams),
                logs: rows.as_ptr(),
                count: 2,
            };
            let out = call(
                &mut r,
                logs,
                settings,
                reports,
                &write(
                    &[name(b"LD", b"LLN0$LG$first$LogEna")],
                    &[BorrowedData::Boolean(true)],
                ),
                4096,
            );
            assert_eq!(out.0, 0);
            let out = invoke(
                &mut r,
                logs,
                settings,
                reports,
                repaired,
                &write(
                    &[name(b"B", b"LLN0$SP$SGCB$ActSG")],
                    &[BorrowedData::Unsigned(3)],
                ),
                4096,
            );
            assert_eq!(out.0, 0);
            assert_eq!(
                decode_write_response_borrowed(&out.2[..out.1])
                    .unwrap()
                    .1
                    .iter()
                    .collect::<Vec<_>>(),
                [WriteResult::Success]
            );
            assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
            assert_eq!(
                journal_api::usage(l.journals[0].0.as_mut_ptr().cast(), l.journals[0].1),
                4
            );
            assert_eq!(r.reports.each_mut().map(report::pending), [2; 2]);
            repaired_logs.clear();
            repaired_reports.clear();
        }
        for c in catalogs {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(c.arena, c.length) }),
                0
            );
        }
        lp.clear();
        rp.clear();
        l.clear();
        r.clear();
        result
    };
    if mode != 6 {
        assert_eq!(result.len(), if mode == 9 { 12 } else { 9 });
        for (i, value) in result.into_iter().enumerate() {
            let failure = if mode == 1 && (i == 3 || i == 7) {
                Some(7)
            } else if (2..=5).contains(&mode) && i == 7 {
                Some(if mode == 3 { 11 } else { 7 })
            } else {
                None
            };
            assert_eq!(
                value,
                failure.map_or(WriteResult::Success, WriteResult::Failure),
                "mode {mode}, member {i}"
            );
        }
    }
}
