//! Common native IED with two original LCB/journal owners, reports, heterogeneous settings and CO.
use super::*;
#[path = "logs/publication.rs"]
mod publication;
use crate::server_arena::model_api::journal_api;
use openiec61850_mms::journal::*;

#[test]
fn common_native_logs_read_journal_keeps_complete_ied_pdu_limit() {
    let mut r = Router::new();
    let mut l = Logs::new(32);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let entries = l.entries();
    let logs = l.table(&entries);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_deinit(
                r.work.as_mut_ptr().cast(),
                r.work_length,
            )
        }),
        0
    );
    r.work.fill(0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_init(
                r.work.as_mut_ptr().cast(),
                r.work_length,
                OpenIec61850ArenaServerIedWorkspaceConfig {
                    maximum_members: 32,
                    maximum_value_bytes: 1024,
                    maximum_pdu: 256,
                },
            )
        }),
        0
    );
    let tags = [[b'a'; 64], [b'b'; 64], [b'c'; 64], [b'd'; 64]];
    let tags = tags.each_ref().map(<[u8; 64]>::as_slice);
    let query = BorrowedJournalQuery {
        name: name(b"LD", b"secondlog"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&tags),
        after: None,
    };
    let mut request = [0; 1024];
    let n = encode_read_journal_into(1, query, JournalLimits::default(), &mut request).unwrap();
    assert!(n > 256);
    let out = call(&mut r, logs, settings, reports, &request[..n], 4096);
    assert_eq!(out.0, OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert_eq!(out.1, 999);
    assert_eq!(out.2, [0xa5; 4096]);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    l.clear();
    r.clear();
}

#[test]
fn common_native_logs_retained_data_preflights_server_aliases_and_saves_actual_reply() {
    let mut r = Router::new();
    let mut l = Logs::new(32);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let entries = l.entries();
    let logs = l.table(&entries);
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    let request = write(
        &[
            name(b"LD", b"LLN0$LG$first$LogEna"),
            name(b"A", b"LLN0$SP$SGCB$ActSG"),
            name(b"LD", b"LLN0$LG$second$IntgPd"),
        ],
        &[
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(120),
        ],
    );
    peer.queue_data::<Infallible>(&request).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    driver.blocked = true;
    let invoke = |r: &mut Router, logs| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_ied_logs(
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
                policy(),
                1,
            )
        })
    };
    let mut bad = entries;
    bad[1].endpoint.log.events.arena = server;
    bad[1].endpoint.log.events.length = length;
    let bad = l.table(&bad);
    assert_ne!(invoke(&mut r, bad), 0);
    assert_eq!(r.callbacks[0].calls, 0);
    let status = invoke(&mut r, logs);
    assert!(status == 0 || status == 4);
    assert_eq!(r.callbacks[0].calls, 1);
    for _ in 0..3 {
        poll(server, length, &mut driver);
        assert_eq!(invoke(&mut r, logs), OPENIEC61850_STATUS_INVALID_STATE);
        assert_eq!(r.callbacks[0].calls, 1);
    }
    l.clear();
    r.clear();
    drop(l);
    drop(r);
    driver.blocked = false;
    let mut wire = drain_server(server, length, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("common LCB reply")
    };
    assert!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
}

#[test]
fn common_native_logs_catalogs_share_one_journal_and_keep_actual_selection() {
    let mut r = Router::new();
    let mut l = Logs::with_catalogs(32, 4);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let entries = l.entries();
    let plans = core::array::from_fn::<_, 2, _>(|i| {
        core::array::from_fn::<_, 2, _>(|j| OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(l.journals[j].0.as_mut_ptr().cast(), l.journals[j].1),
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
        members: 1,
        metadata: OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 8,
            includes_date: 0,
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
            inputs: plans[i].as_ptr(),
            count: 2,
        }
    });
    let mut logs = l.table(&entries);
    logs.catalogs = catalogs.as_ptr();
    let request = write(
        &[
            name(b"LD", b"LLN0$LG$first$LogRef"),
            name(b"A", b"LLN0$SP$SGCB$ActSG"),
            name(b"LD", b"LLN0$LG$second$LogRef"),
        ],
        &[
            BorrowedData::VisibleString(b"LD/secondlog"),
            BorrowedData::Unsigned(2),
            BorrowedData::VisibleString(b"LD/secondlog"),
        ],
    );
    let out = call(&mut r, logs, settings, reports, &request, 4096);
    assert_eq!(out.0, 0);
    assert!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    for c in catalogs {
        let mut selected = 999;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_selected(c.arena, c.length, &raw mut selected)
            }),
            0
        );
        assert_eq!(selected, 1);
    }
    let out = call(
        &mut r,
        logs,
        settings,
        reports,
        &read(&[
            name(b"LD", b"LLN0$LG$first$LogRef"),
            name(b"LD", b"LLN0$LG$second$LogRef"),
        ]),
        4096,
    );
    assert_eq!(out.0, 0);
    assert!(
        decode_read_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .all(|v| v
                == BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/secondlog")))
    );
    // Rebuild views after every indexed member, including a second write to the same
    // catalog. The first producer switches twice while the other keeps its own destination;
    // original heterogeneous SGCB callbacks and report owners remain installed throughout.
    for active in [1, 2, 1, 2] {
        let request = write(
            &[
                name(b"LD", b"LLN0$LG$first$LogRef"),
                name(b"A", b"LLN0$SP$SGCB$ActSG"),
                name(b"LD", b"LLN0$LG$first$LogRef"),
                name(b"LD", b"LLN0$LG$second$LogRef"),
                name(b"LD", b"LLN0$LG$first$IntgPd"),
                name(b"LD", b"LLN0$LG$second$IntgPd"),
            ],
            &[
                BorrowedData::VisibleString(b"LD/firstlog"),
                BorrowedData::Unsigned(active),
                BorrowedData::VisibleString(b"LD/secondlog"),
                BorrowedData::VisibleString(b"LD/firstlog"),
                BorrowedData::Unsigned(120),
                BorrowedData::Unsigned(240),
            ],
        );
        let out = call(&mut r, logs, settings, reports, &request, 4096);
        assert_eq!(out.0, 0);
        assert_eq!(
            decode_write_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            [WriteResult::Success; 6]
        );
        for (c, expected) in catalogs.iter().zip([1, 0]) {
            let mut selected = 999;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_catalog_selected(c.arena, c.length, &raw mut selected)
                }),
                0
            );
            assert_eq!(selected, expected);
        }
        let out = call(
            &mut r,
            logs,
            settings,
            reports,
            &read(&[
                name(b"LD", b"LLN0$LG$first$LogRef"),
                name(b"LD", b"LLN0$LG$second$LogRef"),
                name(b"LD", b"LLN0$LG$first$IntgPd"),
                name(b"LD", b"LLN0$LG$second$IntgPd"),
            ]),
            4096,
        );
        assert_eq!(out.0, 0);
        assert_eq!(
            decode_read_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            [
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/secondlog")),
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/firstlog")),
                BorrowedAccessResult::Success(BorrowedData::Unsigned(120)),
                BorrowedAccessResult::Success(BorrowedData::Unsigned(240)),
            ]
        );
    }
    assert_eq!(r.callbacks[0].calls, 5);
    for c in catalogs {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(c.arena, c.length) }),
            0
        );
    }
    l.clear();
    r.clear();
}
struct Logs {
    group: Vec<u128>,
    length: usize,
    services: [(Vec<u128>, usize); 2],
    controls: [(Vec<u128>, usize); 2],
    events: [(Vec<u128>, usize); 2],
    journals: [(Vec<u128>, usize); 2],
}
impl Logs {
    fn new(regions: usize) -> Self {
        Self::with_catalogs(regions, 0)
    }
    fn with_catalogs(regions: usize, destinations: usize) -> Self {
        let config = OpenIec61850ArenaLcbGroupConfig {
            maximum_controls: 2,
            maximum_streams: 0,
            maximum_batch: 32,
            maximum_model_rows: 0,
            maximum_value_bytes: 1024,
        };
        let mut l = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_ied_group_layout(config, destinations, regions, &raw mut l)
            }),
            0
        );
        let mut group = poisoned(l.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_ied_group_init(
                    group.as_mut_ptr().cast(),
                    l.bytes,
                    config,
                    destinations,
                    regions,
                )
            }),
            0
        );
        let services = core::array::from_fn(|_| {
            let mut l = OpenIec61850ArenaReportOutboxLayout::default();
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_lcb_service_layout(32, &raw mut l) }),
                0
            );
            let mut b = poisoned(l.bytes);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_service_init(b.as_mut_ptr().cast(), l.bytes, 32)
                }),
                0
            );
            let dated = std::env::var_os("OPENIEC_EVENT_OBSERVER").is_some();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_service_metadata(
                        b.as_mut_ptr().cast(),
                        l.bytes,
                        OpenIec61850ArenaLcbMetadataConfig {
                            maximum_entry_id: 8,
                            includes_date: u32::from(dated),
                            permissions: 3,
                        },
                    )
                }),
                0
            );
            (b, l.bytes)
        });
        let controls = core::array::from_fn(|_| {
            let mut l = OpenIec61850ArenaReportOutboxLayout::default();
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_log_control_layout(&raw mut l) }),
                0
            );
            let mut b = poisoned(l.bytes);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_init(b.as_mut_ptr().cast(), l.bytes, 1, 0x40)
                }),
                0
            );
            (b, l.bytes)
        });
        let events = core::array::from_fn(|_| {
            let c = OpenIec61850ArenaEventConfig {
                maximum_members: 0,
                maximum_value_bytes: 128,
                maximum_fields: 16,
                maximum_depth: 8,
                maximum_nodes: 64,
                maximum_work: 4096,
                allow_branch_structure: 0,
            };
            let mut l = OpenIec61850ArenaReportOutboxLayout::default();
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_events_layout(c, &raw mut l) }),
                0
            );
            let mut b = poisoned(l.bytes);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_events_init(b.as_mut_ptr().cast(), l.bytes, c)
                }),
                0
            );
            (b, l.bytes)
        });
        Self {
            group,
            length: l.bytes,
            services,
            controls,
            events,
            journals: [
                journal_api::named_domain_journal(b"firstlog"),
                journal_api::named_domain_journal(b"secondlog"),
            ],
        }
    }
    fn entries(&mut self) -> [OpenIec61850ArenaLcbJournal; 2] {
        core::array::from_fn(|i| OpenIec61850ArenaLcbJournal {
            endpoint: OpenIec61850ArenaLcbEndpoint {
                arena: self.services[i].0.as_mut_ptr().cast(),
                length: self.services[i].1,
                log: OpenIec61850ArenaLogBinding {
                    arena: self.controls[i].0.as_mut_ptr().cast(),
                    length: self.controls[i].1,
                    events: OpenIec61850ArenaEventStaging {
                        arena: self.events[i].0.as_mut_ptr().cast(),
                        length: self.events[i].1,
                        bindings: ptr::null(),
                        count: 0,
                    },
                },
                domain: span(b"LD"),
                logical_node: span(b"LLN0"),
                name: span(if i == 0 { b"first" } else { b"second" }),
                data_set: span(b"GRID/LLN0$values"),
                log_reference: span(if i == 0 {
                    b"LD/firstlog"
                } else {
                    b"LD/secondlog"
                }),
                policy: OpenIec61850ArenaServerRcbPolicy {
                    association: owner(1),
                    permissions: 7,
                    has_error: 0,
                    error_class: 0,
                    error_value: 0,
                },
            },
            journal: journal_api::binding(
                self.journals[i].0.as_mut_ptr().cast(),
                self.journals[i].1,
            ),
        })
    }
    fn table(&mut self, entries: &[OpenIec61850ArenaLcbJournal; 2]) -> OpenIec61850ArenaIedLogs {
        OpenIec61850ArenaIedLogs {
            group: OpenIec61850ArenaLcbGroup {
                arena: self.group.as_mut_ptr().cast(),
                length: self.length,
                endpoints: entries.as_ptr(),
                count: 2,
                streams: ptr::null(),
                stream_count: 0,
            },
            catalogs: ptr::null(),
        }
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_group_deinit(self.group.as_mut_ptr().cast(), self.length)
            }),
            0
        );
        for i in 0..2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_lcb_service_deinit(
                        self.services[i].0.as_mut_ptr().cast(),
                        self.services[i].1,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_deinit(
                        self.controls[i].0.as_mut_ptr().cast(),
                        self.controls[i].1,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_events_deinit(
                        self.events[i].0.as_mut_ptr().cast(),
                        self.events[i].1,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_journal_store_deinit(
                        self.journals[i].0.as_mut_ptr().cast(),
                        self.journals[i].1,
                    )
                }),
                0
            );
        }
    }
}
fn call(
    r: &mut Router,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    request: &[u8],
    capacity: usize,
) -> (i32, usize, [u8; 4096]) {
    let mut output = [0xa5; 4096];
    let mut used = 999;
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_ied_handle_logs(
            r.runtime.model.as_mut_ptr().cast(),
            r.runtime.model_length,
            r.controls.as_mut_ptr().cast(),
            r.control_length,
            r.work.as_mut_ptr().cast(),
            r.work_length,
            reports,
            settings,
            logs,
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
#[test]
fn common_native_logs_route_mixed_settings_reports_and_process_on_original_owners() {
    let mut r = Router::new();
    let mut l = Logs::new(32);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let entries = l.entries();
    let logs = l.table(&entries);
    let request = write(
        &[
            name(b"LD", b"LLN0$LG$first$LogEna"),
            name(b"A", b"LLN0$SP$SGCB$ActSG"),
            name(b"LD", b"LLN0$LG$second$IntgPd"),
            name(b"GRID", b"LLN0$RP$r$Resv"),
            name(b"GRID", b"LLN0$ST$Mod$stVal"),
        ],
        &[
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(120),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(false),
        ],
    );
    let out = call(&mut r, logs, settings, reports, &request, 1);
    assert_ne!(out.0, 0);
    assert_eq!(out.1, 999);
    assert_eq!(r.callbacks[0].calls, 0);
    let out = call(&mut r, logs, settings, reports, &request, 4096);
    assert_eq!(out.0, 0);
    assert!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    assert_eq!(r.callbacks[0].calls, 1);
    let out = call(
        &mut r,
        logs,
        settings,
        reports,
        &read(&[
            name(b"LD", b"LLN0$LG$first$LogEna"),
            name(b"LD", b"LLN0$LG$second$IntgPd"),
            name(b"A", b"LLN0$SG$Setting$setVal"),
            name(b"GRID", b"LLN0$ST$Mod$stVal"),
        ]),
        4096,
    );
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_read_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![
            BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(120)),
            BorrowedAccessResult::Success(BorrowedData::Integer(22)),
            BorrowedAccessResult::Success(BorrowedData::Boolean(false))
        ]
    );
    l.clear();
    r.clear();
}
#[test]
fn common_native_logs_reject_late_foreign_regions_generation_and_workspace_before_callbacks() {
    let mut r = Router::new();
    let mut l = Logs::new(32);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let original = l.entries();
    for mode in 0..4 {
        let mut entries = original;
        match mode {
            0 => entries[1].endpoint.log.events.arena = re[1].rcb,
            1 => {
                entries[1].endpoint.name = OpenIec61850Bytes {
                    data: r.callbacks.as_ptr().cast(),
                    length: 1,
                }
            }
            2 => entries[1].endpoint.policy.association.generation = 2,
            _ => {
                entries[1].journal.arena = entries[0].journal.arena;
                entries[1].journal.length = entries[0].journal.length;
            }
        }
        let logs = l.table(&entries);
        let out = call(&mut r, logs, settings, reports, &cycle(), 4096);
        assert_ne!(out.0, 0, "mode {mode}");
        assert_eq!(out.1, 999);
        assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    }
    l.clear();
    let mut l = Logs::new(1);
    let entries = l.entries();
    let logs = l.table(&entries);
    let out = call(&mut r, logs, settings, reports, &cycle(), 4096);
    assert_eq!(out.0, OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert_eq!(out.1, 999);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    l.clear();
    r.clear();
}
#[test]
fn common_native_logs_preserve_independent_read_journal_permission() {
    let mut r = Router::new();
    let mut l = Logs::new(32);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let mut entries = l.entries();
    let query = BorrowedJournalQuery {
        name: name(b"LD", b"secondlog"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    let mut request = [0; 1024];
    let n = encode_read_journal_into(1, query, JournalLimits::default(), &mut request).unwrap();
    let logs = l.table(&entries);
    let out = call(&mut r, logs, settings, reports, &request[..n], 4096);
    assert_eq!(out.0, 0);
    entries[1].journal.read.allow_read = 0;
    let logs = l.table(&entries);
    let out = call(&mut r, logs, settings, reports, &request[..n], 4096);
    assert_ne!(out.0, 0);
    assert_eq!(out.1, 999);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    l.clear();
    r.clear();
}
