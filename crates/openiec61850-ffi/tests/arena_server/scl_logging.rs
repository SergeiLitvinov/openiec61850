//! Source catalogs and original fresh journal/LG installation in caller regions.
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "Keep original region ownership and transaction failure/retry assertions together"
)]
use super::*;
use openiec61850_mms::data::Data;
#[path = "scl_logging/source.rs"]
mod source_tests;
#[path = "scl_logging/wire.rs"]
mod wire_tests;
fn producer_source() -> &'static str {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_producers.icd"
    ))
}
fn poisoned(bytes: usize) -> Vec<u128> {
    let mut v = vec![u128::from_ne_bytes([0xa5; 16]); bytes.div_ceil(16)];
    let mut prefix = v[0].to_ne_bytes();
    prefix[..8].fill(0);
    v[0] = u128::from_ne_bytes(prefix);
    v
}
fn config() -> OpenIec61850ArenaJournalStoreConfig {
    OpenIec61850ArenaJournalStoreConfig {
        maximum_records: 4,
        maximum_record_bytes: 2048,
        maximum_total_bytes: 8192,
        maximum_pdu: 4096,
        page: OpenIec61850ArenaJournalConfig {
            encoding: 1,
            maximum_entries: 4,
            maximum_variables: 16,
            maximum_entry_id: 8,
            maximum_text: 128,
        },
        maximum_value_bytes: 1024,
        maximum_depth: 16,
        maximum_nodes: 1024,
    }
}
fn log_config() -> OpenIec61850ArenaSclLogConfig {
    OpenIec61850ArenaSclLogConfig {
        maximum_attributes: 16,
        metadata: OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 8,
            includes_date: 1,
            permissions: 3,
        },
    }
}
struct Journal {
    memory: Vec<u128>,
    source: Vec<u128>,
    layout: OpenIec61850ArenaSclJournalLayout,
}
impl Journal {
    fn new(plan: *const OpenIec61850SclCallerPlan, index: usize) -> Self {
        let mut l = OpenIec61850ArenaSclJournalLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_journal_layout(plan, index, config(), &raw mut l)
            }),
            0
        );
        assert!(l.journal.alignment <= 16 && l.source_alignment <= 16);
        Self {
            memory: poisoned(l.journal.bytes),
            source: poisoned(l.source_bytes),
            layout: l,
        }
    }
    fn init(&mut self, p: *const OpenIec61850SclCallerPlan, index: usize, namespace: u64) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_journal_init(
                p,
                index,
                config(),
                namespace,
                self.memory.as_mut_ptr().cast(),
                self.layout.journal.bytes,
                self.source.as_mut_ptr().cast(),
                self.layout.source_bytes,
            )
        })
    }
    fn check(&mut self, g: *const OpenIec61850SclEngineering) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_journal_check(
                self.source.as_ptr().cast(),
                self.layout.source_bytes,
                self.memory.as_mut_ptr().cast(),
                self.layout.journal.bytes,
                g,
            )
        })
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_journal_source_deinit(
                    self.source.as_mut_ptr().cast(),
                    self.layout.source_bytes,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(
                    self.memory.as_mut_ptr().cast(),
                    self.layout.journal.bytes,
                )
            }),
            0
        );
    }
}
struct Log {
    control: Vec<u128>,
    service: Vec<u128>,
    catalog: Vec<u128>,
    schemas: Vec<u128>,
    layout: OpenIec61850ArenaSclLogLayout,
}
impl Log {
    fn new(p: *const OpenIec61850SclCallerPlan) -> Self {
        Self::at(p, 0)
    }
    fn at(p: *const OpenIec61850SclCallerPlan, index: usize) -> Self {
        let mut l = OpenIec61850ArenaSclLogLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_layout(p, index, log_config(), &raw mut l)
            }),
            0
        );
        assert!(
            l.schema_alignment <= 16
                && l.control.alignment <= 16
                && l.service.alignment <= 16
                && l.catalog.alignment <= 16
        );
        Self {
            control: poisoned(l.control.bytes),
            service: poisoned(l.service.bytes),
            catalog: poisoned(l.catalog.bytes),
            schemas: vec![u128::MAX; l.schema_bytes.div_ceil(16)],
            layout: l,
        }
    }
    fn init(
        &mut self,
        p: *const OpenIec61850SclCallerPlan,
        r: &mut Runtime,
        j: &mut Journal,
        bytes: usize,
    ) -> i32 {
        self.init_at(p, 0, r, j, bytes)
    }
    fn init_at(
        &mut self,
        p: *const OpenIec61850SclCallerPlan,
        index: usize,
        r: &mut Runtime,
        j: &mut Journal,
        bytes: usize,
    ) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_init(
                p,
                index,
                log_config(),
                r.model.as_mut_ptr().cast(),
                r.model_length,
                j.memory.as_mut_ptr().cast(),
                j.layout.journal.bytes,
                j.source.as_ptr().cast(),
                j.layout.source_bytes,
                self.control.as_mut_ptr().cast(),
                self.layout.control.bytes,
                self.service.as_mut_ptr().cast(),
                self.layout.service.bytes,
                self.catalog.as_mut_ptr().cast(),
                self.layout.catalog.bytes,
                self.schemas.as_mut_ptr().cast(),
                bytes,
            )
        })
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_deinit(
                    self.control.as_mut_ptr().cast(),
                    self.layout.control.bytes,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_service_deinit(
                    self.service.as_mut_ptr().cast(),
                    self.layout.service.bytes,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_deinit(
                    self.catalog.as_mut_ptr().cast(),
                    self.layout.catalog.bytes,
                )
            }),
            0
        );
    }
}
fn text(p: *const OpenIec61850SclCallerPlan, kind: u32, index: usize, field: usize) -> Vec<u8> {
    let mut n = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_log_text(
                p,
                kind,
                index,
                field,
                ptr::null_mut(),
                0,
                &raw mut n,
            )
        }),
        5
    );
    let mut out = vec![0xa5; n + 1];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_log_text(
                p,
                kind,
                index,
                field,
                out.as_mut_ptr(),
                n,
                &raw mut n,
            )
        }),
        0
    );
    assert_eq!(out[n], 0xa5);
    out.truncate(n);
    out
}
#[test]
fn cross_device_log_plan_keeps_one_shared_journal_and_qualified_reference() {
    let source = producer_source()
        .replace("<Log name=\"events\"/>", "")
        .replace("logName=\"events\"", "ldInst=\"H\" logName=\"GeneralLog\"")
        .replace(
            "</LN0></LDevice></Server>",
            concat!(
                "<LogControl name=\"second\" datSet=\"values\" ldInst=\"H\" logName=\"GeneralLog\" logEna=\"false\"/>",
                "</LN0></LDevice><LDevice inst=\"H\" ldName=\"HISTORY\">",
                "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"><Log/></LN0></LDevice></Server>",
            ),
        );
    let graph = graph(&source);
    let p = plan(graph);
    for index in 0..2 {
        let mut info = OpenIec61850SclCallerLogInfo::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_scl_caller_plan_log_info(p, index, &raw mut info) }),
            0
        );
        assert_eq!(info.journal, 0);
        assert_eq!(text(p, 1, index, 4), b"HISTORY/LLN0$GeneralLog");
    }
    assert_eq!(text(p, 2, 0, 0), b"HISTORY");
    assert_eq!(text(p, 2, 0, 1), b"LLN0$GeneralLog");
    let model_config = OpenIec61850ArenaModelConfig {
        maximum_variables: 32,
        ..configuration()
    };
    let mut runtime = Runtime::new_with(p, model_config);
    assert_eq!(runtime.initialize(p, model_config, 1024), 0);
    let mut journal = Journal::new(p, 0);
    let entry = [
        0x30, 22, 0x80, 2, b'i', b'd', 0xa1, 2, 0x30, 0, 0xa2, 12, 0x80, 6, 0, 0, 0, 1, 0, 0, 0xa2,
        2, 0xa1, 0,
    ];
    let record = OpenIec61850ArenaJournalCheckpointRecord {
        encoded: span(&entry),
        time_key: 1,
    };
    let history = journal.memory.as_mut_ptr().cast();
    let history_length = journal.layout.journal.bytes;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_journal_restore(
                p,
                0,
                config(),
                801,
                history,
                history_length,
                journal.source.as_mut_ptr().cast(),
                journal.layout.source_bytes,
                OpenIec61850ArenaJournalSeedHistory {
                    records: &raw const record,
                    count: 1,
                    retained_from: 7,
                    next_position: 8,
                },
            )
        }),
        0
    );
    let mut logs = [Log::at(p, 0), Log::at(p, 1)];
    for (index, log) in logs.iter_mut().enumerate() {
        assert_eq!(
            log.init_at(
                p,
                index,
                &mut runtime,
                &mut journal,
                log.layout.schema_bytes
            ),
            0
        );
    }
    unsafe {
        openiec61850_scl_caller_plan_destroy(p);
        openiec61850_scl_engineering_destroy(graph);
    }
    for log in &mut logs {
        log.clear();
        assert_eq!(super::super::journal_api::usage(history, history_length), 1);
    }
    use openiec61850_mms::journal::{
        BorrowedJournalFilters, BorrowedJournalQuery, JournalLimits, decode_read_journal_borrowed,
        encode_read_journal_into,
    };
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut io = driver();
    connect_server(server, sl, &mut io, &mut peer, true);
    let mut request = [0; 256];
    let limits = JournalLimits::default();
    let length = encode_read_journal_into(
        250,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"HISTORY",
                item_id: b"LLN0$GeneralLog",
            },
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        limits,
        &mut request,
    )
    .unwrap();
    let reply = super::super::journal_api::exchange(
        server,
        sl,
        runtime.model.as_mut_ptr().cast(),
        runtime.model_length,
        &mut io,
        &mut peer,
        &request[..length],
        super::super::journal_api::binding(history, history_length),
    );
    let (invoke, page) = decode_read_journal_borrowed(&reply, limits).unwrap();
    assert_eq!(invoke, 250);
    let mut entries = page.entries.iter();
    assert_eq!(entries.next().unwrap().cursor.entry_id, b"id");
    assert!(entries.next().is_none());
    assert!(!page.more_follows);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
    journal.clear();
    runtime.clear();
}

#[test]
fn logging_catalog_and_fresh_targets_preserve_source_scalars_after_plan_release_without_allocations()
 {
    for native in [false, true] {
        let graph = graph(producer_source());
        let p = plan(graph);
        let mut li = OpenIec61850SclCallerLogInfo::default();
        let mut ji = OpenIec61850SclCallerJournalInfo::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_scl_caller_plan_log_info(p, 0, &raw mut li) }),
            0
        );
        assert_eq!(
            (li.data_set, li.journal, li.members, li.integrity_period_ms),
            (0, 0, 1, 100)
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_scl_caller_plan_journal_info(p, 0, &raw mut ji) }),
            0
        );
        assert!(ji.text_octets.iter().all(|n| *n > 0));
        assert_eq!(text(p, 1, 0, 0), b"GRID");
        assert_eq!(text(p, 1, 0, 1), b"LLN0");
        assert_eq!(text(p, 1, 0, 2), b"logger");
        assert_eq!(text(p, 1, 0, 3), b"GRID/LLN0$values");
        let original = [text(p, 2, 0, 0), text(p, 2, 0, 1), text(p, 2, 0, 2)];
        let mut runtime = Runtime::new(p);
        if native {
            crate::producer_seed::install_plain_model(
                p,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                configuration(),
                7001,
            );
        } else {
            assert_eq!(runtime.initialize(p, configuration(), 1024), 0);
        }
        let mut journal = Journal::new(p, 0);
        let source = crate::producer_seed::Log::new(p, 0, 801);
        if native {
            crate::producer_seed::install_set(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                source.seed().data_set,
            );
        }
        if native {
            assert_eq!(
                crate::no_allocator(|| unsafe {
                    openiec61850_arena_journal_seed_init(
                        source.journal.seed(),
                        config(),
                        journal.memory.as_mut_ptr().cast(),
                        journal.layout.journal.bytes,
                        journal.source.as_mut_ptr().cast(),
                        journal.layout.source_bytes,
                    )
                }),
                0
            );
        } else {
            assert_eq!(journal.init(p, 0, 801), 0);
        }

        let mut log = Log::new(p);
        let mut tracked_layout = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            unsafe { openiec61850_arena_scl_log_source_layout(&raw mut tracked_layout) },
            0
        );
        let mut tracked = poisoned(tracked_layout.bytes);
        let owner = OpenIec61850ArenaSclLogInstance {
            model: runtime.model.as_mut_ptr().cast(),
            model_length: runtime.model_length,
            journal: journal.memory.as_mut_ptr().cast(),
            journal_length: journal.layout.journal.bytes,
            journal_source: journal.source.as_ptr().cast(),
            journal_source_length: journal.layout.source_bytes,
            control: log.control.as_mut_ptr().cast(),
            control_length: log.layout.control.bytes,
            service: log.service.as_mut_ptr().cast(),
            service_length: log.layout.service.bytes,
            catalog: log.catalog.as_mut_ptr().cast(),
            catalog_length: log.layout.catalog.bytes,
        };
        if native {
            let mut queried = OpenIec61850ArenaSclLogLayout::default();
            assert_eq!(
                crate::no_allocator(|| unsafe {
                    openiec61850_arena_log_seed_layout(
                        source.seed(),
                        log_config(),
                        1,
                        &raw mut queried,
                    )
                }),
                0
            );
            assert_eq!(queried.schema_bytes, log.layout.schema_bytes);
            assert_eq!(
                crate::no_allocator(|| unsafe {
                    openiec61850_arena_log_seed_init(
                        source.seed(),
                        log_config(),
                        1,
                        owner,
                        901,
                        tracked.as_mut_ptr().cast(),
                        tracked_layout.bytes,
                        log.schemas.as_mut_ptr().cast(),
                        log.layout.schema_bytes,
                    )
                }),
                0
            );
            assert_eq!(
                unsafe {
                    openiec61850_arena_scl_log_check(
                        tracked.as_ptr().cast(),
                        tracked_layout.bytes,
                        owner,
                        graph,
                    )
                },
                6
            );
        } else {
            assert_eq!(
                log.init(p, &mut runtime, &mut journal, log.layout.schema_bytes),
                0
            );
        }
        drop(source);
        let raw = unsafe {
            core::slice::from_raw_parts(log.schemas.as_ptr().cast::<u8>(), log.layout.schema_bytes)
        };
        assert!(raw.iter().all(|v| *v == 0));
        unsafe {
            openiec61850_scl_caller_plan_destroy(p);
            openiec61850_scl_engineering_destroy(graph);
        }
        assert_eq!(journal.check(ptr::null()), 0);
        for (field, expected) in original.iter().enumerate() {
            let mut out = [0; 256];
            let mut n = 999;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_journal_source_text(
                        journal.source.as_ptr().cast(),
                        journal.layout.source_bytes,
                        field,
                        out.as_mut_ptr(),
                        out.len(),
                        &raw mut n,
                    )
                }),
                0
            );
            assert_eq!(&out[..n], expected);
        }
        let mut state = OpenIec61850ArenaLogState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_state(
                    log.control.as_mut_ptr().cast(),
                    log.layout.control.bytes,
                    &raw mut state,
                )
            }),
            0
        );
        assert_eq!((state.enabled, state.members, state.entries), (0, 1, 0));
        assert_eq!(state.triggers, li.trigger_options);
        let mut schedule = OpenIec61850ArenaLogSchedule::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_schedule(
                    log.control.as_mut_ptr().cast(),
                    log.layout.control.bytes,
                    &raw mut schedule,
                )
            }),
            0
        );
        assert_eq!((schedule.period, schedule.armed), (100, 0));
        if native {
            assert_eq!(
                crate::no_allocator(|| unsafe {
                    openiec61850_arena_scl_log_check(
                        tracked.as_ptr().cast(),
                        tracked_layout.bytes,
                        owner,
                        ptr::null(),
                    )
                }),
                0
            );
            assert_eq!(
                crate::no_allocator(|| unsafe {
                    openiec61850_arena_scl_log_source_deinit(
                        tracked.as_mut_ptr().cast(),
                        tracked_layout.bytes,
                    )
                }),
                0
            );
        }
        log.clear();
        journal.clear();
        if native {
            assert_eq!(
                unsafe {
                    openiec61850_arena_model_deinit(
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                    )
                },
                0
            );
        } else {
            runtime.clear();
        }
    }
}
#[test]
fn journal_source_and_log_startup_reject_foreign_artifacts_short_scratch_and_aliases_before_retry()
{
    let g = graph(producer_source());
    let foreign = graph(producer_source());
    let p = plan(g);
    let other = plan(g);
    let mut runtime = Runtime::new(p);
    assert_eq!(runtime.initialize(p, configuration(), 1024), 0);
    let mut j = Journal::new(p, 0);
    assert_eq!(j.init(p, 0, 0), 1);
    assert_eq!(j.memory[0].to_ne_bytes()[..8], [0; 8]);
    assert_eq!(j.init(p, 0, 802), 0);
    assert_eq!(j.init(p, 0, 803), 6);
    assert_eq!(j.check(g), 0);
    assert_eq!(j.check(foreign), 6);
    let mut l = Log::new(p);
    let bytes = l.layout.schema_bytes;
    assert_eq!(l.init(other, &mut runtime, &mut j, bytes), 6);
    assert_eq!(l.init(p, &mut runtime, &mut j, bytes - 1), 4);
    for v in [&l.control, &l.service, &l.catalog] {
        assert_eq!(v[0].to_ne_bytes()[..8], [0; 8]);
    }
    let mut untouched = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_log_text(p, 1, 0, 0, p.cast(), 8, &raw mut untouched)
        }),
        1
    );
    assert_eq!(untouched, 999);
    assert_eq!(l.init(p, &mut runtime, &mut j, bytes), 0);
    assert_eq!(l.init(p, &mut runtime, &mut j, bytes), 6);
    l.clear();
    j.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(p);
        openiec61850_scl_caller_plan_destroy(other);
        openiec61850_scl_engineering_destroy(g);
        openiec61850_scl_engineering_destroy(foreign);
    }
}
#[test]
fn fresh_log_uses_current_static_identity_after_identical_definition_replacement() {
    let engineering = graph(producer_source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut history = Journal::new(artifact, 0);
    assert_eq!(history.init(artifact, 0, 804), 0);
    replace_original_definition(&mut runtime, artifact);
    let mut log = Log::new(artifact);
    assert_eq!(runtime.check(engineering), 6);
    assert_eq!(
        log.init(
            artifact,
            &mut runtime,
            &mut history,
            log.layout.schema_bytes
        ),
        0
    );
    assert_eq!(history.check(engineering), 0);
    log.clear();
    history.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}

#[test]
fn hosted_log_starts_with_restored_original_journal() {
    let g = graph(producer_source());
    let p = plan(g);
    let mut runtime = Runtime::new(p);
    assert_eq!(runtime.initialize(p, configuration(), 1024), 0);
    let mut journal = Journal::new(p, 0);
    let entry = [
        0x30, 22, 0x80, 2, b'i', b'd', 0xa1, 2, 0x30, 0, 0xa2, 12, 0x80, 6, 0, 0, 0, 1, 0, 0, 0xa2,
        2, 0xa1, 0,
    ];
    let record = OpenIec61850ArenaJournalCheckpointRecord {
        encoded: span(&entry),
        time_key: 1,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_journal_restore(
                p,
                0,
                config(),
                806,
                journal.memory.as_mut_ptr().cast(),
                journal.layout.journal.bytes,
                journal.source.as_mut_ptr().cast(),
                journal.layout.source_bytes,
                OpenIec61850ArenaJournalSeedHistory {
                    records: &raw const record,
                    count: 1,
                    retained_from: 7,
                    next_position: 8,
                },
            )
        }),
        0
    );
    assert_eq!(journal.check(g), 0);
    let mut log = Log::new(p);
    let foreign_plan = plan(g);
    assert_eq!(
        log.init(
            foreign_plan,
            &mut runtime,
            &mut journal,
            log.layout.schema_bytes
        ),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    unsafe { openiec61850_scl_caller_plan_destroy(foreign_plan) };
    assert_eq!(
        log.init(p, &mut runtime, &mut journal, log.layout.schema_bytes),
        0
    );
    log.clear();
    journal.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(p);
        openiec61850_scl_engineering_destroy(g);
    }
}

#[test]
fn direct_log_requires_the_actual_journal_lifetime_and_preserves_fresh_targets_on_refusal() {
    let g = graph(producer_source());
    let p = plan(g);
    let mut runtime = Runtime::new(p);
    assert_eq!(runtime.initialize(p, configuration(), 1024), 0);
    let source = crate::producer_seed::Log::new(p, 0, 801);
    let mut journal = Journal::new(p, 0);
    let entry = [
        0x30, 22, 0x80, 2, b'i', b'd', 0xa1, 2, 0x30, 0, 0xa2, 12, 0x80, 6, 0, 0, 0, 1, 0, 0, 0xa2,
        2, 0xa1, 0,
    ];
    let record = OpenIec61850ArenaJournalCheckpointRecord {
        encoded: span(&entry),
        time_key: 1,
    };
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_journal_seed_restore(
                source.journal.seed(),
                config(),
                journal.memory.as_mut_ptr().cast(),
                journal.layout.journal.bytes,
                journal.source.as_mut_ptr().cast(),
                journal.layout.source_bytes,
                OpenIec61850ArenaJournalSeedHistory {
                    records: &raw const record,
                    count: 1,
                    retained_from: 7,
                    next_position: 8,
                },
            )
        }),
        0
    );
    let mut log = Log::new(p);
    let mut l = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_scl_log_source_layout(&raw mut l) },
        0
    );
    let mut checkpoint = poisoned(l.bytes);
    let owner = OpenIec61850ArenaSclLogInstance {
        model: runtime.model.as_mut_ptr().cast(),
        model_length: runtime.model_length,
        journal: journal.memory.as_mut_ptr().cast(),
        journal_length: journal.layout.journal.bytes,
        journal_source: journal.source.as_ptr().cast(),
        journal_source_length: journal.layout.source_bytes,
        control: log.control.as_mut_ptr().cast(),
        control_length: log.layout.control.bytes,
        service: log.service.as_mut_ptr().cast(),
        service_length: log.layout.service.bytes,
        catalog: log.catalog.as_mut_ptr().cast(),
        catalog_length: log.layout.catalog.bytes,
    };
    let point = checkpoint.as_mut_ptr().cast();
    let scratch = log.schemas.as_mut_ptr().cast();
    let call = |seed| {
        crate::no_allocator(|| unsafe {
            openiec61850_arena_log_seed_init(
                seed,
                log_config(),
                1,
                owner,
                901,
                point,
                l.bytes,
                scratch,
                log.layout.schema_bytes,
            )
        })
    };
    let mut wrong = source.seed();
    wrong.journal.namespace = 802;
    assert_eq!(call(wrong), 6);
    for memory in [&log.control, &log.service, &log.catalog, &checkpoint] {
        assert_eq!(memory[0].to_ne_bytes()[..8], [0; 8]);
    }
    assert_eq!(call(source.seed()), 0);
    {
        use openiec61850_mms::{journal::*, variable_access::ObjectName};
        let (mut connection, length) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut transport, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut transport, &mut upper, true);
        let mut driver = driver();
        connect_server(server, length, &mut driver, &mut peer, true);
        let seed = source.journal.seed();
        let domain = unsafe { core::slice::from_raw_parts(seed.domain.data, seed.domain.length) };
        let item = unsafe { core::slice::from_raw_parts(seed.item.data, seed.item.length) };
        let limits = JournalLimits::default();
        let mut request = [0; 128];
        let saved_time = [0, 0, 0, 1, 0, 0];
        let saved_cursor = BorrowedJournalCursor {
            time: &saved_time,
            entry_id: b"id",
        };
        for (invoke, after) in [(74, None), (75, Some(saved_cursor))] {
            let used = encode_read_journal_into(
                invoke,
                BorrowedJournalQuery {
                    name: ObjectName::DomainSpecific {
                        domain_id: domain,
                        item_id: item,
                    },
                    start: None,
                    stop: None,
                    variables: BorrowedJournalFilters::from_slice(&[]),
                    after,
                },
                limits,
                &mut request,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&request[..used]).unwrap();
            driver.backend.rx = drain(&mut peer, 1);
            until(server, length, &mut driver, 2);
            let journal = OpenIec61850ArenaJournalBinding {
                arena: owner.journal,
                length: owner.journal_length,
                record: OpenIec61850ArenaJournalRecordInput {
                    present: 0,
                    time_key: 0,
                    entry_id: OpenIec61850Bytes {
                        data: ptr::null(),
                        length: 0,
                    },
                    time: OpenIec61850Bytes {
                        data: ptr::null(),
                        length: 0,
                    },
                    tags: ptr::null(),
                    count: 0,
                },
                read: OpenIec61850ArenaJournalReadPolicy {
                    allow_read: 1,
                    time_key: None,
                    context: ptr::null_mut(),
                },
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_dispatch_logged_model(
                        server,
                        length,
                        1,
                        owner.model,
                        owner.model_length,
                        OpenIec61850ArenaModelPolicy {
                            association: 17,
                            permissions: 127,
                            ..Default::default()
                        },
                        journal,
                    )
                }),
                0
            );
            let mut wire = drain_server(server, length, &mut driver);
            let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
                panic!("expected restored ReadJournal response");
            };
            let (invoke, page) = decode_read_journal_borrowed(reply, limits).unwrap();
            assert_eq!(invoke, if after.is_some() { 75 } else { 74 });
            assert!(!page.more_follows);
            if after.is_some() {
                assert!(page.entries.is_empty());
            } else {
                assert_eq!(page.entries.len(), 1);
                assert_eq!(page.entries.iter().next().unwrap().cursor, saved_cursor);
            }
        }
    }
    drop(source);
    assert_eq!(
        unsafe { openiec61850_arena_scl_log_check(point, l.bytes, owner, g) },
        6
    );
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_scl_log_check(point, l.bytes, owner, ptr::null())
        }),
        0
    );
    assert_eq!(
        crate::no_allocator(|| unsafe { openiec61850_arena_scl_log_source_deinit(point, l.bytes) }),
        0
    );
    log.clear();
    journal.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(p);
        openiec61850_scl_engineering_destroy(g);
    }
}
