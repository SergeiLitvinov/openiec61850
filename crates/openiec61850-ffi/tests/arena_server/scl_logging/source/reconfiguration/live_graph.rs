//! Fresh source-qualified URCB and original routed process-write journal in the published graph.
use super::*;
const MEMBERS: usize = 4;
pub(crate) struct Live {
    report: Report,
    snapshot: Vec<u128>,
    snapshot_length: usize,
    scheduler: Vec<u128>,
    scheduler_length: usize,
    events: Vec<u128>,
    event_length: usize,
    mappings: [OpenIec61850ArenaEventBinding; 1],
    identity: OpenIec61850ArenaNamedListIdentity,
    record_id: [u8; 8],
    record_time: [u8; 6],
    tags: [OpenIec61850Bytes; 1],
    journal: (*mut c_void, usize),
    generated: usize,
    sent: usize,
}
pub(crate) fn prepare(plan: *const OpenIec61850SclCallerPlan, runtime: &mut Runtime) -> Live {
    let config = OpenIec61850ArenaSclReportConfig {
        instance_namespace: 8891,
        maximum_value_bytes: 1024,
        maximum_attributes: 16,
        maximum_pdu: 4096,
        maximum_depth: 16,
        maximum_nodes: 1024,
    };
    let mut layout = OpenIec61850ArenaSclReportLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_capacity_layout(plan, 0, config, MEMBERS, &raw mut layout)
        }),
        0
    );
    assert_eq!(layout.members, MEMBERS);
    let (mut memory, mut source) = (poisoned(layout.rcb.bytes), poisoned(layout.source_bytes));
    let mut members = [OpenIec61850ArenaServerRcbMember {
        present: 0,
        reference: span(&[]),
    }; MEMBERS];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_capacity_init(
                plan,
                0,
                config,
                MEMBERS,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                memory.as_mut_ptr().cast(),
                layout.rcb.bytes,
                source.as_mut_ptr().cast(),
                layout.source_bytes,
                members.as_mut_ptr(),
                MEMBERS,
            )
        }),
        0
    );
    let mut q = crate::server_arena::outbox_api::queue_config(2);
    q.maximum_report_bytes = 4096;
    q.maximum_total_bytes = 8192;
    q.maximum_members = MEMBERS;
    q.maximum_fields = 32;
    q.maximum_depth = 16;
    q.maximum_nodes = 1024;
    q.maximum_value_bytes = 1024;
    let report = Report {
        memory,
        length: layout.rcb.bytes,
        source: Some((source, layout.source_bytes)),
        queue: crate::server_arena::outbox_api::new_queue(q, 8892, 1),
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    let name = OpenIec61850ArenaListName {
        scope: 2,
        domain: b"GRID".as_ptr(),
        domain_length: 4,
        item: b"LLN0$next".as_ptr(),
        item_length: 9,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                name,
                17,
                &raw mut identity,
            )
        }),
        0
    );
    let mut sl = OpenIec61850ArenaReportOutboxLayout::default();
    let sc = OpenIec61850ArenaCandidateReportConfig {
        maximum_reports: 1,
        maximum_members: MEMBERS,
        maximum_value_bytes: 1024,
        maximum_packet_bytes: 4096,
        maximum_data_set_members: MEMBERS,
        maximum_fields: 32,
        maximum_depth: 16,
        maximum_nodes: 1024,
        maximum_work: 4096,
        allow_branch_structure: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_layout(sc, &raw mut sl) }),
        0
    );
    let mut snapshot = vec![0u128; sl.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_init(snapshot.as_mut_ptr().cast(), sl.bytes, sc)
        }),
        0
    );
    let mut ql = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_layout(1, &raw mut ql) }),
        0
    );
    let mut scheduler = vec![0u128; ql.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_init(scheduler.as_mut_ptr().cast(), ql.bytes, 1)
        }),
        0
    );
    let mut el = OpenIec61850ArenaReportOutboxLayout::default();
    let ec = OpenIec61850ArenaEventConfig {
        maximum_members: MEMBERS,
        maximum_value_bytes: 1024,
        maximum_fields: 32,
        maximum_depth: 16,
        maximum_nodes: 1024,
        maximum_work: 4096,
        allow_branch_structure: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(ec, &raw mut el) }),
        0
    );
    let mut events = vec![0u128; el.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_init(events.as_mut_ptr().cast(), el.bytes, ec)
        }),
        0
    );
    Live {
        report,
        snapshot,
        snapshot_length: sl.bytes,
        scheduler,
        scheduler_length: ql.bytes,
        events,
        event_length: el.bytes,
        identity,
        mappings: [OpenIec61850ArenaEventBinding {
            member: OpenIec61850ArenaCandidateReportMember {
                index: 2,
                source: 0,
                alternate_access: span(&[]),
                has_reference: 1,
                has_reason: 0,
                reference: span(b"GRID/LLN0$ST$Mod$fresh"),
                reason: 0,
            },
            declaration: 0x40,
            updated: 1,
        }],
        record_id: [0; 8],
        record_time: [0; 6],
        tags: [span(b"fresh")],
        journal: (ptr::null_mut(), 0),
        generated: 0,
        sent: 0,
    }
}
impl Live {
    pub(super) fn endpoint(&mut self) -> OpenIec61850ArenaIedReportEndpoint {
        let (source, source_length) = self.report.source.as_ref().unwrap();
        OpenIec61850ArenaIedReportEndpoint {
            rcb: self.report.memory.as_mut_ptr().cast(),
            rcb_length: self.report.length,
            source: source.as_ptr().cast(),
            source_length: *source_length,
            permissions: 31,
            history: OpenIec61850ArenaBrcbHistoryRef {
                arena: ptr::null_mut(),
                length: 0,
            },
            principal: span(&[]),
        }
    }
    pub(super) fn journal_input(
        &mut self,
        mut input: OpenIec61850ArenaLcbDestinationInput,
    ) -> OpenIec61850ArenaLcbDestinationInput {
        self.journal = (input.journal.arena, input.journal.length);
        let (mut records, mut bytes) = (0usize, 0usize);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_usage(
                    self.journal.0,
                    self.journal.1,
                    &raw mut records,
                    &raw mut bytes,
                )
            }),
            0
        );
        let time = 1000 + u32::try_from(records).unwrap();
        self.record_id = (1 + u64::try_from(records).unwrap()).to_be_bytes();
        self.record_time[..4].copy_from_slice(&time.to_be_bytes());
        input.journal.record = OpenIec61850ArenaJournalRecordInput {
            // After two records, exercise refusal before model commit when a new event has
            // no application record metadata. An equal Write still needs no journal entry.
            present: u32::from(records < 2),
            time_key: u64::from(time),
            entry_id: span(&self.record_id),
            time: span(&self.record_time),
            tags: self.tags.as_ptr(),
            count: 1,
        };
        if records >= 2 {
            input.journal.record = OpenIec61850ArenaJournalRecordInput {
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
            };
        }
        input.events = OpenIec61850ArenaEventStaging {
            arena: self.events.as_mut_ptr().cast(),
            length: self.event_length,
            bindings: self.mappings.as_ptr(),
            count: 1,
        };
        input
    }
    pub(super) fn idle(
        &mut self,
        server: *mut c_void,
        length: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
        model: *mut c_void,
        model_length: usize,
    ) -> bool {
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    self.report.memory.as_mut_ptr().cast(),
                    self.report.length,
                    &raw mut state,
                )
            }),
            0
        );
        if state.enabled != 0 {
            let plan = OpenIec61850ArenaSnapshotPlan {
                header: OpenIec61850ArenaCandidateReportHeader {
                    report_id: span(b"ignored"),
                    class_: 1,
                    options: [0; 2],
                    sequence: 0,
                    timestamp: span(if state.options[0] & 0x20 != 0 {
                        &[0, 0, 4, 210, 0, 1]
                    } else {
                        &[]
                    }),
                    data_set: span(&[]),
                    buffer_overflow: 0,
                    entry_id: span(&[]),
                    configuration_revision: 0,
                    subsequence: 0,
                    more_segments: 0,
                    member_count: MEMBERS,
                },
                members: ptr::null(),
                count: MEMBERS,
                reason: 0,
                not_before: now,
                deadline: now + 10_000,
            };
            let mut sampled = OpenIec61850ArenaServerRcbSample::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_sample_named_snapshot(
                        self.report.memory.as_mut_ptr().cast(),
                        self.report.length,
                        association,
                        now,
                        model,
                        model_length,
                        OpenIec61850ArenaNamedSnapshotPublication {
                            identity: self.identity,
                            publication: OpenIec61850ArenaSnapshotPublication {
                                arena: self.snapshot.as_mut_ptr().cast(),
                                length: self.snapshot_length,
                                outbox: self.report.queue.region(),
                                plans: &raw const plan,
                                count: 1,
                            },
                        },
                        &raw mut sampled,
                    )
                }),
                0
            );
            if sampled.kind != 0 {
                assert_eq!(sampled.kind, 1);
                assert_eq!(sampled.reason, 4);
                self.generated += 1;
            }
        }
        let queue = self.report.queue.region();
        let mut scheduled = OpenIec61850ArenaReportSchedule::default();
        let status = no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                self.scheduler.as_mut_ptr().cast(),
                self.scheduler_length,
                server,
                length,
                now,
                &raw const queue,
                1,
                &raw mut scheduled,
            )
        });
        assert!(
            status == 0
                || (matches!(
                    status,
                    OPENIEC61850_STATUS_RESOURCE_LIMIT | OPENIEC61850_STATUS_INVALID_STATE
                ) && scheduled.kind == 3)
        );
        if scheduled.kind == 1 {
            self.sent += 1;
        }
        assert_ne!(scheduled.kind, 2);
        scheduled.kind != 0
    }
    pub(super) fn disconnect(
        &mut self,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
    ) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_disconnect(
                    self.report.memory.as_mut_ptr().cast(),
                    self.report.length,
                    association,
                    now,
                )
            }),
            0
        );
    }
    pub(super) fn finish(&self, profile: &str) {
        assert_eq!((self.generated, self.sent), (2, 2));
        let (mut records, mut bytes) = (0usize, 0usize);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_usage(
                    self.journal.0,
                    self.journal.1,
                    &raw mut records,
                    &raw mut bytes,
                )
            }),
            0
        );
        assert_eq!(records, 2);
        assert!(bytes > 0);
        println!("NATIVE LIVE GRAPH PASS profile={profile} urcb=2 records=2");
    }
    pub(super) fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(
                    self.snapshot.as_mut_ptr().cast(),
                    self.snapshot_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_scheduler_deinit(
                    self.scheduler.as_mut_ptr().cast(),
                    self.scheduler_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(self.events.as_mut_ptr().cast(), self.event_length)
            }),
            0
        );
        self.report.clear();
    }
}
