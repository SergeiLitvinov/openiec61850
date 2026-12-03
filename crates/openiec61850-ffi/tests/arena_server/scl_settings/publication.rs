//! Actual SG binding publication, physical refusal and exclusive original report owners.
use super::*;

struct Publication {
    rcb: Vec<u128>,
    rcb_length: usize,
    events: Vec<u128>,
    events_length: usize,
    frame: Vec<u128>,
    frame_length: usize,
}
impl Publication {
    fn new(batch: usize, event_bytes: usize) -> Self {
        let c = OpenIec61850ArenaServerRcbConfig {
            class_: 1,
            members: 1,
            maximum_value_bytes: 128,
            maximum_attributes: 16,
            maximum_pdu: 1024,
            maximum_depth: 8,
            maximum_nodes: 64,
            buffer_time_ms: 1,
            integrity_period_ms: 0,
            trigger_options: 0x40,
            options: [0, 0],
            sequence: 0,
            configuration_revision: 1,
        };
        let mut l = OpenIec61850ArenaServerRcbLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_layout(c, &raw mut l) }),
            0
        );
        let mut rcb = vec![0u128; l.bytes.div_ceil(16)];
        let binding = OpenIec61850ArenaServerRcbBinding {
            domain: span(b"GRID"),
            logical_node: span(b"LLN0"),
            name: span(b"settings"),
            report_id: span(b"settings"),
            data_set: span(b"GRID/settings"),
        };
        let member = OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(b"GRID/LLN0$SG$Setting$setVal"),
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_init(
                    rcb.as_mut_ptr().cast(),
                    l.bytes,
                    c,
                    binding,
                    &raw const member,
                    1,
                )
            }),
            0
        );
        let enable = OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    rcb.as_mut_ptr().cast(),
                    l.bytes,
                    owner(1),
                    0,
                    &raw const enable,
                    1,
                )
            }),
            0
        );
        let e = OpenIec61850ArenaEventConfig {
            maximum_members: 1,
            maximum_value_bytes: event_bytes,
            maximum_fields: 16,
            maximum_depth: 8,
            maximum_nodes: 64,
            maximum_work: 4096,
            allow_branch_structure: 0,
        };
        let mut el = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_events_layout(e, &raw mut el) }),
            0
        );
        let mut events = vec![0u128; el.bytes.div_ceil(16)];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_init(events.as_mut_ptr().cast(), el.bytes, e)
            }),
            0
        );
        let g = OpenIec61850ArenaLcbGroupConfig {
            maximum_controls: 1,
            maximum_streams: 2,
            maximum_batch: batch,
            maximum_model_rows: 0,
            maximum_value_bytes: 256,
        };
        let mut gl = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_lcb_group_layout(g, &raw mut gl) }),
            0
        );
        let mut frame = vec![0u128; gl.bytes.div_ceil(16)];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_group_init(frame.as_mut_ptr().cast(), gl.bytes, g)
            }),
            0
        );
        Self {
            rcb,
            rcb_length: l.bytes,
            events,
            events_length: el.bytes,
            frame,
            frame_length: gl.bytes,
        }
    }
    fn stream(
        &mut self,
        mapping: &[OpenIec61850ArenaEventBinding],
    ) -> OpenIec61850ArenaEventStream {
        OpenIec61850ArenaEventStream {
            arena: self.rcb.as_mut_ptr().cast(),
            length: self.rcb_length,
            events: OpenIec61850ArenaEventStaging {
                arena: self.events.as_mut_ptr().cast(),
                length: self.events_length,
                bindings: mapping.as_ptr(),
                count: mapping.len(),
            },
        }
    }
    fn group(&mut self, streams: &[OpenIec61850ArenaEventStream]) -> OpenIec61850ArenaLcbGroup {
        OpenIec61850ArenaLcbGroup {
            arena: self.frame.as_mut_ptr().cast(),
            length: self.frame_length,
            endpoints: ptr::null(),
            count: 0,
            streams: streams.as_ptr(),
            stream_count: streams.len(),
        }
    }
    fn pending(&mut self) -> usize {
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    self.rcb.as_mut_ptr().cast(),
                    self.rcb_length,
                    &raw mut state,
                )
            }),
            0
        );
        state.pending_members
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_group_deinit(
                    self.frame.as_mut_ptr().cast(),
                    self.frame_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(
                    self.events.as_mut_ptr().cast(),
                    self.events_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(self.rcb.as_mut_ptr().cast(), self.rcb_length)
            }),
            0
        );
    }
}
fn mapping() -> [OpenIec61850ArenaEventBinding; 1] {
    [OpenIec61850ArenaEventBinding {
        member: OpenIec61850ArenaCandidateReportMember {
            index: 0,
            source: 0,
            alternate_access: span(&[]),
            has_reference: 0,
            reference: span(&[]),
            has_reason: 0,
            reason: 0,
        },
        declaration: 0x40,
        updated: 1,
    }]
}
struct Log {
    publication: Publication,
    service: Vec<u128>,
    service_length: usize,
    control: Vec<u128>,
    control_length: usize,
    journal: Vec<u128>,
    journal_length: usize,
}
impl Log {
    fn new(name: &'static [u8]) -> Self {
        let mut publication = Publication::new(3, 128);
        let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_lcb_service_layout(16, &raw mut layout) }),
            0
        );
        let mut service = vec![0u128; layout.bytes.div_ceil(16)];
        let service_length = layout.bytes;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_service_init(service.as_mut_ptr().cast(), service_length, 16)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_log_control_layout(&raw mut layout) }),
            0
        );
        let mut control = vec![0u128; layout.bytes.div_ceil(16)];
        let control_length = layout.bytes;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_init(
                    control.as_mut_ptr().cast(),
                    control_length,
                    1,
                    0x40,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_configure(
                    control.as_mut_ptr().cast(),
                    control_length,
                    0,
                    1,
                    0x40,
                )
            }),
            0
        );
        let config = OpenIec61850ArenaJournalStoreConfig {
            maximum_records: 2,
            maximum_record_bytes: 512,
            maximum_total_bytes: 1024,
            maximum_pdu: 1024,
            maximum_value_bytes: 128,
            maximum_depth: 8,
            maximum_nodes: 64,
            page: OpenIec61850ArenaJournalConfig {
                encoding: 0,
                maximum_entries: 1,
                maximum_variables: 3,
                maximum_entry_id: 16,
                maximum_text: 64,
            },
        };
        let mut jl = OpenIec61850ArenaJournalStoreLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_journal_store_layout(config, &raw mut jl) }),
            0
        );
        let mut journal = vec![0u128; jl.bytes.div_ceil(16)];
        let journal_name = OpenIec61850ArenaListName {
            scope: 2,
            domain: b"GRID".as_ptr(),
            domain_length: 4,
            item: name.as_ptr(),
            item_length: name.len(),
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_init(
                    journal.as_mut_ptr().cast(),
                    jl.bytes,
                    config,
                    journal_name,
                    0,
                )
            }),
            0
        );
        // Both LCB producers use the same source ordering as SGCB activation, without unrelated ST aliases.
        assert_eq!(publication.pending(), 0);
        Self {
            publication,
            service,
            service_length,
            control,
            control_length,
            journal,
            journal_length: jl.bytes,
        }
    }
    fn endpoint(
        &mut self,
        name: &'static [u8],
        reference: &'static [u8],
        bindings: &[OpenIec61850ArenaEventBinding],
        tags: &[OpenIec61850Bytes],
    ) -> OpenIec61850ArenaLcbJournal {
        let events = self.publication.stream(bindings).events;
        OpenIec61850ArenaLcbJournal {
            endpoint: OpenIec61850ArenaLcbEndpoint {
                arena: self.service.as_mut_ptr().cast(),
                length: self.service_length,
                log: OpenIec61850ArenaLogBinding {
                    arena: self.control.as_mut_ptr().cast(),
                    length: self.control_length,
                    events,
                },
                domain: span(b"GRID"),
                logical_node: span(b"LLN0"),
                name: span(name),
                data_set: span(b"GRID/settings"),
                log_reference: span(reference),
                policy: OpenIec61850ArenaServerRcbPolicy {
                    association: owner(1),
                    permissions: 7,
                    has_error: 1,
                    error_class: 7,
                    error_value: 3,
                },
            },
            journal: OpenIec61850ArenaJournalBinding {
                arena: self.journal.as_mut_ptr().cast(),
                length: self.journal_length,
                record: OpenIec61850ArenaJournalRecordInput {
                    present: 1,
                    time_key: 1,
                    entry_id: span(b"one"),
                    time: span(&[0, 0, 0, 1]),
                    tags: tags.as_ptr(),
                    count: tags.len(),
                },
                read: OpenIec61850ArenaJournalReadPolicy {
                    allow_read: 1,
                    time_key: None,
                    context: ptr::null_mut(),
                },
            },
        }
    }
    fn retained(&mut self) -> (u64, usize) {
        let mut state = OpenIec61850ArenaLogState::default();
        let (mut records, mut bytes) = (999, 999);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_state(
                    self.control.as_mut_ptr().cast(),
                    self.control_length,
                    &raw mut state,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_usage(
                    self.journal.as_mut_ptr().cast(),
                    self.journal_length,
                    &raw mut records,
                    &raw mut bytes,
                )
            }),
            0
        );
        (state.entries, records)
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_service_deinit(
                    self.service.as_mut_ptr().cast(),
                    self.service_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_deinit(
                    self.control.as_mut_ptr().cast(),
                    self.control_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(
                    self.journal.as_mut_ptr().cast(),
                    self.journal_length,
                )
            }),
            0
        );
        self.publication.clear();
    }
}
fn activate_publication(
    settings: &mut Settings,
    callback: &mut Activation,
    publication: OpenIec61850ArenaLcbGroup,
) -> i32 {
    no_alloc(|| unsafe {
        openiec61850_arena_scl_setting_activate_publication(
            settings.pointer(),
            settings.length,
            1,
            5,
            span(&[1, 2, 3, 4, 5, 6, 7, 0x60]),
            OpenIec61850ArenaModelPolicy {
                association: 17,
                permissions: 127,
                ..Default::default()
            },
            publication,
            ptr::null(),
            Some(activate),
            ptr::from_mut(callback).cast(),
        )
    })
}
#[test]
fn native_sgcb_publication_preflights_all_report_owners_and_refusal_releases_every_gate() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
    let mut a = Publication::new(3, 128);
    let mut b = Publication::new(3, 128);
    let bindings = mapping();
    let streams = [a.stream(&bindings), b.stream(&bindings)];
    let group = a.group(&streams);
    let before = process_values(&mut runtime, 1);
    let mut callback = Activation {
        refuse: 9,
        ..Default::default()
    };
    assert_eq!(activate_publication(&mut settings, &mut callback, group), 6);
    assert_eq!((callback.calls, a.pending(), b.pending()), (1, 0, 0));
    assert_eq!(process_values(&mut runtime, 1), before);
    assert_eq!(settings.inspect(5).active_group, 2);
    callback.refuse = 0;
    assert_eq!(activate_publication(&mut settings, &mut callback, group), 0);
    assert_eq!(
        (callback.calls, callback.values[0], a.pending(), b.pending()),
        (2, 11, 1, 1)
    );
    assert_eq!(
        process_values(&mut runtime, 1),
        vec![encoded(&Data::Integer(11))]
    );
    assert_eq!(settings.inspect(5).active_group, 1);
    b.clear();
    a.clear();
    settings.clear();
    runtime.clear();
}
#[test]
fn native_sgcb_publication_rejects_aliases_and_complete_assignment_quota_before_actuation() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    let mut callback = Activation::default();
    let mut small = Publication::new(2, 128);
    let bindings = mapping();
    let streams = [small.stream(&bindings)];
    let group = small.group(&streams);
    assert_eq!(activate_publication(&mut settings, &mut callback, group), 4);
    assert_eq!((callback.calls, small.pending()), (0, 0));
    small.clear();
    let mut good = Publication::new(3, 128);
    let stream = good.stream(&bindings);
    let mut short = Publication::new(3, 2);
    let late = [stream, short.stream(&bindings)];
    let late_group = good.group(&late);
    assert_eq!(
        activate_publication(&mut settings, &mut callback, late_group),
        6
    );
    assert_eq!((callback.calls, good.pending(), short.pending()), (0, 0, 0));
    short.clear();
    let duplicates = [stream, stream];
    let bad = good.group(&duplicates);
    assert_eq!(activate_publication(&mut settings, &mut callback, bad), 1);
    let streams = [stream];
    let valid = good.group(&streams);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_activate_publication(
                settings.pointer(),
                settings.length,
                1,
                5,
                span(&[1, 2, 3, 4, 5, 6, 7, 0x60]),
                OpenIec61850ArenaModelPolicy {
                    association: 17,
                    permissions: 127,
                    ..Default::default()
                },
                valid,
                ptr::null(),
                Some(activate),
                runtime.model.as_mut_ptr().cast(),
            )
        }),
        1
    );
    assert_eq!(callback.calls, 0);
    assert_eq!(activate_publication(&mut settings, &mut callback, valid), 0);
    assert_eq!((callback.calls, good.pending()), (1, 1));
    good.clear();
    settings.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
#[test]
fn native_sgcb_publication_late_journal_refusal_preserves_model_reports_and_both_histories() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    let mut report = Publication::new(3, 128);
    let mut first = Log::new(b"first");
    let mut second = Log::new(b"second");
    let bindings = mapping();
    let tags = [
        span(b"GRID/LLN0$SG$Setting$setVal"),
        span(b"GRID/LLN0$SP$SGCB$ActSG"),
        span(b"GRID/LLN0$SP$SGCB$LActTm"),
    ];
    let mut endpoints = [
        first.endpoint(b"first", b"GRID/first", &bindings, &tags),
        second.endpoint(b"second", b"GRID/second", &bindings, &tags),
    ];
    // Query a frame for both original LCB/journal owners, not just the report-only profile.
    let c = OpenIec61850ArenaLcbGroupConfig {
        maximum_controls: 2,
        maximum_streams: 1,
        maximum_batch: 3,
        maximum_model_rows: 0,
        maximum_value_bytes: 256,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_group_layout(c, &raw mut layout) }),
        0
    );
    let mut frame = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_init(frame.as_mut_ptr().cast(), layout.bytes, c)
        }),
        0
    );
    let streams = [report.stream(&bindings)];
    let group = OpenIec61850ArenaLcbGroup {
        arena: frame.as_mut_ptr().cast(),
        length: layout.bytes,
        endpoints: endpoints.as_ptr(),
        count: 2,
        streams: streams.as_ptr(),
        stream_count: 1,
    };
    let mut callback = Activation::default();
    let before = process_values(&mut runtime, 1);
    endpoints[1].journal.record.entry_id = span(b"seventeen-bytes-id");
    assert_ne!(activate_publication(&mut settings, &mut callback, group), 0);
    assert_eq!(
        (
            callback.calls,
            report.pending(),
            first.retained(),
            second.retained()
        ),
        (0, 0, (0, 0), (0, 0))
    );
    assert_eq!(process_values(&mut runtime, 1), before);
    endpoints[1].journal.record.entry_id = span(b"one");
    let group = OpenIec61850ArenaLcbGroup {
        endpoints: endpoints.as_ptr(),
        ..group
    };
    callback.refuse = 9;
    assert_eq!(activate_publication(&mut settings, &mut callback, group), 6);
    assert_eq!(
        (
            callback.calls,
            report.pending(),
            first.retained(),
            second.retained()
        ),
        (1, 0, (0, 0), (0, 0))
    );
    callback.refuse = 0;
    assert_eq!(activate_publication(&mut settings, &mut callback, group), 0);
    assert_eq!(
        (
            callback.calls,
            report.pending(),
            first.retained(),
            second.retained()
        ),
        (2, 1, (1, 1), (1, 1))
    );
    assert_eq!(settings.inspect(5).active_group, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_deinit(frame.as_mut_ptr().cast(), layout.bytes)
        }),
        0
    );
    report.clear();
    first.clear();
    second.clear();
    settings.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
