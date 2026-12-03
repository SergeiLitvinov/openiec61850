//! Current original CO/SGCB/report/catalog/history graph lent to an independent TCP peer.
use super::*;
#[path = "live_graph.rs"]
mod live;
pub(super) use live::prepare as prepare_live;
struct Graph {
    report_work: Vec<u128>,
    report_length: usize,
    reports: Vec<OpenIec61850ArenaIedReportEndpoint>,
    live: Option<live::Live>,
    journal_checkpoint_source: Option<(*const OpenIec61850SclCallerPlan, *mut c_void, usize)>,
    journal_restores: usize,
    log_work: Vec<u128>,
    log_length: usize,
    logs: [OpenIec61850ArenaLcbJournal; 1],
    catalogs: [OpenIec61850ArenaLcbCatalog; 1],
    catalog_inputs: [OpenIec61850ArenaLcbDestinationInput; 1],
    controls: *mut c_void,
    controls_length: usize,
    model: *mut c_void,
    model_length: usize,
    control_calls: usize,
    control_completed: bool,
    delivered: usize,
    connection_delivered: usize,
    polled_tail: bool,
    polled_after_purge: bool,
}
unsafe extern "C" fn time_key(
    _: *mut c_void,
    time: *const u8,
    length: usize,
    output: *mut u64,
) -> i32 {
    if length != 6 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let bytes = unsafe { core::slice::from_raw_parts(time, length) };
    let milliseconds = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    if milliseconds >= 86_400_000 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let days = u16::from_be_bytes(bytes[4..].try_into().unwrap());
    unsafe {
        output.write(u64::from(days) * 86_400_000 + u64::from(milliseconds));
    }
    0
}
unsafe extern "C" fn operate(
    context: *mut c_void,
    operation: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    let count = unsafe { &mut *context.cast::<usize>() };
    let operation = unsafe { &*operation };
    assert_eq!(
        (
            operation.operation.association,
            operation.operation.association_generation,
            operation.operation.origin_category,
            operation.operation.control_number
        ),
        (17, 5, 3, 40)
    );
    assert_eq!(
        openiec61850_mms::data::decode_data_borrowed(unsafe {
            core::slice::from_raw_parts(
                operation.operation.value.data,
                operation.operation.value.length,
            )
        })
        .unwrap(),
        openiec61850_mms::data::BorrowedData::Boolean(true)
    );
    assert_eq!(
        unsafe { core::slice::from_raw_parts(operation.domain.data, operation.domain.length) },
        b"GRID"
    );
    assert_eq!(
        unsafe { core::slice::from_raw_parts(operation.item.data, operation.item.length) },
        b"PCSWI2$CO$Pos$Oper"
    );
    *count += 1;
    0
}
#[allow(
    clippy::too_many_arguments,
    reason = "every original independently owned graph component is explicit"
)]
pub(super) fn run(
    owners: &mut services::Services,
    runtime: &mut Runtime,
    report: &mut Report,
    source: &report_source::Refresh,
    history: OpenIec61850ArenaBrcbHistoryRef,
    log: OpenIec61850ArenaLcbEndpoint,
    catalog: OpenIec61850ArenaLcbCatalog,
    fragmented: bool,
    live: Option<live::Live>,
    journal_plan: Option<(*const OpenIec61850SclCallerPlan, *mut c_void, usize)>,
) {
    let rc = OpenIec61850ArenaIedReportsWorkspaceConfig {
        maximum_reports: if live.is_some() { 2 } else { 1 },
        maximum_members: 32,
    };
    let mut rl = OpenIec61850ArenaServerIedWorkspaceLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_ied_reports_workspace_layout(rc, &raw mut rl) }),
        0
    );
    let mut report_work = vec![0u128; rl.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_ied_reports_workspace_init(
                report_work.as_mut_ptr().cast(),
                rl.bytes,
                rc,
            )
        }),
        0
    );
    let lc = OpenIec61850ArenaLcbGroupConfig {
        maximum_controls: 1,
        maximum_streams: 0,
        maximum_batch: 16,
        maximum_model_rows: 0,
        maximum_value_bytes: 1024,
    };
    let mut ll = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_ied_group_layout(lc, 1, 128, &raw mut ll) }),
        0
    );
    let mut log_work = vec![0u128; ll.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_ied_group_init(
                log_work.as_mut_ptr().cast(),
                ll.bytes,
                lc,
                1,
                128,
            )
        }),
        0
    );
    let (source, source_length) = source.receipt();
    let mut input = unsafe { *catalog.inputs };
    input.journal.read.time_key = Some(time_key);
    let mut graph = Graph {
        report_work,
        report_length: rl.bytes,
        log_work,
        log_length: ll.bytes,
        reports: vec![OpenIec61850ArenaIedReportEndpoint {
            rcb: report.memory.as_mut_ptr().cast(),
            rcb_length: report.length,
            source,
            source_length,
            permissions: 31,
            history,
            principal: span(b"epoch-reader"),
        }],
        live,
        journal_checkpoint_source: journal_plan,
        journal_restores: 0,
        logs: [OpenIec61850ArenaLcbJournal {
            endpoint: log,
            journal: input.journal,
        }],
        catalogs: [catalog],
        catalog_inputs: [input],
        controls: owners.owners().controls,
        controls_length: owners.owners().controls_length,
        model: runtime.model.as_mut_ptr().cast(),
        model_length: runtime.model_length,
        control_calls: 0,
        control_completed: false,
        delivered: 0,
        connection_delivered: 0,
        polled_tail: false,
        polled_after_purge: false,
    };
    if let Some(live) = &mut graph.live {
        graph.reports.push(live.endpoint());
    }
    graph.catalogs[0].inputs = graph.catalog_inputs.as_ptr();
    services::run_graph_peer(owners, runtime, fragmented, &mut graph);
    if let Some(live) = &mut graph.live {
        live.clear();
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_ied_reports_workspace_deinit(
                graph.report_work.as_mut_ptr().cast(),
                graph.report_length,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_deinit(
                graph.log_work.as_mut_ptr().cast(),
                graph.log_length,
            )
        }),
        0
    );
}
impl services::PeerGraph for Graph {
    fn reports(&self) -> OpenIec61850ArenaIedReports {
        OpenIec61850ArenaIedReports {
            workspace: self.report_work.as_ptr().cast_mut().cast(),
            workspace_length: self.report_length,
            endpoints: self.reports.as_ptr(),
            count: self.reports.len(),
        }
    }
    fn logs(&mut self) -> OpenIec61850ArenaIedLogs {
        if let Some(live) = &mut self.live {
            let input = live.journal_input(self.catalog_inputs[0]);
            self.catalog_inputs[0] = input;
            self.logs[0].journal = input.journal;
            self.logs[0].endpoint.log.events = input.events;
        }
        OpenIec61850ArenaIedLogs {
            group: OpenIec61850ArenaLcbGroup {
                arena: self.log_work.as_ptr().cast_mut().cast(),
                length: self.log_length,
                endpoints: self.logs.as_ptr(),
                count: 1,
                streams: ptr::null(),
                stream_count: 0,
            },
            catalogs: self.catalogs.as_ptr(),
        }
    }
    fn client_argument(&self) -> &'static str {
        if self.live.is_some() {
            "--live-graph"
        } else {
            "--graph"
        }
    }
    fn connected(&mut self, association: OpenIec61850ArenaServerRcbAssociation) {
        self.logs[0].endpoint.policy.association = association;
        self.connection_delivered = 0;
    }
    fn control_policy(
        &mut self,
        association: OpenIec61850ArenaServerRcbAssociation,
    ) -> OpenIec61850ArenaServerControlGroupPolicy {
        OpenIec61850ArenaServerControlGroupPolicy {
            association,
            permissions: 31,
            member_error: 3,
            context: ptr::from_mut(&mut self.control_calls).cast(),
            operate: Some(operate),
            activation_time: None,
        }
    }
    fn idle(
        &mut self,
        server: *mut c_void,
        length: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
    ) {
        if self.control_calls == 1 && !self.control_completed {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_group_complete(
                        self.controls,
                        self.controls_length,
                        self.model,
                        self.model_length,
                        0,
                        association,
                        40,
                        1,
                        0,
                    )
                }),
                0
            );
            self.control_completed = true;
        }
        let mut index = usize::MAX;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_queue_information(
                    self.controls,
                    self.controls_length,
                    server,
                    length,
                    association,
                    2,
                    &raw mut index,
                )
            }),
            0
        );
        if index != usize::MAX {
            return;
        }
        if let Some(live) = &mut self.live
            && live.idle(
                server,
                length,
                association,
                now,
                self.model,
                self.model_length,
            )
        {
            return;
        }
        let history = self.reports[0].history;
        let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(history, &raw mut info) }),
            0
        );
        if info.enabled == 0 || self.connection_delivered != 0 {
            return;
        }
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    self.reports[0].rcb,
                    self.reports[0].rcb_length,
                    &raw mut state,
                )
            }),
            0
        );
        let mut delivered = OpenIec61850ArenaBrcbDelivery::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_queue_brcb_history(
                    server,
                    length,
                    now,
                    history,
                    association,
                    u16::from_be_bytes(state.options),
                    &raw mut delivered,
                )
            }),
            0
        );
        if delivered.present != 0 {
            assert_eq!(
                delivered.entry_id,
                (11u64 + u64::try_from(self.delivered).unwrap()).to_be_bytes()
            );
            self.delivered += 1;
            self.connection_delivered += 1;
        } else if self.delivered == 2 {
            self.polled_tail |= info.records == 2;
            self.polled_after_purge |= info.records == 0;
        }
    }
    fn disconnected(&mut self, association: OpenIec61850ArenaServerRcbAssociation, now: u64) {
        if let Some(live) = &mut self.live {
            live.disconnect(association, now);
        }
        if let Some((plan, source, source_length)) = self.journal_checkpoint_source
            && self.journal_restores < 2
        {
            let binding = self.catalog_inputs[0].journal;
            let (arena, length) = (binding.arena, binding.length);
            let mut bounds = OpenIec61850ArenaJournalCheckpointBounds::default();
            let mut records = [OpenIec61850ArenaJournalCheckpointRecord {
                encoded: span(&[]),
                time_key: 0,
            }; 2];
            let mut bytes = [[0; 512]; 2];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_journal_store_checkpoint_bounds(
                        arena,
                        length,
                        &raw mut bounds,
                    )
                }),
                0
            );
            let count = self.journal_restores + 1;
            assert_eq!(bounds.next_position - bounds.retained_from, count as u64);
            for (index, (record, buffer)) in
                records.iter_mut().zip(&mut bytes).take(count).enumerate()
            {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_journal_store_copy_record(
                            arena,
                            length,
                            bounds.retained_from + index as u64,
                            buffer.as_mut_ptr(),
                            buffer.len(),
                            record,
                        )
                    }),
                    0
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_journal_source_deinit(source, source_length)
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(arena, length) }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_journal_restore(
                        plan,
                        0,
                        config(),
                        20_002,
                        arena,
                        length,
                        source,
                        source_length,
                        OpenIec61850ArenaJournalSeedHistory {
                            records: records.as_ptr(),
                            count,
                            retained_from: bounds.retained_from,
                            next_position: bounds.next_position,
                        },
                    )
                }),
                0
            );
            self.journal_restores += 1;
            println!("NATIVE JOURNAL CHECKPOINT RESTORED records={count}");
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_history_disconnect(
                    self.reports[0].rcb,
                    self.reports[0].rcb_length,
                    self.reports[0].history,
                    span(b"epoch-reader"),
                    association,
                    now,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_disconnect(
                    self.controls,
                    self.controls_length,
                    association,
                )
            }),
            0
        );
    }
    fn finish(&self, profile: &str) {
        assert_eq!((self.control_calls, self.delivered), (1, 2));
        assert!(self.control_completed);
        let mut history = OpenIec61850ArenaBrcbHistoryInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_brcb_history_inspect(self.reports[0].history, &raw mut history)
            }),
            0
        );
        assert_eq!((history.records, history.lost, history.enabled), (0, 0, 0));
        assert!(self.polled_tail && self.polled_after_purge);
        if let Some(live) = &self.live {
            live.finish(profile);
        }
        println!("NATIVE SERVICE GRAPH PASS profile={profile} publications=2 controls=1 reports=2");
    }
}
