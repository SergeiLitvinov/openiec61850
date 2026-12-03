//! Actual source-qualified URCB/BRCB owners, reserved members and two receipt generations.
use super::*;
pub(super) fn original(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    runtime: &mut Runtime,
) -> Report {
    let resources = OpenIec61850ArenaSclReportConfig {
        instance_namespace: 8803 + u64::try_from(index).unwrap(),
        maximum_value_bytes: 1024,
        maximum_attributes: 16,
        maximum_pdu: 4096,
        maximum_depth: 16,
        maximum_nodes: 1024,
    };
    let mut layout = OpenIec61850ArenaSclReportLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_capacity_layout(
                plan,
                index,
                resources,
                4,
                &raw mut layout,
            )
        }),
        0
    );
    assert_eq!(layout.members, 1);
    let (mut memory, mut source) = (poisoned(layout.rcb.bytes), poisoned(layout.source_bytes));
    let mut member = OpenIec61850ArenaServerRcbMember {
        present: 1,
        reference: span(b"???"),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_capacity_init(
                plan,
                index,
                resources,
                4,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                memory.as_mut_ptr().cast(),
                layout.rcb.bytes,
                source.as_mut_ptr().cast(),
                layout.source_bytes,
                &raw mut member,
                1,
            )
        }),
        0
    );
    assert_eq!(member.present, 0);
    assert!(member.reference.data.is_null());
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_check(
                source.as_ptr().cast(),
                layout.source_bytes,
                memory.as_mut_ptr().cast(),
                layout.rcb.bytes,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                ptr::null(),
            )
        }),
        0
    );
    let reserve = OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(
                memory.as_mut_ptr().cast(),
                layout.rcb.bytes,
                OpenIec61850ArenaServerRcbAssociation {
                    id: 17,
                    generation: 3,
                },
                0,
                &raw const reserve,
                1,
            )
        }),
        0
    );
    Report {
        memory,
        length: layout.rcb.bytes,
        queue: crate::server_arena::outbox_api::new_queue(
            crate::server_arena::outbox_api::queue_config(2),
            8801,
            1,
        ),
        source: Some((source, layout.source_bytes)),
    }
}
pub(super) struct Refresh {
    workspace: Vec<u128>,
    length: usize,
    outputs: [Vec<u128>; 2],
    source_length: usize,
    row: OpenIec61850ArenaSclReportRebind,
    index: usize,
}
impl Refresh {
    pub(super) fn receipt(&self) -> (*const c_void, usize) {
        (self.row.checkpoint, self.source_length)
    }
    pub(super) fn new(
        report: &Report,
        plan: *const OpenIec61850SclCallerPlan,
        index: usize,
    ) -> Self {
        let (old, source_length) = report.source.as_ref().unwrap();
        let mut l = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_scl_report_rebind_layout(2, &raw mut l) }),
            0
        );
        let mut workspace = poisoned(l.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_rebind_init(workspace.as_mut_ptr().cast(), l.bytes, 2)
            }),
            0
        );
        let mut outputs = [poisoned(*source_length), poisoned(*source_length)];
        let row = OpenIec61850ArenaSclReportRebind {
            report_index: 0,
            source: old.as_ptr().cast(),
            source_length: *source_length,
            namespace: 8903,
            plan,
            index,
            checkpoint: outputs[0].as_mut_ptr().cast(),
            checkpoint_length: *source_length,
        };
        Self {
            workspace,
            length: l.bytes,
            outputs,
            source_length: *source_length,
            row,
            index,
        }
    }
    pub(super) fn descriptor(&self) -> OpenIec61850ArenaSclReportRebindings {
        OpenIec61850ArenaSclReportRebindings {
            workspace: self.workspace.as_ptr().cast_mut().cast(),
            length: self.length,
            sources: &raw const self.row,
            count: 1,
        }
    }
    pub(super) fn bad_index(&mut self) {
        self.row.index = 99;
    }
    pub(super) fn restore_index(&mut self) {
        self.row.index = self.index;
    }
    pub(super) fn advance(&mut self) {
        self.row.source = self.outputs[0].as_ptr().cast();
        self.row.checkpoint = self.outputs[1].as_mut_ptr().cast();
        self.row.namespace += 1;
    }
    pub(super) fn check(
        &self,
        report: &Report,
        runtime: &mut Runtime,
        graph: *const OpenIec61850SclEngineering,
    ) {
        let check = |source| {
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_check(
                    source,
                    self.source_length,
                    report.memory.as_ptr().cast_mut().cast(),
                    report.length,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    graph,
                )
            })
        };
        let mut check = check;
        assert_eq!(check(self.row.source), 6);
        assert_eq!(check(self.row.checkpoint), 0);
    }
    pub(super) fn clear(&mut self) {
        for output in &mut self.outputs {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_report_source_deinit(
                        output.as_mut_ptr().cast(),
                        self.source_length,
                    )
                }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_rebind_deinit(
                    self.workspace.as_mut_ptr().cast(),
                    self.length,
                )
            }),
            0
        );
    }
}

#[test]
fn ordinary_report_source_array_preserves_both_classes_and_refuses_stale_or_aliased_receipts() {
    let g = graph(&source_xml());
    let p = plan(g);
    let mut c = configuration();
    c.maximum_variables = 64;
    let mut runtime = Runtime::new_with(p, c);
    assert_eq!(runtime.initialize(p, c, 1024), 0);
    let mut reports = [original(p, 0, &mut runtime), original(p, 1, &mut runtime)];
    let mut refresh = [
        Refresh::new(&reports[0], p, 0),
        Refresh::new(&reports[1], p, 1),
    ];
    refresh[1].row.namespace += 1;
    let mut rows = refresh.each_ref().map(|r| r.row);
    rows[1].report_index = 1;
    let mut old = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_data_set(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                0,
                &raw mut old,
            )
        }),
        0
    );
    let refs = [OpenIec61850ArenaServerRcbMember {
        present: 1,
        reference: span(b"GRID/LLN0$ST$Mod$stVal"),
    }];
    let targets = core::array::from_fn::<_, 2, _>(|index| {
        let mut info = OpenIec61850SclCallerReportInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_plan_report_info(p, index, &raw mut info)
            }),
            0
        );
        OpenIec61850ArenaRcbReconfiguration {
            arena: reports[index].memory.as_mut_ptr().cast(),
            length: reports[index].length,
            outbox: reports[index].queue.region(),
            binding: OpenIec61850ArenaServerRcbBinding {
                domain: span(b"GRID"),
                logical_node: span(b"LLN0"),
                name: span(if index == 0 { b"r" } else { b"b" }),
                report_id: span(if index == 0 {
                    b"unbuffered"
                } else {
                    b"buffered"
                }),
                data_set: span(b"GRID/LLN0$values"),
            },
            members: refs.as_ptr(),
            count: 1,
            options: info.options,
            configuration_revision: info.configuration_revision,
            expected: old,
            definition_update: usize::MAX,
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 17,
                generation: 3,
            },
            commands: ptr::null(),
            command_count: 0,
        }
    });
    let mut output = [old; 2];
    let request = OpenIec61850ArenaProducerReconfiguration {
        definitions: OpenIec61850ArenaReconfiguration {
            updates: ptr::null(),
            update_count: 0,
            controls: ptr::null(),
            control_count: 0,
            definition_identities: ptr::null_mut(),
            control_identities: ptr::null_mut(),
        },
        reports: targets.as_ptr(),
        report_count: 2,
        report_identities: output.as_mut_ptr(),
    };
    let (mut work, wl) = transaction_workspace();
    let descriptor = OpenIec61850ArenaSclReportRebindings {
        sources: rows.as_ptr(),
        count: 2,
        ..refresh[0].descriptor()
    };
    let model = runtime.model.as_mut_ptr().cast();
    let model_length = runtime.model_length;
    let mut invoke = |descriptor| {
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_scl_reports(
                work.as_mut_ptr().cast(),
                wl,
                model,
                model_length,
                1,
                request,
                descriptor,
            )
        })
    };
    let original_row = rows[1];
    rows[1].report_index = 0;
    assert_eq!(invoke(descriptor), 1);
    rows[1] = original_row;
    rows[1].plan = targets[0].arena.cast();
    assert_eq!(invoke(descriptor), 1);
    rows[1] = original_row;
    rows[1].checkpoint = targets[0].arena;
    rows[1].checkpoint_length = targets[0].length;
    assert_eq!(invoke(descriptor), 1);
    rows[1] = original_row;
    rows[1].checkpoint = rows[0].checkpoint;
    assert_eq!(invoke(descriptor), 1);
    rows[1] = original_row;
    for report in &reports {
        let (source, length) = report.source.as_ref().unwrap();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_check(
                    source.as_ptr().cast(),
                    *length,
                    report.memory.as_ptr().cast_mut().cast(),
                    report.length,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    g,
                )
            }),
            0
        );
    }
    assert_eq!(output.map(identity), [identity(old); 2]);
    assert_eq!(invoke(descriptor), 0);
    for (refresh, report) in refresh.iter().zip(&reports) {
        refresh.check(report, &mut runtime, g);
    }
    for (row, refresh) in rows.iter_mut().zip(&mut refresh) {
        refresh.advance();
        row.checkpoint = refresh.row.checkpoint;
        row.namespace += 2;
    }
    // The old receipts cannot mint a second generation, even with fresh output buffers.
    assert_eq!(invoke(descriptor), 6);
    for (row, refresh) in rows.iter_mut().zip(&refresh) {
        row.source = refresh.row.source;
    }
    assert_eq!(invoke(descriptor), 0);
    for (refresh, report) in refresh.iter().zip(&reports) {
        refresh.check(report, &mut runtime, g);
    }
    unsafe {
        openiec61850_scl_caller_plan_destroy(p);
        openiec61850_scl_engineering_destroy(g);
    }
    for report in &mut reports {
        report.clear();
    }
    for refresh in &mut refresh {
        refresh.clear();
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(work.as_mut_ptr().cast(), wl)
        }),
        0
    );
    runtime.clear();
}
