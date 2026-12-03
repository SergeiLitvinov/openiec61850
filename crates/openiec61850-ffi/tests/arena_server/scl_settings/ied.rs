//! Native common router over heterogeneous original settings, report and control owners.
#![allow(
    clippy::too_many_lines,
    reason = "Keep queried memory and complete refusal/lifecycle scenarios together"
)]
use super::*;
use openiec61850_mms::{
    data::{BorrowedData, BorrowedDataValues},
    variable_access::*,
};
fn poisoned(bytes: usize) -> Vec<u128> {
    let mut v = vec![u128::from_ne_bytes([0xa5; 16]); bytes.div_ceil(16)];
    let mut prefix = v[0].to_ne_bytes();
    prefix[..8].fill(0);
    v[0] = u128::from_ne_bytes(prefix);
    v
}
fn name(domain: &'static [u8], item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: domain,
        item_id: item,
    }
}
fn write(names: &[ObjectName<'_>], values: &[BorrowedData<'_>]) -> Vec<u8> {
    let mut b = vec![0; 4096];
    let n = encode_write_request_into(
        71,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        },
        &mut b,
    )
    .unwrap();
    b.truncate(n);
    b
}
fn read(names: &[ObjectName<'_>]) -> Vec<u8> {
    let mut b = vec![0; 4096];
    let n = encode_read_request_into(
        72,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
        },
        &mut b,
    )
    .unwrap();
    b.truncate(n);
    b
}
fn policy() -> OpenIec61850ArenaServerIedPolicy {
    OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            association: 17,
            permissions: 127,
            ..Default::default()
        },
        controls: OpenIec61850ArenaServerControlGroupPolicy {
            association: owner(1),
            permissions: 0,
            member_error: 3,
            context: ptr::null_mut(),
            operate: None,
            activation_time: None,
        },
        composition: 0,
    }
}
struct Report {
    arena: Vec<u128>,
    source: Vec<u128>,
    layout: OpenIec61850ArenaSclReportLayout,
}
impl Report {
    fn new(p: *const OpenIec61850SclCallerPlan, index: usize, r: &mut Runtime) -> Self {
        let c = OpenIec61850ArenaSclReportConfig {
            instance_namespace: 8801 + index as u64,
            maximum_value_bytes: 1024,
            maximum_attributes: 32,
            maximum_pdu: 4096,
            maximum_depth: 16,
            maximum_nodes: 1024,
        };
        let mut layout = OpenIec61850ArenaSclReportLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_layout(p, index, c, &raw mut layout)
            }),
            0
        );
        let (mut arena, mut source) = (poisoned(layout.rcb.bytes), poisoned(layout.source_bytes));
        let mut members = vec![
            OpenIec61850ArenaServerRcbMember {
                present: 0,
                reference: span(&[])
            };
            layout.members
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_init(
                    p,
                    index,
                    c,
                    r.model.as_mut_ptr().cast(),
                    r.model_length,
                    arena.as_mut_ptr().cast(),
                    layout.rcb.bytes,
                    source.as_mut_ptr().cast(),
                    layout.source_bytes,
                    members.as_mut_ptr(),
                    members.len(),
                )
            }),
            0
        );
        Self {
            arena,
            source,
            layout,
        }
    }
    fn entry(&mut self) -> OpenIec61850ArenaIedReportEndpoint {
        OpenIec61850ArenaIedReportEndpoint {
            rcb: self.arena.as_mut_ptr().cast(),
            rcb_length: self.layout.rcb.bytes,
            source: self.source.as_ptr().cast(),
            source_length: self.layout.source_bytes,
            permissions: 31,
            history: OpenIec61850ArenaBrcbHistoryRef {
                arena: ptr::null_mut(),
                length: 0,
            },
            principal: span(&[]),
        }
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_source_deinit(
                    self.source.as_mut_ptr().cast(),
                    self.layout.source_bytes,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(
                    self.arena.as_mut_ptr().cast(),
                    self.layout.rcb.bytes,
                )
            }),
            0
        );
    }
}
struct Router {
    runtime: Runtime,
    settings: [Settings; 2],
    callbacks: [Activation; 2],
    reports: [Report; 2],
    controls: Vec<u128>,
    control_length: usize,
    work: Vec<u128>,
    work_length: usize,
    setting_work: Vec<u128>,
    setting_length: usize,
    report_work: Vec<u128>,
    report_length: usize,
}
impl Router {
    fn new() -> Self {
        Self::with_source(None)
    }
    fn with_source(custom: Option<&str>) -> Self {
        Self::with_versioned_source(custom, None)
    }
    fn with_versioned_source(custom: Option<&str>, namespace: Option<u64>) -> Self {
        Self::with_native_source(custom, namespace, false)
    }
    fn with_native_source(custom: Option<&str>, namespace: Option<u64>, native: bool) -> Self {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../openiec61850-scl/tests/fixtures/server/caller_ied_services.icd"
        ));
        let graph = graph(custom.unwrap_or(source));
        let p = plan(graph);
        let mut c = configuration();
        c.maximum_variables = 64;
        c.maximum_batch = 32;
        let mut runtime = Runtime::new_with(p, c);
        assert_eq!(runtime.initialize(p, c, 1024), 0);
        if let Some(namespace) = namespace {
            let mut version = OpenIec61850ArenaModelVersion::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_enable_versioning(
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        namespace,
                        &raw mut version,
                    )
                }),
                0
            );
            assert_eq!((version.namespace, version.generation), (namespace, 1));
        }
        let mut settings = [Settings::new(p, 0), Settings::new(p, 1)];
        for (i, s) in settings.iter_mut().enumerate() {
            if native {
                let source = native_tests::OwnedPlan::new(p, i);
                assert_eq!(source.init(s, &mut runtime, 0, config()), 0);
                drop(source);
            } else {
                assert_eq!(s.init(p, i, &mut runtime, config()), 0);
            }
        }
        let reports = [
            Report::new(p, 0, &mut runtime),
            Report::new(p, 1, &mut runtime),
        ];
        let control_config = OpenIec61850ArenaServerControlGroupConfig {
            maximum_controls: 2,
            maximum_batch: 32,
            endpoint: OpenIec61850ArenaServerControlConfig {
                maximum_command_bytes: 1024,
                maximum_origin_bytes: 64,
                maximum_information_bytes: 4096,
                maximum_reference_bytes: 256,
                maximum_pdu: 4096,
                selection_timeout: 100,
                cancel_scheduled_on_disconnect: 1,
                application_error: 1,
            },
        };
        let mut cl = OpenIec61850ArenaServerControlGroupLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_layout(control_config, &raw mut cl)
            }),
            0
        );
        let mut controls = poisoned(cl.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_init_scl(
                    controls.as_mut_ptr().cast(),
                    cl.bytes,
                    control_config,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    p,
                )
            }),
            0
        );
        let wc = OpenIec61850ArenaServerIedWorkspaceConfig {
            maximum_members: 32,
            maximum_value_bytes: 1024,
            maximum_pdu: 4096,
        };
        let mut wl = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_ied_workspace_layout(wc, &raw mut wl) }),
            0
        );
        let mut work = poisoned(wl.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_ied_workspace_init(work.as_mut_ptr().cast(), wl.bytes, wc)
            }),
            0
        );
        let sc = OpenIec61850ArenaIedSettingsWorkspaceConfig {
            maximum_endpoints: 2,
            maximum_members: 32,
            maximum_value_bytes: 1024,
            maximum_pdu: 4096,
        };
        let mut sl = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_layout(sc, &raw mut sl)
            }),
            0
        );
        let mut setting_work = poisoned(sl.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_init(
                    setting_work.as_mut_ptr().cast(),
                    sl.bytes,
                    sc,
                )
            }),
            0
        );
        let rc = OpenIec61850ArenaIedReportsWorkspaceConfig {
            maximum_reports: 2,
            maximum_members: 32,
        };
        let mut rl = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_reports_workspace_layout(rc, &raw mut rl)
            }),
            0
        );
        let mut report_work = poisoned(rl.bytes);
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
        unsafe {
            openiec61850_scl_caller_plan_destroy(p);
            openiec61850_scl_engineering_destroy(graph);
        }
        Self {
            runtime,
            settings,
            callbacks: core::array::from_fn(|_| Activation::default()),
            reports,
            controls,
            control_length: cl.bytes,
            work,
            work_length: wl.bytes,
            setting_work,
            setting_length: sl.bytes,
            report_work,
            report_length: rl.bytes,
        }
    }
    fn entries(&mut self) -> [OpenIec61850ArenaIedSettingEndpoint; 2] {
        core::array::from_fn(|i| OpenIec61850ArenaIedSettingEndpoint {
            arena: self.settings[i].pointer(),
            length: self.settings[i].length,
            activate: Some(activate),
            context: ptr::from_mut(&mut self.callbacks[i]).cast(),
        })
    }
    fn table(
        &mut self,
        e: &[OpenIec61850ArenaIedSettingEndpoint],
        permissions: u32,
    ) -> OpenIec61850ArenaIedSettings {
        OpenIec61850ArenaIedSettings {
            workspace: self.setting_work.as_mut_ptr().cast(),
            workspace_length: self.setting_length,
            endpoints: e.as_ptr(),
            count: e.len(),
            permissions,
            activation_utc: [1, 2, 3, 4, 5, 6, 7, 0x60],
            failures: OpenIec61850ArenaSettingFailureProfile {
                denied: 3,
                invalid: 7,
                unavailable: 10,
                application: 11,
            },
        }
    }
    fn report_table(
        &mut self,
        e: &[OpenIec61850ArenaIedReportEndpoint],
    ) -> OpenIec61850ArenaIedReports {
        OpenIec61850ArenaIedReports {
            workspace: self.report_work.as_mut_ptr().cast(),
            workspace_length: self.report_length,
            endpoints: e.as_ptr(),
            count: e.len(),
        }
    }
    fn call(
        &mut self,
        e: &[OpenIec61850ArenaIedSettingEndpoint],
        permissions: u32,
        request: &[u8],
        capacity: usize,
        now: u64,
    ) -> (i32, usize, [u8; 4096]) {
        let settings = self.table(e, permissions);
        let reports = self.reports.each_mut().map(Report::entry);
        let reports = self.report_table(&reports);
        self.call_tables(settings, reports, policy(), request, capacity, now)
    }
    fn call_tables(
        &mut self,
        settings: OpenIec61850ArenaIedSettings,
        reports: OpenIec61850ArenaIedReports,
        p: OpenIec61850ArenaServerIedPolicy,
        request: &[u8],
        capacity: usize,
        now: u64,
    ) -> (i32, usize, [u8; 4096]) {
        let mut out = [0xa5; 4096];
        let mut used = 999;
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle_settings(
                self.runtime.model.as_mut_ptr().cast(),
                self.runtime.model_length,
                self.controls.as_mut_ptr().cast(),
                self.control_length,
                self.work.as_mut_ptr().cast(),
                self.work_length,
                reports,
                settings,
                p,
                now,
                span(request),
                out.as_mut_ptr(),
                capacity,
                &raw mut used,
            )
        });
        (status, used, out)
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_settings_workspace_deinit(
                    self.setting_work.as_mut_ptr().cast(),
                    self.setting_length,
                )
            }),
            0
        );
        for s in &mut self.settings {
            s.clear();
        }
        for r in &mut self.reports {
            r.clear();
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_reports_workspace_deinit(
                    self.report_work.as_mut_ptr().cast(),
                    self.report_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_ied_workspace_deinit(
                    self.work.as_mut_ptr().cast(),
                    self.work_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_deinit(
                    self.controls.as_mut_ptr().cast(),
                    self.control_length,
                )
            }),
            0
        );
        self.runtime.clear();
    }
}
fn cycle() -> Vec<u8> {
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
            name(b"GRID", b"LLN0$RP$r$Resv"),
            name(b"GRID", b"LLN0$RP$r$RptEna"),
            name(b"GRID", b"LLN0$ST$Mod$stVal"),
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
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(false),
        ],
    )
}
#[test]
fn native_common_ied_settings_mix_independent_activation_with_reports_and_process_after_source_release()
 {
    for native in [false, true] {
        let mut r = Router::with_native_source(None, None, native);
        let e = r.entries();
        let out = r.call(&e, 127, &cycle(), 4096, 1);
        assert_eq!(out.0, 0);
        assert!(
            decode_write_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .all(|v| v == WriteResult::Success)
        );
        assert_eq!((r.callbacks[0].calls, r.callbacks[0].values[0]), (1, 31));
        assert_eq!(
            (r.callbacks[1].calls, r.callbacks[1].values),
            (1, [130, 241])
        );
        let out = r.call(
            &e,
            127,
            &read(&[
                name(b"A", b"LLN0$SG$Setting$setVal"),
                name(b"B", b"LLN0$SG$Other$setVal"),
                name(b"GRID", b"LLN0$RP$r$RptEna"),
                name(b"GRID", b"LLN0$ST$Mod$stVal"),
            ]),
            4096,
            2,
        );
        assert_eq!(out.0, 0);
        assert_eq!(
            decode_read_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![
                BorrowedAccessResult::Success(BorrowedData::Integer(31)),
                BorrowedAccessResult::Success(BorrowedData::Integer(241)),
                BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
                BorrowedAccessResult::Success(BorrowedData::Boolean(false))
            ]
        );
        r.clear();
    }
}
#[test]
fn short_reply_and_late_physical_refusal_preserve_original_sequential_boundaries_and_allow_retry() {
    let mut r = Router::new();
    let e = r.entries();
    let request = cycle();
    let count = r.runtime.rows.len();
    let before = process_values(&mut r.runtime, count);
    let out = r.call(&e, 127, &request, 1, 1);
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!(out.2, [0xa5; 4096]);
    assert_eq!(process_values(&mut r.runtime, count), before);
    assert_eq!(r.callbacks[0].calls + r.callbacks[1].calls, 0);
    r.callbacks[1].refuse = 19;
    let out = r.call(&e, 127, &request, 4096, 2);
    assert_eq!(out.0, 0);
    let results = decode_write_response_borrowed(&out.2[..out.1])
        .unwrap()
        .1
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(results[7], WriteResult::Failure(11));
    assert!(
        results
            .iter()
            .enumerate()
            .all(|(i, v)| i == 7 || *v == WriteResult::Success)
    );
    assert_eq!(r.settings[0].inspect(2).active_group, 2);
    assert_eq!(r.settings[1].inspect(2).active_group, 1);
    r.callbacks[1].refuse = 0;
    let out = r.call(
        &e,
        127,
        &write(
            &[name(b"B", b"LLN0$SP$SGCB$ActSG")],
            &[BorrowedData::Unsigned(3)],
        ),
        4096,
        3,
    );
    assert_eq!(out.0, 0);
    assert_eq!(r.callbacks[0].calls, 1);
    assert_eq!(r.callbacks[1].calls, 2);
    r.clear();
}

#[test]
fn native_settings_owners_and_cross_family_aliases_refuse_before_callbacks_and_retry_cleanly() {
    let mut r = Router::new();
    let e = r.entries();
    let request = cycle();
    let count = r.runtime.rows.len();
    let before = process_values(&mut r.runtime, count);
    let mut duplicate = e;
    duplicate[1] = duplicate[0];
    assert_eq!(r.call(&duplicate, 127, &request, 4096, 1).0, 1);
    let mut alias = e;
    alias[0].context = r.runtime.model.as_mut_ptr().cast();
    assert_eq!(r.call(&alias, 127, &request, 4096, 1).0, 1);
    let mut wrong = e;
    wrong[0].length -= 1;
    assert_eq!(r.call(&wrong, 127, &request, 4096, 1).0, 6);
    let reports = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&reports);
    let mut settings = r.table(&e, 127);
    settings.workspace = r.report_work.as_mut_ptr().cast();
    settings.workspace_length = r.report_length;
    assert_eq!(
        r.call_tables(settings, reports, policy(), &request, 4096, 1)
            .0,
        1
    );
    assert_eq!(process_values(&mut r.runtime, count), before);
    assert_eq!(r.callbacks[0].calls + r.callbacks[1].calls, 0);
    assert_eq!(r.call(&e, 127, &request, 4096, 2).0, 0);
    r.clear();
}

#[test]
fn native_private_read_requires_exact_generation_and_parent_permission_is_independent() {
    let mut r = Router::new();
    let e = r.entries();
    let select = write(
        &[name(b"A", b"LLN0$SP$SGCB$EditSG")],
        &[BorrowedData::Unsigned(2)],
    );
    assert_eq!(r.call(&e, 127, &select, 4096, 1).0, 0);
    let private = read(&[name(b"A", b"LLN0$SE$Setting$setVal")]);
    let reports = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&reports);
    let settings = r.table(&e, 127);
    let mut p = policy();
    p.controls.association.generation = 2;
    let out = r.call_tables(settings, reports, p, &private, 4096, 2);
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!(out.2, [0xa5; 4096]);
    let out = r.call(&e, 127, &private, 4096, 3);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_read_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(BorrowedAccessResult::Success(BorrowedData::Integer(22)))
    );
    let out = r.call(
        &e,
        127 & !16,
        &read(&[name(b"A", b"LLN0$SP$SGCB")]),
        4096,
        4,
    );
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!(r.settings[0].inspect(4).owner.generation, 1);
    r.clear();
}

#[test]
fn native_mms_defines_mixed_setting_report_list_and_keeps_named_permission_separate() {
    let mut r = Router::new();
    let e = r.entries();
    let list = ObjectName::AssociationSpecific(b"settings-state");
    let names = [
        name(b"A", b"LLN0$SP$SGCB$ActSG"),
        name(b"A", b"LLN0$SG$Setting$setVal"),
        name(b"GRID", b"LLN0$RP$r$ConfRev"),
        name(b"GRID", b"LLN0$ST$Mod$stVal"),
    ];
    let mut request = vec![0; 4096];
    let n = encode_define_named_variable_list_request_into(
        73,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut request,
    )
    .unwrap();
    request.truncate(n);
    let out = r.call(&e, 127, &request, 4096, 1);
    assert_eq!(out.0, 0);
    let mut request = vec![0; 4096];
    let n = encode_read_request_into(
        74,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut request,
    )
    .unwrap();
    request.truncate(n);
    let out = r.call(&e, 127, &request, 4096, 2);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_read_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![
            BorrowedAccessResult::Success(BorrowedData::Unsigned(1)),
            BorrowedAccessResult::Success(BorrowedData::Integer(11)),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(11)),
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        ]
    );
    let out = r.call(&e, 127 & !4, &request, 4096, 3);
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!(out.2, [0xa5; 4096]);
    r.clear();
}

#[test]
fn retained_native_data_saves_completed_setting_activation_reply_without_replaying_callbacks() {
    let mut r = Router::new();
    let e = r.entries();
    let table = r.table(&e, 127);
    let reports = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&reports);
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    peer.queue_data::<Infallible>(&cycle()).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    driver.blocked = true;
    let invoke = |r: &mut Router| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_ied_settings(
                server,
                length,
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                r.controls.as_mut_ptr().cast(),
                r.control_length,
                r.work.as_mut_ptr().cast(),
                r.work_length,
                reports,
                table,
                policy(),
                1,
            )
        })
    };
    let status = invoke(&mut r);
    assert!(status == 0 || status == 4);
    for _ in 0..3 {
        poll(server, length, &mut driver);
    }
    assert_eq!(invoke(&mut r), 6);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
    driver.blocked = false;
    let mut wire = drain_server(server, length, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("settings reply")
    };
    assert!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    r.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
}

#[test]
fn wide_declared_setting_failure_code_is_admitted_before_any_mixed_write_mutation() {
    let mut r = Router::new();
    let e = r.entries();
    let mut settings = r.table(&e, 127);
    settings.failures.application = i64::MAX;
    let reports = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&reports);
    r.callbacks[1].refuse = 1;
    let request = cycle();
    let out = r.call_tables(settings, reports, policy(), &request, 1, 1);
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    let out = r.call_tables(settings, reports, policy(), &request, 4096, 2);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .nth(7),
        Some(WriteResult::Failure(i64::MAX))
    );
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
    r.clear();
}

#[test]
fn foreign_installed_settings_refuse_before_any_original_ied_or_private_mutation() {
    let mut r = Router::new();
    let mut other = Router::new();
    let mut e = r.entries();
    let foreign = other.entries();
    e[0] = foreign[0];
    let count = r.runtime.rows.len();
    let before = process_values(&mut r.runtime, count);
    let out = r.call(&e, 127, &cycle(), 4096, 1);
    assert_eq!((out.0, out.1), (6, 999));
    assert_eq!(out.2, [0xa5; 4096]);
    assert_eq!(process_values(&mut r.runtime, count), before);
    assert_eq!(
        r.callbacks[0].calls
            + r.callbacks[1].calls
            + other.callbacks[0].calls
            + other.callbacks[1].calls,
        0
    );
    assert_eq!(r.settings[0].inspect(1).edit_group, 0);
    assert_eq!(other.settings[0].inspect(1).edit_group, 0);
    r.clear();
    other.clear();
}

#[test]
fn legacy_common_ied_does_not_validate_an_unused_control_context_as_settings_storage() {
    let mut r = Router::new();
    let mut p = policy();
    p.controls.context = ptr::without_provenance_mut(usize::MAX);
    let request = read(&[name(b"GRID", b"LLN0$ST$Mod$stVal")]);
    let mut out = [0; 4096];
    let mut used = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle(
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                r.controls.as_mut_ptr().cast(),
                r.control_length,
                r.work.as_mut_ptr().cast(),
                r.work_length,
                p,
                1,
                span(&request),
                out.as_mut_ptr(),
                out.len(),
                &raw mut used,
            )
        }),
        0
    );
    assert_eq!(r.callbacks[0].calls + r.callbacks[1].calls, 0);
    r.clear();
}

#[test]
fn absent_setting_actuator_refuses_without_using_its_opaque_context_or_mutating_model() {
    let mut r = Router::new();
    let mut e = r.entries();
    e[0].activate = None;
    e[0].context = ptr::without_provenance_mut(usize::MAX);
    let count = r.runtime.rows.len();
    let before = process_values(&mut r.runtime, count);
    let request = write(
        &[name(b"A", b"LLN0$SP$SGCB$ActSG")],
        &[BorrowedData::Unsigned(2)],
    );
    let out = r.call(&e, 127, &request, 4096, 1);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Failure(11))
    );
    assert_eq!(process_values(&mut r.runtime, count), before);
    assert_eq!(r.callbacks[0].calls + r.callbacks[1].calls, 0);
    r.clear();
}

#[path = "ied/publication.rs"]
mod publication;

#[path = "ied/logs.rs"]
mod logs;
