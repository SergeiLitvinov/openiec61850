//! Original source-qualified report table through shared native IED dispatch.
#![allow(
    clippy::too_many_lines,
    reason = "Keep queried owner lifetimes and refusal/retry assertions together"
)]
use super::*;
#[path = "ied/network.rs"]
mod network_tests;
use openiec61850_mms::variable_access::{BorrowedWriteRequest, encode_write_request_into};
struct Router {
    runtime: Runtime,
    reports: [ReportRuntime; 2],
    controls: Vec<u128>,
    controls_length: usize,
    work: Vec<u128>,
    work_length: usize,
    report_work: Vec<u128>,
    report_length: usize,
    plan: *mut OpenIec61850SclCallerPlan,
    source: *mut OpenIec61850SclEngineering,
}
fn policy() -> OpenIec61850ArenaServerIedPolicy {
    OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            association: 17,
            permissions: 127,
            ..Default::default()
        },
        controls: OpenIec61850ArenaServerControlGroupPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 17,
                generation: 3,
            },
            permissions: 0,
            member_error: 3,
            context: ptr::null_mut(),
            operate: None,
            activation_time: None,
        },
        composition: 0,
    }
}
impl Router {
    fn new() -> Self {
        let source = graph(&report_source(false));
        let plan = plan(source);
        let mut runtime = Runtime::new(plan);
        assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
        let mut reports = [ReportRuntime::new(plan, 0), ReportRuntime::new(plan, 1)];
        for (i, r) in reports.iter_mut().enumerate() {
            assert_eq!(r.init(&mut runtime, plan, i, 1), 0);
        }
        let config = OpenIec61850ArenaServerControlGroupConfig {
            maximum_controls: 1,
            maximum_batch: 8,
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
        let mut l = OpenIec61850ArenaServerControlGroupLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_layout(config, &raw mut l)
            }),
            0
        );
        let mut controls = poisoned(l.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_init_scl(
                    controls.as_mut_ptr().cast(),
                    l.bytes,
                    config,
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    plan,
                )
            }),
            0
        );
        let c = OpenIec61850ArenaServerIedWorkspaceConfig {
            maximum_members: 8,
            maximum_value_bytes: 1024,
            maximum_pdu: 4096,
        };
        let mut w = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_ied_workspace_layout(c, &raw mut w) }),
            0
        );
        let mut work = poisoned(w.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_ied_workspace_init(work.as_mut_ptr().cast(), w.bytes, c)
            }),
            0
        );
        let c = OpenIec61850ArenaIedReportsWorkspaceConfig {
            maximum_reports: 2,
            maximum_members: 8,
        };
        let mut r = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_ied_reports_workspace_layout(c, &raw mut r) }),
            0
        );
        let mut report_work = poisoned(r.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_reports_workspace_init(
                    report_work.as_mut_ptr().cast(),
                    r.bytes,
                    c,
                )
            }),
            0
        );
        Self {
            runtime,
            reports,
            controls,
            controls_length: l.bytes,
            work,
            work_length: w.bytes,
            report_work,
            report_length: r.bytes,
            plan,
            source,
        }
    }
    fn entries(&mut self) -> [OpenIec61850ArenaIedReportEndpoint; 2] {
        self.reports
            .each_mut()
            .map(|r| OpenIec61850ArenaIedReportEndpoint {
                rcb: r.rcb.as_mut_ptr().cast(),
                rcb_length: r.layout.rcb.bytes,
                source: r.source.as_ptr().cast(),
                source_length: r.layout.source_bytes,
                permissions: 31,
                history: OpenIec61850ArenaBrcbHistoryRef {
                    arena: ptr::null_mut(),
                    length: 0,
                },
                principal: span(&[]),
            })
    }
    fn input(&mut self, e: &[OpenIec61850ArenaIedReportEndpoint]) -> OpenIec61850ArenaIedReports {
        OpenIec61850ArenaIedReports {
            workspace: self.report_work.as_mut_ptr().cast(),
            workspace_length: self.report_length,
            endpoints: e.as_ptr(),
            count: e.len(),
        }
    }
    fn call(
        &mut self,
        e: &[OpenIec61850ArenaIedReportEndpoint],
        p: OpenIec61850ArenaServerIedPolicy,
        request: &[u8],
        cap: usize,
    ) -> (i32, usize, [u8; 4096]) {
        let input = self.input(e);
        let mut used = 999;
        let mut out = [0xa5; 4096];
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle_reports(
                self.runtime.model.as_mut_ptr().cast(),
                self.runtime.model_length,
                self.controls.as_mut_ptr().cast(),
                self.controls_length,
                self.work.as_mut_ptr().cast(),
                self.work_length,
                input,
                p,
                1,
                span(request),
                out.as_mut_ptr(),
                cap,
                &raw mut used,
            )
        });
        (status, used, out)
    }
    fn detach(&mut self) {
        unsafe {
            openiec61850_scl_caller_plan_destroy(self.plan);
            openiec61850_scl_engineering_destroy(self.source);
        }
        self.plan = ptr::null_mut();
        self.source = ptr::null_mut();
    }
    fn clear(&mut self) {
        if !self.plan.is_null() {
            self.detach();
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
                    self.controls_length,
                )
            }),
            0
        );
        for r in &mut self.reports {
            r.clear();
        }
        self.runtime.clear();
    }
}
fn name(item: &'static [u8]) -> ObjectName<'static> {
    ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: item,
    }
}
fn read(names: &[ObjectName<'_>]) -> Vec<u8> {
    let mut out = vec![0; 4096];
    let n = encode_read_request_into(
        71,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}
fn write(names: &[ObjectName<'_>], values: &[BorrowedData<'_>]) -> Vec<u8> {
    let mut out = vec![0; 4096];
    let n = encode_write_request_into(
        72,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: openiec61850_mms::data::BorrowedDataValues::from_slice(values),
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}
fn values(result: &(i32, usize, [u8; 4096])) -> Vec<AccessResult<'_>> {
    assert_eq!(result.0, 0);
    decode_read_response(&result.2[..result.1])
        .unwrap()
        .1
        .results
}

#[test]
fn optional_original_history_exposes_br_extensions_and_preserves_explicit_owner_lifecycle() {
    let mut r = Router::new();
    let mut e = r.entries();
    let query = read(&[name(b"LLN0$BR$b$EntryID"), name(b"LLN0$BR$b$PurgeBuf")]);
    assert_ne!(r.call(&e, policy(), &query, 4096).0, 0);
    let config = OpenIec61850ArenaBrcbHistoryConfig {
        maximum_records: 2,
        maximum_record_bytes: 1024,
        seed: 11,
        encoding: OpenIec61850ArenaReportProducerLimits {
            class_: 2,
            maximum_members: 1,
            maximum_fields: 32,
            maximum_depth: 8,
            maximum_nodes: 64,
            maximum_value_bytes: 128,
        },
    };
    let mut l = OpenIec61850ArenaBrcbHistoryLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_layout(config, &raw mut l) }),
        0
    );
    let mut memory = vec![0u128; l.bytes.div_ceil(16)];
    let history = OpenIec61850ArenaBrcbHistoryRef {
        arena: memory.as_mut_ptr().cast(),
        length: l.bytes,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(history, config) }),
        0
    );
    e[1].history = history;
    e[1].principal = span(b"original-owner");
    let result = r.call(&e, policy(), &query, 4096);
    assert_eq!(result.0, 0);
    assert_eq!(values(&result).len(), 2);
    r.detach();
    let enable = write(&[name(b"LLN0$BR$b$RptEna")], &[BorrowedData::Boolean(true)]);
    assert_eq!(r.call(&e, policy(), &enable, 4096).0, 0);
    let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(history, &raw mut info) }),
        0
    );
    assert_eq!(info.enabled, 1);
    let disable = write(
        &[name(b"LLN0$BR$b$RptEna")],
        &[BorrowedData::Boolean(false)],
    );
    assert_eq!(r.call(&e, policy(), &disable, 4096).0, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(history, &raw mut info) }),
        0
    );
    assert_eq!(info.enabled, 0);
    e[0].history = history;
    e[0].principal = span(b"wrong-owner");
    e[1].history = OpenIec61850ArenaBrcbHistoryRef {
        arena: ptr::null_mut(),
        length: 0,
    };
    e[1].principal = span(&[]);
    assert_eq!(
        r.call(&e, policy(), &read(&[name(b"LLN0$ST$Mod$stVal")]), 4096)
            .0,
        1
    );
    r.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(history) }),
        0
    );
}
#[test]
fn named_report_read_needs_explicit_endpoint_permission_and_original_association_visibility() {
    use openiec61850_mms::variable_access::{
        BorrowedNamedVariableList, VariableAccessLimits,
        encode_define_named_variable_list_request_into,
    };
    let mut r = Router::new();
    let mut e = r.entries();
    let names = [
        name(b"LLN0$RP$r$ConfRev"),
        name(b"LLN0$BR$b$ConfRev"),
        name(b"LLN0$ST$Mod$stVal"),
    ];
    let list = ObjectName::AssociationSpecific(b"reports");
    let mut out = [0; 1024];
    let n = encode_define_named_variable_list_request_into(
        81,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut out,
    )
    .unwrap();
    assert_eq!(r.call(&e, policy(), &out[..n], 4096).0, 0);
    let n = encode_read_request_into(
        82,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut out,
    )
    .unwrap();
    e[1].permissions &= !8;
    assert_ne!(r.call(&e, policy(), &out[..n], 4096).0, 0);
    e[1].permissions |= 8;
    assert_eq!(values(&r.call(&e, policy(), &out[..n], 4096)).len(), 3);
    let mut foreign = policy();
    foreign.data.association = 18;
    foreign.controls.association.id = 18;
    assert_ne!(r.call(&e, foreign, &out[..n], 4096).0, 0);
    r.clear();
}
#[test]
fn virtual_report_definition_keeps_original_management_permission_and_atomic_failure_contract() {
    use openiec61850_mms::variable_access::{
        BorrowedNamedVariableList, VariableAccessLimits,
        encode_define_named_variable_list_request_into,
    };
    let mut r = Router::new();
    let e = r.entries();
    let list = ObjectName::AssociationSpecific(b"retry");
    let mut output = [0; 1024];
    let n = encode_read_request_into(
        91,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut output,
    )
    .unwrap();
    let query = output[..n].to_vec();
    let mut names = [name(b"LLN0$RP$r$ConfRev"), name(b"LLN0$ST$missing$stVal")];
    let n = encode_define_named_variable_list_request_into(
        92,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    assert_ne!(r.call(&e, policy(), &output[..n], 4096).0, 0);
    assert_ne!(r.call(&e, policy(), &query, 4096).0, 0);
    names[1] = name(b"LLN0$ST$Mod$stVal");
    let n = encode_define_named_variable_list_request_into(
        93,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    let mut denied = policy();
    denied.data.permissions &= !4;
    assert_ne!(r.call(&e, denied, &output[..n], 4096).0, 0);
    assert_ne!(r.call(&e, policy(), &output[..n], 3).0, 0);
    assert_ne!(r.call(&e, policy(), &query, 4096).0, 0);
    assert_eq!(r.call(&e, policy(), &output[..n], 4096).0, 0);
    assert_eq!(
        values(&r.call(&e, policy(), &query, 4096)),
        vec![
            AccessResult::Success(Data::Unsigned(11)),
            AccessResult::Success(Data::Boolean(true))
        ]
    );
    r.clear();
}
#[test]
fn mixed_original_reports_and_process_values_survive_source_release_and_keep_independent_permissions()
 {
    let mut r = Router::new();
    let mut e = r.entries();
    r.detach();
    let query = read(&[
        name(b"LLN0$RP$r$ConfRev"),
        name(b"LLN0$ST$Mod$stVal"),
        name(b"LLN0$BR$b$ConfRev"),
    ]);
    assert_eq!(
        values(&r.call(&e, policy(), &query, 4096)),
        vec![
            AccessResult::Success(Data::Unsigned(11)),
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Success(Data::Unsigned(12))
        ]
    );
    let update = write(
        &[
            name(b"LLN0$RP$r$Resv"),
            name(b"LLN0$RP$r$RptEna"),
            name(b"LLN0$ST$Mod$stVal"),
        ],
        &[
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(false),
        ],
    );
    let result = r.call(&e, policy(), &update, 4096);
    assert_eq!(result.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&result.2[..result.1])
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success; 3]
    );
    assert_eq!(
        values(&r.call(
            &e,
            policy(),
            &read(&[name(b"LLN0$RP$r$RptEna"), name(b"LLN0$ST$Mod$stVal")]),
            4096
        )),
        vec![
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Success(Data::Boolean(false))
        ]
    );
    e[1].permissions = 0;
    let denied = r.call(&e, policy(), &query, 4096);
    assert_ne!(denied.0, 0);
    assert_eq!(denied.1, 999);
    e[1].permissions = 31;
    let mut p = policy();
    p.data.permissions = 0;
    assert_ne!(r.call(&e, p, &query, 4096).0, 0);
    assert_eq!(r.reports[0].check(&mut r.runtime, ptr::null()), 0);
    r.clear();
}
#[test]
fn late_report_value_refusal_and_short_reply_preserve_both_original_runtimes_for_retry() {
    let mut r = Router::new();
    let e = r.entries();
    let update = write(
        &[name(b"LLN0$RP$r$RptEna"), name(b"LLN0$BR$b$RptEna")],
        &[BorrowedData::Boolean(true), BorrowedData::Unsigned(1)],
    );
    let bad = r.call(&e, policy(), &update, 4096);
    assert_ne!(bad.0, 0);
    assert_eq!(bad.1, 999);
    let query = read(&[name(b"LLN0$RP$r$RptEna"), name(b"LLN0$BR$b$RptEna")]);
    assert_eq!(
        values(&r.call(&e, policy(), &query, 4096)),
        vec![AccessResult::Success(Data::Boolean(false)); 2]
    );
    let short = r.call(&e, policy(), &query, 3);
    assert_ne!(short.0, 0);
    assert_eq!(short.1, 999);
    assert_eq!(
        values(&r.call(&e, policy(), &query, 4096)),
        vec![AccessResult::Success(Data::Boolean(false)); 2]
    );
    r.clear();
}
#[test]
fn duplicate_aliased_unknown_and_stale_report_owners_refuse_before_common_dispatch() {
    let mut r = Router::new();
    let mut e = r.entries();
    let query = read(&[name(b"LLN0$ST$Mod$stVal")]);
    let original = e[1];
    e[1] = e[0];
    assert_eq!(r.call(&e, policy(), &query, 4096).0, 1);
    e[1] = original;
    e[0].permissions = 32;
    assert_eq!(r.call(&e, policy(), &query, 4096).0, 1);
    e[0].permissions = 31;
    e[0].source = e[0].rcb;
    assert_eq!(r.call(&e, policy(), &query, 4096).0, 1);
    e = r.entries();
    assert_eq!(r.call(&e, policy(), &query, 4096).0, 0);
    replace_original_definition(&mut r.runtime, r.plan);
    let stale = r.call(&e, policy(), &query, 4096);
    assert_eq!((stale.0, stale.1), (6, 999));
    r.clear();
}
