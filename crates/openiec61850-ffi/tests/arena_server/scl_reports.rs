//! Original SCL report catalog, copied runtime and source/model/definition provenance.
use super::*;
#[path = "scl_reports/ied.rs"]
mod ied_tests;
#[path = "scl_reports/wire.rs"]
mod wire_tests;
use openiec61850_mms::data::Data;
fn report_source(indexed: bool) -> String {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_producers.icd"
    ));
    if indexed {
        source
            .replace("indexed=\"false\"", "indexed=\"true\"")
            .replace(
                "</ReportControl>",
                "<RptEnabled max=\"2\"/></ReportControl>",
            )
    } else {
        source.into()
    }
}
fn resources(namespace: u64) -> OpenIec61850ArenaSclReportConfig {
    OpenIec61850ArenaSclReportConfig {
        instance_namespace: namespace,
        maximum_value_bytes: 1024,
        maximum_attributes: 16,
        maximum_pdu: 4096,
        maximum_depth: 16,
        maximum_nodes: 1024,
    }
}
struct ReportRuntime {
    rcb: Vec<u128>,
    source: Vec<u128>,
    members: Vec<OpenIec61850ArenaServerRcbMember>,
    layout: OpenIec61850ArenaSclReportLayout,
    resources: OpenIec61850ArenaSclReportConfig,
}
fn poisoned(size: usize) -> Vec<u128> {
    let mut bytes = vec![u128::from_ne_bytes([0xa5; 16]); size.div_ceil(16)];
    let mut first = bytes[0].to_ne_bytes();
    first[..8].fill(0);
    bytes[0] = u128::from_ne_bytes(first);
    bytes
}
impl ReportRuntime {
    fn new(plan: *const OpenIec61850SclCallerPlan, index: usize) -> Self {
        let resources = resources(4201 + u64::try_from(index).unwrap());
        let mut layout = OpenIec61850ArenaSclReportLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_layout(plan, index, resources, &raw mut layout)
            }),
            0
        );
        assert!(layout.rcb.alignment <= 16 && layout.source_alignment <= 16);
        Self {
            rcb: poisoned(layout.rcb.bytes),
            source: poisoned(layout.source_bytes),
            members: vec![
                OpenIec61850ArenaServerRcbMember {
                    present: 0,
                    reference: OpenIec61850Bytes {
                        data: ptr::null(),
                        length: 0
                    }
                };
                layout.members
            ],
            layout,
            resources,
        }
    }
    fn init(
        &mut self,
        runtime: &mut Runtime,
        plan: *const OpenIec61850SclCallerPlan,
        index: usize,
        capacity: usize,
    ) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_init(
                plan,
                index,
                self.resources,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                self.rcb.as_mut_ptr().cast(),
                self.layout.rcb.bytes,
                self.source.as_mut_ptr().cast(),
                self.layout.source_bytes,
                self.members.as_mut_ptr(),
                capacity,
            )
        })
    }
    fn check(&mut self, runtime: &mut Runtime, graph: *const OpenIec61850SclEngineering) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_check(
                self.source.as_ptr().cast(),
                self.layout.source_bytes,
                self.rcb.as_mut_ptr().cast(),
                self.layout.rcb.bytes,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                graph,
            )
        })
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
                    self.rcb.as_mut_ptr().cast(),
                    self.layout.rcb.bytes,
                )
            }),
            0
        );
    }
}
fn copy(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    field: u32,
    member: usize,
) -> Vec<u8> {
    let mut required = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_report_copy(
                plan,
                index,
                field,
                member,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        }),
        5
    );
    let mut bytes = vec![0; required];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_report_copy(
                plan,
                index,
                field,
                member,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required,
            )
        }),
        0
    );
    bytes
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One related all-class/indexed lifecycle exercises SCL and direct producer sources"
)]
fn both_report_classes_and_indexed_instances_copy_exact_source_without_allocating_at_startup() {
    for (native, indexed) in [false, true]
        .into_iter()
        .flat_map(|native| [false, true].map(move |indexed| (native, indexed)))
    {
        let xml = report_source(indexed);
        let original = graph(&xml);
        let foreign = graph(&xml);
        let plan = plan(original);
        let mut runtime = Runtime::new(plan);
        if native {
            crate::producer_seed::install_plain_model(
                plan,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                configuration(),
                7001,
            );
        } else {
            assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
        }
        let mut info = OpenIec61850SclCallerPlanInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
            0
        );
        assert_eq!(info.reports, if indexed { 4 } else { 2 });
        let mut reports = Vec::new();
        for index in 0..info.reports {
            let mut metadata = OpenIec61850SclCallerReportInfo::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_scl_caller_plan_report_info(plan, index, &raw mut metadata)
                }),
                0
            );
            assert_eq!((metadata.data_set, metadata.members), (0, 1));
            assert_eq!(copy(plan, index, 0, 0), b"GRID");
            assert_eq!(copy(plan, index, 4, 0), b"GRID/LLN0$values");
            assert_eq!(copy(plan, index, 5, 0), b"GRID/LLN0$ST$Mod$stVal");
            assert_eq!(
                (
                    metadata.configuration_revision,
                    metadata.buffer_time_ms,
                    metadata.integrity_period_ms
                ),
                if metadata.class_ == 1 {
                    (11, 17, 100)
                } else {
                    (12, 19, 200)
                }
            );
            let name = String::from_utf8(copy(plan, index, 2, 0)).unwrap();
            assert!(name.starts_with(if metadata.class_ == 1 { 'r' } else { 'b' }));
            assert_eq!(name.len(), if indexed { 3 } else { 1 });
            let mut report = ReportRuntime::new(plan, index);
            if native {
                let source = crate::producer_seed::Report::new(plan, index, report.resources);
                if index == 0 {
                    crate::producer_seed::install_set(
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        source.seed().data_set,
                    );
                }
                let mut layout = OpenIec61850ArenaSclReportLayout::default();
                assert_eq!(
                    crate::no_allocator(|| unsafe {
                        openiec61850_arena_report_seed_layout(source.seed(), 1, &raw mut layout)
                    }),
                    0
                );
                assert_eq!(layout.data_set, usize::MAX);
                assert_eq!(layout.rcb.bytes, report.layout.rcb.bytes);
                assert_eq!(
                    crate::no_allocator(|| unsafe {
                        openiec61850_arena_report_seed_init(
                            source.seed(),
                            1,
                            runtime.model.as_mut_ptr().cast(),
                            runtime.model_length,
                            report.rcb.as_mut_ptr().cast(),
                            report.layout.rcb.bytes,
                            report.source.as_mut_ptr().cast(),
                            report.layout.source_bytes,
                            report.members.as_mut_ptr(),
                            1,
                        )
                    }),
                    0
                );
                drop(source);
            } else {
                assert_eq!(report.init(&mut runtime, plan, index, 1), 0);
            }

            assert!(
                report.members.iter().all(|m| m.present == 0
                    && m.reference.data.is_null()
                    && m.reference.length == 0)
            );
            assert_eq!(
                report.check(&mut runtime, original),
                if native { 6 } else { 0 }
            );
            assert_eq!(report.check(&mut runtime, foreign), 6);
            reports.push(report);
        }
        unsafe {
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(original);
            openiec61850_scl_engineering_destroy(foreign);
        }
        for report in &mut reports {
            assert_eq!(report.check(&mut runtime, ptr::null()), 0);
            report.clear();
        }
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
fn short_descriptors_and_wrong_retained_definition_leave_both_regions_inactive_for_retry() {
    let xml = report_source(false)
        .replace("</DOType>","<DA name=\"extra\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType>")
        .replace("</DataSet>","<FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"extra\" fc=\"ST\"/></DataSet>");
    let original = graph(&xml);
    let plan = plan(original);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut report = ReportRuntime::new(plan, 0);
    assert_eq!(report.init(&mut runtime, plan, 0, 0), 4);
    assert!(cleared_header(&report.rcb) && cleared_header(&report.source));
    let reversed = xml
        .replace("daName=\"stVal\"", "daName=\"swap\"")
        .replace("daName=\"extra\"", "daName=\"stVal\"")
        .replace("daName=\"swap\"", "daName=\"extra\"");
    let other = graph(&reversed);
    let mut other_plan = ptr::null_mut();
    let selected = OpenIec61850SclEngineeringModelSelection {
        ied: span(b"I"),
        access_point: span(b"A"),
    };
    let policy = OpenIec61850SclCallerPlanPolicy {
        maximum_source_octets: 4_194_304,
        context: ptr::null_mut(),
        writable: None,
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(
                other,
                selected,
                policy,
                &raw mut other_plan,
            )
        },
        0
    );
    let mut wrong = ReportRuntime::new(other_plan, 0);
    let before = runtime.model.clone();
    assert_eq!(wrong.init(&mut runtime, other_plan, 0, 2), 6);
    assert_eq!(runtime.model, before);
    assert!(cleared_header(&wrong.rcb) && cleared_header(&wrong.source));
    assert_eq!(report.init(&mut runtime, plan, 0, 2), 0);
    assert_eq!(report.init(&mut runtime, plan, 0, 2), 6);
    assert_eq!(report.check(&mut runtime, original), 0);
    report.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_caller_plan_destroy(other_plan);
        openiec61850_scl_engineering_destroy(original);
        openiec61850_scl_engineering_destroy(other);
    }
}
#[test]
fn original_report_checkpoint_rejects_foreign_rcb_and_identical_definition_replacement() {
    let source = graph(&report_source(false));
    let plan = plan(source);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut report = ReportRuntime::new(plan, 0);
    let mut foreign = ReportRuntime::new(plan, 0);
    foreign.resources.instance_namespace += 100;
    assert_eq!(report.init(&mut runtime, plan, 0, 1), 0);
    assert_eq!(foreign.init(&mut runtime, plan, 0, 1), 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_check(
                report.source.as_ptr().cast(),
                report.layout.source_bytes,
                foreign.rcb.as_mut_ptr().cast(),
                foreign.layout.rcb.bytes,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                ptr::null(),
            )
        }),
        6
    );
    assert_eq!(report.check(&mut runtime, source), 0);
    replace_original_definition(&mut runtime, plan);
    assert_eq!(report.check(&mut runtime, source), 6);
    assert_eq!(foreign.check(&mut runtime, source), 6);
    report.clear();
    foreign.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(source);
    }
}

#[test]
fn direct_report_source_rejects_workspace_alias_and_full_schema_mismatch_before_retry() {
    let engineering = graph(&report_source(false));
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut report = ReportRuntime::new(artifact, 0);
    let mut source = crate::producer_seed::Report::new(artifact, 0, report.resources);
    let arena = report.rcb.as_mut_ptr().cast();
    let checkpoint = report.source.as_mut_ptr().cast();
    let workspace = report.members.as_mut_ptr();
    let model = runtime.model.as_mut_ptr().cast();
    let call = |seed| {
        crate::no_allocator(|| unsafe {
            openiec61850_arena_report_seed_init(
                seed,
                1,
                model,
                runtime.model_length,
                arena,
                report.layout.rcb.bytes,
                checkpoint,
                report.layout.source_bytes,
                workspace,
                1,
            )
        })
    };
    let original = source.seed();
    assert_eq!(
        call(OpenIec61850ArenaReportSeed {
            members: workspace,
            ..original
        }),
        1
    );
    let mut sequence = original;
    sequence.config.sequence = 1;
    assert_eq!(call(sequence), 1);
    let mut quota = original;
    quota.data_set.maximum_source_bytes = 1;
    assert_eq!(call(quota), 4);
    let saved = source.data.rows[0];
    source.data.rows[0] = crate::producer_seed::span(&[0x86, 1, 32]);
    assert_eq!(call(original), 6);
    source.data.rows[0] = saved;
    assert_eq!(unsafe { arena.cast::<u64>().read() }, 0);
    assert_eq!(unsafe { checkpoint.cast::<u64>().read() }, 0);
    assert_eq!(call(original), 0);
    drop(source);
    assert_eq!(report.check(&mut runtime, engineering), 6);
    assert_eq!(report.check(&mut runtime, ptr::null()), 0);
    report.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
