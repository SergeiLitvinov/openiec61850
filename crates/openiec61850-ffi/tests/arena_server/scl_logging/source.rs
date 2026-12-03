//! Live source-qualified logging owners and original guarded native DATA dispatch.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original tracked owner lifetimes and invalidation cases together"
)]
use super::*;
#[path = "source/reconfiguration.rs"]
mod reconfiguration_tests;
#[path = "source/wire.rs"]
mod wire_tests;
struct Tracked {
    log: Log,
    source: Vec<u128>,
    length: usize,
}
impl Tracked {
    fn new(plan: *const OpenIec61850SclCallerPlan) -> Self {
        let mut l = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_scl_log_source_layout(&raw mut l) }),
            0
        );
        assert!(l.alignment <= 16);
        Self {
            log: Log::new(plan),
            source: poisoned(l.bytes),
            length: l.bytes,
        }
    }
    fn owners(
        &mut self,
        runtime: &mut Runtime,
        journal: &mut Journal,
    ) -> OpenIec61850ArenaSclLogInstance {
        OpenIec61850ArenaSclLogInstance {
            model: runtime.model.as_mut_ptr().cast(),
            model_length: runtime.model_length,
            journal: journal.memory.as_mut_ptr().cast(),
            journal_length: journal.layout.journal.bytes,
            journal_source: journal.source.as_ptr().cast(),
            journal_source_length: journal.layout.source_bytes,
            control: self.log.control.as_mut_ptr().cast(),
            control_length: self.log.layout.control.bytes,
            service: self.log.service.as_mut_ptr().cast(),
            service_length: self.log.layout.service.bytes,
            catalog: self.log.catalog.as_mut_ptr().cast(),
            catalog_length: self.log.layout.catalog.bytes,
        }
    }
    fn init(
        &mut self,
        plan: *const OpenIec61850SclCallerPlan,
        owners: OpenIec61850ArenaSclLogInstance,
        namespace: u64,
        schema_bytes: usize,
    ) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_init_tracked(
                plan,
                0,
                log_config(),
                owners,
                namespace,
                self.source.as_mut_ptr().cast(),
                self.length,
                self.log.schemas.as_mut_ptr().cast(),
                schema_bytes,
            )
        })
    }
    fn check(
        &self,
        owners: OpenIec61850ArenaSclLogInstance,
        engineering: *const OpenIec61850SclEngineering,
    ) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_check(
                self.source.as_ptr().cast(),
                self.length,
                owners,
                engineering,
            )
        })
    }
    fn copy(&self, field: usize) -> Vec<u8> {
        let mut n = 999;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_source_text(
                    self.source.as_ptr().cast(),
                    self.length,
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
                openiec61850_arena_scl_log_source_text(
                    self.source.as_ptr().cast(),
                    self.length,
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
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_source_deinit(
                    self.source.as_mut_ptr().cast(),
                    self.length,
                )
            }),
            0
        );
        self.log.clear();
    }
}
fn fixture() -> (
    *mut OpenIec61850SclEngineering,
    *mut OpenIec61850SclCallerPlan,
    Runtime,
    Journal,
    Tracked,
) {
    let engineering = graph(producer_source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut journal = Journal::new(artifact, 0);
    assert_eq!(journal.init(artifact, 0, 9101), 0);
    let tracked = Tracked::new(artifact);
    (engineering, artifact, runtime, journal, tracked)
}
#[test]
fn tracked_log_startup_retries_short_scratch_and_preserves_source_after_release_and_runtime_changes()
 {
    let (engineering, artifact, mut runtime, mut journal, mut tracked) = fixture();
    let owners = tracked.owners(&mut runtime, &mut journal);
    let short = tracked.log.layout.schema_bytes - 1;
    assert_eq!(
        tracked.init(artifact, owners, 0, tracked.log.layout.schema_bytes),
        1
    );
    assert_eq!(tracked.init(artifact, owners, 9201, short), 4);
    for bytes in [
        &tracked.log.control,
        &tracked.log.service,
        &tracked.log.catalog,
        &tracked.source,
    ] {
        assert_eq!(bytes[0].to_ne_bytes()[..8], [0; 8]);
    }
    assert_eq!(
        tracked.init(artifact, owners, 9201, tracked.log.layout.schema_bytes),
        0
    );
    assert_eq!(
        tracked.init(artifact, owners, 9202, tracked.log.layout.schema_bytes),
        6
    );
    assert_eq!(tracked.check(owners, engineering), 0);
    let foreign = graph(producer_source());
    assert_eq!(tracked.check(owners, foreign), 6);
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
        openiec61850_scl_engineering_destroy(foreign);
    }
    assert_eq!(tracked.copy(0), b"GRID");
    assert_eq!(tracked.copy(1), b"LLN0");
    assert_eq!(tracked.copy(2), b"logger");
    assert_eq!(tracked.copy(3), b"GRID/LLN0$values");
    assert_eq!(tracked.check(owners, ptr::null()), 0);
    let mut state = OpenIec61850ArenaLogState::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_state(
                owners.control,
                owners.control_length,
                &raw mut state,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owners.control,
                owners.control_length,
                1,
                1,
                state.triggers,
            )
        }),
        0
    );
    assert_eq!(tracked.check(owners, ptr::null()), 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owners.control,
                owners.control_length,
                2,
                0,
                state.triggers,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_period(owners.control, owners.control_length, 2, 200)
        }),
        0
    );
    assert_eq!(tracked.check(owners, ptr::null()), 0);
    let mut other = owners;
    other.service = owners.control;
    assert_eq!(tracked.check(other, ptr::null()), 6);
    tracked.clear();
    journal.clear();
    runtime.clear();
}
#[test]
fn each_reinitialized_runtime_owner_invalidates_tracked_log_even_with_identical_engineering() {
    for which in 0..3 {
        let (engineering, artifact, mut runtime, mut journal, mut tracked) = fixture();
        let owners = tracked.owners(&mut runtime, &mut journal);
        assert_eq!(
            tracked.init(
                artifact,
                owners,
                9301 + which,
                tracked.log.layout.schema_bytes
            ),
            0
        );
        let data_set = tracked.copy(3);
        let log_ref = tracked.copy(4);
        match which {
            0 => {
                let mut previous = OpenIec61850ArenaLogState::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_log_control_state(
                            owners.control,
                            owners.control_length,
                            &raw mut previous,
                        )
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_log_control_deinit(owners.control, owners.control_length)
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_log_control_init(
                            owners.control,
                            owners.control_length,
                            previous.members,
                            previous.triggers,
                        )
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_log_control_period(
                            owners.control,
                            owners.control_length,
                            0,
                            100,
                        )
                    }),
                    0
                );
            }
            1 => {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_lcb_service_deinit(owners.service, owners.service_length)
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_lcb_service_init(
                            owners.service,
                            owners.service_length,
                            16,
                        )
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_lcb_service_metadata(
                            owners.service,
                            owners.service_length,
                            log_config().metadata,
                        )
                    }),
                    0
                );
            }
            _ => {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_lcb_catalog_deinit(owners.catalog, owners.catalog_length)
                    }),
                    0
                );
                let entry = OpenIec61850ArenaLcbDestinationConfig {
                    data_set: span(&data_set),
                    log_reference: span(&log_ref),
                    members: 1,
                    metadata: log_config().metadata,
                };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_lcb_catalog_init(
                            owners.catalog,
                            owners.catalog_length,
                            &raw const entry,
                            1,
                            0,
                        )
                    }),
                    0
                );
            }
        }
        assert_eq!(tracked.check(owners, engineering), 6);
        tracked.clear();
        journal.clear();
        runtime.clear();
        unsafe {
            openiec61850_scl_caller_plan_destroy(artifact);
            openiec61850_scl_engineering_destroy(engineering);
        }
    }
}
#[test]
fn tracked_log_rejects_identical_definition_replacement_and_structural_model_publication() {
    for publish in [false, true] {
        let (engineering, artifact, mut runtime, mut journal, mut tracked) = fixture();
        let owners = tracked.owners(&mut runtime, &mut journal);
        assert_eq!(
            tracked.init(
                artifact,
                owners,
                9401 + u64::from(publish),
                tracked.log.layout.schema_bytes
            ),
            0
        );
        if publish {
            let (mut connection, length) = arena();
            let server = connection.as_mut_ptr().cast();
            let (mut storage, mut upper) = (Storage::new(), Upper::new());
            let mut peer = client(&mut storage, &mut upper, true);
            let mut driver = driver();
            connect_server(server, length, &mut driver, &mut peer, true);
            publish_plan_model(&mut runtime, server, length, artifact);
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
                0
            );
        } else {
            replace_original_definition(&mut runtime, artifact);
        }
        assert_eq!(tracked.check(owners, engineering), 6);
        tracked.clear();
        journal.clear();
        runtime.clear();
        unsafe {
            openiec61850_scl_caller_plan_destroy(artifact);
            openiec61850_scl_engineering_destroy(engineering);
        }
    }
}
