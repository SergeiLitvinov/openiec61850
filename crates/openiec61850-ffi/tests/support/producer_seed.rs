//! Original offline C metadata exports copied into ordinary independently owned test buffers.
use core::ptr;
use openiec61850_ffi::*;
pub(crate) fn span(v: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: v.as_ptr(),
        length: v.len(),
    }
}
fn copy(mut f: impl FnMut(*mut u8, usize, *mut usize) -> i32) -> Vec<u8> {
    let mut n = 0;
    let status = f(ptr::null_mut(), 0, &raw mut n);
    assert!(status == 0 || status == 5);
    let mut bytes = vec![0; n];
    assert_eq!(f(bytes.as_mut_ptr(), n, &raw mut n), 0);
    bytes
}
pub(crate) struct DataSet {
    definition: Vec<u8>,
    _schemas: Vec<Vec<u8>>,
    pub(crate) rows: Vec<OpenIec61850Bytes>,
}
impl DataSet {
    fn new(p: *const OpenIec61850SclCallerPlan, index: usize, count: usize) -> Self {
        let mut child = ptr::null_mut();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_data_set(p, index, &raw mut child) },
            0
        );
        let definition =
            copy(|o, c, n| unsafe { openiec61850_scl_data_set_plan_copy(child, 1, 0, o, c, n) });
        let schemas: Vec<_> = (0..count)
            .map(|i| {
                copy(|o, c, n| unsafe { openiec61850_scl_data_set_plan_copy(child, 2, i, o, c, n) })
            })
            .collect();
        let rows = schemas.iter().map(|v| span(v)).collect();
        unsafe { openiec61850_scl_data_set_plan_destroy(child) };
        Self {
            definition,
            _schemas: schemas,
            rows,
        }
    }
    pub(crate) fn seed(&self) -> OpenIec61850ArenaDataSetSeed {
        OpenIec61850ArenaDataSetSeed {
            definition: span(&self.definition),
            schemas: self.rows.as_ptr(),
            count: self.rows.len(),
            maximum_source_bytes: 1_048_576,
        }
    }
}
pub(crate) struct Report {
    pub(crate) data: DataSet,
    fields: [Vec<u8>; 5],
    _refs: Vec<Vec<u8>>,
    pub(crate) members: Vec<OpenIec61850ArenaServerRcbMember>,
    config: OpenIec61850ArenaServerRcbConfig,
    namespace: u64,
}
impl Report {
    pub(crate) fn new(
        p: *const OpenIec61850SclCallerPlan,
        index: usize,
        c: OpenIec61850ArenaSclReportConfig,
    ) -> Self {
        let mut r = OpenIec61850SclCallerReportInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_report_info(p, index, &raw mut r) },
            0
        );
        let fields = core::array::from_fn(|i| {
            copy(|o, c, n| unsafe {
                openiec61850_scl_caller_plan_report_copy(
                    p,
                    index,
                    u32::try_from(i).unwrap(),
                    0,
                    o,
                    c,
                    n,
                )
            })
        });
        let refs: Vec<_> = (0..r.members)
            .map(|i| {
                copy(|o, c, n| unsafe {
                    openiec61850_scl_caller_plan_report_copy(p, index, 5, i, o, c, n)
                })
            })
            .collect();
        let members = refs
            .iter()
            .map(|v| OpenIec61850ArenaServerRcbMember {
                present: u32::from(!v.is_empty()),
                reference: span(v),
            })
            .collect();
        Self {
            data: DataSet::new(p, r.data_set, r.members),
            fields,
            _refs: refs,
            members,
            namespace: c.instance_namespace,
            config: OpenIec61850ArenaServerRcbConfig {
                class_: r.class_,
                members: r.members,
                maximum_value_bytes: c.maximum_value_bytes,
                maximum_attributes: c.maximum_attributes,
                maximum_pdu: c.maximum_pdu,
                maximum_depth: c.maximum_depth,
                maximum_nodes: c.maximum_nodes,
                buffer_time_ms: r.buffer_time_ms,
                integrity_period_ms: r.integrity_period_ms,
                trigger_options: r.trigger_options,
                options: r.options,
                sequence: 0,
                configuration_revision: r.configuration_revision,
            },
        }
    }
    pub(crate) fn seed(&self) -> OpenIec61850ArenaReportSeed {
        let f = self.fields.each_ref().map(|v| span(v));
        OpenIec61850ArenaReportSeed {
            instance_namespace: self.namespace,
            config: self.config,
            binding: OpenIec61850ArenaServerRcbBinding {
                domain: f[0],
                logical_node: f[1],
                name: f[2],
                report_id: f[3],
                data_set: f[4],
            },
            members: self.members.as_ptr(),
            data_set: self.data.seed(),
        }
    }
}
pub(crate) struct Journal {
    fields: [Vec<u8>; 3],
    namespace: u64,
}
impl Journal {
    pub(crate) fn new(p: *const OpenIec61850SclCallerPlan, i: usize, namespace: u64) -> Self {
        Self {
            fields: core::array::from_fn(|f| {
                copy(|o, c, n| unsafe {
                    openiec61850_scl_caller_plan_log_text(p, 2, i, f, o, c, n)
                })
            }),
            namespace,
        }
    }
    pub(crate) fn seed(&self) -> OpenIec61850ArenaJournalSeed {
        let f = self.fields.each_ref().map(|v| span(v));
        OpenIec61850ArenaJournalSeed {
            namespace: self.namespace,
            domain: f[0],
            item: f[1],
            variable: f[2],
        }
    }
}
pub(crate) struct Log {
    fields: [Vec<u8>; 5],
    pub(crate) journal: Journal,
    data: DataSet,
    period: u32,
    triggers: u32,
}
impl Log {
    pub(crate) fn new(p: *const OpenIec61850SclCallerPlan, index: usize, namespace: u64) -> Self {
        let mut r = OpenIec61850SclCallerLogInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_log_info(p, index, &raw mut r) },
            0
        );
        Self {
            fields: core::array::from_fn(|f| {
                copy(|o, c, n| unsafe {
                    openiec61850_scl_caller_plan_log_text(p, 1, index, f, o, c, n)
                })
            }),
            journal: Journal::new(p, r.journal, namespace),
            data: DataSet::new(p, r.data_set, r.members),
            period: r.integrity_period_ms,
            triggers: r.trigger_options,
        }
    }
    pub(crate) fn seed(&self) -> OpenIec61850ArenaLogSeed {
        let f = self.fields.each_ref().map(|v| span(v));
        OpenIec61850ArenaLogSeed {
            domain: f[0],
            logical_node: f[1],
            name: f[2],
            data_set_reference: f[3],
            log_reference: f[4],
            data_set: self.data.seed(),
            journal: self.journal.seed(),
            integrity_period: self.period,
            trigger_options: self.triggers,
        }
    }
}

pub(crate) fn install_plain_model(
    p: *const OpenIec61850SclCallerPlan,
    model: *mut core::ffi::c_void,
    length: usize,
    c: OpenIec61850ArenaModelConfig,
    namespace: u64,
) {
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(p, &raw mut info) },
        0
    );
    let fields: Vec<[Vec<u8>; 4]> = (0..info.variables)
        .map(|i| {
            core::array::from_fn(|f| {
                copy(|o, c, n| unsafe {
                    openiec61850_scl_caller_plan_copy(p, u32::try_from(f + 1).unwrap(), i, o, c, n)
                })
            })
        })
        .collect();
    let rows: Vec<_> = fields
        .iter()
        .map(|f| OpenIec61850ArenaModelVariable {
            scope: 1,
            writable: 0,
            domain: span(&f[0]),
            item: span(&f[1]),
            value: span(&f[2]),
            schema: span(&f[3]),
        })
        .collect();
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_model_init(model, length, c, rows.as_ptr(), rows.len())
        }),
        0
    );
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_model_named_list_namespace(model, length, namespace)
        }),
        0
    );
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, length, namespace, &raw mut version)
        }),
        0
    );
}
pub(crate) fn install_set(
    model: *mut core::ffi::c_void,
    length: usize,
    seed: OpenIec61850ArenaDataSetSeed,
) {
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_model_install_data_set_seed(model, length, seed, &raw mut identity)
        }),
        0
    );
    assert!(identity.namespace != 0 && identity.generation != 0);
}
