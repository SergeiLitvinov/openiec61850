//! Plain C-owned SGCB seeds after offline fixtures/graph handles are released.
use super::*;
pub(super) struct OwnedPlan {
    _bindings: Vec<[Vec<u8>; 5]>,
    _attributes: Vec<[Vec<u8>; 3]>,
    _values: Vec<Vec<u8>>,
    bindings: Vec<OpenIec61850ArenaSettingBinding>,
    attributes: Vec<OpenIec61850ArenaSettingAttribute>,
    values: Vec<OpenIec61850Bytes>,
    info: OpenIec61850SclCallerSettingInfo,
}
impl OwnedPlan {
    pub(super) fn new(p: *const OpenIec61850SclCallerPlan, index: usize) -> Self {
        let mut info = OpenIec61850SclCallerSettingInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_setting_info(p, index, &raw mut info) },
            0
        );
        let bindings: Vec<_> = (0..info.bindings)
            .map(|i| core::array::from_fn(|f| copy(p, index, 1, i, f)))
            .collect();
        let attributes: Vec<_> = (0..info.attributes)
            .map(|i| core::array::from_fn(|f| copy(p, index, 2, i, f)))
            .collect();
        let values: Vec<_> = (0..info.values).map(|i| copy(p, index, 3, i, 0)).collect();
        let binding_rows = bindings
            .iter()
            .map(|b: &[Vec<u8>; 5]| OpenIec61850ArenaSettingBinding {
                committed_domain: span(&b[0]),
                committed_item: span(&b[1]),
                editable_domain: span(&b[2]),
                editable_item: span(&b[3]),
                schema: span(&b[4]),
            })
            .collect();
        let attribute_rows = attributes
            .iter()
            .enumerate()
            .map(|(i, a): (_, &[Vec<u8>; 3])| {
                let mut meta = OpenIec61850SclCallerSettingAttributeInfo::default();
                assert_eq!(
                    unsafe {
                        openiec61850_scl_caller_plan_setting_attribute_info(
                            p,
                            index,
                            i,
                            &raw mut meta,
                        )
                    },
                    0
                );
                OpenIec61850ArenaSettingAttribute {
                    role: meta.role,
                    domain: span(&a[0]),
                    item: span(&a[1]),
                    schema: span(&a[2]),
                }
            })
            .collect();
        let value_rows = values.iter().map(|v| span(v)).collect();
        Self {
            _bindings: bindings,
            _attributes: attributes,
            _values: values,
            bindings: binding_rows,
            attributes: attribute_rows,
            values: value_rows,
            info,
        }
    }
    fn descriptor(&self) -> OpenIec61850ArenaSettingPlan {
        OpenIec61850ArenaSettingPlan {
            bindings: self.bindings.as_ptr(),
            binding_count: self.bindings.len(),
            attributes: self.attributes.as_ptr(),
            attribute_count: self.attributes.len(),
            values: self.values.as_ptr(),
            value_count: self.values.len(),
            groups: self.info.groups,
            active_group: self.info.active_group,
            maximum_source_bytes: 1_048_576,
        }
    }
    fn region(&self, declarations: usize) -> Settings {
        let mut l = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            crate::no_allocator(|| unsafe {
                openiec61850_arena_setting_layout(
                    self.descriptor(),
                    config(),
                    declarations,
                    &raw mut l,
                )
            }),
            0
        );
        assert!(l.alignment <= 16);
        let mut memory = vec![u128::from_ne_bytes([0xa5; 16]); l.bytes.div_ceil(16)];
        let mut prefix = memory[0].to_ne_bytes();
        prefix[..8].fill(0);
        memory[0] = u128::from_ne_bytes(prefix);
        Settings {
            memory,
            length: l.bytes,
        }
    }
    pub(super) fn init(
        &self,
        s: &mut Settings,
        r: &mut Runtime,
        declarations: usize,
        c: OpenIec61850ArenaSclSettingConfig,
    ) -> i32 {
        let pointer = s.pointer();
        crate::no_allocator(|| unsafe {
            openiec61850_arena_setting_init(
                self.descriptor(),
                c,
                declarations,
                r.model.as_mut_ptr().cast(),
                r.model_length,
                pointer,
                s.length,
            )
        })
    }
}
#[test]
fn direct_setting_seed_edits_activate_and_stage_without_heap_or_graph_authority() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut r = Runtime::new(artifact);
    assert_eq!(r.initialize(artifact, configuration(), 1024), 0);
    let source = OwnedPlan::new(artifact, 0);
    let mut s = source.region(4096);
    unsafe { openiec61850_scl_caller_plan_destroy(artifact) };
    assert_eq!(source.init(&mut s, &mut r, 4096, config()), 0);
    assert_eq!(s.check(&mut r, engineering), 6);
    let pointer = s.pointer();
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_setting_stage_declaration(pointer, s.length, source.descriptor())
        }),
        0
    );
    assert_eq!(s.check(&mut r, engineering), 6);
    drop(source);
    unsafe { openiec61850_scl_engineering_destroy(engineering) };
    assert_eq!(s.check(&mut r, ptr::null()), 0);
    assert_eq!(s.value(1, 0), Data::Integer(11));
    assert_eq!(s.value(2, 0), Data::Integer(22));
    assert_eq!(s.command(1, 1, 1, 1), 0);
    assert_eq!(s.command(2, 2, 1, 2), 6);
    let value = encoded(&Data::Integer(33));
    assert_eq!(s.write(1, 2, 0, &value), 0);
    assert_eq!(s.command(1, 3, 2, 0), 0);
    assert_eq!(s.inspect(3).active_group, 2);
    let mut callback = Activation::default();
    assert_eq!(s.activate(1, 4, &mut callback), 0);
    assert_eq!(
        (
            callback.calls,
            callback.values[0],
            s.inspect(4).active_group
        ),
        (1, 33, 1)
    );
    assert_eq!(
        crate::no_allocator(|| unsafe { openiec61850_arena_scl_setting_deinit(pointer, s.length) }),
        0
    );
    r.clear();
}
#[test]
fn direct_setting_refusals_preserve_layout_target_and_retry_after_late_seed_failure() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut r = Runtime::new(artifact);
    assert_eq!(r.initialize(artifact, configuration(), 1024), 0);
    let mut source = OwnedPlan::new(artifact, 0);
    let mut s = source.region(4096);
    let a = s.pointer();
    let model = r.model.as_mut_ptr().cast();
    let n = r.model_length;
    let length = s.length;
    let call = |p| {
        crate::no_allocator(|| unsafe {
            openiec61850_arena_setting_init(p, config(), 4096, model, n, a, length)
        })
    };
    let original = source.descriptor();
    for p in [
        OpenIec61850ArenaSettingPlan {
            active_group: 0,
            ..original
        },
        OpenIec61850ArenaSettingPlan {
            value_count: 0,
            ..original
        },
        OpenIec61850ArenaSettingPlan {
            bindings: a.cast(),
            ..original
        },
        OpenIec61850ArenaSettingPlan {
            attributes: model.cast(),
            ..original
        },
        OpenIec61850ArenaSettingPlan {
            bindings: original.bindings.cast::<u8>().wrapping_add(1).cast(),
            ..original
        },
    ] {
        assert_eq!(call(p), 1);
    }
    assert_eq!(
        call(OpenIec61850ArenaSettingPlan {
            maximum_source_bytes: 1,
            ..original
        }),
        4
    );
    let saved = source.bindings[0];
    source.bindings[0].schema = OpenIec61850Bytes {
        data: a.cast(),
        length: 1,
    };
    assert_eq!(call(original), 1);
    source.bindings[0] = saved;
    let first_role = source.attributes[0].role;
    let second_role = source.attributes[1].role;
    source.attributes[1].role = first_role;
    assert_eq!(call(original), 6);
    source.attributes[1].role = second_role;
    let value = source.values[1];
    source.values[1] = span(&[0x83, 1, 0xff]);
    let before = process_values(&mut r, 8);
    assert_eq!(call(original), 6);
    assert_eq!(process_values(&mut r, 8), before);
    assert_eq!(unsafe { a.cast::<u64>().read() }, 0);
    source.values[1] = value;
    assert_eq!(call(original), 0);
    let saved = source.values[0];
    source.values[0] = OpenIec61850Bytes {
        data: model.cast(),
        length: 1,
    };
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_setting_stage_declaration(a, length, original)
        }),
        1
    );
    source.values[0] = saved;
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_setting_stage_declaration(a, length, original)
        }),
        0
    );
    drop(source);
    s.clear();
    r.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    };
}
