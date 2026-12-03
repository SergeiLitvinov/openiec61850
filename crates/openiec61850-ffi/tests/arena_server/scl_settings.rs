//! Original native SGCB tables/private editing over the actual source-bound process model.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original queried storage and lifecycle/refusal assertions together"
)]
use super::*;
use openiec61850_mms::data::{Data, decode_data, encode_data};
#[path = "scl_settings/ied.rs"]
mod ied_tests;
#[path = "scl_settings/native.rs"]
mod native_tests;
#[path = "scl_settings/publication.rs"]
mod publication_tests;
fn encoded(value: &Data<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_data(value, &mut bytes).unwrap();
    bytes
}
fn source() -> &'static str {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_settings.icd"
    ))
}
fn config() -> OpenIec61850ArenaSclSettingConfig {
    OpenIec61850ArenaSclSettingConfig {
        maximum_groups: 8,
        maximum_settings: 8,
        maximum_value_bytes: 16,
        maximum_total_bytes: 4096,
        edit_timeout_ms: 100,
    }
}
fn owner(generation: u64) -> OpenIec61850ArenaServerRcbAssociation {
    OpenIec61850ArenaServerRcbAssociation { id: 17, generation }
}
fn process_values(runtime: &mut Runtime, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut bytes = [0; 128];
            let mut used = 999;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_copy_value(
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        index,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut used,
                    )
                }),
                0
            );
            bytes[..used].to_vec()
        })
        .collect()
}
struct Settings {
    memory: Vec<u128>,
    length: usize,
}
impl Settings {
    fn activate(&mut self, group: u32, now: u64, callback: &mut Activation) -> i32 {
        let pointer = self.pointer();
        let utc = [1, 2, 3, 4, 5, 6, 7, 0x60];
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_activate(
                pointer,
                self.length,
                group,
                now,
                span(&utc),
                Some(activate),
                ptr::from_mut(callback).cast(),
            )
        })
    }
    fn new(p: *const OpenIec61850SclCallerPlan, index: usize) -> Self {
        let mut l = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_layout(p, index, config(), &raw mut l)
            }),
            0
        );
        assert!(l.alignment <= 16);
        let mut memory = vec![u128::from_ne_bytes([0xa5; 16]); l.bytes.div_ceil(16)];
        let mut prefix = memory[0].to_ne_bytes();
        prefix[..8].fill(0);
        memory[0] = u128::from_ne_bytes(prefix);
        Self {
            memory,
            length: l.bytes,
        }
    }
    fn pointer(&mut self) -> *mut c_void {
        self.memory.as_mut_ptr().cast()
    }
    fn init(
        &mut self,
        p: *const OpenIec61850SclCallerPlan,
        index: usize,
        runtime: &mut Runtime,
        c: OpenIec61850ArenaSclSettingConfig,
    ) -> i32 {
        let pointer = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_init(
                p,
                index,
                c,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                pointer,
                self.length,
            )
        })
    }
    fn command(&mut self, generation: u64, now: u64, kind: u32, group: u32) -> i32 {
        let pointer = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_command(
                pointer,
                self.length,
                owner(generation),
                now,
                kind,
                group,
            )
        })
    }
    fn copy(
        &mut self,
        generation: u64,
        now: u64,
        group: u32,
        index: usize,
    ) -> (i32, usize, [u8; 128]) {
        let pointer = self.pointer();
        let mut out = [0xa5; 128];
        let mut used = 999;
        let status = no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_value(
                pointer,
                self.length,
                owner(generation),
                now,
                group,
                index,
                out.as_mut_ptr(),
                out.len(),
                &raw mut used,
            )
        });
        (status, used, out)
    }
    fn value(&mut self, group: u32, index: usize) -> Data<'static> {
        let result = self.copy(1, 1, group, index);
        assert_eq!(result.0, 0);
        match decode_data(&result.2[..result.1]).unwrap() {
            Data::Integer(v) => Data::Integer(v),
            _ => panic!("integer setting fixture"),
        }
    }
    fn inspect(&mut self, now: u64) -> OpenIec61850ArenaSclSettingState {
        let pointer = self.pointer();
        let mut out = OpenIec61850ArenaSclSettingState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_state(pointer, self.length, now, &raw mut out)
            }),
            0
        );
        out
    }
    fn check(&mut self, runtime: &mut Runtime, g: *const OpenIec61850SclEngineering) -> i32 {
        let pointer = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_check(
                pointer,
                self.length,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                g,
            )
        })
    }
    fn write(&mut self, generation: u64, now: u64, index: usize, value: &[u8]) -> i32 {
        let pointer = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_write(
                pointer,
                self.length,
                owner(generation),
                now,
                index,
                span(value),
            )
        })
    }
    fn clear(&mut self) {
        let pointer = self.pointer();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_scl_setting_deinit(pointer, self.length) }),
            0
        );
    }
}
#[derive(Default)]
struct Activation {
    calls: usize,
    refuse: u16,
    count: usize,
    group: u32,
    values: [i64; 2],
}
unsafe extern "C" fn activate(
    context: *mut c_void,
    group: u32,
    values: *const OpenIec61850Bytes,
    count: usize,
) -> u16 {
    let out = unsafe { &mut *context.cast::<Activation>() };
    out.calls += 1;
    out.group = group;
    out.count = count;
    for (i, value) in unsafe { slice::from_raw_parts(values, count) }
        .iter()
        .enumerate()
    {
        let Data::Integer(number) =
            decode_data(unsafe { slice::from_raw_parts(value.data, value.length) }).unwrap()
        else {
            panic!("integer fixture")
        };
        out.values[i] = number;
    }
    out.refuse
}
fn copy(
    p: *const OpenIec61850SclCallerPlan,
    index: usize,
    kind: u32,
    element: usize,
    field: usize,
) -> Vec<u8> {
    let mut n = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_setting_copy(
                p,
                index,
                kind,
                element,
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
            openiec61850_scl_caller_plan_setting_copy(
                p,
                index,
                kind,
                element,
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
#[test]
fn native_setting_catalog_and_runtime_preserve_complete_original_groups_after_source_release() {
    let engineering = graph(
        &source()
            .replace("revision=\"A\"", "revision=\"B\"")
            .replace("actSG=\"2\"", "actSG=\"2\" resvTms=\"7\""),
    );
    let artifact = plan(engineering);
    let mut info = OpenIec61850SclCallerSettingInfo::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_setting_info(artifact, 0, &raw mut info)
        }),
        0
    );
    assert_eq!(
        (info.groups, info.bindings, info.values, info.active_group),
        (2, 1, 2, 2)
    );
    let mut duration = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_setting_edit_timeout_ms(artifact, 0, &raw mut duration)
        }),
        0
    );
    assert_eq!(duration, 7000);
    assert_ne!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_setting_edit_timeout_ms(artifact, 1, &raw mut duration)
        }),
        0
    );
    assert_eq!(duration, 7000);
    assert_eq!(copy(artifact, 0, 1, 0, 0), b"GRID");
    assert_eq!(copy(artifact, 0, 1, 0, 1), b"LLN0$SG$Setting$setVal");
    assert_eq!(copy(artifact, 0, 1, 0, 3), b"LLN0$SE$Setting$setVal");
    assert_eq!(
        decode_data(&copy(artifact, 0, 3, 0, 0)).unwrap(),
        Data::Integer(11)
    );
    assert_eq!(
        decode_data(&copy(artifact, 0, 3, 1, 0)).unwrap(),
        Data::Integer(22)
    );
    let mut roles = Vec::new();
    for i in 0..info.attributes {
        let mut a = OpenIec61850SclCallerSettingAttributeInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_plan_setting_attribute_info(artifact, 0, i, &raw mut a)
            }),
            0
        );
        roles.push(a.role);
        assert!(a.octets.iter().all(|n| *n > 0));
    }
    assert!(roles.starts_with(&[1, 2, 3, 4, 5]));
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    assert_eq!(settings.check(&mut runtime, engineering), 0);
    let foreign = graph(source());
    assert_eq!(settings.check(&mut runtime, foreign), 6);
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
        openiec61850_scl_engineering_destroy(foreign);
    }
    assert_eq!(settings.value(1, 0), Data::Integer(11));
    assert_eq!(settings.value(2, 0), Data::Integer(22));
    assert_eq!(settings.copy(1, 0, 0, 0).0, 6);
    let state = settings.inspect(0);
    assert_eq!(
        (
            state.groups,
            state.active_group,
            state.settings,
            state.edit_group
        ),
        (2, 2, 1, 0)
    );
    assert_eq!(settings.check(&mut runtime, ptr::null()), 0);
    settings.clear();
    runtime.clear();
}
#[test]
fn native_private_edit_requires_exact_generation_and_confirm_does_not_activate_process() {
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
    assert_eq!(settings.command(1, 1, 1, 1), 0);
    assert_eq!(settings.command(2, 2, 1, 2), 6);
    assert_eq!(settings.copy(2, 2, 0, 0).0, 6);
    let wrong = encoded(&Data::Boolean(true));
    assert_eq!(settings.write(1, 2, 0, &wrong), 6);
    let value = encoded(&Data::Integer(33));
    assert_eq!(settings.write(1, 2, 0, &value), 0);
    assert_eq!(settings.value(1, 0), Data::Integer(11));
    let private = settings.copy(1, 3, 0, 0);
    assert_eq!(
        decode_data(&private.2[..private.1]).unwrap(),
        Data::Integer(33)
    );
    assert_eq!(settings.command(2, 3, 2, 0), 6);
    assert_eq!(settings.command(1, 3, 2, 0), 0);
    assert_eq!(settings.value(1, 0), Data::Integer(33));
    assert_eq!(settings.copy(1, 3, 0, 0).0, 6);
    assert_eq!(settings.inspect(3).active_group, 2);
    assert_eq!(settings.command(1, 4, 1, 2), 0);
    assert_eq!(settings.command(2, 5, 3, 0), 0);
    assert_eq!(settings.inspect(5).edit_group, 2);
    assert_eq!(settings.command(1, 104, 4, 0), 0);
    assert_eq!(settings.inspect(104).edit_group, 0);
    let mut callback = Activation {
        refuse: 19,
        ..Activation::default()
    };
    let before = process_values(&mut runtime, 8);
    assert_eq!(settings.activate(0, 105, &mut callback), 6);
    assert_eq!(callback.calls, 0);
    assert_eq!(settings.activate(1, 105, &mut callback), 6);
    assert_eq!(
        (callback.calls, callback.group, callback.values[0]),
        (1, 1, 33)
    );
    assert_eq!(settings.inspect(105).active_group, 2);
    assert_eq!(process_values(&mut runtime, 8), before);
    callback.refuse = 0;
    assert_eq!(settings.activate(1, 106, &mut callback), 0);
    assert_eq!(settings.inspect(106).active_group, 1);
    let after = process_values(&mut runtime, 8);
    assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 3);
    assert!(
        after
            .iter()
            .any(|v| decode_data(v).unwrap() == Data::Integer(33))
    );
    assert!(
        after
            .iter()
            .any(|v| decode_data(v).unwrap() == Data::Unsigned(1))
    );
    assert!(
        after
            .iter()
            .any(|v| decode_data(v).unwrap() == Data::UtcTime(&[1, 2, 3, 4, 5, 6, 7, 0x60]))
    );
    settings.clear();
    runtime.clear();
}
#[test]
fn heterogeneous_setting_groups_have_independent_committed_storage_and_private_owners() {
    let xml = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_setting_groups.icd"
    ));
    let engineering = graph(xml);
    let artifact = plan(engineering);
    let mut model_config = configuration();
    model_config.maximum_variables = 32;
    let mut runtime = Runtime::new_with(artifact, model_config);
    assert_eq!(runtime.initialize(artifact, model_config, 1024), 0);
    let mut first = Settings::new(artifact, 0);
    let mut second = Settings::new(artifact, 1);
    assert_eq!(first.init(artifact, 0, &mut runtime, config()), 0);
    assert_eq!(second.init(artifact, 1, &mut runtime, config()), 0);
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
    assert_eq!(first.inspect(0).settings, 1);
    assert_eq!(
        (second.inspect(0).groups, second.inspect(0).settings),
        (3, 2)
    );
    assert_eq!(first.command(1, 1, 1, 2), 0);
    assert_eq!(second.command(2, 1, 1, 3), 0);
    assert_eq!(second.value(3, 0), Data::Integer(130));
    assert_eq!(second.value(3, 1), Data::Integer(230));
    let value = encoded(&Data::Integer(240));
    assert_eq!(second.write(2, 2, 1, &value), 0);
    assert_eq!(second.command(2, 3, 2, 0), 0);
    assert_eq!(second.value(3, 1), Data::Integer(240));
    assert_eq!(first.value(2, 0), Data::Integer(22));
    assert_eq!(first.inspect(3).edit_group, 2);
    let mut callback = Activation::default();
    assert_eq!(second.activate(3, 4, &mut callback), 0);
    assert_eq!(
        (callback.count, callback.group, callback.values),
        (2, 3, [130, 240])
    );
    assert_eq!(second.inspect(4).active_group, 3);
    assert_eq!(first.inspect(4).active_group, 1);
    assert_eq!(first.activate(2, 5, &mut callback), 0);
    assert_eq!(
        (callback.count, callback.group, callback.values[0]),
        (1, 2, 22)
    );
    assert_eq!(first.inspect(5).active_group, 2);
    second.clear();
    first.clear();
    runtime.clear();
}

#[test]
fn failed_total_quota_leaves_inactive_header_and_supports_retry() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    let mut limited = config();
    limited.maximum_value_bytes = 4;
    limited.maximum_total_bytes = 4;
    assert_eq!(settings.init(artifact, 0, &mut runtime, limited), 6);
    assert_eq!(&settings.memory[0].to_ne_bytes()[..8], &[0; 8]);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    assert_eq!(settings.value(2, 0), Data::Integer(22));
    let (status, used, out) = settings.copy(2, 0, 0, 0);
    assert_eq!((status, used, out), (6, 999, [0xa5; 128]));
    let mut used = 999;
    let pointer = settings.pointer();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_value(
                pointer,
                settings.length,
                owner(1),
                0,
                2,
                0,
                runtime.model.as_mut_ptr().cast(),
                3,
                &raw mut used,
            )
        }),
        1
    );
    assert_eq!(used, 999);
    assert_eq!(settings.value(2, 0), Data::Integer(22));
    settings.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}

#[test]
fn structural_model_publication_invalidates_settings_before_private_mutation() {
    let engineering = graph(source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut settings = Settings::new(artifact, 0);
    assert_eq!(settings.init(artifact, 0, &mut runtime, config()), 0);
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    publish_plan_model(&mut runtime, server, length, artifact);
    assert_eq!(settings.check(&mut runtime, engineering), 6);
    assert_eq!(settings.command(1, 1, 1, 1), 6);
    assert_eq!(settings.copy(1, 1, 2, 0), (6, 999, [0xa5; 128]));
    settings.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
