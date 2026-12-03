//! Direct producer bootstrap with the same runtime in hosted and freestanding profiles.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Retain model, copied engineering, RCB and checkpoint through complete initialization and teardown"
)]
fn native_report_seed_uses_plain_model_and_rejects_unavailable_source_authority() {
    let (mut memory, length) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, length, 7201, &raw mut version)
        }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_model_named_list_namespace(model, length, 7202)
        }),
        0
    );
    let mut definition = [0; 256];
    let names = [ObjectName::VmdSpecific(b"a")];
    let n = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            },
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut definition,
    )
    .unwrap();
    let schemas = [span(&[0x83, 0])];
    let set = OpenIec61850ArenaDataSetSeed {
        definition: span(&definition[..n]),
        schemas: schemas.as_ptr(),
        count: 1,
        maximum_source_bytes: 1024,
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_model_install_data_set_seed(model, length, set, &raw mut identity)
        }),
        0
    );
    #[cfg(feature = "caller-goose")]
    check_goose_plan_binding(model, length, identity);
    for class in [1, 2] {
        let config = OpenIec61850ArenaServerRcbConfig {
            class_: class,
            members: 1,
            sequence: 0,
            ..rcb_api::rcb_config()
        };
        let members = [OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(b"LD/a"),
        }];
        let plan = OpenIec61850ArenaReportSeed {
            instance_namespace: 7300 + u64::from(class),
            config,
            binding: OpenIec61850ArenaServerRcbBinding {
                domain: span(b"LD"),
                logical_node: span(b"LLN0"),
                name: span(b"r1"),
                report_id: span(b"report"),
                data_set: span(b"LD/set"),
            },
            members: members.as_ptr(),
            data_set: set,
        };
        let mut layout = core::mem::MaybeUninit::<OpenIec61850ArenaSclReportLayout>::uninit();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_report_seed_layout(plan, 1, layout.as_mut_ptr())
            }),
            0
        );
        let layout = unsafe { layout.assume_init() };
        let mut rcb = vec![0u128; layout.rcb.bytes.div_ceil(16)];
        let mut checkpoint = vec![0u128; layout.source_bytes.div_ceil(16)];
        let mut scratch = [OpenIec61850ArenaServerRcbMember {
            present: 0,
            reference: span(&[]),
        }];
        let r = rcb.as_mut_ptr().cast();
        let c = checkpoint.as_mut_ptr().cast();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_report_seed_init(
                    plan,
                    1,
                    model,
                    length,
                    r,
                    layout.rcb.bytes,
                    c,
                    layout.source_bytes,
                    scratch.as_mut_ptr(),
                    1,
                )
            }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_scl_report_check(
                    c,
                    layout.source_bytes,
                    r,
                    layout.rcb.bytes,
                    model,
                    length,
                    core::ptr::null(),
                )
            }),
            0
        );
        #[cfg(not(feature = "hosted"))]
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_scl_report_check(
                    c,
                    layout.source_bytes,
                    r,
                    layout.rcb.bytes,
                    model,
                    length,
                    core::ptr::without_provenance(0x1000),
                )
            }),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_scl_report_source_deinit(c, layout.source_bytes)
            }),
            0
        );
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_rcb_deinit(r, layout.rcb.bytes) }),
            0
        );
    }
    definition.fill(0);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_model_deinit(model, length) }),
        0
    );
}

#[cfg(feature = "caller-goose")]
fn check_goose_plan_binding(
    model: *mut core::ffi::c_void,
    model_length: usize,
    expected: OpenIec61850ArenaNamedListIdentity,
) {
    let mut layout = OpenIec61850GooseArenaLayout::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_bound_frame_layout(&raw mut layout) },
        0
    );
    let mut arena = [0u64; 640];
    assert!(layout.bytes <= core::mem::size_of_val(&arena));
    assert!(layout.alignment <= core::mem::align_of_val(&arena));
    let goose = arena.as_mut_ptr().cast();
    let config = OpenIec61850GooseArenaConfig {
        abi_version: 1,
        mode: 0,
        configuration_revision: 7,
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        time_allowed_to_live_multiplier: 2,
        simulation: 0,
        needs_commissioning: 0,
        interval_count: 0,
        intervals_ms: [0; 32],
    };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_goose_arena_retained_init(goose, layout.bytes, config, 0)
        }),
        0
    );
    let mut plan = goose_frame_plan();
    let bind = |plan, association, out| {
        no_allocator(|| unsafe {
            openiec61850_arena_model_bind_goose_frame_plan(
                model,
                model_length,
                goose,
                layout.bytes,
                plan,
                association,
                out,
            )
        })
    };
    let mut actual = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        bind(&raw const plan, 11, &raw mut actual),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(actual.namespace, 0);
    plan.configuration_revision = 7;
    plan.data_set[3] = b'x';
    assert_eq!(
        bind(&raw const plan, 11, &raw mut actual),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(actual.namespace, 0);
    plan.data_set[3] = b's';
    assert_eq!(bind(&raw const plan, 12, &raw mut actual), 0);
    assert_eq!(
        (actual.namespace, actual.slot, actual.generation),
        (expected.namespace, expected.slot, expected.generation)
    );
    assert_eq!(bind(&raw const plan, 12, &raw mut actual), 0);
    assert_eq!(
        bind(&raw const plan, 11, &raw mut actual),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let (mut scratch, workspace_length) = rcb_api::snapshots_api::workspace();
    let source = OpenIec61850ArenaGooseDataSet {
        workspace: scratch.as_mut_ptr().cast(),
        workspace_length,
        identity: actual,
        association: 12,
        timestamp: [0; 8],
    };
    let mut ticket = OpenIec61850GooseArenaResult::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_model_prepare_goose_dataset(
                model,
                model_length,
                goose,
                layout.bytes,
                0,
                0,
                source,
                &raw mut ticket,
            )
        }),
        0
    );
    assert_eq!((ticket.due, ticket.configuration_revision), (1, 7));
    assert_eq!(
        unsafe { openiec61850_goose_arena_deinit(goose, layout.bytes) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_snapshot_reports_deinit(source.workspace, workspace_length) },
        0
    );
}

#[cfg(feature = "caller-goose")]
fn goose_frame_plan() -> OpenIec61850GooseFramePlan {
    let mut plan = OpenIec61850GooseFramePlan {
        destination: [1, 12, 205, 1, 0, 1],
        source: [2, 0, 0, 0, 0, 1],
        app_id: 1,
        configuration_revision: 8,
        has_vlan: 0,
        vlan_priority: 0,
        vlan_drop_eligible: 0,
        vlan_id: 0,
        has_goose_id: 0,
        reference_lengths: [12, 6, 0],
        control_block_reference: [0; 256],
        data_set: [0; 256],
        goose_id: [0; 256],
    };
    plan.control_block_reference[..12].copy_from_slice(b"LD/LLN0$GO$g");
    plan.data_set[..6].copy_from_slice(b"LD/set");
    plan
}
