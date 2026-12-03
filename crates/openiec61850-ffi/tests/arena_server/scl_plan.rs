//! C-created source plan -> copied native list -> original catalog LCB and ReadJournal.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original native source/model/catalog/history owners through plan destruction and wire readback"
)]
use super::*;
use openiec61850_mms::data::{Data, encode_data};
use openiec61850_mms::journal::*;
const SOURCE: &[u8] =
    include_bytes!("../../../openiec61850-scl/tests/fixtures/server/caller_data_set.icd");
fn config() -> OpenIec61850SclDataSetPlanConfig {
    let mut out = core::mem::MaybeUninit::uninit();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_scl_data_set_plan_config_default(out.as_mut_ptr()) }),
        0
    );
    unsafe { out.assume_init() }
}
fn input(source: &[u8]) -> OpenIec61850SclDataSetPlanInput {
    OpenIec61850SclDataSetPlanInput {
        xml: span(source),
        ied: span(b"I"),
        access_point: span(b"A"),
        reference: span(b"LD/LLN0$events"),
        vendor: span(b"v"),
        model: span(b"m"),
        revision: span(b"r"),
    }
}
pub(super) fn create(source: &[u8]) -> *mut OpenIec61850SclDataSetPlan {
    let mut plan = ptr::null_mut();
    let mut result = OpenIec61850SclDataSetPlanResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_create(
                config(),
                input(source),
                &raw mut plan,
                &raw mut result,
            )
        },
        0
    );
    assert_eq!(result.members, 2);
    assert!(result.encoded_bytes > result.definition_bytes);
    plan
}
pub(super) fn copy(plan: *mut OpenIec61850SclDataSetPlan, field: u32, index: usize) -> Vec<u8> {
    let mut required = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_copy(
                plan,
                field,
                index,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        }),
        5
    );
    let mut bytes = vec![0xa5; required + 1];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_copy(
                plan,
                field,
                index,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required,
            )
        }),
        0
    );
    assert_eq!(bytes[required], 0xa5);
    bytes.truncate(required);
    bytes
}
pub(super) fn model(plan: *mut OpenIec61850SclDataSetPlan, untyped: bool) -> (Vec<u128>, usize) {
    let config = OpenIec61850ArenaModelConfig {
        maximum_variables: 2,
        maximum_lists: 2,
        maximum_identifier_bytes: 64,
        maximum_schema_bytes: 256,
        maximum_value_bytes: 128,
        maximum_definition_bytes: 512,
        maximum_batch: 4,
        maximum_pdu: 1024,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_work: 4096,
    };
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_layout(config, &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let definition = copy(plan, 1, 0);
    let (_, members) = decode_define_named_variable_list_request_borrowed(
        &definition,
        VariableAccessLimits::default(),
    )
    .unwrap();
    let mut schemas = [copy(plan, 2, 0), copy(plan, 2, 1)];
    let values = [
        Data::Array(vec![
            Data::Structure(vec![Data::Boolean(false), Data::Integer(-3)]),
            Data::Structure(vec![Data::Boolean(true), Data::Integer(-9)]),
        ]),
        Data::Boolean(true),
    ];
    let mut encoded: [Vec<u8>; 2] = core::array::from_fn(|_| Vec::new());
    for (value, bytes) in values.iter().zip(&mut encoded) {
        encode_data(value, bytes).unwrap();
    }
    let mut rows = members
        .variables
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let ObjectName::DomainSpecific { domain_id, item_id } = member.name else {
                panic!("source domain member")
            };
            OpenIec61850ArenaModelVariable {
                scope: 1,
                writable: 1,
                domain: span(domain_id),
                item: span(item_id),
                schema: if untyped {
                    span(&[])
                } else {
                    span(&schemas[index])
                },
                value: span(&encoded[index]),
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                config,
                rows.as_ptr(),
                rows.len(),
            )
        }),
        0
    );
    for schema in &mut schemas {
        schema.fill(0);
    }
    for value in &mut encoded {
        value.fill(0);
    }
    rows.clear();
    (memory, layout.bytes)
}

#[test]
fn native_source_plan_installs_copied_members_and_survives_plan_destruction() {
    let mut xml = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("GRID", "LD")
        .into_bytes();
    let plan = create(&xml);
    xml.fill(b'?');
    assert_eq!(copy(plan, 0, 0), b"LD/LLN0$events");
    let (mut memory, ml) = model(plan, false);
    let model = memory.as_mut_ptr().cast();
    let mut identity = OpenIec61850ArenaNamedListIdentity {
        namespace: 77,
        slot: 77,
        generation: 77,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut identity)
        }),
        6
    );
    assert_eq!(identity.generation, 77);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1301) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, model.cast())
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, plan.cast())
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut identity)
        }),
        0
    );
    assert_eq!(
        (identity.namespace, identity.slot, identity.generation),
        (1301, 0, 1)
    );
    let mut duplicate = OpenIec61850ArenaNamedListIdentity {
        generation: 77,
        ..identity
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut duplicate)
        }),
        6
    );
    assert_eq!(duplicate.generation, 77);
    no_alloc(|| unsafe { openiec61850_scl_data_set_plan_destroy(plan) });
    check_catalog_history(model, ml, identity);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
}

pub(super) fn check_catalog_history(
    model: *mut c_void,
    ml: usize,
    identity: OpenIec61850ArenaNamedListIdentity,
) {
    let (mut history, jl) = journal_api::named_domain_journal(b"LLN0$journal");
    let journal = history.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    let (mut lg, gl) = lcb_api::workspace_lg();
    let (mut scratch, wl) = snapshots_api::workspace();
    let events = OpenIec61850ArenaEventStaging {
        arena: ptr::null_mut(),
        length: 0,
        bindings: model.cast(),
        count: usize::MAX,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_period(log, ll, 0, 5) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 8) }),
        0
    );
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg.as_mut_ptr().cast(),
        length: gl,
        log: OpenIec61850ArenaLogBinding {
            arena: log,
            length: ll,
            events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"events"),
        data_set: span(&[]),
        log_reference: span(&[]),
        policy: OpenIec61850ArenaServerRcbPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 11,
                generation: 1,
            },
            permissions: 0,
            has_error: 0,
            error_class: 0,
            error_value: 0,
        },
    };
    let config = OpenIec61850ArenaLcbDestinationConfig {
        data_set: span(b"LD/LLN0$events"),
        log_reference: span(b"LD/LLN0$journal"),
        members: 2,
        metadata: OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 0,
            includes_date: 0,
            permissions: 0,
        },
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_layout(1, &raw mut layout) }),
        0
    );
    let mut catalog_bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let catalog_arena = catalog_bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_init(
                catalog_arena,
                layout.bytes,
                &raw const config,
                1,
                0,
            )
        }),
        0
    );
    let tags = [span(b"level"), span(b"state")];
    let mut j = journal_api::binding(journal, jl);
    j.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 2,
    };
    let choice = OpenIec61850ArenaLcbDestinationInput { journal: j, events };
    let catalog = OpenIec61850ArenaLcbCatalog {
        arena: catalog_arena,
        length: layout.bytes,
        inputs: &raw const choice,
        count: 1,
    };
    let input = OpenIec61850ArenaNamedLogSnapshot {
        identity,
        association: 11,
        snapshot: OpenIec61850ArenaLogSnapshot {
            arena: scratch.as_mut_ptr().cast(),
            length: wl,
            members: ptr::null(),
            count: usize::MAX,
            journal: j,
        },
    };
    let mut out = 77;
    let stale = OpenIec61850ArenaNamedLogSnapshot {
        identity: OpenIec61850ArenaNamedListIdentity {
            generation: identity.generation + 1,
            ..identity
        },
        ..input
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                100,
                stale,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(out, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                5,
                input,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(
        (
            out,
            journal_api::usage(journal, jl),
            log_state(log, ll).entries
        ),
        (1, 1, 1)
    );
    read_history(model, ml, j);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(catalog_arena, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_deinit(scratch.as_mut_ptr().cast(), wl)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(endpoint.arena, gl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(journal, jl) }),
        0
    );
}
fn read_history(model: *mut c_void, ml: usize, journal: OpenIec61850ArenaJournalBinding) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let mut bytes = [0; 256];
    let n = encode_read_journal_into(
        250,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$journal",
            },
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        JournalLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let reply = journal_api::exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &bytes[..n],
        journal,
    );
    let (_, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
    let values = page
        .entries
        .iter()
        .next()
        .unwrap()
        .variables
        .iter()
        .map(|v| v.value)
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        [BorrowedData::Integer(-9), BorrowedData::Boolean(true)]
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}

#[test]
fn native_source_plan_argument_source_quota_copy_and_target_refusals_preserve_outputs() {
    let xml = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("GRID", "LD");
    let mut handle = ptr::null_mut();
    let mut result = OpenIec61850SclDataSetPlanResult {
        diagnostic: 77,
        ..Default::default()
    };
    let mut bad = config();
    bad.maximum_depth = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_create(
                bad,
                input(xml.as_bytes()),
                &raw mut handle,
                &raw mut result,
            )
        },
        1
    );
    assert_eq!(result.diagnostic, 77);
    bad = config();
    bad.maximum_encoded_bytes = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_create(
                bad,
                input(xml.as_bytes()),
                &raw mut handle,
                &raw mut result,
            )
        },
        4
    );
    assert!(handle.is_null());
    assert_eq!(result.diagnostic, 14);
    let invalid = xml.replace("ix=\"1\"", "ix=\"9\"");
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_create(
                config(),
                input(invalid.as_bytes()),
                &raw mut handle,
                &raw mut result,
            )
        },
        3
    );
    assert_eq!(result.diagnostic, 300);
    assert!(result.source.length > 0 && result.source.offset < invalid.len());
    assert!(handle.is_null());
    let plan = create(xml.as_bytes());
    let mut required = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_copy(plan, 1, 0, plan.cast(), 1, &raw mut required)
        }),
        1
    );
    assert_eq!(required, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_copy(plan, 2, 9, ptr::null_mut(), 0, &raw mut required)
        }),
        6
    );
    assert_eq!(required, 77);
    let (mut bytes, ml) = model(plan, true);
    let model = bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1302) }),
        0
    );
    let mut out = OpenIec61850ArenaNamedListIdentity {
        generation: 77,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut out)
        }),
        6
    );
    assert_eq!(out.generation, 77);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    unsafe {
        openiec61850_scl_data_set_plan_destroy(plan);
    }
}
