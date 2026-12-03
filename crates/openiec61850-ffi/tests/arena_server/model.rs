//! Original C model/list lifecycle over the shared Rust wire fixture and counted allocator.
use super::*;
#[path = "journal.rs"]
pub(super) mod journal_api;
#[path = "model/publication.rs"]
pub(in crate::server_arena) mod publication_api;
#[cfg(feature = "hosted")]
#[path = "scl_startup.rs"]
mod scl_startup_api;
use openiec61850_mms::variable_access::type_description::*;
pub(super) fn config() -> OpenIec61850ArenaModelConfig {
    OpenIec61850ArenaModelConfig {
        maximum_variables: 4,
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
    }
}
pub(super) fn model() -> (Vec<u128>, usize) {
    model_with_batch(config().maximum_batch)
}
pub(super) fn model_with_batch(maximum_batch: usize) -> (Vec<u128>, usize) {
    let mut config = config();
    config.maximum_batch = maximum_batch;
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u128>());
    let mut memory = vec![0; layout.bytes.div_ceil(16)];
    let mut first = *b"a";
    let mut initial = [0x83, 1, 0xff];
    let mut schema = [0; 64];
    let boolean = BorrowedTypeDescription::Boolean;
    let used = encode_type_into(
        BorrowedType::from_node(&boolean),
        TypeLimits::default(),
        &mut schema,
    )
    .unwrap();
    let rows = [
        OpenIec61850ArenaModelVariable {
            scope: 0,
            writable: 1,
            domain: span(&[]),
            item: span(&first),
            schema: span(&schema[..used]),
            value: span(&initial),
        },
        OpenIec61850ArenaModelVariable {
            scope: 0,
            writable: 1,
            domain: span(&[]),
            item: span(b"b"),
            schema: span(&schema[..used]),
            value: span(&initial),
        },
    ];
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
    first.fill(b'z');
    initial.fill(0);
    schema.fill(0);
    assert_eq!((first[0], initial[0], schema[0]), (b'z', 0, 0));
    (memory, layout.bytes)
}
fn policy(permissions: u32, association: u64) -> OpenIec61850ArenaModelPolicy {
    OpenIec61850ArenaModelPolicy {
        association,
        permissions,
        has_error: 1,
        error_class: 7,
        error_value: 3,
        ..Default::default()
    }
}
fn copied(model: *mut c_void, length: usize, index: usize) -> [u8; 3] {
    let mut output = [0xa5; 3];
    let mut required = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_value(
                model,
                length,
                index,
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        }),
        0
    );
    assert_eq!(required, output.len());
    output
}
#[allow(
    clippy::too_many_arguments,
    reason = "One exchange keeps both independent arena owners, trusted identity and original request explicit"
)]
fn exchange(
    server: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    request: &[u8],
    policy: OpenIec61850ArenaModelPolicy,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(request).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(server, length, driver, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_model(server, length, 1, model, model_length, policy)
        }),
        0
    );
    let mut wire = drain_server(server, length, driver);
    let BorrowedMmsEvent::Data(payload) = super::super::event(peer, &mut wire) else {
        panic!()
    };
    payload.to_vec()
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One connection proves copied schemas, default denial, atomic multi-row Write, retained named-list ownership and explicit cleanup"
)]
fn copied_model_named_lists_metadata_and_atomic_writes_share_one_server() {
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, model_length) = model();
    let model = memory.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    for invalid in [
        OpenIec61850ArenaModelPolicy {
            permissions: 128,
            ..policy(127, 11)
        },
        OpenIec61850ArenaModelPolicy {
            error_class: 255,
            ..policy(127, 11)
        },
        OpenIec61850ArenaModelPolicy {
            has_error: 2,
            ..policy(127, 11)
        },
    ] {
        let calls = driver.backend.calls;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    invalid,
                )
            }),
            1
        );
        assert_eq!(driver.backend.calls, calls);
    }
    assert_eq!(copied(model, model_length, 0), [0x83, 1, 0xff]);
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let values = [BorrowedData::Boolean(false); 2];
    let write = BorrowedWriteRequest {
        variables,
        values: BorrowedDataValues::from_slice(&values),
    };
    let mut encoded = [0; 1024];
    let used = encode_write_request_into(7, write, &mut encoded).unwrap();
    let rejected = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(0, 11),
    );
    let negative = decode_confirmed_error(&rejected).unwrap();
    assert_eq!(
        (negative.invoke_id, negative.service_error.error_class),
        (7, ErrorClass { class: 7, value: 3 })
    );
    assert_eq!(copied(model, model_length, 0), [0x83, 1, 0xff]);
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_write_response_borrowed(&reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success; 2]
    );
    assert_eq!(copied(model, model_length, 1), [0x83, 1, 0]);
    let bad = [BorrowedData::Boolean(true), BorrowedData::Integer(7)];
    let used = encode_write_request_into(
        8,
        BorrowedWriteRequest {
            values: BorrowedDataValues::from_slice(&bad),
            ..write
        },
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 8);
    assert_eq!(copied(model, model_length, 0), [0x83, 1, 0]);
    assert_eq!(copied(model, model_length, 1), [0x83, 1, 0]);
    let list = ObjectName::AssociationSpecific(b"set");
    let query = openiec61850_mms::services::GetNameListRequest {
        object_class: openiec61850_mms::services::ObjectClass::NamedVariable,
        object_scope: openiec61850_mms::services::ObjectScope::VmdSpecific,
        continue_after: None,
    };
    let used =
        openiec61850_mms::services::encode_get_name_list_request_into(14, query, &mut encoded)
            .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(16, 11),
    );
    let (_, page) =
        openiec61850_mms::services::decode_get_name_list_response_borrowed(&reply).unwrap();
    assert_eq!(
        page.identifiers.iter().collect::<Vec<_>>(),
        vec![&b"a"[..], &b"b"[..]]
    );
    assert!(!page.more_follows);
    let used = encode_define_named_variable_list_request_into(
        9,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_define_named_variable_list_response(&reply).unwrap(),
        9
    );
    let used = encode_read_request_into(
        10,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut encoded,
    )
    .unwrap();
    let hidden = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 12),
    );
    assert_eq!(decode_confirmed_error(&hidden).unwrap().invoke_id, 10);
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    let (_, response) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    assert_eq!(response.results.len(), 2);
    assert!(response.variables.is_some());
    let used = encode_get_named_variable_list_attributes_request_into(
        12,
        list,
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(
            &reply,
            VariableAccessLimits::default()
        )
        .unwrap()
        .1
        .variables
        .len(),
        2
    );
    let used = encode_request_into(11, names[0], TypeLimits::default(), &mut encoded).unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    let (_, attributes) = decode_response_borrowed(&reply, TypeLimits::default()).unwrap();
    assert_eq!(
        attributes.description,
        BorrowedType::from_node(&BorrowedTypeDescription::Boolean)
    );
    let temporary = ObjectName::VmdSpecific(b"temporary");
    let used = encode_define_named_variable_list_request_into(
        15,
        BorrowedNamedVariableList {
            name: temporary,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_define_named_variable_list_response(&reply).unwrap(),
        15
    );
    let used = encode_delete_named_variable_list_request_into(
        16,
        BorrowedDeleteNamedVariableListRequest {
            scope: DeleteScope::Specific,
            names: BorrowedObjectNames::from_slice(&[temporary]),
            domain: None,
        },
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_delete_named_variable_list_response(&reply).unwrap(),
        (
            16,
            DeleteNamedVariableListResponse {
                number_matched: 1,
                number_deleted: 1,
            }
        )
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_clear_association(model, model_length, 12) }),
        0
    );
    let used = encode_get_named_variable_list_attributes_request_into(
        13,
        list,
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(
            &reply,
            VariableAccessLimits::default()
        )
        .unwrap()
        .0,
        13
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_clear_association(model, model_length, 11) }),
        0
    );
    let reply = exchange(
        server,
        length,
        model,
        model_length,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 13);
    assert_eq!(copied(model, model_length, 0), [0x83, 1, 0]);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(server, length) },
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, model_length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_model_deinit(model, model_length) },
        6
    );
}
#[test]
fn unfit_negative_profile_precedes_atomic_model_mutation() {
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, model_length) = model();
    let model = memory.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client_with_receive_detail(&mut storage, &mut upper, true, 100, 512, Some(8));
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let values = [BorrowedData::Boolean(false); 2];
    let mut encoded = [0; 128];
    let used = encode_write_request_into(
        7,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut encoded,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&encoded[..used]).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_model(
                server,
                length,
                1,
                model,
                model_length,
                policy(127, 11),
            )
        }),
        8
    );
    assert_eq!(copied(model, model_length, 0), [0x83, 1, 0xff]);
    assert_eq!(copied(model, model_length, 1), [0x83, 1, 0xff]);
    assert_eq!(driver.backend.tx, [] as [u8; 0]);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(server, length) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_model_deinit(model, model_length) },
        0
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Initialization retry, invalid extents and output preservation share one independently owned region"
)]
fn model_preflight_alias_and_capacity_failures_preserve_live_storage() {
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_model_layout(config(), &raw mut layout) },
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16) + 1];
    let region = memory.as_mut_ptr().cast::<c_void>();
    let row = OpenIec61850ArenaModelVariable {
        scope: 0,
        writable: 1,
        domain: span(&[]),
        item: span(b"a"),
        schema: span(&[0x83, 0]),
        value: span(&[0x83, 1, 0xff]),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(region, layout.bytes - 1, config(), &raw const row, 1)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(
                region.byte_add(1),
                layout.bytes,
                config(),
                &raw const row,
                1,
            )
        }),
        1
    );
    let duplicates = [row; 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(region, layout.bytes, config(), duplicates.as_ptr(), 2)
        }),
        3
    );
    assert_eq!(unsafe { region.cast::<u64>().read() }, 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(region, layout.bytes, config(), &raw const row, 1)
        }),
        0
    );
    let mut required = 99;
    let mut out = [0xa5; 16];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_value(
                region,
                layout.bytes,
                0,
                out.as_mut_ptr(),
                2,
                &raw mut required,
            )
        }),
        5
    );
    assert_eq!(required, 3);
    assert_eq!(out, [0xa5; 16]);
    required = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_value(
                region,
                layout.bytes,
                1,
                out.as_mut_ptr(),
                out.len(),
                &raw mut required,
            )
        }),
        1
    );
    assert_eq!(required, 99);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_value(
                region,
                layout.bytes,
                0,
                region.cast(),
                3,
                &raw mut required,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_model(
                region,
                layout.bytes,
                1,
                region,
                layout.bytes,
                policy(127, 11),
            )
        }),
        1
    );
    assert_eq!(required, 99);
    assert_eq!(copied(region, layout.bytes, 0), [0x83, 1, 0xff]);
    assert_eq!(
        unsafe { openiec61850_arena_model_deinit(region, layout.bytes) },
        0
    );
}
