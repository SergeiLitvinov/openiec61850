//! Original caller-region C client regression against the shared Rust server fixture.
#![allow(
    clippy::duplicate_mod,
    reason = "The same acceptance fixtures are compiled for caller and managed ABI ownership."
)]
#![allow(
    dead_code,
    reason = "Shared association fixture includes other service helpers"
)]
include!("../../openiec61850-mms/tests/support/borrowed_mms.rs");
#[path = "arena_client/discovery_refresh.rs"]
mod discovery_refresh_api;
use openiec61850_ffi::*;
#[path = "arena_client/file_services.rs"]
mod file_services;
#[path = "arena_client/list_services.rs"]
mod list_services;
use file_services::*;
use list_services::*;
#[path = "arena_client/binary_time.rs"]
mod binary_time_api;
#[path = "arena_client/control.rs"]
mod control_api;
#[path = "arena_client/data_tree.rs"]
mod data_tree_api;
#[path = "arena_client/journal.rs"]
mod journal_api;
#[path = "arena_client/journal_dense.rs"]
mod journal_dense_api;
#[path = "arena_client/journal_history.rs"]
mod journal_history_api;
#[path = "arena_client/journal_retained.rs"]
mod journal_retained_api;
#[path = "arena_client/lcb.rs"]
mod lcb_api;
#[path = "arena_client/managed_files.rs"]
mod managed_files;
#[path = "arena_client/owned.rs"]
mod owned_api;
#[path = "arena_client/owned_services.rs"]
mod owned_services;
#[path = "arena_client/rcb.rs"]
mod rcb_api;
#[path = "arena_client/router.rs"]
mod router_api;
#[path = "arena_client/scl_data_set_plan.rs"]
mod scl_data_set_plan;
#[path = "arena_client/scl_resources.rs"]
mod scl_resources;
#[path = "arena_server/connection.rs"]
mod server_arena;
#[path = "arena_client/settings.rs"]
mod setting_api;
#[path = "arena_client/stream.rs"]
mod stream_api;
#[path = "arena_client/upload.rs"]
mod upload_api;
use openiec61850_mms::error_pdu::*;
use openiec61850_mms::{data::*, variable_access::*};
include!("support/arena_mms.rs");
fn model_config() -> OpenIec61850ArenaDiscoveryConfig {
    OpenIec61850ArenaDiscoveryConfig {
        names: scan_config(),
        maximum_scopes: 3,
        maximum_schema_bytes: 256,
        maximum_scope_attribute_bytes: 1024,
        maximum_total_pages: 9,
        maximum_total_identifiers: 12,
        maximum_total_name_bytes: 192,
        maximum_total_comparisons: 192,
        maximum_total_attribute_bytes: 3072,
    }
}
fn directory_scan_config() -> OpenIec61850ArenaDirectoryScanConfig {
    OpenIec61850ArenaDirectoryScanConfig {
        maximum_pages: 2,
        maximum_page_bytes: 256,
        maximum_entries: 4,
        maximum_page_entries: 4,
        maximum_name_bytes: 128,
        maximum_pdu_bytes: 512,
        maximum_comparisons: 16,
        maximum_comparison_bytes: 1024,
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized SGCB C requests verify shared mappings, validation, retained IDs and explicit command errors"
)]
fn setting_group_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let name = b"LD/LLN0.SGCB";
    let mut response = [0u8; 512];
    let activation = [0u8; 8];
    for reservation in 0..=1 {
        let id = 7000 + reservation;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_read_setting_group(
                    arena,
                    len,
                    id,
                    50,
                    name.as_ptr(),
                    name.len(),
                    reservation,
                )
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, read) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = read.variables else {
            panic!();
        };
        let names = [
            b"LLN0$SP$SGCB$NumOfSG".as_slice(),
            b"LLN0$SP$SGCB$ActSG",
            b"LLN0$SP$SGCB$EditSG",
            b"LLN0$SP$SGCB$CnfEdit",
            b"LLN0$SP$SGCB$LActTm",
            b"LLN0$SP$SGCB$ResvTms",
        ];
        let count = 5 + usize::try_from(reservation).unwrap();
        assert_eq!(variables.len(), count);
        for (variable, item) in variables.iter().zip(&names[..count]) {
            assert_eq!(
                variable.name,
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: item
                }
            );
        }
        let values = [
            BorrowedAccessResult::Success(BorrowedData::Unsigned(4)),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(2)),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(3)),
            BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
            BorrowedAccessResult::Success(BorrowedData::UtcTime(&activation)),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(30)),
        ];
        let mut status = OpenIec61850ArenaSettingGroupStatus {
            invoke_id: 99,
            ..Default::default()
        };
        // Wrong range, type, cardinality and per-field denial must not retire the request.
        for (index, replacement, short) in [
            (
                1,
                BorrowedAccessResult::Success(BorrowedData::Unsigned(5)),
                false,
            ),
            (
                0,
                BorrowedAccessResult::Success(BorrowedData::Integer(4)),
                false,
            ),
            (2, BorrowedAccessResult::Failure(3), false),
            (1, values[1], true),
        ] {
            let mut invalid = values;
            invalid[index] = replacement;
            let n = encode_read_response_into(
                id,
                BorrowedAccessResults::from_slice(&invalid[..count - usize::from(short)]),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_setting_group(arena, len, 1, &raw mut status)
                }),
                8
            );
            assert_eq!(status.invoke_id, 99);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_read_setting_group(
                        arena,
                        len,
                        id,
                        50,
                        name.as_ptr(),
                        name.len(),
                        reservation,
                    )
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
        let n = encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values[..count]),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_setting_group(arena, len, 1, &raw mut status)
            }),
            0
        );
        assert_eq!(
            (
                status.invoke_id,
                status.number_of_groups,
                status.active_group,
                status.edit_group,
                status.confirm_edit,
                status.last_activation,
                status.has_reservation,
                status.reservation_seconds
            ),
            (
                id,
                4,
                2,
                3,
                0,
                activation,
                reservation,
                if reservation == 1 { 30 } else { 0 }
            )
        );
    }
    for (command, group, field, value) in [
        (
            1,
            2,
            b"LLN0$SP$SGCB$ActSG".as_slice(),
            BorrowedData::Unsigned(2),
        ),
        (2, 3, b"LLN0$SP$SGCB$EditSG", BorrowedData::Unsigned(3)),
        (3, 0, b"LLN0$SP$SGCB$CnfEdit", BorrowedData::Boolean(true)),
        (4, 0, b"LLN0$SP$SGCB$EditSG", BorrowedData::Unsigned(0)),
    ] {
        let id = 7010 + command;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_command_setting_group(
                    arena,
                    len,
                    id,
                    50,
                    name.as_ptr(),
                    name.len(),
                    command,
                    group,
                )
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, write) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = write.variables else {
            panic!();
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: field
            }
        );
        assert_eq!(write.values.iter().next().unwrap(), value);
        let results = [if command == 4 {
            WriteResult::Failure(3)
        } else {
            WriteResult::Success
        }];
        let n = encode_write_response_into(id, &results, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut result = OpenIec61850ArenaAccessResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_access(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(
            (result.invoke_id, result.failed, result.access_error),
            (
                id,
                u32::from(command == 4),
                if command == 4 { 3 } else { 0 }
            )
        );
    }
    for (command, group) in [(0, 0), (1, 0), (2, 0), (3, 1), (4, 1), (5, 0)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_command_setting_group(
                    arena,
                    len,
                    7020,
                    50,
                    name.as_ptr(),
                    name.len(),
                    command,
                    group,
                )
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read_setting_group(
                arena,
                len,
                7020,
                50,
                name.as_ptr(),
                name.len(),
                2,
            )
        }),
        1
    );
}
fn domain_config() -> OpenIec61850ArenaNameScanConfig {
    OpenIec61850ArenaNameScanConfig {
        maximum_identifiers: 2,
        ..scan_config()
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized automatic C discovery validates paging, empty domains, schemas and quota retention without allocation"
)]
fn automatic_model_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::{
        services::{
            ObjectClass, ObjectScope, decode_get_name_list_request,
            encode_get_name_list_response_into,
        },
        variable_access::type_description::*,
    };
    let mut p = OpenIec61850ArenaDiscoveryProgress::default();
    let mut response = [0u8; 512];
    let mut identity = OpenIec61850ArenaListName {
        scope: 99,
        domain: core::ptr::null(),
        domain_length: 0,
        item: core::ptr::null(),
        item_length: 0,
    };
    let mut bytes = [0xa5; 16];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_domains_begin(
                arena,
                len,
                1,
                50,
                model_config(),
                scan_config(),
            )
        }),
        1
    ); // Four declared domains cannot fit three scope reservations; no implicit clamp.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_domains_begin(
                arena,
                len,
                1,
                50,
                model_config(),
                domain_config(),
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_scope(
                arena,
                len,
                0,
                bytes.as_mut_ptr(),
                16,
                &raw mut identity,
            )
        }),
        6
    );
    assert_eq!(identity.scope, 99);
    for (id, names, more, class, scope, marker) in [
        (
            6100,
            &[b"z".as_slice()][..],
            true,
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            None,
        ),
        (
            6101,
            &[b"a".as_slice()][..],
            false,
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            Some(b"z".as_slice()),
        ),
        (
            6102,
            &[b"x".as_slice()][..],
            false,
            ObjectClass::NamedVariable,
            ObjectScope::DomainSpecific(b"z"),
            None,
        ),
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_next(arena, len, 1, id, &raw mut p)
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, q) = decode_get_name_list_request(data).unwrap();
        assert_eq!(
            (actual, q.object_class, q.object_scope, q.continue_after),
            (id, class, scope, marker)
        );
        if id == 6101 {
            let n = encode_get_name_list_response_into(id, &[b"z"], false, &mut response).unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
                }),
                8
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p)
                }),
                0
            );
            assert_eq!(
                (p.scopes, p.identifiers, p.has_pending, p.invoke_id),
                (0, 1, 1, id)
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
        let n = encode_get_name_list_response_into(id, names, more, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, 6103, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!();
    };
    assert_eq!(
        decode_request(data, TypeLimits::default()).unwrap(),
        (
            6103,
            ObjectName::DomainSpecific {
                domain_id: b"z",
                item_id: b"x"
            }
        )
    );
    let boolean = BorrowedTypeDescription::Boolean;
    let n = encode_response_into(
        6103,
        BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&boolean),
        },
        TypeLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_scope(
                arena,
                len,
                0,
                bytes.as_mut_ptr(),
                16,
                &raw mut identity,
            )
        }),
        6
    ); // Even a finished child remains unpublished until the whole observation completes.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, 6104, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!();
    };
    let (_, q) = decode_get_name_list_request(data).unwrap();
    assert_eq!(q.object_scope, ObjectScope::DomainSpecific(b"a"));
    let n = encode_get_name_list_response_into(6104, &[], false, &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        0
    );
    assert_eq!(
        (
            p.state,
            p.scopes,
            p.completed_scopes,
            p.pages,
            p.identifiers,
            p.name_bytes,
            p.attributes
        ),
        (3, 2, 2, 4, 3, 5, 1)
    ); // Domain names plus their separate identity copies are charged.
    for (index, domain, count) in [(0, b"z".as_slice(), 1), (1, b"a".as_slice(), 0)] {
        let mut actual = 99;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_variable_count(
                    arena,
                    len,
                    index,
                    &raw mut actual,
                )
            }),
            0
        );
        assert_eq!(actual, count);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_scope(
                    arena,
                    len,
                    index,
                    bytes.as_mut_ptr(),
                    0,
                    &raw mut identity,
                )
            }),
            5
        );
        assert_eq!(
            (identity.scope, identity.domain_length, identity.item_length),
            (2, 1, 0)
        );
        assert!(identity.domain.is_null());
        assert_eq!(bytes, [0xa5; 16]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_scope(
                    arena,
                    len,
                    index,
                    bytes.as_mut_ptr(),
                    16,
                    &raw mut identity,
                )
            }),
            0
        );
        assert_eq!(
            unsafe { core::slice::from_raw_parts(identity.domain, identity.domain_length) },
            domain
        );
        bytes.fill(0xa5);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_name(
                arena,
                len,
                0,
                0,
                bytes.as_mut_ptr(),
                16,
                &raw mut identity,
            )
        }),
        0
    );
    assert_eq!(&bytes[..2], b"zx");
    let mut info = OpenIec61850ArenaTypeInfo::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_type(
                arena,
                len,
                0,
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut info,
            )
        }),
        5
    );
    assert_eq!((info.nodes, info.bytes), (1, 0));
    discovery_refresh_api::profile(arena, len, backend, peer, true);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_end(arena, len) }),
        0
    );
    // Empty catalog completes without querying invented domains. Aggregate catalog quotas retain ID.
    for (id, config, names, expected) in [
        (6110, model_config(), &[][..], 0),
        (
            6111,
            OpenIec61850ArenaDiscoveryConfig {
                maximum_total_name_bytes: 1,
                ..model_config()
            },
            &[b"z".as_slice()][..],
            8,
        ),
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_domains_begin(
                    arena,
                    len,
                    1,
                    50,
                    config,
                    domain_config(),
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_next(arena, len, 1, id, &raw mut p)
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        assert!(matches!(
            event(peer, &mut request),
            BorrowedMmsEvent::Data(_)
        ));
        let n = encode_get_name_list_response_into(id, names, false, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
            }),
            expected
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p)
            }),
            0
        );
        if expected == 0 {
            assert_eq!((p.state, p.scopes, p.identifiers), (3, 0, 0));
        } else {
            assert_eq!(
                (p.state, p.has_pending, p.invoke_id, p.identifiers),
                (1, 1, id, 0)
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discovery_end(arena, len) }),
            0
        );
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized C model observation verifies original-client coordination, all scopes, retained native schemas and aggregate admission"
)]
fn model_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::{
        services::{decode_get_name_list_request, encode_get_name_list_response_into},
        variable_access::type_description::*,
    };
    let q = |scope| OpenIec61850ArenaNameQuery {
        object_class: 0,
        scope,
        domain: if scope == 2 {
            b"LD".as_ptr()
        } else {
            core::ptr::null()
        },
        domain_length: if scope == 2 { 2 } else { 0 },
        has_continue_after: 0,
        continue_after: core::ptr::null(),
        continue_after_length: 0,
    };
    let scopes = [q(1), q(2), q(3)];
    let mut p = OpenIec61850ArenaDiscoveryProgress::default();
    let mut count = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_begin(
                arena,
                len,
                1,
                50,
                model_config(),
                [q(1), q(1)].as_ptr(),
                2,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_begin(
                arena,
                len,
                1,
                50,
                model_config(),
                scopes.as_ptr(),
                3,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_begin(arena, len, 1, 50, scan_config(), q(1))
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_get_names(arena, len, 5100, 50, q(1)) }),
        6
    );
    let object = OpenIec61850ArenaListName {
        scope: 1,
        domain: core::ptr::null(),
        domain_length: 0,
        item: b"n0".as_ptr(),
        item_length: 2,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_get_variable_attributes(arena, len, 5100, 50, object)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
        6
    );
    let integer = BorrowedTypeDescription::Integer(32);
    let boolean = BorrowedTypeDescription::Boolean;
    let array = BorrowedTypeDescription::Array {
        count: 1024,
        element: BorrowedType::from_node(&boolean),
    };
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"count"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"values"),
            description: BorrowedType::from_node(&array),
        },
    ];
    let structure = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let mut response = [0u8; 512];
    for (scope, query) in scopes.iter().enumerate() {
        let id = 5000 + u32::try_from(scope).unwrap() * 10;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_variable_count(arena, len, 0, &raw mut count)
            }),
            6
        );
        assert_eq!(count, 99);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_next(arena, len, 1, id, &raw mut p)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_next(arena, len, 1, id + 1, &raw mut p)
            }),
            6
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, request) = decode_get_name_list_request(data).unwrap();
        assert_eq!((actual, request.continue_after), (id, None));
        assert_eq!(
            request.object_class,
            openiec61850_mms::services::ObjectClass::NamedVariable
        );
        let n =
            encode_get_name_list_response_into(id, &[b"n0", b"n1"], false, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
            }),
            0
        );
        assert_eq!(p.state, 2);
        if scope == 0 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_read(
                        arena,
                        len,
                        6000,
                        50,
                        b"LD/LLN0.Mod.stVal".as_ptr(),
                        17,
                        b"ST".as_ptr(),
                    )
                }),
                0
            );
            let mut read = drain_client(arena, len, backend);
            assert!(matches!(event(peer, &mut read), BorrowedMmsEvent::Data(_)));
        }
        for index in 0..2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_discovery_next(
                        arena,
                        len,
                        1,
                        id + 1 + index,
                        &raw mut p,
                    )
                }),
                0
            );
            let mut request = drain_client(arena, len, backend);
            let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
                panic!();
            };
            let (actual, name) = decode_request(data, TypeLimits::default()).unwrap();
            assert_eq!(actual, id + 1 + index);
            let item = if index == 0 {
                b"n0".as_slice()
            } else {
                b"n1".as_slice()
            };
            assert_eq!(
                name,
                match query.scope {
                    1 => ObjectName::VmdSpecific(item),
                    2 => ObjectName::DomainSpecific {
                        domain_id: b"LD",
                        item_id: item
                    },
                    _ => ObjectName::AssociationSpecific(item),
                }
            );
            if scope == 0 && index == 0 {
                let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
                let n = encode_read_response_into(
                    6000,
                    BorrowedAccessResults::from_slice(&results),
                    &mut response,
                )
                .unwrap();
                peer.queue_data::<Infallible>(&response[..n]).unwrap();
                backend.rx = drain(peer, 1);
                accept_peer(arena, len, backend, 2);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
                    }),
                    8
                );
                let mut result = OpenIec61850ArenaAccessResult::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_access(
                            arena,
                            len,
                            1,
                            core::ptr::null_mut(),
                            0,
                            &raw mut result,
                        )
                    }),
                    0
                );
                assert_eq!(result.invoke_id, 6000);
            }
            let description = if index == 0 { &structure } else { &boolean };
            let n = encode_response_into(
                id + 1 + index,
                BorrowedVariableAttributes {
                    deletable: index == 0,
                    description: BorrowedType::from_node(description),
                },
                TypeLimits::default(),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
                }),
                0
            );
        }
    }
    assert_eq!(
        (
            p.state,
            p.completed_scopes,
            p.scopes,
            p.identifiers,
            p.attributes,
            p.deadline_ms
        ),
        (3, 3, 3, 6, 6, 50)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p) }),
        0
    );
    let empty = OpenIec61850ArenaTypeNode {
        parent: 99,
        kind: 99,
        children: 0,
        array_count: 0,
        width: 0,
        exponent_width: 0,
        has_name: 0,
        name: core::ptr::null(),
        name_length: 0,
    };
    let mut nodes = [empty; 4];
    let mut bytes = [0xa5; 64];
    let mut info = OpenIec61850ArenaTypeInfo::default();
    let mut identity = object;
    for scope in 0..3 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_variable_count(
                    arena,
                    len,
                    scope,
                    &raw mut count,
                )
            }),
            0
        );
        assert_eq!(count, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_name(
                    arena,
                    len,
                    scope,
                    0,
                    bytes.as_mut_ptr(),
                    0,
                    &raw mut identity,
                )
            }),
            5
        );
        assert!(identity.item.is_null());
        assert_eq!(identity.item_length, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_name(
                    arena,
                    len,
                    scope,
                    0,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut identity,
                )
            }),
            0
        );
        assert_eq!(identity.scope, u32::try_from(scope).unwrap() + 1);
        assert_eq!(
            unsafe { core::slice::from_raw_parts(identity.item, 2) },
            b"n0"
        );
        for (capacity, byte_capacity) in [(3, 64), (4, 10)] {
            nodes = [empty; 4];
            bytes.fill(0xa5);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_discovery_type(
                        arena,
                        len,
                        scope,
                        0,
                        nodes.as_mut_ptr(),
                        capacity,
                        bytes.as_mut_ptr(),
                        byte_capacity,
                        &raw mut info,
                    )
                }),
                5
            );
            assert_eq!((info.invoke_id, info.nodes, info.bytes), (0, 4, 11));
            assert!(nodes.iter().all(|n| n.kind == 99));
            assert_eq!(bytes, [0xa5; 64]);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_type(
                    arena,
                    len,
                    scope,
                    0,
                    nodes.as_mut_ptr(),
                    4,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut info,
                )
            }),
            0
        );
        assert_eq!(
            (
                nodes[0].kind,
                nodes[1].parent,
                nodes[2].array_count,
                nodes[3].parent,
                info.deletable
            ),
            (2, 0, 1024, 2, 1)
        );
        assert_eq!(&bytes[..11], b"countvalues");
    }
    discovery_refresh_api::profile(arena, len, backend, peer, false);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_end(arena, len) }),
        0
    );
    let config = OpenIec61850ArenaDiscoveryConfig {
        maximum_total_attribute_bytes: 1,
        ..model_config()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_begin(arena, len, 1, 50, config, scopes.as_ptr(), 1)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, 5900, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let n = encode_get_name_list_response_into(5900, &[b"n0"], false, &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, 5901, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let n = encode_response_into(
        5901,
        BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&boolean),
        },
        TypeLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        8
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p) }),
        0
    );
    assert_eq!((p.attributes, p.has_pending, p.invoke_id), (0, 1, 5901));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_end(arena, len) }),
        0
    );
}
fn scan_config() -> OpenIec61850ArenaNameScanConfig {
    OpenIec61850ArenaNameScanConfig {
        maximum_pages: 3,
        maximum_identifiers: 4,
        maximum_name_bytes: 64,
        maximum_comparisons: 64,
        maximum_page_identifiers: 2,
        maximum_identifier_length: 32,
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized whole-scan allocation counter covers quotas, retained original operations and copied publication"
)]
fn scan_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::services::{
        decode_get_name_list_request, encode_get_name_list_response_into,
    };
    let mut response = [0u8; 256];
    let mut scan_event = OpenIec61850ArenaNameScanProgress::default();
    let q = |scope| OpenIec61850ArenaNameQuery {
        object_class: 8,
        scope,
        domain: if scope == 2 {
            b"LD".as_ptr()
        } else {
            core::ptr::null()
        },
        domain_length: if scope == 2 { 2 } else { 0 },
        has_continue_after: 0,
        continue_after: core::ptr::null(),
        continue_after_length: 0,
    };
    for scope in 1..=3 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_begin(
                    arena,
                    len,
                    1,
                    50,
                    scan_config(),
                    q(scope),
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_get_names(arena, len, 3000, 50, q(scope))
            }),
            6
        );
        let mut page = OpenIec61850ArenaNamePage {
            invoke_id: 99,
            ..Default::default()
        };
        let empty = OpenIec61850ArenaIdentifier {
            bytes: core::ptr::null(),
            length: 99,
        };
        let mut names = [empty; 4];
        let mut bytes = [0xa5; 64];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_take(
                    arena,
                    len,
                    names.as_mut_ptr(),
                    4,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut page,
                )
            }),
            6
        );
        assert_eq!(page.invoke_id, 99);
        let id = 3000 + scope * 10;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_next(arena, len, 1, id, &raw mut scan_event)
            }),
            0
        );
        assert_eq!(
            (
                scan_event.has_pending,
                scan_event.invoke_id,
                scan_event.deadline_ms
            ),
            (1, id, 50)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_next(arena, len, 1, id + 1, &raw mut scan_event)
            }),
            6
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(request) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, request) = decode_get_name_list_request(request).unwrap();
        assert_eq!(actual, id);
        assert_eq!(request.continue_after, None);
        let n = encode_get_name_list_response_into(id, &[b"z", b"a"], true, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_names(
                    arena,
                    len,
                    1,
                    names.as_mut_ptr(),
                    4,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut page,
                )
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
            }),
            0
        );
        assert_eq!(
            (scan_event.state, scan_event.pages, scan_event.identifiers),
            (1, 1, 2)
        );
        let read_id = 4000 + scope;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_read(
                    arena,
                    len,
                    read_id,
                    50,
                    b"LD/LLN0.Mod.stVal".as_ptr(),
                    17,
                    b"ST".as_ptr(),
                )
            }),
            0
        );
        let mut read = drain_client(arena, len, backend);
        assert!(matches!(event(peer, &mut read), BorrowedMmsEvent::Data(_)));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_next(arena, len, 1, id + 1, &raw mut scan_event)
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(request) = event(peer, &mut request) else {
            panic!();
        };
        let (_, request) = decode_get_name_list_request(request).unwrap();
        assert_eq!(request.continue_after, Some(b"a".as_slice()));
        let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
        let n = encode_read_response_into(
            read_id,
            BorrowedAccessResults::from_slice(&results),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
            }),
            8
        );
        let mut result = OpenIec61850ArenaAccessResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_access(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(result.invoke_id, read_id);
        let n = encode_get_name_list_response_into(id + 1, &[b"z"], false, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
            }),
            8
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_inspect(arena, len, &raw mut scan_event)
            }),
            0
        );
        assert_eq!(
            (
                scan_event.pages,
                scan_event.identifiers,
                scan_event.has_pending
            ),
            (1, 2, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
        let n = encode_get_name_list_response_into(id + 1, &[b"k"], false, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
            }),
            0
        );
        assert_eq!(
            (
                scan_event.state,
                scan_event.pages,
                scan_event.identifiers,
                scan_event.name_bytes
            ),
            (2, 2, 3, 3)
        );
        for (count, capacity) in [(2, 64), (4, 2)] {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_name_scan_take(
                        arena,
                        len,
                        names.as_mut_ptr(),
                        count,
                        bytes.as_mut_ptr(),
                        capacity,
                        &raw mut page,
                    )
                }),
                5
            );
            assert_eq!((page.count, page.bytes), (3, 3));
            assert!(names.iter().all(|n| n.length == 99));
            assert_eq!(bytes, [0xa5; 64]);
        }
        for _ in 0..2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_name_scan_take(
                        arena,
                        len,
                        names.as_mut_ptr(),
                        4,
                        bytes.as_mut_ptr(),
                        64,
                        &raw mut page,
                    )
                }),
                0
            );
        }
        assert_eq!((page.invoke_id, page.more_follows), (0, 0));
        assert_eq!(&bytes[..3], b"zak");
        assert_eq!(&bytes[3..], &[0xa5; 61]);
        assert_eq!(names[3].length, 99);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_name_scan_end(arena, len) }),
            0
        );
    }
    for config in [
        OpenIec61850ArenaNameScanConfig {
            maximum_pages: 1,
            ..scan_config()
        },
        OpenIec61850ArenaNameScanConfig {
            maximum_identifiers: 1,
            ..scan_config()
        },
        OpenIec61850ArenaNameScanConfig {
            maximum_name_bytes: 1,
            ..scan_config()
        },
        OpenIec61850ArenaNameScanConfig {
            maximum_comparisons: 1,
            ..scan_config()
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_begin(arena, len, 1, 50, config, q(1))
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_name_scan_next(arena, len, 1, 3900, &raw mut scan_event)
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        assert!(matches!(
            event(peer, &mut request),
            BorrowedMmsEvent::Data(_)
        ));
        let n =
            encode_get_name_list_response_into(3900, &[b"a", b"b"], true, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        // Two names require one comparison; make comparison case exceed its budget explicitly.
        let status = no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
        });
        if config.maximum_comparisons == 1 {
            assert_eq!(status, 0);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_name_scan_next(
                        arena,
                        len,
                        1,
                        3901,
                        &raw mut scan_event,
                    )
                }),
                0
            );
            let mut request = drain_client(arena, len, backend);
            assert!(matches!(
                event(peer, &mut request),
                BorrowedMmsEvent::Data(_)
            ));
            let n =
                encode_get_name_list_response_into(3901, &[b"c"], false, &mut response).unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_name_scan_accept(arena, len, 1, &raw mut scan_event)
                }),
                8
            );
        } else {
            assert_eq!(status, 8);
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_name_scan_end(arena, len) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_begin(arena, len, 1, 50, scan_config(), q(1))
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_next(arena, len, 1, 3990, &raw mut scan_event)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let n = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 3990,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut negative = OpenIec61850ArenaNegative::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_negative(arena, len, 1, &raw mut negative)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_inspect(arena, len, &raw mut scan_event)
        }),
        0
    );
    assert_eq!(
        (scan_event.state, scan_event.has_pending, scan_event.pages),
        (3, 0, 0)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_name_scan_end(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_begin(arena, len, 1, 50, scan_config(), q(1))
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_next(arena, len, 1, 3910, &raw mut scan_event)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                4910,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_name_scan_end(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_name_scan_inspect(arena, len, &raw mut scan_event)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                4910,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        6
    );
    let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let n = encode_read_response_into(
        4910,
        BorrowedAccessResults::from_slice(&results),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut result = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_access(
                arena,
                len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!(result.invoke_id, 4910);
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture observes complete selected C request and response turns"
)]
fn selected_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let steps = [
        AlternateAccessStep::Index(2),
        AlternateAccessStep::Component(b"stVal"),
    ];
    let branches = [
        BorrowedAccessBranch {
            component_name: Some(b"value"),
            path: BorrowedAccessPath::from_slice(&steps),
        },
        BorrowedAccessBranch {
            component_name: None,
            path: BorrowedAccessPath::from_slice(&[AlternateAccessStep::AllElements]),
        },
    ];
    let access = [
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&steps)),
        BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&branches)),
    ];
    let mut wire_access = [[0; 256]; 2];
    let mut members = [OpenIec61850ArenaMember {
        reference: b"LD/LLN0.Mod.stVal".as_ptr(),
        reference_length: b"LD/LLN0.Mod.stVal".len(),
        fc: *b"ST",
        selection: 5,
        index: 0,
        count: 0,
        component: core::ptr::null(),
        component_length: 0,
    }; 2];
    for i in 0..2 {
        members[i].component_length = access[i]
            .encode_field_into(VariableAccessLimits::default(), &mut wire_access[i])
            .unwrap();
        members[i].component = wire_access[i].as_ptr();
    }
    members[1].component_length -= 1;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read_batch(arena, len, 350, 50, members.as_ptr(), 2)
        }),
        1
    );
    members[1].component_length += 1;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read_batch(arena, len, 350, 50, members.as_ptr(), 2)
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (_, request) = decode_read_request_borrowed(data).unwrap();
    let BorrowedVariableAccess::ListOfVariables(vars) = request.variables else {
        panic!()
    };
    for (v, selected) in vars.iter().zip(access) {
        assert_eq!(v.alternate_access, Some(selected));
    }
    let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true)); 2];
    let mut response = [0; 128];
    let n = encode_read_response_into(
        350,
        BorrowedAccessResults::from_slice(&results),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut out = [OpenIec61850ArenaAccessResult::default(); 2];
    let mut meta = OpenIec61850ArenaBatchResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_batch(
                arena,
                len,
                1,
                out.as_mut_ptr(),
                2,
                core::ptr::null_mut(),
                0,
                &raw mut meta,
            )
        }),
        0
    );
    assert!(out.iter().all(|v| v.value.unsigned_value == 1));
}

#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture verifies complete named management and atomic copied attributes"
)]
fn management_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let steps = [
        AlternateAccessStep::Index(2),
        AlternateAccessStep::Component(b"stVal"),
    ];
    let access = BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&steps));
    let bounds = VariableAccessLimits::default();
    let mut selection = [0; 128];
    let selected_size = access.encode_field_into(bounds, &mut selection).unwrap();
    let mut members = [OpenIec61850ArenaMember {
        reference: b"LD/LLN0.Mod.stVal".as_ptr(),
        reference_length: b"LD/LLN0.Mod.stVal".len(),
        fc: *b"ST",
        selection: 0,
        index: 0,
        count: 0,
        component: core::ptr::null(),
        component_length: 0,
    }; 2];
    members[1].selection = 5;
    members[1].component = selection.as_ptr();
    members[1].component_length = selected_size;
    let attributes = [
        BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"value"),
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$Mod$stVal",
            },
            alternate_access: Some(access),
        },
        BorrowedVariableSpecification {
            name: ObjectName::AssociationSpecific(b"reverse"),
            alternate_access: None,
        },
    ];
    for scope in 1..=3 {
        let list = OpenIec61850ArenaListName {
            scope,
            domain: if scope == 2 {
                b"LD".as_ptr()
            } else {
                core::ptr::null()
            },
            domain_length: if scope == 2 { 2 } else { 0 },
            item: b"dataset".as_ptr(),
            item_length: b"dataset".len(),
        };
        let id = 500 + scope * 10;
        let calls = backend.calls;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_define_named(
                    arena,
                    len,
                    id,
                    50,
                    list,
                    members.as_ptr(),
                    0,
                )
            }),
            1
        );
        assert_eq!(backend.calls, calls);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_define_named(
                    arena,
                    len,
                    id,
                    50,
                    list,
                    members.as_ptr(),
                    2,
                )
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (actual, definition) =
            decode_define_named_variable_list_request_borrowed(data, bounds).unwrap();
        assert_eq!(actual, id);
        assert_eq!(definition.variables.len(), 2);
        assert_eq!(
            definition.variables.iter().nth(1).unwrap().alternate_access,
            Some(access)
        );
        let mut response = [0; 512];
        let n = encode_define_named_variable_list_response_into(id, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut status = OpenIec61850ArenaListStatus::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_list_status(arena, len, 1, &raw mut status)
            }),
            0
        );
        assert_eq!(
            (
                status.invoke_id,
                status.kind,
                status.matched,
                status.deleted
            ),
            (id, 1, 0, 0)
        );
        assert_eq!(
            unsafe { openiec61850_arena_client_take_list_status(arena, len, 1, &raw mut status) },
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_get_named_attributes(arena, len, id + 1, 50, list)
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (_, requested_name) = decode_get_named_variable_list_attributes_request(data).unwrap();
        assert_eq!(requested_name, definition_name(scope));
        let n = encode_define_named_variable_list_response_into(id + 1, &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut meta = OpenIec61850ArenaListAttributes {
            invoke_id: 99,
            ..Default::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_named_attributes(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            8
        );
        assert_eq!(meta.invoke_id, 99);
        assert_eq!(
            unsafe { openiec61850_arena_client_discard_data(arena, len) },
            0
        );
        let n = encode_get_named_variable_list_attributes_response_into(
            id + 1,
            BorrowedNamedVariableListAttributes {
                deletable: true,
                variables: BorrowedVariables::from_slice(&attributes),
            },
            bounds,
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let empty = OpenIec61850ArenaListVariable {
            name: OpenIec61850ArenaListName {
                scope: 99,
                domain: core::ptr::null(),
                domain_length: 0,
                item: core::ptr::null(),
                item_length: 0,
            },
            alternate_access: core::ptr::null(),
            alternate_access_length: 0,
        };
        let mut vars = [empty; 3];
        let mut bytes = [0xa5; 256];
        for (count, capacity) in [(2, 256), (3, 0)] {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_named_attributes(
                        arena,
                        len,
                        1,
                        vars.as_mut_ptr(),
                        count,
                        bytes.as_mut_ptr(),
                        capacity,
                        &raw mut meta,
                    )
                }),
                5
            );
            assert_eq!((meta.invoke_id, meta.deletable, meta.count), (id + 1, 1, 3));
            assert!(vars.iter().all(|v| v.name.scope == 99));
            assert_eq!(bytes, [0xa5; 256]);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_named_attributes(
                    arena,
                    len,
                    1,
                    vars.as_mut_ptr(),
                    3,
                    bytes.as_mut_ptr(),
                    256,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!(
            meta.bytes,
            b"value".len() + 2 + b"LLN0$ST$Mod$stVal".len() + b"reverse".len() + selected_size
        );
        for (index, v) in vars.iter().enumerate() {
            assert_eq!(v.name.scope, u32::try_from(index + 1).unwrap());
            assert!(
                (v.name.item as usize) >= bytes.as_ptr() as usize
                    && (v.name.item as usize) < bytes.as_ptr() as usize + meta.bytes
            );
        }
        let stored = unsafe {
            core::slice::from_raw_parts(vars[1].alternate_access, vars[1].alternate_access_length)
        };
        assert_eq!(
            BorrowedAlternateAccess::decode_field(stored, bounds).unwrap(),
            access
        );
        assert!(bytes[meta.bytes..].iter().all(|b| *b == 0xa5));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_delete_named(arena, len, id + 2, 50, list)
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (_, deletion) =
            decode_delete_named_variable_list_request_borrowed(data, bounds).unwrap();
        assert_eq!(deletion.scope, DeleteScope::Specific);
        assert_eq!(deletion.names.len(), 1);
        assert_eq!(deletion.names.iter().next(), Some(definition_name(scope)));
        assert_eq!(deletion.domain, None);
        let n = encode_delete_named_variable_list_response_into(
            id + 2,
            DeleteNamedVariableListResponse {
                number_matched: 1,
                number_deleted: u32::from(scope != 2),
            },
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_list_status(arena, len, 1, &raw mut status)
            }),
            0
        );
        assert_eq!(
            (
                status.invoke_id,
                status.kind,
                status.matched,
                status.deleted
            ),
            (id + 2, 2, 1, u32::from(scope != 2))
        );
        assert_eq!(
            unsafe { openiec61850_arena_client_take_list_status(arena, len, 1, &raw mut status) },
            6
        );
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture covers every class/scope, continuation, quotas and copied output"
)]
fn discovery_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for class in 0..=13 {
        for scope in 1..=3 {
            let mut query = OpenIec61850ArenaNameQuery {
                object_class: class,
                scope,
                domain: if scope == 2 {
                    b"LD".as_ptr()
                } else {
                    core::ptr::null()
                },
                domain_length: if scope == 2 { 2 } else { 0 },
                has_continue_after: 0,
                continue_after: core::ptr::null(),
                continue_after_length: 0,
            };
            let mut response = [0; 256];
            let mut bytes = [0xa5; 8];
            let mut identifiers = [OpenIec61850ArenaIdentifier {
                bytes: core::ptr::null(),
                length: 99,
            }; 2];
            for page in 0..2 {
                let id = 1000 + class * 20 + scope * 3 + page;
                let calls = backend.calls;
                let mut bad = query;
                bad.object_class = 14;
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_get_names(arena, len, id, 50, bad)
                    }),
                    1
                );
                assert_eq!(backend.calls, calls);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_get_names(arena, len, id, 50, query)
                    }),
                    0
                );
                let mut wire = drain_client(arena, len, backend);
                let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
                    panic!()
                };
                let (actual, request) =
                    openiec61850_mms::services::decode_get_name_list_request(data).unwrap();
                assert_eq!(actual, id);
                assert_eq!(request.object_class as u32, class);
                assert_eq!(
                    request.object_scope,
                    match scope {
                        1 => openiec61850_mms::services::ObjectScope::VmdSpecific,
                        2 => openiec61850_mms::services::ObjectScope::DomainSpecific(b"LD"),
                        _ => openiec61850_mms::services::ObjectScope::AssociationSpecific,
                    }
                );
                assert_eq!(
                    request.continue_after,
                    if page == 0 { None } else { Some(&b"b"[..]) }
                );
                let mut meta = OpenIec61850ArenaNamePage {
                    invoke_id: 99,
                    ..Default::default()
                };
                if class == 0 && scope == 1 && page == 0 {
                    let large_page: [&[u8]; 17] = [b"x"; 17];
                    let n = openiec61850_mms::services::encode_get_name_list_response_into(
                        id,
                        &large_page,
                        true,
                        &mut response,
                    )
                    .unwrap();
                    peer.queue_data::<Infallible>(&response[..n]).unwrap();
                    backend.rx = drain(peer, 1);
                    accept_peer(arena, len, backend, 2);
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_client_take_names(
                                arena,
                                len,
                                1,
                                identifiers.as_mut_ptr(),
                                2,
                                bytes.as_mut_ptr(),
                                8,
                                &raw mut meta,
                            )
                        }),
                        5
                    );
                    assert_eq!((meta.invoke_id, meta.count, meta.bytes), (id, 17, 17));
                    assert_eq!(identifiers[0].length, 99);
                    assert_eq!(bytes, [0xa5; 8]);
                    assert_eq!(
                        unsafe { openiec61850_arena_client_discard_data(arena, len) },
                        0
                    );
                }
                let empty = class == 13 && scope == 3 && page == 1;
                let names: &[&[u8]] = if page == 0 {
                    &[b"a", b"b"]
                } else if empty {
                    &[]
                } else {
                    &[b"c"]
                };
                let n = openiec61850_mms::services::encode_get_name_list_response_into(
                    id,
                    names,
                    page == 0,
                    &mut response,
                )
                .unwrap();
                peer.queue_data::<Infallible>(&response[..n]).unwrap();
                backend.rx = drain(peer, 1);
                accept_peer(arena, len, backend, 2);
                if !empty {
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_client_take_names(
                                arena,
                                len,
                                1,
                                core::ptr::null_mut(),
                                0,
                                core::ptr::null_mut(),
                                0,
                                &raw mut meta,
                            )
                        }),
                        5
                    );
                    assert_eq!(
                        (meta.invoke_id, meta.count, meta.bytes, meta.more_follows),
                        (id, names.len(), names.len(), u32::from(page == 0))
                    );
                }
                bytes.fill(0xa5);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_names(
                            arena,
                            len,
                            1,
                            if empty {
                                core::ptr::null_mut()
                            } else {
                                identifiers.as_mut_ptr()
                            },
                            if empty { 0 } else { 2 },
                            if empty {
                                core::ptr::null_mut()
                            } else {
                                bytes.as_mut_ptr()
                            },
                            if empty { 0 } else { 8 },
                            &raw mut meta,
                        )
                    }),
                    0
                );
                for (index, expected) in names.iter().enumerate() {
                    assert_eq!(identifiers[index].bytes, unsafe {
                        bytes.as_ptr().add(index)
                    });
                    assert_eq!(identifiers[index].length, expected.len());
                    assert_eq!(bytes[index], expected[0]);
                }
                assert!(bytes[meta.bytes..].iter().all(|b| *b == 0xa5));
                assert_eq!(
                    unsafe {
                        openiec61850_arena_client_take_names(
                            arena,
                            len,
                            1,
                            core::ptr::null_mut(),
                            0,
                            core::ptr::null_mut(),
                            0,
                            &raw mut meta,
                        )
                    },
                    6
                );
                if page == 0 {
                    query.has_continue_after = 1;
                    query.continue_after = identifiers[1].bytes;
                    query.continue_after_length = identifiers[1].length;
                }
            }
        }
    }
}

fn deletion_scopes_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let names = [
        OpenIec61850ArenaListName {
            scope: 1,
            domain: core::ptr::null(),
            domain_length: 0,
            item: b"a".as_ptr(),
            item_length: 1,
        },
        OpenIec61850ArenaListName {
            scope: 2,
            domain: b"LD".as_ptr(),
            domain_length: 2,
            item: b"b".as_ptr(),
            item_length: 1,
        },
    ];
    for scope in 0..=3 {
        let query = OpenIec61850ArenaListDeleteQuery {
            scope,
            names: if scope == 0 {
                names.as_ptr()
            } else {
                core::ptr::null()
            },
            count: if scope == 0 { 2 } else { 0 },
            domain: if scope == 2 {
                b"LD".as_ptr()
            } else {
                core::ptr::null()
            },
            domain_length: if scope == 2 { 2 } else { 0 },
        };
        let mut bad = query;
        bad.scope = 4;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_delete_lists(arena, len, 800 + scope, 50, bad)
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_delete_lists(arena, len, 800 + scope, 50, query)
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (_, request) = decode_delete_named_variable_list_request_borrowed(
            data,
            VariableAccessLimits::default(),
        )
        .unwrap();
        assert_eq!(request.scope as u32, scope);
        assert_eq!(request.names.len(), query.count);
        assert_eq!(
            request.domain,
            if scope == 2 { Some(&b"LD"[..]) } else { None }
        );
        if scope == 0 {
            assert_eq!(
                request.names.iter().next(),
                Some(ObjectName::VmdSpecific(b"a"))
            );
        }
        let mut response = [0; 128];
        let n = encode_delete_named_variable_list_response_into(
            800 + scope,
            DeleteNamedVariableListResponse {
                number_matched: 2 + scope,
                number_deleted: scope,
            },
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut out = OpenIec61850ArenaListStatus::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_list_status(arena, len, 1, &raw mut out)
            }),
            0
        );
        assert_eq!((out.kind, out.matched, out.deleted), (2, 2 + scope, scope));
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One allocation-counted fixture verifies all Status enums, flags and copied detail"
)]
fn status_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::services::{
        LogicalStatus, PhysicalStatus, StatusResponse, decode_status_request,
        encode_status_response_into,
    };
    let logical = [
        LogicalStatus::StateChangesAllowed,
        LogicalStatus::NoStateChangesAllowed,
        LogicalStatus::LimitedServicesPermitted,
        LogicalStatus::SupportServicesAllowed,
    ];
    let physical = [
        PhysicalStatus::Operational,
        PhysicalStatus::PartiallyOperational,
        PhysicalStatus::Inoperable,
        PhysicalStatus::NeedsCommissioning,
    ];
    for i in 0..4 {
        let id = 1500 + u32::try_from(i).unwrap();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, id, 50, 2) }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_status(arena, len, id, 50, u32::from(i != 0))
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        assert_eq!(decode_status_request(data).unwrap(), (id, i != 0));
        let mut response = [0; 128];
        let n = encode_status_response_into(
            id,
            StatusResponse {
                logical: logical[i],
                physical: physical[3 - i],
                local_detail: if i == 0 {
                    None
                } else {
                    Some(BitString {
                        unused_bits: 3,
                        bytes: &[0xa8],
                    })
                },
            },
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut out = OpenIec61850ArenaStatus::default();
        let mut bytes = [0xa5; 2];
        let status = no_alloc(|| unsafe {
            openiec61850_arena_client_take_status(
                arena,
                len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut out,
            )
        });
        assert_eq!(status, if i == 0 { 0 } else { 5 });
        assert_eq!(
            (
                out.invoke_id,
                out.logical,
                out.physical,
                out.has_local_detail
            ),
            (
                id,
                u32::try_from(i).unwrap(),
                u32::try_from(3 - i).unwrap(),
                u32::from(i != 0)
            )
        );
        if i != 0 {
            assert_eq!((out.unused_bits, out.bytes), (3, 1));
            assert_eq!(bytes, [0xa5; 2]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_status(
                        arena,
                        len,
                        1,
                        bytes.as_mut_ptr(),
                        2,
                        &raw mut out,
                    )
                }),
                0
            );
            assert_eq!(bytes, [0xa8, 0xa5]);
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture covers every shared resolved type and native tree publication"
)]
fn type_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::variable_access::type_description::*;
    let unsigned = BorrowedTypeDescription::Unsigned(32);
    let array = BorrowedTypeDescription::Array {
        count: u32::MAX,
        element: BorrowedType::from_node(&unsigned),
    };
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"stVal"),
            description: BorrowedType::from_node(&unsigned),
        },
        BorrowedTypeComponent {
            name: Some(b"arr"),
            description: BorrowedType::from_node(&array),
        },
        BorrowedTypeComponent {
            name: None,
            description: BorrowedType::from_node(&BorrowedTypeDescription::UtcTime),
        },
    ];
    let types = [
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields)),
        array,
        BorrowedTypeDescription::Boolean,
        BorrowedTypeDescription::BitString(-16),
        BorrowedTypeDescription::Integer(32),
        unsigned,
        BorrowedTypeDescription::FloatingPoint {
            format_width: 32,
            exponent_width: 8,
        },
        BorrowedTypeDescription::OctetString(-64),
        BorrowedTypeDescription::VisibleString(-32),
        BorrowedTypeDescription::GeneralizedTime,
        BorrowedTypeDescription::BinaryTime(true),
        BorrowedTypeDescription::Bcd(4),
        BorrowedTypeDescription::ObjectIdentifier,
        BorrowedTypeDescription::MmsString(-32),
        BorrowedTypeDescription::UtcTime,
    ];
    let kinds = [2, 1, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 15, 16, 17];
    for (i, description) in types.iter().enumerate() {
        let id = 1600 + u32::try_from(i).unwrap();
        let name = OpenIec61850ArenaObjectName {
            scope: 2,
            domain: b"LD".as_ptr(),
            domain_length: 2,
            item: b"LLN0$ST$Mod$stVal".as_ptr(),
            item_length: b"LLN0$ST$Mod$stVal".len(),
        };
        let request = if i == 0 {
            let member = OpenIec61850ArenaMember {
                reference: b"LD/LLN0.Mod.stVal".as_ptr(),
                reference_length: b"LD/LLN0.Mod.stVal".len(),
                fc: *b"ST",
                selection: 0,
                index: 0,
                count: 0,
                component: core::ptr::null(),
                component_length: 0,
            };
            no_alloc(|| unsafe {
                openiec61850_arena_client_get_reference_type(arena, len, id, 50, member)
            })
        } else {
            no_alloc(|| unsafe {
                openiec61850_arena_client_get_variable_attributes(arena, len, id, 50, name)
            })
        };
        assert_eq!(request, 0);
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        assert_eq!(
            decode_request(data, TypeLimits::default()).unwrap(),
            (
                id,
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$ST$Mod$stVal"
                }
            )
        );
        let mut response = [0; 512];
        let n = encode_response_into(
            id,
            BorrowedVariableAttributes {
                deletable: true,
                description: BorrowedType::from_node(description),
            },
            TypeLimits::default(),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut meta = OpenIec61850ArenaTypeInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_variable_type(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            5
        );
        assert_eq!(
            (meta.invoke_id, meta.deletable, meta.nodes, meta.bytes),
            (
                id,
                1,
                if i == 0 {
                    5
                } else if i == 1 {
                    2
                } else {
                    1
                },
                if i == 0 { 8 } else { 0 }
            )
        );
        let empty = OpenIec61850ArenaTypeNode {
            parent: 99,
            kind: 99,
            children: 0,
            array_count: 0,
            width: 0,
            exponent_width: 0,
            has_name: 0,
            name: core::ptr::null(),
            name_length: 0,
        };
        let mut nodes = [empty; 8];
        let mut bytes = [0xa5; 64];
        if i == 0 {
            for (count, capacity) in [(4, 64), (8, 7)] {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_variable_type(
                            arena,
                            len,
                            1,
                            nodes.as_mut_ptr(),
                            count,
                            bytes.as_mut_ptr(),
                            capacity,
                            &raw mut meta,
                        )
                    }),
                    5
                );
                assert!(nodes.iter().all(|v| v.kind == 99));
                assert_eq!(bytes, [0xa5; 64]);
            }
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_variable_type(
                    arena,
                    len,
                    1,
                    nodes.as_mut_ptr(),
                    8,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!((nodes[0].parent, nodes[0].kind), (usize::MAX, kinds[i]));
        if i == 0 {
            assert_eq!(&bytes[..8], b"stValarr");
            assert_eq!(
                (
                    nodes[0].children,
                    nodes[1].parent,
                    nodes[2].parent,
                    nodes[3].parent,
                    nodes[4].parent
                ),
                (3, 0, 0, 2, 0)
            );
            assert_eq!(
                (nodes[2].array_count, nodes[2].children, nodes[3].kind),
                (u32::MAX, 1, 6)
            );
            assert_eq!(nodes[1].name, bytes.as_ptr());
            assert_eq!(nodes[2].name, unsafe { bytes.as_ptr().add(5) });
            assert_eq!(nodes[4].has_name, 0);
        }
        if i == 1 {
            assert_eq!(
                (nodes[0].children, nodes[0].array_count, nodes[1].parent),
                (1, u32::MAX, 0)
            );
        }
        if i == 3 {
            assert_eq!(nodes[0].width, -16);
        }
        if i == 6 {
            assert_eq!((nodes[0].width, nodes[0].exponent_width), (32, 8));
        }
        if i == 10 {
            assert_eq!(nodes[0].width, 6);
        }
        assert!(bytes[meta.bytes..].iter().all(|b| *b == 0xa5));
        assert!(nodes[meta.nodes..].iter().all(|v| v.kind == 99));
        assert_eq!(
            unsafe {
                openiec61850_arena_client_take_variable_type(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            },
            6
        );
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Serialized allocator regression for independent queues, routing, pressure, retained DATA and epoch replacement"
)]
fn router_profile(
    client: *mut core::ffi::c_void,
    client_len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let config = OpenIec61850ArenaReportRouterConfig {
        maximum_pdu: 256,
        maximum_segments: 2,
        maximum_members: 2,
        maximum_report_bytes: 512,
        maximum_reports: 2,
        maximum_streams: 2,
        maximum_queue_bytes: 1024,
    };
    let bind = |id: &'static [u8], class| OpenIec61850ArenaReportRouteBinding {
        class,
        binding: OpenIec61850ArenaReportBinding {
            report_id: id.as_ptr(),
            report_id_length: id.len(),
            data_set: b"LD0/LLN0$events".as_ptr(),
            data_set_length: 15,
            has_configuration_revision: 1,
            configuration_revision: 1,
            member_count: 2,
            epoch: 10,
        },
    };
    let bindings = [bind(b"events", 1), bind(b"other", 2)];
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u64>());
    let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
    let arena = memory.as_mut_ptr().cast();
    let len = memory.len() * 8;
    for invalid in [[bindings[0], bindings[0]], [bindings[0], bind(b"other", 3)]] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_init(arena, len, config, invalid.as_ptr(), 2, 10)
            }),
            1
        );
        assert!(memory.iter().all(|v| *v == 0));
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, config, bindings.as_ptr(), 2, 9)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, config, bindings.as_ptr(), 1, 10)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, config, arena.cast(), 2, 10)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, config, bindings.as_ptr(), 2, 10)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, config, bindings.as_ptr(), 2, 10)
        }),
        6
    );
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 99,
        continuity: 99,
        reports: 99,
        retained_bytes: 99,
        epoch: 99,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_next(arena, len, &raw mut event) }),
        0
    );
    assert_eq!(
        (event.stream, event.delivery, event.epoch),
        (usize::MAX, 0, 10)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 2, &raw mut event)
        }),
        1
    );
    let mut wire = [0u8; 256];
    for (id, sequence, sub, more, stream, complete) in [
        (b"events".as_slice(), 255, 0, true, 0, false),
        (b"other".as_slice(), 65535, 0, true, 1, false),
        (b"other".as_slice(), 65535, 1, false, 1, true),
        (b"events".as_slice(), 255, 1, false, 0, true),
    ] {
        let n = stream_wire(&mut wire, sequence, sub, more, false, 1, id);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_push(
                    arena,
                    len,
                    10,
                    wire.as_ptr(),
                    n,
                    &raw mut event,
                )
            }),
            0
        );
        assert_eq!(
            (
                event.stream,
                event.delivery,
                event.continuity,
                event.reports
            ),
            (
                stream,
                if complete { 2 } else { 1 },
                u32::from(complete),
                usize::from(complete)
            )
        );
    }
    for expected in [0, 1, 0, 1] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_next(arena, len, &raw mut event)
            }),
            0
        );
        assert_eq!(event.stream, expected);
    }
    let empty = OpenIec61850ArenaReportMember {
        index: 99,
        reference: core::ptr::null(),
        reference_length: 0,
        has_reason: 0,
        reason: 0,
        result: OpenIec61850ArenaAccessResult::default(),
    };
    let mut members = [empty; 2];
    let mut bytes = [0xa5; 64];
    let mut info: OpenIec61850ArenaReportInfo = unsafe { core::mem::zeroed() };
    for stream in [0, 1] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_take(
                    arena,
                    len,
                    stream,
                    members.as_mut_ptr(),
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut info,
                )
            }),
            5
        );
        assert_eq!(info.members, 2);
        assert!(members.iter().all(|m| m.index == 99));
        assert_eq!(bytes, [0xa5; 64]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_take(
                    arena,
                    len,
                    stream,
                    members.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    0,
                    &raw mut info,
                )
            }),
            5
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_take(
                    arena,
                    len,
                    stream,
                    members.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut info,
                )
            }),
            0
        );
        assert_eq!(
            (info.class, info.sequence, info.members, info.more_segments),
            (
                u32::try_from(stream).unwrap() + 1,
                if stream == 0 { 255 } else { 65535 },
                2,
                0
            )
        );
        assert_eq!(
            (members[0].index, members[1].index, members[1].result.failed),
            (0, 1, 1)
        );
        members = [empty; 2];
        bytes.fill(0xa5);
    }
    for sub in [0, 1] {
        let n = stream_wire(&mut wire, 0, sub, sub == 0, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_push(
                    arena,
                    len,
                    10,
                    wire.as_ptr(),
                    n,
                    &raw mut event,
                )
            }),
            0
        );
    }
    assert_eq!((event.reports, event.continuity), (2, 2));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                client,
                client_len,
                2200,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        0
    );
    let mut tx = drain_client(client, client_len, backend);
    let BorrowedMmsEvent::Data(request) = self::event(peer, &mut tx) else {
        panic!();
    };
    assert_eq!(decode_confirmed_request(request).unwrap().invoke_id, 2200);
    let n = stream_wire(&mut wire, 1, 0, true, false, 1, b"events");
    peer.queue_data::<Infallible>(&wire[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(client, client_len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_route_report_router_with_deadline(
                client,
                client_len,
                1,
                arena,
                len,
                10,
                1,
                &raw mut event,
            )
        }),
        6
    );
    assert_eq!(poll(client, client_len, backend).kind, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_route_report_router(
                client,
                client_len,
                1,
                arena,
                len,
                10,
                &raw mut event,
            )
        }),
        8
    );
    assert_eq!(event.stream, usize::MAX);
    assert_eq!(poll(client, client_len, backend).kind, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 0, &raw mut event)
        }),
        0
    );
    assert_eq!((event.reports, event.continuity), (2, 1));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_release(arena, len, 0, 0, &raw mut event)
        }),
        0
    );
    assert_eq!((event.reports, event.continuity), (1, 2));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_route_report_router_with_deadline(
                client,
                client_len,
                1,
                arena,
                len,
                10,
                5,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!((event.delivery, event.reports), (1, 1));
    let n = stream_wire(&mut wire, 1, 1, false, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                10,
                wire.as_ptr(),
                n,
                2,
                5,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!((event.reports, event.continuity), (2, 2));
    let n = stream_wire(&mut wire, 0, 0, true, false, 1, b"other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        0
    );
    let retained = event.retained_bytes;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(
                arena,
                len,
                10,
                [0xff].as_ptr(),
                1,
                &raw mut event,
            )
        }),
        8
    );
    let n = stream_wire(&mut wire, 0, 1, false, false, 1, b"unknown");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 1, &raw mut event)
        }),
        0
    );
    assert_eq!(event.retained_bytes, retained);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_release(arena, len, 1, 0, &raw mut event)
        }),
        0
    );
    assert_eq!(event.reports, 0);
    assert!(event.retained_bytes > 0);
    let n = stream_wire(&mut wire, 0, 1, false, false, 1, b"other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        0
    );
    assert_eq!((event.reports, event.continuity), (1, 2));
    let n = stream_wire(&mut wire, 1, 0, true, false, 1, b"other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        0
    );
    let n = stream_wire(&mut wire, 1, 2, false, false, 1, b"other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 1, &raw mut event)
        }),
        0
    );
    assert_eq!(event.reports, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 0, &raw mut event)
        }),
        0
    );
    assert_eq!(event.reports, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_reset_epoch(arena, len, 11) }),
        0
    );
    for stream in [0, 1] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_inspect(arena, len, stream, &raw mut event)
            }),
            0
        );
        assert_eq!(
            (
                event.reports,
                event.retained_bytes,
                event.continuity,
                event.epoch
            ),
            (0, 0, 0, 11)
        );
    }
    let n = stream_wire(&mut wire, 2, 0, true, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 11, wire.as_ptr(), n, &raw mut event)
        }),
        0
    );
    let n = stream_wire(&mut wire, 2, 1, false, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(arena, len, 11, wire.as_ptr(), n, &raw mut event)
        }),
        0
    );
    assert_eq!(event.continuity, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_take(
                arena,
                len,
                0,
                members.as_mut_ptr(),
                2,
                arena.cast(),
                1,
                &raw mut info,
            )
        }),
        1
    );
    router_api::timed_profile(arena, len, 11);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_deinit(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_deinit(arena, len) }),
        6
    );
    memory.fill(0);
    let first = stream_wire(&mut wire, 0, 0, true, false, 1, b"events");
    let mut second_wire = [0u8; 256];
    let second = stream_wire(&mut second_wire, 0, 1, false, false, 1, b"events");
    let byte_config = OpenIec61850ArenaReportRouterConfig {
        maximum_report_bytes: first + second,
        maximum_queue_bytes: first + second,
        ..config
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_init(arena, len, byte_config, bindings.as_ptr(), 2, 10)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(
                arena,
                len,
                10,
                wire.as_ptr(),
                first,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(
                arena,
                len,
                10,
                second_wire.as_ptr(),
                second,
                &raw mut event,
            )
        }),
        0
    );
    let retained = event.retained_bytes;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(
                arena,
                len,
                10,
                wire.as_ptr(),
                first,
                &raw mut event,
            )
        }),
        8
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 0, &raw mut event)
        }),
        0
    );
    assert_eq!(
        (event.reports, event.retained_bytes, event.continuity),
        (1, retained, 1)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_router_deinit(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                client,
                client_len,
                2200,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        6
    );
    let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let n = encode_read_response_into(2200, BorrowedAccessResults::from_slice(&results), &mut wire)
        .unwrap();
    peer.queue_data::<Infallible>(&wire[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(client, client_len, backend, 2);
    let mut result = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_access(
                client,
                client_len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!(result.invoke_id, 2200);
}
fn stream_wire(
    output: &mut [u8],
    sequence: u16,
    subsequence: u16,
    more: bool,
    overflow: bool,
    revision: u32,
    id: &[u8],
) -> usize {
    use openiec61850_mms::variable_access::information_report::*;
    let ok = BorrowedAccessResult::Success;
    let inclusion = [if subsequence == 0 { 0x80 } else { 0x40 }];
    let fields = [
        ok(BorrowedData::VisibleString(id)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x4a, 0xc0],
        })),
        ok(BorrowedData::Unsigned(u64::from(sequence))),
        ok(BorrowedData::VisibleString(b"LD0/LLN0$events")),
        ok(BorrowedData::Boolean(overflow)),
        ok(BorrowedData::Unsigned(u64::from(revision))),
        ok(BorrowedData::Unsigned(u64::from(subsequence))),
        ok(BorrowedData::Boolean(more)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &inclusion,
        })),
        if subsequence == 0 {
            ok(BorrowedData::VisibleString(b"value"))
        } else {
            BorrowedAccessResult::Failure(3)
        },
    ];
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&fields),
        },
        InformationReportLimits::default(),
        output,
    )
    .unwrap()
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized allocator regression verifies retained C report lifecycle and pending requests"
)]
fn stream_profile(
    client: *mut core::ffi::c_void,
    client_len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                client,
                client_len,
                2100,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        0
    );
    let mut tx = drain_client(client, client_len, backend);
    let BorrowedMmsEvent::Data(received) = event(peer, &mut tx) else {
        panic!("expected queued Read");
    };
    assert_eq!(decode_confirmed_request(received).unwrap().invoke_id, 2100);
    for (class, initial) in [(1, 255), (2, 65535)] {
        let config = OpenIec61850ArenaReportConfig {
            class,
            maximum_pdu: 256,
            maximum_segments: 2,
            maximum_members: 2,
            maximum_total_bytes: 512,
        };
        let binding = OpenIec61850ArenaReportBinding {
            report_id: b"events".as_ptr(),
            report_id_length: 6,
            data_set: b"LD0/LLN0$events".as_ptr(),
            data_set_length: 15,
            has_configuration_revision: 1,
            configuration_revision: 1,
            member_count: 2,
            epoch: 10,
        };
        let mut layout = OpenIec61850ArenaClientLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_layout(config, &raw mut layout) }),
            0
        );
        assert!(layout.alignment <= core::mem::align_of::<u64>());
        let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
        let arena = memory.as_mut_ptr().cast();
        let len = memory.len() * 8;
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_init(arena, len, config, binding) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_init(arena, len, config, binding) }),
            6
        );
        let mut event = OpenIec61850ArenaReportEvent::default();
        let mut wire = [0u8; 256];
        let mut info: OpenIec61850ArenaReportInfo = unsafe { core::mem::zeroed() };
        info.class = 99;
        let empty = OpenIec61850ArenaReportMember {
            index: 99,
            reference: core::ptr::null(),
            reference_length: 0,
            has_reason: 0,
            reason: 0,
            result: OpenIec61850ArenaAccessResult::default(),
        };
        let mut members = [empty; 2];
        let mut bytes = [0xa5; 64];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_take(
                    arena,
                    len,
                    members.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut info,
                )
            }),
            6
        );
        assert_eq!(info.class, 99);
        for (iteration, (sequence, overflow, continuity)) in [
            (initial, false, 1),
            (0, false, 2),
            (0, false, 3),
            (1, false, 2),
            (3, false, 3),
            (4, true, 3),
            (5, false, 2),
        ]
        .into_iter()
        .enumerate()
        {
            let n = stream_wire(&mut wire, sequence, 0, true, overflow, 1, b"events");
            if iteration == 0 {
                peer.queue_data::<Infallible>(&wire[..n]).unwrap();
                backend.rx = drain(peer, 1);
                accept_peer(client, client_len, backend, 2);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_route_report(
                            client,
                            client_len,
                            1,
                            arena,
                            len,
                            9,
                            &raw mut event,
                        )
                    }),
                    6
                );
                assert_eq!(event.state, 0);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_route_report(
                            client,
                            client_len,
                            1,
                            arena,
                            len,
                            10,
                            &raw mut event,
                        )
                    }),
                    0
                );
            } else {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_push(
                            arena,
                            len,
                            10,
                            wire.as_ptr(),
                            n,
                            &raw mut event,
                        )
                    }),
                    0
                );
            }
            assert_eq!(
                (event.state, event.continuity, event.segments, event.members),
                (1, 0, 1, 1)
            );
            let retained = event.retained_bytes;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_take(
                        arena,
                        len,
                        members.as_mut_ptr(),
                        2,
                        bytes.as_mut_ptr(),
                        64,
                        &raw mut info,
                    )
                }),
                6
            );
            let wrong = stream_wire(&mut wire, sequence, 1, false, overflow, 2, b"events");
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push(
                        arena,
                        len,
                        10,
                        wire.as_ptr(),
                        wrong,
                        &raw mut event,
                    )
                }),
                6
            );
            assert_eq!((event.state, event.retained_bytes), (1, retained));
            let wrong = stream_wire(&mut wire, sequence, 1, false, overflow, 1, b"other");
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push(
                        arena,
                        len,
                        10,
                        wire.as_ptr(),
                        wrong,
                        &raw mut event,
                    )
                }),
                6
            );
            assert_eq!(event.state, 1);
            let n = stream_wire(&mut wire, sequence, 1, false, overflow, 1, b"events");
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
                }),
                0
            );
            assert_eq!(
                (event.state, event.continuity, event.segments, event.members),
                (2, continuity, 2, 2)
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
                }),
                6
            );
            assert_eq!((event.state, event.continuity), (2, continuity));
            members = [empty; 2];
            bytes.fill(0xa5);
            for (count, capacity) in [(1, 64), (2, 0)] {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_take(
                            arena,
                            len,
                            members.as_mut_ptr(),
                            count,
                            bytes.as_mut_ptr(),
                            capacity,
                            &raw mut info,
                        )
                    }),
                    5
                );
                assert_eq!(info.members, 2);
                assert_eq!(info.bytes, 26);
                assert!(info.report_id.is_null());
                assert!(members.iter().all(|m| m.index == 99));
                assert_eq!(bytes, [0xa5; 64]);
            }
            for _ in 0..2 {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_take(
                            arena,
                            len,
                            members.as_mut_ptr(),
                            2,
                            bytes.as_mut_ptr(),
                            64,
                            &raw mut info,
                        )
                    }),
                    0
                );
            }
            assert_eq!(
                (
                    info.class,
                    info.sequence,
                    info.more_segments,
                    info.data_set_members
                ),
                (class, u32::from(sequence), 0, 2)
            );
            assert_eq!(
                (
                    members[0].index,
                    members[1].index,
                    members[1].result.failed,
                    members[1].result.access_error
                ),
                (0, 1, 1, 3)
            );
            assert_eq!(
                unsafe { core::slice::from_raw_parts(members[0].result.value.bytes, 5) },
                b"value"
            );
            assert_eq!(&bytes[26..], &[0xa5; 38]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_reset(arena, len, 1, 0, &raw mut event)
                }),
                0
            );
            assert_eq!((event.state, event.continuity), (2, continuity));
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_reset(arena, len, 0, 0, &raw mut event)
                }),
                0
            );
            assert_eq!((event.state, event.continuity), (0, 0));
        }
        let n = stream_wire(&mut wire, 6, 0, true, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
            }),
            0
        );
        let n = stream_wire(&mut wire, 6, 2, false, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
            }),
            6
        );
        assert_eq!(event.state, 0);
        let n = stream_wire(&mut wire, 6, 0, true, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_reset(arena, len, 1, 0, &raw mut event)
            }),
            0
        );
        assert_eq!(event.state, 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_reset(arena, len, 2, 11, &raw mut event)
            }),
            0
        );
        assert_eq!(event.epoch, 11);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 11, wire.as_ptr(), n, &raw mut event)
            }),
            0
        );
        let n = stream_wire(&mut wire, 6, 1, false, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 11, wire.as_ptr(), n, &raw mut event)
            }),
            0
        );
        assert_eq!(event.continuity, 1);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 11, arena.cast(), 1, &raw mut event)
            }),
            1
        );
        router_api::timed_single_profile(arena, len, 11);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_deinit(arena, len) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_deinit(arena, len) }),
            6
        );
        memory.fill(0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_init(
                    arena,
                    len,
                    OpenIec61850ArenaReportConfig {
                        maximum_total_bytes: 1,
                        ..config
                    },
                    binding,
                )
            }),
            0
        );
        let n = stream_wire(&mut wire, 0, 0, true, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push(arena, len, 10, wire.as_ptr(), n, &raw mut event)
            }),
            8
        );
        assert_eq!(event.state, 0);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_deinit(arena, len) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                client,
                client_len,
                2100,
                50,
                b"LD/LLN0.Mod.stVal".as_ptr(),
                17,
                b"ST".as_ptr(),
            )
        }),
        6
    );
    let results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let mut response = [0u8; 128];
    let n = encode_read_response_into(
        2100,
        BorrowedAccessResults::from_slice(&results),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(client, client_len, backend, 2);
    let mut result = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_access(
                client,
                client_len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!(result.invoke_id, 2100);
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture verifies unsolicited envelopes/IEC segments while the original Read stays pending"
)]
fn report_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::variable_access::information_report::*;
    let reference = b"LD/LLN0.Mod.stVal";
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                2000,
                50,
                reference.as_ptr(),
                reference.len(),
                b"ST".as_ptr(),
            )
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    assert_eq!(decode_read_request_borrowed(data).unwrap().0, 2000);
    let variables = [
        BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"first"),
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"value",
            },
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(2),
            )),
        },
    ];
    let results = [
        BorrowedAccessResult::Success(BorrowedData::VisibleString(b"measured")),
        BorrowedAccessResult::Failure(3),
    ];
    let empty_name = OpenIec61850ArenaListName {
        scope: 0,
        domain: core::ptr::null(),
        domain_length: 0,
        item: core::ptr::null(),
        item_length: 0,
    };
    let empty_variable = OpenIec61850ArenaListVariable {
        name: empty_name,
        alternate_access: core::ptr::null(),
        alternate_access_length: 0,
    };
    let mut response = [0; 512];
    for named in [false, true] {
        let report = BorrowedInformationReport {
            variables: if named {
                BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(b"events"))
            } else {
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables))
            },
            results: BorrowedAccessResults::from_slice(&results),
        };
        let n = encode_information_report_into(
            report,
            InformationReportLimits::default(),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut info = OpenIec61850ArenaInformationInfo {
            variables_kind: 99,
            list_name: empty_name,
            members: 0,
            bytes: 0,
        };
        let mut members = [OpenIec61850ArenaInformationMember {
            variable: empty_variable,
            result: OpenIec61850ArenaAccessResult {
                invoke_id: 99,
                ..Default::default()
            },
        }; 2];
        let mut bytes = [0xa5; 256];
        for (count, capacity) in [(1, 256), (2, 0)] {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_information_report(
                        arena,
                        len,
                        1,
                        members.as_mut_ptr(),
                        count,
                        bytes.as_mut_ptr(),
                        capacity,
                        &raw mut info,
                    )
                }),
                5
            );
            assert_eq!(info.members, 2);
            assert!(members.iter().all(|m| m.result.invoke_id == 99));
            assert_eq!(bytes, [0xa5; 256]);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_information_report(
                    arena,
                    len,
                    1,
                    members.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    256,
                    &raw mut info,
                )
            }),
            0
        );
        assert_eq!(info.variables_kind, if named { 2 } else { 1 });
        if named {
            assert_eq!(info.list_name.scope, 3);
            assert_eq!(
                unsafe {
                    core::slice::from_raw_parts(info.list_name.item, info.list_name.item_length)
                },
                b"events"
            );
        } else {
            assert_eq!(members[0].variable.name.scope, 1);
            assert_eq!(members[1].variable.name.scope, 2);
            assert_eq!(
                BorrowedAlternateAccess::decode_field(
                    unsafe {
                        core::slice::from_raw_parts(
                            members[1].variable.alternate_access,
                            members[1].variable.alternate_access_length,
                        )
                    },
                    VariableAccessLimits::default()
                )
                .unwrap(),
                variables[1].alternate_access.unwrap()
            );
        }
        assert_eq!(members[0].result.invoke_id, 0);
        assert_eq!(members[0].result.value.kind, 10);
        assert_eq!(
            unsafe {
                core::slice::from_raw_parts(
                    members[0].result.value.bytes,
                    members[0].result.value.length,
                )
            },
            b"measured"
        );
        assert_eq!(members[1].result.access_error, 3);
        assert!(bytes[info.bytes..].iter().all(|b| *b == 0xa5));
        assert_eq!(
            unsafe {
                openiec61850_arena_client_read(
                    arena,
                    len,
                    2000,
                    50,
                    reference.as_ptr(),
                    reference.len(),
                    b"ST".as_ptr(),
                )
            },
            6
        );
    }
    let ok = BorrowedAccessResult::Success;
    let fields = [
        ok(BorrowedData::VisibleString(b"events")),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x7f, 0xc0],
        })),
        ok(BorrowedData::Unsigned(65535)),
        ok(BorrowedData::BinaryTime(&[0, 0, 0, 1, 0, 2])),
        ok(BorrowedData::VisibleString(b"LD/LLN0$events")),
        ok(BorrowedData::Boolean(true)),
        ok(BorrowedData::OctetString(&[1, 2, 3, 4, 5, 6, 7, 8])),
        ok(BorrowedData::Unsigned(7)),
        ok(BorrowedData::Unsigned(2)),
        ok(BorrowedData::Boolean(false)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 5,
            bytes: &[0xa0],
        })),
        ok(BorrowedData::VisibleString(b"LD/LLN0.Mod.stVal")),
        ok(BorrowedData::VisibleString(b"LD/LLN0.Mod.q")),
        ok(BorrowedData::VisibleString(b"value")),
        BorrowedAccessResult::Failure(3),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x40],
        })),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x04],
        })),
    ];
    let n = encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&fields),
        },
        InformationReportLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    // SAFETY: the output structure contains only numeric arrays and raw pointers, all zero-valid.
    let mut info: OpenIec61850ArenaReportInfo = unsafe { core::mem::zeroed() };
    info.class = 99;
    let mut members = [OpenIec61850ArenaReportMember {
        index: 99,
        reference: core::ptr::null(),
        reference_length: 0,
        has_reason: 0,
        reason: 0,
        result: OpenIec61850ArenaAccessResult::default(),
    }; 2];
    let mut bytes = [0xa5; 256];
    for (class, bound) in [(1, 3), (2, 2)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_ied_report(
                    arena,
                    len,
                    1,
                    class,
                    bound,
                    members.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    256,
                    &raw mut info,
                )
            }),
            8
        );
        assert_eq!(info.class, 99);
        assert!(members.iter().all(|m| m.index == 99));
        assert_eq!(bytes, [0xa5; 256]);
    }
    for (count, capacity) in [(1, 256), (2, 0)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_ied_report(
                    arena,
                    len,
                    1,
                    2,
                    3,
                    members.as_mut_ptr(),
                    count,
                    bytes.as_mut_ptr(),
                    capacity,
                    &raw mut info,
                )
            }),
            5
        );
        assert_eq!(info.presence, 127);
        assert!(info.report_id.is_null());
        assert!(members.iter().all(|m| m.index == 99));
        assert_eq!(bytes, [0xa5; 256]);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_ied_report(
                arena,
                len,
                1,
                2,
                3,
                members.as_mut_ptr(),
                2,
                bytes.as_mut_ptr(),
                256,
                &raw mut info,
            )
        }),
        0
    );
    assert_eq!(
        (
            info.class,
            info.sequence,
            info.configuration_revision,
            info.subsequence,
            info.more_segments,
            info.buffer_overflow,
            info.data_set_members,
            info.members
        ),
        (2, 65535, 7, 2, 0, 1, 3, 2)
    );
    assert_eq!(info.timestamp, [0, 0, 0, 1, 0, 2]);
    assert_eq!(info.entry_id, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        (
            members[0].index,
            members[1].index,
            members[0].reason,
            members[1].reason
        ),
        (0, 2, 0x40, 0x04)
    );
    assert_eq!(members[1].result.access_error, 3);
    assert_eq!(
        unsafe { core::slice::from_raw_parts(info.report_id, info.report_id_length) },
        b"events"
    );
    assert!(bytes[info.bytes..].iter().all(|b| *b == 0xa5));
    assert_eq!(
        unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                2000,
                50,
                reference.as_ptr(),
                reference.len(),
                b"ST".as_ptr(),
            )
        },
        6
    );
    let results = [ok(BorrowedData::Boolean(true))];
    let n = encode_read_response_into(
        2000,
        BorrowedAccessResults::from_slice(&results),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut result = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_access(
                arena,
                len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!((result.invoke_id, result.value.unsigned_value), (2000, 1));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Single serialized allocation counter covers a complete C arena lifecycle and terminal ownership"
)]
fn caller_arena_association_identify_negative_release_and_stops_allocate_nothing() {
    owned_api::profile();
    owned_services::profile();
    managed_files::profile();
    lcb_api::profile();
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    // SAFETY: valid writable metadata, then aligned initialized region retained until deinit.
    assert_eq!(
        unsafe {
            openiec61850_arena_client_discovery_domains_layout(
                config,
                model_config(),
                domain_config(),
                &raw mut layout,
            )
        },
        0
    );
    let mut scan_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_directory_scan_layout(
                config,
                directory_scan_config(),
                &raw mut scan_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(scan_layout.bytes);
    layout.alignment = layout.alignment.max(scan_layout.alignment);
    let mut download_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_download_layout(
                config,
                download_config(),
                &raw mut download_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(download_layout.bytes);
    layout.alignment = layout.alignment.max(download_layout.alignment);
    let mut upload_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_upload_layout(
                config,
                upload_api::config(),
                &raw mut upload_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(upload_layout.bytes);
    layout.alignment = layout.alignment.max(upload_layout.alignment);
    let mut setting_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_setting_snapshot_layout(
                config,
                setting_api::config(),
                2,
                &raw mut setting_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(setting_layout.bytes);
    layout.alignment = layout.alignment.max(setting_layout.alignment);
    let mut control_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_control_discovery_layout(
                config,
                OpenIec61850ArenaControlDiscoveryConfig {
                    control: control_api::config(0),
                    discover_cancel: 1,
                    maximum_retained_bytes: 1536,
                },
                &raw mut control_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(control_layout.bytes);
    layout.alignment = layout.alignment.max(control_layout.alignment);
    let mut journal_layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_journal_scan_layout(
                config,
                journal_api::scan_config(),
                &raw mut journal_layout,
            )
        },
        0
    );
    layout.bytes = layout.bytes.max(journal_layout.bytes);
    layout.alignment = layout.alignment.max(journal_layout.alignment);
    assert!(layout.alignment <= core::mem::align_of::<u64>());
    let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
    let arena = memory.as_mut_ptr().cast();
    let len = memory.len() * 8;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_init(arena, len, config) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_client_init(arena, len, config) },
        6
    );
    let mut backend = Backend {
        rx: Wire {
            chunk: 1,
            ..Default::default()
        },
        tx: Vec::with_capacity(16384),
        calls: 0,
        fail: false,
    };
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = server_with_tsdu_limit(&mut storage, &mut upper, true, 1024);
    let mut cr = drain_client(arena, len, &mut backend);
    let (connection, tail) = decode_connection_packet(&cr.bytes).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    assert_eq!(connection.parameter(0xc0).unwrap(), Some(&[8][..]));
    pump(&mut peer, &mut cr);
    assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
    backend.rx = drain(&mut peer, 1);
    while backend.rx.offset != backend.rx.bytes.len() {
        poll(arena, len, &mut backend);
    }
    let mut cp = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut cp),
        BorrowedMmsEvent::AssociationRequested { .. }
    ));
    peer.respond::<Infallible>(
        None,
        None,
        BorrowedContextResults::from_slice(&results()),
        &response(AssociateResult::Accepted),
    )
    .unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 1);
    let mut transmit_limit = 99;
    let before_query = backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_transmit_limit(arena, len, &raw mut transmit_limit)
        }),
        0
    );
    assert_eq!(transmit_limit, 1024);
    assert_eq!(backend.calls, before_query);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_identify(arena, len, 7, 50) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
        let id = decode_confirmed_request(input).unwrap().invoke_id;
        Ok(encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"vendor",
                model_name: b"model",
                revision: b"1",
            },
            out,
        )
        .unwrap())
    };
    peer.dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 2);
    let calls = backend.calls;
    assert_eq!(poll(arena, len, &mut backend).kind, 2);
    assert_eq!(backend.calls, calls);
    let mut identity = OpenIec61850ArenaIdentity::default();
    let mut bytes = [0xa5; 64];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                1,
                &raw mut identity,
            )
        }),
        5
    );
    assert_eq!(
        (
            identity.invoke_id,
            identity.vendor_bytes,
            identity.model_bytes,
            identity.revision_bytes
        ),
        (7, 6, 5, 1)
    );
    assert_eq!(bytes, [0xa5; 64]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut identity,
            )
        }),
        0
    );
    assert_eq!(&bytes[..12], b"vendormodel1");
    read_write_profile(arena, len, &mut backend, &mut peer);
    large_write_profile(arena, len, &mut backend, &mut peer);
    batch_profile(arena, len, &mut backend, &mut peer);
    selected_profile(arena, len, &mut backend, &mut peer);
    named_profile(arena, len, &mut backend, &mut peer);
    management_profile(arena, len, &mut backend, &mut peer);
    discovery_profile(arena, len, &mut backend, &mut peer);
    deletion_scopes_profile(arena, len, &mut backend, &mut peer);
    status_profile(arena, len, &mut backend, &mut peer);
    type_profile(arena, len, &mut backend, &mut peer);
    report_profile(arena, len, &mut backend, &mut peer);
    stream_profile(arena, len, &mut backend, &mut peer);
    router_profile(arena, len, &mut backend, &mut peer);
    scan_profile(arena, len, &mut backend, &mut peer);
    model_profile(arena, len, &mut backend, &mut peer);
    automatic_model_profile(arena, len, &mut backend, &mut peer);
    setting_group_profile(arena, len, &mut backend, &mut peer);
    setting_api::profile(arena, len, &mut backend, &mut peer);
    control_api::profile(arena, len, &mut backend, &mut peer);
    journal_api::profile(arena, len, &mut backend, &mut peer);
    rcb_api::profile(arena, len, &mut backend, &mut peer);
    file_profile(arena, len, &mut backend, &mut peer);
    directory_profile(arena, len, &mut backend, &mut peer);
    directory_scan_profile(arena, len, &mut backend, &mut peer);
    download_profile(arena, len, &mut backend, &mut peer);
    stream_api::profile(arena, len, &mut backend, &mut peer);
    upload_api::profile(arena, len, &mut backend, &mut peer);
    assert_eq!(
        unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut identity,
            )
        },
        6
    );
    assert_eq!(
        unsafe { openiec61850_arena_client_identify(arena, len, 8, 50) },
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let mut negative = [0; 128];
    let n = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 8,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut negative,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&negative[..n]).unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 2);
    let mut failure = OpenIec61850ArenaNegative::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_negative(arena, len, 1, &raw mut failure)
        }),
        0
    );
    assert_eq!(
        (
            failure.invoke_id,
            failure.kind,
            failure.category,
            failure.value
        ),
        (8, 1, 7, 3)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert_eq!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::ConcludeRequested
    );
    peer.respond_conclude::<Infallible>().unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 3);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 1) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::ReleaseRequested(_)
    ));
    peer.respond_release::<Infallible>(release_response(ReleaseResponseReason::Normal))
        .unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 4);
    let calls = backend.calls;
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(&mut backend).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut result = OpenIec61850ArenaClientEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 200, 1, &raw mut result)
        }),
        0
    );
    assert_eq!(result.phase, 6);
    assert_eq!(backend.calls, calls);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_deinit(arena, len) }),
        0
    );
    assert_eq!(unsafe { openiec61850_arena_client_deinit(arena, len) }, 6);
    assert_eq!(
        unsafe { openiec61850_arena_client_init(arena, len, config) },
        0
    );
    backend.fail = true;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut result)
        }),
        8
    );
    let calls = backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut result)
        }),
        8
    );
    assert_eq!(backend.calls, calls);
    assert_eq!(unsafe { openiec61850_arena_client_deinit(arena, len) }, 0);
}

#[path = "arena_client/iec_values.rs"]
mod iec_values_api;

#[path = "support/producer_seed.rs"]
mod producer_seed;

#[path = "support/control_seed.rs"]
mod control_seed;
