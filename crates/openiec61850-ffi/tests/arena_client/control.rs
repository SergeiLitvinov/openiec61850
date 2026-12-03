//! Allocation-counted C control workflows on the original association and shared fixture.
#[path = "control/discovery.rs"]
mod discovery;
use super::*;
use openiec61850_mms::variable_access::{information_report::*, type_description::*};
pub(super) fn config(next: u32) -> OpenIec61850ArenaControlConfig {
    OpenIec61850ArenaControlConfig {
        next_number: next,
        maximum_schema_bytes: 512,
        maximum_command_bytes: 512,
        maximum_type_depth: 8,
        maximum_type_nodes: 32,
        maximum_report_members: 2,
    }
}
pub(super) fn metadata(output: &mut [u8]) -> usize {
    let boolean = BorrowedTypeDescription::Boolean;
    let integer = BorrowedTypeDescription::Integer(8);
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let octets = BorrowedTypeDescription::OctetString(-64);
    let time = BorrowedTypeDescription::UtcTime;
    let check = BorrowedTypeDescription::BitString(2);
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"orCat"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"orIdent"),
            description: BorrowedType::from_node(&octets),
        },
    ];
    let origin = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let components = [
        (b"origin".as_slice(), &origin),
        (b"Test", &boolean),
        (b"ctlVal", &boolean),
        (b"T", &time),
        (b"ctlNum", &unsigned),
        (b"Check", &check),
        (b"operTm", &time),
    ]
    .map(|(name, description)| BorrowedTypeComponent {
        name: Some(name),
        description: BorrowedType::from_node(description),
    });
    let schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    encode_response_into(
        500,
        BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&schema),
        },
        TypeLimits::default(),
        output,
    )
    .unwrap()
}
fn held(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    data: &[u8],
) {
    peer.queue_data::<Infallible>(data).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original C ID, immutable ctlNum and exact service request are observed on the independent local wire fixture."
)]
fn command(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    step: u32,
    model: u32,
    number: u8,
    operation: &mut [u8; 512],
    progress: &mut OpenIec61850ArenaControlProgress,
) -> usize {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_command(
                arena,
                len,
                1,
                id,
                step,
                u64::from(step == 3) * 60,
                progress,
            )
        }),
        0
    );
    assert_eq!(
        (
            progress.invoke_id,
            progress.has_pending,
            progress.command_number,
            progress.number_claimed
        ),
        (id, 1, u32::from(number), 1)
    );
    assert_eq!(progress.next_number, u32::from(number) + 1);
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    if step == 1 && model == 2 {
        let (actual, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!();
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"CSWI1$CO$Pos$SBO"
            }
        );
        return 0;
    }
    let (actual, request) = decode_write_request_borrowed(data).unwrap();
    assert_eq!(actual, id);
    let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
        panic!();
    };
    let item = match step {
        1 => b"CSWI1$CO$Pos$SBOw".as_slice(),
        2 => b"CSWI1$CO$Pos$Oper".as_slice(),
        _ => b"CSWI1$CO$Pos$Cancel".as_slice(),
    };
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item
        }
    );
    let value = request.values.iter().next().unwrap();
    let BorrowedData::Structure(fields) = value else {
        panic!();
    };
    assert_eq!(fields.iter().nth(2), Some(BorrowedData::Boolean(true)));
    assert_eq!(fields.iter().nth(3), Some(BorrowedData::UtcTime(&[1; 8])));
    assert_eq!(
        fields.iter().nth(4),
        Some(BorrowedData::Unsigned(u64::from(number)))
    );
    encode_data_into_with_limits(value, DataLimits::default(), operation).unwrap()
}
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit original acknowledgement and expected recovery are observed together."
)]
fn ack(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    read: bool,
    denied: bool,
    progress: &mut OpenIec61850ArenaControlProgress,
) {
    let mut data = [0; 128];
    let length = if read {
        let values = [BorrowedAccessResult::Success(BorrowedData::VisibleString(
            if denied { b"wrong" } else { b"declared-token" },
        ))];
        encode_read_response_into(id, BorrowedAccessResults::from_slice(&values), &mut data)
            .unwrap()
    } else {
        let values = [if denied {
            WriteResult::Failure(7)
        } else {
            WriteResult::Success
        }];
        encode_write_response_into(id, &values, &mut data).unwrap()
    };
    held(arena, len, backend, peer, &data[..length]);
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
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_control_accept(arena, len, 1, progress) }),
        if denied { 8 } else { 0 }
    );
}
#[allow(
    clippy::too_many_arguments,
    reason = "One complete correlated report and its ownership result are explicit."
)]
fn termination(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    operation: &[u8],
    number: u8,
    failure: bool,
    conflict: bool,
    progress: &mut OpenIec61850ArenaControlProgress,
) {
    let positive = decode_data_borrowed_with_limits(operation, DataLimits::default()).unwrap();
    let origin = [
        BorrowedData::Integer(3),
        BorrowedData::OctetString(b"operator"),
    ];
    let fields = [
        BorrowedData::VisibleString(b"LD/CSWI1$CO$Pos$Oper"),
        BorrowedData::Integer(-3),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(u64::from(number)),
        BorrowedData::Integer(99),
    ];
    let negative = BorrowedData::Structure(BorrowedDataValues::from_slice(&fields));
    let mut conflicting_fields = fields;
    conflicting_fields[4] = BorrowedData::Integer(100);
    let conflicting = BorrowedData::Structure(BorrowedDataValues::from_slice(&conflicting_fields));
    let names = [
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"CSWI1$CO$Pos$Oper",
            },
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"LastApplError"),
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"LastApplError"),
            alternate_access: None,
        },
    ];
    let values = [
        BorrowedAccessResult::Success(positive),
        BorrowedAccessResult::Success(negative),
        BorrowedAccessResult::Success(conflicting),
    ];
    let range = if conflict {
        1..3
    } else if failure {
        0..2
    } else {
        0..1
    };
    let mut data = [0; 1024];
    let length = encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &names[range.clone()],
            )),
            results: BorrowedAccessResults::from_slice(&values[range]),
        },
        InformationReportLimits::default(),
        &mut data,
    )
    .unwrap();
    held(arena, len, backend, peer, &data[..length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_termination(arena, len, 1, progress)
        }),
        if conflict { 8 } else { 0 }
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "One allocation-counted association checks four models, immutable command/profile, scheduling, wire Cancel, denial and early/conflicting terminations."
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for (index, (model, outcome)) in [
        (1, 0),
        (2, 0),
        (3, 0),
        (4, 0),
        (1, 1),
        (2, 2),
        (2, 3),
        (3, 4),
        (4, 5),
    ]
    .into_iter()
    .enumerate()
    {
        let number = u8::try_from(index).unwrap();
        let base = 9800 + u32::from(number) * 10;
        let mut metadata = [0; 512];
        let metadata_length = self::metadata(&mut metadata);
        let profile = OpenIec61850ArenaControlProfile {
            model,
            operate: metadata.as_ptr(),
            operate_length: metadata_length,
            select: if model == 4 {
                metadata.as_ptr()
            } else {
                core::ptr::null()
            },
            select_length: if model == 4 { metadata_length } else { 0 },
            cancel: metadata.as_ptr(),
            cancel_length: metadata_length,
            token: if model == 2 {
                b"declared-token".as_ptr()
            } else {
                core::ptr::null()
            },
            token_length: if model == 2 { 14 } else { 0 },
        };
        let mut name = *b"LD/CSWI1.Pos";
        let mut origin = *b"operator";
        let inputs = OpenIec61850ArenaControlCommand {
            value: OpenIec61850ArenaValue {
                kind: 3,
                unsigned_value: 1,
                ..OpenIec61850ArenaValue::default()
            },
            origin_category: 3,
            origin: origin.as_ptr(),
            origin_length: origin.len(),
            timestamp: [1; 8],
            has_operate_at: u32::from(outcome == 1),
            operate_at: if outcome == 1 { [2; 8] } else { [0; 8] },
            test: 0,
            synchrocheck: 1,
            interlock: 0,
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_begin(
                    arena,
                    len,
                    1,
                    50,
                    config(u32::from(number)),
                    name.as_ptr(),
                    name.len(),
                    profile,
                    inputs,
                )
            }),
            0
        );
        name.fill(b'x');
        origin.fill(b'x');
        metadata.fill(0xcc);
        let mut progress = OpenIec61850ArenaControlProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_inspect(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (
                progress.phase,
                progress.number_claimed,
                progress.next_number
            ),
            (1, 0, u32::from(number))
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, 9999, 50, 0) }),
            6
        );
        let mut operation = [0; 512];
        if model == 2 || model == 4 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_control_command(
                        arena,
                        len,
                        1,
                        base,
                        2,
                        0,
                        &raw mut progress,
                    )
                }),
                6
            );
            command(
                arena,
                len,
                backend,
                peer,
                base,
                1,
                model,
                number,
                &mut operation,
                &mut progress,
            );
            ack(
                arena,
                len,
                backend,
                peer,
                base,
                model == 2,
                outcome == 3,
                &mut progress,
            );
            if outcome == 3 {
                assert_eq!(
                    (
                        progress.phase,
                        progress.has_pending,
                        progress.selection_possible
                    ),
                    (10, 0, 1)
                );
            } else {
                assert_eq!(progress.phase, 3);
            }
        }
        if outcome == 2 {
            command(
                arena,
                len,
                backend,
                peer,
                base + 1,
                3,
                model,
                number,
                &mut operation,
                &mut progress,
            );
            ack(
                arena,
                len,
                backend,
                peer,
                base + 1,
                false,
                false,
                &mut progress,
            );
            assert_eq!(
                (
                    progress.phase,
                    progress.selection_possible,
                    progress.outcome_possible
                ),
                (9, 0, 0)
            );
        } else if outcome != 3 {
            let encoded = command(
                arena,
                len,
                backend,
                peer,
                base + 1,
                2,
                model,
                number,
                &mut operation,
                &mut progress,
            );
            if model == 3 || outcome == 5 {
                termination(
                    arena,
                    len,
                    backend,
                    peer,
                    &operation[..encoded],
                    number,
                    false,
                    outcome == 5,
                    &mut progress,
                );
                assert_eq!(progress.has_pending, 1);
                assert_eq!(progress.invoke_id, base + 1);
                if outcome != 5 {
                    assert_eq!((progress.phase, progress.termination), (4, 1));
                }
            }
            if outcome != 5 {
                ack(
                    arena,
                    len,
                    backend,
                    peer,
                    base + 1,
                    false,
                    outcome == 4,
                    &mut progress,
                );
                if outcome == 4 {
                    assert_eq!(
                        (
                            progress.phase,
                            progress.termination,
                            progress.has_access_error,
                            progress.access_error
                        ),
                        (10, 1, 1, 7)
                    );
                } else if model == 4 {
                    assert_eq!(progress.phase, 5);
                    termination(
                        arena,
                        len,
                        backend,
                        peer,
                        &operation[..encoded],
                        number,
                        true,
                        false,
                        &mut progress,
                    );
                    assert_eq!(
                        (
                            progress.phase,
                            progress.termination,
                            progress.error,
                            progress.additional_cause
                        ),
                        (8, 2, -3, 99)
                    );
                } else if outcome == 1 {
                    assert_eq!((progress.phase, progress.outcome_possible), (6, 1));
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_client_control_end(arena, len, 0, &raw mut progress)
                        }),
                        6
                    );
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_client_control_scheduled_complete(
                                arena,
                                len,
                                &raw mut progress,
                            )
                        }),
                        0
                    );
                    assert_eq!(progress.phase, 8);
                } else {
                    assert_eq!(progress.phase, 8);
                }
            }
        }
        let uncertain = matches!(outcome, 3..=5);
        if uncertain {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_control_end(arena, len, 0, &raw mut progress)
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_control_abandon(arena, len, &raw mut progress)
                }),
                0
            );
            assert_eq!(progress.has_pending, 0);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_end(
                    arena,
                    len,
                    u32::from(uncertain),
                    &raw mut progress,
                )
            }),
            0
        );
        assert_eq!(progress.next_number, u32::from(number) + 1);
    }
    discovery::profile(arena, len, backend, peer);
}
