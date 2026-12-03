//! Native original-owner readback, whole-capture quotas and report-source revocation.
use super::*;
use core::cell::Cell;
use openiec61850_mms::variable_access::{
    BorrowedNamedVariableListAttributes,
    decode_get_named_variable_list_attributes_request_borrowed,
    encode_get_named_variable_list_attributes_response_into,
};
struct Lease {
    version: Cell<u64>,
    live: Cell<bool>,
}
unsafe extern "C" fn evidence(
    context: *mut core::ffi::c_void,
    out: *mut OpenIec61850ArenaSettingEvidence,
) -> i32 {
    let l = unsafe { &*context.cast::<Lease>() };
    if !l.live.get() {
        return 8;
    }
    unsafe {
        out.write(OpenIec61850ArenaSettingEvidence {
            association_epoch: 36,
            model_version: l.version.get(),
        });
    }
    0
}
fn active(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    class: u32,
    lease: &Lease,
) {
    let c = config(class, class == 2, 0);
    begin(arena, len, c);
    let engineering = OpenIec61850ArenaSettingEngineering {
        context: core::ptr::from_ref(lease).cast_mut().cast(),
        evidence: Some(evidence),
        expected: OpenIec61850ArenaSettingEvidence {
            association_epoch: 36,
            model_version: 7,
        },
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_engineering(arena, len, engineering) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_engineering(arena, len, engineering) }),
        6
    );
    let mut id = 24600;
    while inspect(arena, len).phase != 13 {
        ack(arena, len, backend, peer, c, id);
        id += 1;
    }
}
fn inspect_meta(arena: *mut core::ffi::c_void, len: usize) -> OpenIec61850ArenaRcbMetadataProgress {
    let mut p = OpenIec61850ArenaRcbMetadataProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_inspect(arena, len, &raw mut p)
        }),
        0
    );
    p
}
fn begin_meta(arena: *mut core::ffi::c_void, len: usize, bytes: usize) {
    let c = OpenIec61850ArenaRcbMetadataConfig {
        maximum_members: 2,
        maximum_total_bytes: bytes,
    };
    let mut p = OpenIec61850ArenaRcbMetadataProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_begin(arena, len, 1, 60, c, &raw mut p)
        }),
        0
    );
    assert_eq!(
        (p.phase, p.member_count, p.configuration_revision),
        (1, 0, 0)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_begin(arena, len, 1, 70, c, &raw mut p)
        }),
        6
    );
}
fn next(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    class: u32,
    id: u32,
) {
    let before = inspect_meta(arena, len);
    let mut p = OpenIec61850ArenaRcbMetadataProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_next(arena, len, 1, id, &raw mut p)
        }),
        0
    );
    assert_eq!(
        (p.phase, p.has_pending, p.invoke_id, p.deadline_ms),
        (before.phase, 1, id, 60)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_next(arena, len, 1, id + 1, &raw mut p)
        }),
        6
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    if before.phase == 4 {
        let (actual, name) = decode_get_named_variable_list_attributes_request_borrowed(
            data,
            VariableAccessLimits::default(),
        )
        .unwrap();
        assert_eq!(actual, id);
        assert_eq!(
            name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$events"
            }
        );
    } else {
        let (actual, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(vars) = request.variables else {
            panic!();
        };
        let suffix = match before.phase {
            1 => "RptID",
            2 => "DatSet",
            3 => "ConfRev",
            _ => panic!(),
        };
        let item = format!(
            "LLN0${}$events${suffix}",
            if class == 1 { "RP" } else { "BR" }
        );
        assert_eq!(vars.len(), 1);
        assert_eq!(
            vars.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item.as_bytes()
            }
        );
    }
    let mut r = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_command(arena, len, 1, 1, 70, &raw mut r)
        }),
        6
    );
}
fn reply(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    wrong: bool,
    mismatch: bool,
) {
    let p = inspect_meta(arena, len);
    let mut wire = [0; 512];
    let n = if p.phase == 4 {
        let vars = [BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$Mod$stVal",
            },
            alternate_access: None,
        }; 2];
        encode_get_named_variable_list_attributes_response_into(
            id,
            BorrowedNamedVariableListAttributes {
                deletable: false,
                variables: BorrowedVariables::from_slice(&vars),
            },
            VariableAccessLimits::default(),
            &mut wire,
        )
        .unwrap()
    } else {
        let value = match p.phase {
            1 => BorrowedData::VisibleString(if mismatch { b"other" } else { b"report" }),
            2 => BorrowedData::VisibleString(b"LD/LLN0$events"),
            3 => BorrowedData::Unsigned(9),
            _ => panic!(),
        };
        let values = [BorrowedAccessResult::Success(value); 2];
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values[..if wrong { 2 } else { 1 }]),
            &mut wire,
        )
        .unwrap()
    };
    held(arena, len, backend, peer, &wire[..n]);
}
fn accept(arena: *mut core::ffi::c_void, len: usize, status: i32) {
    let mut p = OpenIec61850ArenaRcbMetadataProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_metadata_accept(arena, len, 1, &raw mut p)
        }),
        status
    );
}
fn report_wire(wire: &mut [u8], revision: u32) -> usize {
    let ok = BorrowedAccessResult::Success;
    let fields = [
        ok(BorrowedData::VisibleString(b"report")),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x48, 0x80],
        })),
        ok(BorrowedData::Unsigned(1)),
        ok(BorrowedData::VisibleString(b"LD/LLN0$events")),
        ok(BorrowedData::Unsigned(u64::from(revision))),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x80],
        })),
        ok(BorrowedData::Boolean(true)),
    ];
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&fields),
        },
        InformationReportLimits::default(),
        wire,
    )
    .unwrap()
}
fn partial_report_wire(wire: &mut [u8], revision: u32) -> usize {
    let ok = BorrowedAccessResult::Success;
    let fields = [
        ok(BorrowedData::VisibleString(b"report")),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x48, 0xc0],
        })),
        ok(BorrowedData::Unsigned(1)),
        ok(BorrowedData::VisibleString(b"LD/LLN0$events")),
        ok(BorrowedData::Unsigned(u64::from(revision))),
        ok(BorrowedData::Unsigned(0)),
        ok(BorrowedData::Boolean(true)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x80],
        })),
        ok(BorrowedData::Boolean(true)),
    ];
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&fields),
        },
        InformationReportLimits::default(),
        wire,
    )
    .unwrap()
}
fn take(report: *mut core::ffi::c_void, len: usize, status: i32) {
    let mut info = core::mem::MaybeUninit::<OpenIec61850ArenaReportInfo>::uninit();
    let mut members = core::mem::MaybeUninit::<OpenIec61850ArenaReportMember>::uninit();
    let mut bytes = [0; 128];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_take(
                report,
                len,
                members.as_mut_ptr(),
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                info.as_mut_ptr(),
            )
        }),
        status
    );
    if status == 0 {
        let info = unsafe { info.assume_init() };
        assert_eq!(
            (
                info.configuration_revision,
                info.data_set_members,
                info.members
            ),
            (9, 2, 1)
        );
        assert_eq!(
            unsafe { core::slice::from_raw_parts(info.report_id, info.report_id_length) },
            b"report"
        );
        assert_eq!(
            unsafe { members.assume_init() }.result.value.unsigned_value,
            1
        );
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized allocation-counted original-owner fixture"
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for class in 1..=2 {
        for revoke in [false, true] {
            let lease = Lease {
                version: Cell::new(7),
                live: Cell::new(true),
            };
            active(arena, len, backend, peer, class, &lease);
            begin_meta(arena, len, 2048);
            for (phase, id) in (1..=4).zip(24700..24704) {
                assert_eq!(inspect_meta(arena, len).phase, phase);
                next(arena, len, backend, peer, class, id);
                if phase == 1 {
                    reply(arena, len, backend, peer, id + 1, true, false);
                    accept(arena, len, 8);
                    let p = inspect_meta(arena, len);
                    assert_eq!(
                        (
                            p.phase,
                            p.has_pending,
                            p.invoke_id,
                            p.accepted_response_bytes
                        ),
                        (1, 1, id, 0)
                    );
                    assert_eq!(
                        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                        0
                    );
                }
                reply(arena, len, backend, peer, id, false, false);
                accept(arena, len, 0);
            }
            let p = inspect_meta(arena, len);
            assert_eq!(
                (
                    p.phase,
                    p.has_pending,
                    p.configuration_revision,
                    p.member_count
                ),
                (5, 0, 9, 2)
            );
            assert!(p.accepted_response_bytes > 0);
            let mut rcb_progress = OpenIec61850ArenaRcbProgress::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_rcb_command(
                        arena,
                        len,
                        1,
                        1,
                        70,
                        &raw mut rcb_progress,
                    )
                }),
                0
            );
            sent(
                arena,
                len,
                backend,
                peer,
                super::config(class, class == 2, 0),
                24900,
            );
            let config = OpenIec61850ArenaReportConfig {
                class,
                maximum_pdu: 256,
                maximum_segments: 2,
                maximum_members: 2,
                maximum_total_bytes: 512,
            };
            let mut layout = OpenIec61850ArenaClientLayout::default();
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_report_layout(config, &raw mut layout) }),
                0
            );
            let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
            let report = memory.as_mut_ptr().cast();
            let report_len = memory.len() * 8;
            let mut bad = config;
            bad.class = if class == 1 { 2 } else { 1 };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_rcb_report_init(
                        arena, len, 1, report, report_len, bad,
                    )
                }),
                1
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_rcb_report_init(
                        arena, len, 1, report, report_len, config,
                    )
                }),
                0
            );
            let mut event = OpenIec61850ArenaReportEvent::default();
            let mut wire = [0; 256];
            let n = partial_report_wire(&mut wire, 9);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push_with_deadline(
                        report,
                        report_len,
                        36,
                        wire.as_ptr(),
                        n,
                        1,
                        2,
                        &raw mut event,
                    )
                }),
                6
            );
            held(arena, len, backend, peer, &wire[..n]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_route_report_with_deadline(
                        arena,
                        len,
                        1,
                        report,
                        report_len,
                        36,
                        1,
                        &raw mut event,
                    )
                }),
                6
            );
            assert_eq!(poll(arena, len, backend).kind, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_route_report_with_deadline(
                        arena,
                        len,
                        1,
                        report,
                        report_len,
                        36,
                        2,
                        &raw mut event,
                    )
                }),
                0
            );
            assert_eq!(event.state, 1);
            let mut deadline = 999;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_partial_deadline(
                        report,
                        report_len,
                        &raw mut deadline,
                    )
                }),
                0
            );
            assert_eq!(deadline, 2);
            for out in [core::ptr::null_mut(), report.cast(), arena.cast()] {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_partial_deadline(report, report_len, out)
                    }),
                    1
                );
            }
            let mut expired = 77;
            for out in [core::ptr::null_mut(), report.cast(), arena.cast()] {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_expire_partial(report, report_len, 2, out)
                    }),
                    1
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_expire_partial(
                        report,
                        report_len,
                        0,
                        &raw mut expired,
                    )
                }),
                6
            );
            assert_eq!(expired, 77);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_expire_partial(
                        report,
                        report_len,
                        2,
                        &raw mut expired,
                    )
                }),
                0
            );
            assert_eq!(expired, 1);
            assert_eq!(
                (inspect(arena, len).phase, inspect(arena, len).invoke_id),
                (14, 24900)
            );
            // Reset only local report timing/retention. Original source/epoch and GI survive;
            // the native association fixture keeps its separate protocol clock at 1.
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_reset(report, report_len, 2, 36, &raw mut event)
                }),
                0
            );
            assert_eq!(
                (inspect(arena, len).phase, inspect(arena, len).invoke_id),
                (14, 24900)
            );
            let n = report_wire(&mut wire, 9);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_push(
                        report,
                        report_len,
                        36,
                        wire.as_ptr(),
                        n,
                        &raw mut event,
                    )
                }),
                6
            );
            held(arena, len, backend, peer, &wire[..n]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_route_report_with_deadline(
                        arena,
                        len,
                        1,
                        report,
                        report_len,
                        36,
                        4,
                        &raw mut event,
                    )
                }),
                0
            );
            assert_eq!((event.state, event.epoch, event.continuity), (2, 36, 1));
            assert_eq!(
                (inspect(arena, len).phase, inspect(arena, len).invoke_id),
                (14, 24900)
            );
            take(report, report_len, 0);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_expire_partial(
                        report,
                        report_len,
                        4,
                        &raw mut expired,
                    )
                }),
                0
            );
            assert_eq!(expired, 0);
            take(report, report_len, 0);
            let n = encode_write_response_into(24900, &[WriteResult::Success], &mut wire).unwrap();
            held(arena, len, backend, peer, &wire[..n]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut rcb_progress)
                }),
                0
            );
            assert_eq!(inspect(arena, len).phase, 13);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_reset(report, report_len, 2, 37, &raw mut event)
                }),
                6
            );
            if revoke {
                lease.version.set(8);
                expired = 77;
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_report_expire_partial(
                            report,
                            report_len,
                            5,
                            &raw mut expired,
                        )
                    }),
                    6
                );
                assert_eq!(expired, 77);
                take(report, report_len, 6);
                lease.version.set(7); // Loss is latched, not a refresh/ABA recovery.
                take(report, report_len, 6);
                let p = inspect_meta(arena, len);
                assert_eq!(
                    (p.phase, p.configuration_revision, p.member_count),
                    (6, 0, 0)
                );
            } else {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_rcb_command(
                            arena,
                            len,
                            1,
                            2,
                            70,
                            &raw mut rcb_progress,
                        )
                    }),
                    0
                );
                take(report, report_len, 6);
                let p = inspect_meta(arena, len);
                assert_eq!(
                    (p.phase, p.configuration_revision, p.member_count),
                    (6, 0, 0)
                );
                ack(
                    arena,
                    len,
                    backend,
                    peer,
                    super::config(class, class == 2, 0),
                    24901,
                );
                ack(
                    arena,
                    len,
                    backend,
                    peer,
                    super::config(class, class == 2, 0),
                    24902,
                );
            }
            let recovery = end(arena, len, u32::from(revoke));
            assert_eq!(
                (
                    recovery.has_pending,
                    recovery.lease_possible,
                    recovery.mutation_possible
                ),
                (0, u32::from(revoke), 1)
            );
            take(report, report_len, 6);
            deadline = 999;
            expired = 77;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_partial_deadline(
                        report,
                        report_len,
                        &raw mut deadline,
                    )
                }),
                6
            );
            assert_eq!(deadline, 999);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_report_expire_partial(
                        report,
                        report_len,
                        5,
                        &raw mut expired,
                    )
                }),
                6
            );
            assert_eq!(expired, 77);
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_report_deinit(report, report_len) }),
                0
            );
        }
    }
    // Quota/mismatch/revocation preserve exact original pending state where appropriate.
    for case in 0..4 {
        let lease = Lease {
            version: Cell::new(7),
            live: Cell::new(true),
        };
        active(arena, len, backend, peer, 1, &lease);
        begin_meta(arena, len, if case == 0 { 1 } else { 2048 });
        next(arena, len, backend, peer, 1, 24800);
        if case == 3 {
            let mut wire = [0; 128];
            let n = encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 24800,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut wire,
            )
            .unwrap();
            held(arena, len, backend, peer, &wire[..n]);
            let mut negative = OpenIec61850ArenaNegative::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_negative(arena, len, 1, &raw mut negative)
                }),
                0
            );
            assert_eq!(negative.invoke_id, 24800);
            assert_eq!(inspect(arena, len).failure, 4);
        } else {
            reply(arena, len, backend, peer, 24800, false, case == 1);
        }
        if case == 2 {
            lease.live.set(false);
        }
        if case != 3 {
            accept(arena, len, 8);
        }
        if case == 1 {
            lease.live.set(false);
            assert_eq!(inspect(arena, len).failure, 3); // First terminal cause remains latched.
        }
        let p = inspect_meta(arena, len);
        assert_eq!(
            (p.has_pending, p.invoke_id),
            if matches!(case, 1 | 3) {
                (0, 0)
            } else {
                (1, 24800)
            }
        );
        let r = end(arena, len, 1);
        assert_eq!(
            (r.has_pending, r.lease_possible, r.mutation_possible),
            (0, 1, 1)
        );
        if !matches!(case, 1 | 3) {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
    }
}
