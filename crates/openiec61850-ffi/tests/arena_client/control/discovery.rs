//! Online four-model provenance handoff and source revocation on original C ownership.
use super::*;
use core::cell::Cell;
struct Lease {
    version: Cell<u64>,
    live: Cell<bool>,
}
unsafe extern "C" fn evidence(
    context: *mut core::ffi::c_void,
    out: *mut OpenIec61850ArenaSettingEvidence,
) -> i32 {
    let lease = unsafe { &*context.cast::<Lease>() };
    if !lease.live.get() {
        return 8;
    }
    unsafe {
        out.write(OpenIec61850ArenaSettingEvidence {
            association_epoch: 33,
            model_version: lease.version.get(),
        });
    }
    0
}
fn inputs() -> OpenIec61850ArenaControlCommand {
    OpenIec61850ArenaControlCommand {
        value: OpenIec61850ArenaValue {
            kind: 3,
            unsigned_value: 1,
            ..OpenIec61850ArenaValue::default()
        },
        origin_category: 3,
        origin: b"operator".as_ptr(),
        origin_length: 8,
        timestamp: [1; 8],
        has_operate_at: 0,
        operate_at: [0; 8],
        test: 0,
        synchrocheck: 1,
        interlock: 0,
    }
}
fn begin(arena: *mut core::ffi::c_void, len: usize, number: u32, lease: &mut Lease, budget: usize) {
    let mut name = *b"LD/CSWI1.Pos";
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_begin(
                arena,
                len,
                1,
                50,
                OpenIec61850ArenaControlDiscoveryConfig {
                    control: config(number),
                    discover_cancel: 1,
                    maximum_retained_bytes: budget,
                },
                name.as_ptr(),
                name.len(),
            )
        }),
        0
    );
    name.fill(b'x');
    let binding = OpenIec61850ArenaControlEngineering {
        context: core::ptr::from_mut(lease).cast(),
        evidence: Some(evidence),
        expected: OpenIec61850ArenaSettingEvidence {
            association_epoch: 33,
            model_version: 7,
        },
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_control_engineering(arena, len, binding) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_control_engineering(arena, len, binding) }),
        6
    );
}
#[allow(
    clippy::too_many_arguments,
    reason = "Exact original model/schema service is checked before the supplied response."
)]
fn capture(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    model: u32,
    progress: &mut OpenIec61850ArenaControlDiscoveryProgress,
    expected: i32,
) {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_next(arena, len, 1, id, progress)
        }),
        0
    );
    let phase = progress.phase;
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    let mut response = [0; 512];
    let length = if phase == 1 {
        let (actual, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            panic!();
        };
        assert_eq!(
            variables.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"CSWI1$CF$Pos$ctlModel"
            }
        );
        let values = [BorrowedAccessResult::Success(BorrowedData::Integer(
            i64::from(model),
        ))];
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values),
            &mut response,
        )
        .unwrap()
    } else {
        let (actual, name) = decode_request(data, TypeLimits::default()).unwrap();
        assert_eq!(actual, id);
        let item = match phase {
            2 => b"CSWI1$CO$Pos$Oper".as_slice(),
            3 => b"CSWI1$CO$Pos$SBOw".as_slice(),
            _ => b"CSWI1$CO$Pos$Cancel".as_slice(),
        };
        assert_eq!(
            name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item
            }
        );
        let mut metadata = [0; 512];
        let length = super::metadata(&mut metadata);
        let (_, schema) =
            decode_response_borrowed(&metadata[..length], TypeLimits::default()).unwrap();
        encode_response_into(id, schema, TypeLimits::default(), &mut response).unwrap()
    };
    held(arena, len, backend, peer, &response[..length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_accept(arena, len, 1, progress)
        }),
        expected
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Original C association demonstrates complete online handoff, preserved number history, quotas and revocation before/during command ownership."
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for model in 1..=4 {
        let number = 8 + model;
        let base = 10100 + model * 10;
        let mut lease = Lease {
            version: Cell::new(7),
            live: Cell::new(true),
        };
        begin(arena, len, number, &mut lease, 1536);
        let mut progress = OpenIec61850ArenaControlDiscoveryProgress::default();
        let mut control = OpenIec61850ArenaControlProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_discovery_into_control(
                    arena,
                    len,
                    1,
                    60,
                    inputs(),
                    core::ptr::null(),
                    0,
                    &raw mut control,
                )
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, 9999, 50, 0) }),
            6
        );
        capture(arena, len, backend, peer, base, model, &mut progress, 0);
        assert_eq!(
            (progress.model, progress.phase, progress.published),
            (model, 2, 0)
        );
        capture(arena, len, backend, peer, base + 1, model, &mut progress, 0);
        if model == 4 {
            capture(arena, len, backend, peer, base + 2, model, &mut progress, 0);
        }
        capture(arena, len, backend, peer, base + 3, model, &mut progress, 0);
        assert_eq!(
            (
                progress.phase,
                progress.published,
                progress.guarded,
                progress.has_pending
            ),
            (5, 1, 1, 0)
        );
        let token = if model == 2 {
            b"declared-token".as_slice()
        } else {
            b"".as_slice()
        };
        let mut bad = inputs();
        bad.origin_category = 9;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_discovery_into_control(
                    arena,
                    len,
                    1,
                    60,
                    bad,
                    token.as_ptr(),
                    token.len(),
                    &raw mut control,
                )
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_discovery_inspect(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(progress.published, 1);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_discovery_into_control(
                    arena,
                    len,
                    1,
                    60,
                    inputs(),
                    token.as_ptr(),
                    token.len(),
                    &raw mut control,
                )
            }),
            0
        );
        assert_eq!(
            (
                control.phase,
                control.number_claimed,
                control.next_number,
                control.guarded
            ),
            (1, 0, number, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_discovery_inspect(arena, len, &raw mut progress)
            }),
            6
        );
        let mut operation = [0; 512];
        if model == 2 || model == 4 {
            command(
                arena,
                len,
                backend,
                peer,
                base + 4,
                1,
                model,
                u8::try_from(number).unwrap(),
                &mut operation,
                &mut control,
            );
            ack(
                arena,
                len,
                backend,
                peer,
                base + 4,
                model == 2,
                false,
                &mut control,
            );
        }
        let encoded = command(
            arena,
            len,
            backend,
            peer,
            base + 5,
            2,
            model,
            u8::try_from(number).unwrap(),
            &mut operation,
            &mut control,
        );
        ack(
            arena,
            len,
            backend,
            peer,
            base + 5,
            false,
            false,
            &mut control,
        );
        if model >= 3 {
            termination(
                arena,
                len,
                backend,
                peer,
                &operation[..encoded],
                u8::try_from(number).unwrap(),
                false,
                false,
                &mut control,
            );
        }
        assert_eq!(control.phase, 8);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_control_end(arena, len, 0, &raw mut control)
            }),
            0
        );
    }
    // Quota failure retains the exact schema ID/DATA without publishing partial bytes or claiming ctlNum.
    let mut lease = Lease {
        version: Cell::new(7),
        live: Cell::new(true),
    };
    begin(arena, len, 13, &mut lease, 1);
    let mut discovery = OpenIec61850ArenaControlDiscoveryProgress::default();
    capture(arena, len, backend, peer, 10200, 1, &mut discovery, 0);
    capture(arena, len, backend, peer, 10201, 1, &mut discovery, 8);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_inspect(arena, len, &raw mut discovery)
        }),
        0
    );
    assert_eq!(
        (
            discovery.phase,
            discovery.retained_bytes,
            discovery.invoke_id,
            discovery.has_pending
        ),
        (2, 0, 10201, 1)
    );
    lease.version.set(8);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_inspect(arena, len, &raw mut discovery)
        }),
        8
    );
    assert_eq!(
        (discovery.phase, discovery.has_pending, discovery.published),
        (6, 1, 0)
    );
    lease.version.set(7);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_inspect(arena, len, &raw mut discovery)
        }),
        8
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_end(arena, len, 0, &raw mut discovery)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_end(arena, len, 1, &raw mut discovery)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    // The same retained evidence remains live during the control's original pending Oper ACK.
    begin(arena, len, 13, &mut lease, 1536);
    capture(arena, len, backend, peer, 10210, 3, &mut discovery, 0);
    capture(arena, len, backend, peer, 10211, 3, &mut discovery, 0);
    capture(arena, len, backend, peer, 10212, 3, &mut discovery, 0);
    let mut control = OpenIec61850ArenaControlProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_discovery_into_control(
                arena,
                len,
                1,
                60,
                inputs(),
                core::ptr::null(),
                0,
                &raw mut control,
            )
        }),
        0
    );
    let mut operation = [0; 512];
    command(
        arena,
        len,
        backend,
        peer,
        10213,
        2,
        3,
        13,
        &mut operation,
        &mut control,
    );
    lease.live.set(false);
    let before = backend.calls;
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(backend).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut event = OpenIec61850ArenaClientEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut event)
        }),
        8
    );
    assert_eq!(backend.calls, before);
    lease.live.set(true);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_inspect(arena, len, &raw mut control)
        }),
        8
    );
    assert_eq!(
        (
            control.phase,
            control.has_pending,
            control.invoke_id,
            control.outcome_possible,
            control.next_number
        ),
        (10, 1, 10213, 1, 14)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_end(arena, len, 0, &raw mut control)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_control_end(arena, len, 1, &raw mut control)
        }),
        0
    );
}
