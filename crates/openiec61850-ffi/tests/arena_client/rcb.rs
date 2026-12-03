//! Allocation-counted original C RCB lifecycle and independent native-value/wire expectations.
#[path = "rcb/metadata.rs"]
mod metadata;
use super::*;
use openiec61850_mms::variable_access::information_report::*;
fn text(bytes: &[u8]) -> OpenIec61850ArenaIdentifier {
    OpenIec61850ArenaIdentifier {
        bytes: bytes.as_ptr(),
        length: bytes.len(),
    }
}
pub(super) fn config(class: u32, reservation: bool, start: u32) -> OpenIec61850ArenaRcbConfig {
    OpenIec61850ArenaRcbConfig {
        class,
        domain: text(b"LD"),
        logical_node: text(b"LLN0"),
        instance: text(b"events"),
        report_id: text(b"report"),
        data_set: text(b"LD/LLN0$events"),
        optional_fields: [0x58, 0x80],
        trigger_fields: 0x44,
        buffer_time: 10,
        integrity_period: 1000,
        has_reservation: u32::from(reservation),
        reservation_seconds: if reservation { -1 } else { 0 },
        start,
        entry_id: if start == 2 { [7; 8] } else { [0; 8] },
    }
}
fn begin(arena: *mut core::ffi::c_void, len: usize, c: OpenIec61850ArenaRcbConfig) {
    let mut copied = *b"report";
    let mut q = c;
    q.report_id = text(&copied);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_begin(arena, len, 1, 50, q, &raw mut p)
        }),
        0
    );
    copied.fill(b'x');
    assert_eq!((p.phase, p.has_pending, p.mutation_possible), (1, 0, 0));
}
fn inspect(arena: *mut core::ffi::c_void, len: usize) -> OpenIec61850ArenaRcbProgress {
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_inspect(arena, len, &raw mut p) }),
        0
    );
    p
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
pub(super) fn expected(phase: u32, c: OpenIec61850ArenaRcbConfig) -> BorrowedData<'static> {
    match phase {
        3 if c.class == 2 => BorrowedData::Integer(-1),
        16 if c.class == 2 => BorrowedData::Integer(0),
        1 | 2 | 15 | 16 => BorrowedData::Boolean(false),
        3 | 11 | 12 | 14 => BorrowedData::Boolean(true),
        4 => BorrowedData::VisibleString(b"LD/LLN0$events"),
        5 => BorrowedData::VisibleString(b"report"),
        6 => BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x58, 0x80],
        }),
        7 => BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x44],
        }),
        8 => BorrowedData::Unsigned(10),
        9 => BorrowedData::Unsigned(1000),
        10 => BorrowedData::OctetString(&[7; 8]),
        _ => panic!(),
    }
}
fn sent(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    c: OpenIec61850ArenaRcbConfig,
    id: u32,
) -> OpenIec61850ArenaRcbProgress {
    let before = inspect(arena, len);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_next(arena, len, 1, id, &raw mut p) }),
        0
    );
    assert_eq!((p.invoke_id, p.has_pending, p.phase), (id, 1, before.phase));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_next(arena, len, 1, id + 1, &raw mut p)
        }),
        6
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let reading = matches!(before.phase, 1 | 2) || before.verifying == 1;
    let variables = if reading {
        let (actual, q) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        q.variables
    } else {
        let (actual, q) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        assert_eq!(q.values.iter().next(), Some(expected(before.phase, c)));
        q.variables
    };
    let BorrowedVariableAccess::ListOfVariables(variables) = variables else {
        panic!()
    };
    let suffix = match before.phase {
        1 | 12 | 15 => "RptEna",
        3 | 16 if c.class == 2 => "ResvTms",
        2 | 3 | 16 => "Resv",
        4 => "DatSet",
        5 => "RptID",
        6 => "OptFlds",
        7 => "TrgOps",
        8 => "BufTm",
        9 => "IntgPd",
        10 => "EntryID",
        11 => "PurgeBuf",
        14 => "GI",
        _ => panic!(),
    };
    let item = format!(
        "LLN0${}$events${suffix}",
        if c.class == 1 { "RP" } else { "BR" }
    );
    assert_eq!(
        variables.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item.as_bytes()
        }
    );
    p
}
fn ack(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    c: OpenIec61850ArenaRcbConfig,
    id: u32,
) {
    let p = sent(arena, len, backend, peer, c, id);
    let mut reply = [0; 512];
    if p.phase == 3 {
        unsolicited(arena, len, backend, peer, id);
    }
    let n = if matches!(p.phase, 1 | 2) || p.verifying == 1 {
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(expected(
                p.phase, c,
            ))]),
            &mut reply,
        )
        .unwrap()
    } else {
        encode_write_response_into(id, &[WriteResult::Success], &mut reply).unwrap()
    };
    held(arena, len, backend, peer, &reply[..n]);
    let mut out = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut out) }),
        0
    );
    assert_eq!(out.has_pending, 0);
}
fn unsolicited(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
) {
    let result = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(
            b"events",
        )),
        results: BorrowedAccessResults::from_slice(&result),
    };
    let mut wire = [0; 256];
    let n = encode_information_report_into(report, InformationReportLimits::default(), &mut wire)
        .unwrap();
    held(arena, len, backend, peer, &wire[..n]);
    let before = inspect(arena, len);
    let mut info = core::mem::MaybeUninit::<OpenIec61850ArenaInformationInfo>::uninit();
    let mut member = core::mem::MaybeUninit::<OpenIec61850ArenaInformationMember>::uninit();
    let mut bytes = [0; 64];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_information_report(
                arena,
                len,
                1,
                member.as_mut_ptr(),
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                info.as_mut_ptr(),
            )
        }),
        0
    );
    let info = unsafe { info.assume_init() };
    assert_eq!(
        (info.members, info.variables_kind, info.list_name.scope),
        (1, 2, 3)
    );
    let after = inspect(arena, len);
    assert_eq!(
        (
            after.has_pending,
            after.invoke_id,
            after.phase,
            after.deadline_ms
        ),
        (1, id, before.phase, before.deadline_ms)
    );
}
fn end(arena: *mut core::ffi::c_void, len: usize, abandon: u32) -> OpenIec61850ArenaRcbProgress {
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_end(arena, len, abandon, &raw mut p) }),
        0
    );
    p
}
fn completed(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    c: OpenIec61850ArenaRcbConfig,
) {
    begin(arena, len, c);
    let mut id = 24000;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_identify(arena, len, 23999, 50) }),
        6
    );
    while inspect(arena, len).phase != 13 {
        ack(arena, len, backend, peer, c, id);
        id += 1;
        assert!(id < 24020);
    }
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_end(arena, len, 0, &raw mut p) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_command(arena, len, 1, 1, 60, &raw mut p)
        }),
        0
    );
    ack(arena, len, backend, peer, c, id);
    id += 1;
    assert_eq!(inspect(arena, len).phase, 13);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_command(arena, len, 1, 2, 70, &raw mut p)
        }),
        0
    );
    while inspect(arena, len).phase != 17 {
        ack(arena, len, backend, peer, c, id);
        id += 1;
    }
    let p = end(arena, len, 0);
    assert_eq!((p.phase, p.lease_possible, p.mutation_possible), (17, 0, 1));
}
fn malformed(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let c = config(1, false, 0);
    begin(arena, len, c);
    sent(arena, len, backend, peer, c, 24100);
    let mut reply = [0; 512];
    let mut p = OpenIec61850ArenaRcbProgress::default();
    for wrong in [true, false] {
        let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(false)); 2];
        let n = encode_read_response_into(
            if wrong { 24101 } else { 24100 },
            BorrowedAccessResults::from_slice(&values[..if wrong { 1 } else { 2 }]),
            &mut reply,
        )
        .unwrap();
        held(arena, len, backend, peer, &reply[..n]);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut p) }),
            8
        );
        let p = inspect(arena, len);
        assert_eq!(
            (p.phase, p.has_pending, p.invoke_id, p.mutation_possible),
            (1, 1, 24100, 0)
        );
        assert_eq!(
            unsafe { openiec61850_arena_client_discard_data(arena, len) },
            0
        );
    }
    let n = encode_read_response_into(
        24100,
        BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(BorrowedData::Boolean(
            true,
        ))]),
        &mut reply,
    )
    .unwrap();
    held(arena, len, backend, peer, &reply[..n]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut p) }),
        8
    );
    assert_eq!(
        (p.phase, p.has_pending, p.failure, p.mutation_possible),
        (18, 0, 2, 0)
    );
    end(arena, len, 1);
}
fn failed(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    negative: bool,
) {
    let c = config(1, false, 0);
    begin(arena, len, c);
    ack(arena, len, backend, peer, c, 24200);
    ack(arena, len, backend, peer, c, 24201);
    sent(arena, len, backend, peer, c, 24202);
    let mut reply = [0; 512];
    let n = if negative {
        encode_confirmed_error_into(
            ConfirmedErrorPdu {
                invoke_id: 24202,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass { class: 7, value: 3 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            ErrorPduLimits::default(),
            &mut reply,
        )
        .unwrap()
    } else {
        encode_write_response_into(24202, &[WriteResult::Failure(3)], &mut reply).unwrap()
    };
    held(arena, len, backend, peer, &reply[..n]);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    if negative {
        let mut value = OpenIec61850ArenaNegative::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_negative(arena, len, 1, &raw mut value)
            }),
            0
        );
        assert_eq!(value.invoke_id, 24202);
        p = inspect(arena, len);
    } else {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut p) }),
            8
        );
        assert_eq!(p.access_error, 3);
    }
    assert_eq!(
        (
            p.phase,
            p.has_pending,
            p.lease_possible,
            p.mutation_possible
        ),
        (18, 0, 1, 1)
    );
    assert_eq!(p.failure, if negative { 4 } else { 1 });
    let p = end(arena, len, 1);
    assert_eq!((p.lease_possible, p.mutation_possible), (1, 1));
}
fn mismatch(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let c = config(2, true, 2);
    begin(arena, len, c);
    ack(arena, len, backend, peer, c, 24300);
    sent(arena, len, backend, peer, c, 24301);
    let mut reply = [0; 512];
    let n = encode_read_response_into(
        24301,
        BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
            BorrowedData::VisibleString(b"changed"),
        )]),
        &mut reply,
    )
    .unwrap();
    held(arena, len, backend, peer, &reply[..n]);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_accept(arena, len, 1, &raw mut p) }),
        8
    );
    assert_eq!(
        (p.phase, p.failure, p.mutation_possible, p.lease_possible),
        (18, 3, 0, 0)
    );
    end(arena, len, 1);
}
fn abandoned(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let c = config(1, false, 0);
    begin(arena, len, c);
    ack(arena, len, backend, peer, c, 24400);
    ack(arena, len, backend, peer, c, 24401);
    sent(arena, len, backend, peer, c, 24402);
    let p = end(arena, len, 1);
    assert_eq!(
        (
            p.phase,
            p.has_pending,
            p.failure,
            p.lease_possible,
            p.mutation_possible
        ),
        (18, 0, 5, 1, 1)
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Independent clock fixture proves Active lifetime and exact pending deadline/transport recovery"
)]
fn deadlines() {
    let client = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_client_layout(client, &raw mut layout) },
        0
    );
    let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
    let arena = memory.as_mut_ptr().cast();
    let len = memory.len() * 8;
    assert_eq!(
        unsafe { openiec61850_arena_client_init(arena, len, client) },
        0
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
    let mut peer = server(&mut storage, &mut upper, true);
    let mut cr = drain_client(arena, len, &mut backend);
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
    let c = config(1, false, 0);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_begin(arena, len, 1, 2, c, &raw mut p)
        }),
        0
    );
    let mut id = 24500;
    while inspect(arena, len).phase != 13 {
        ack(arena, len, &mut backend, &mut peer, c, id);
        id += 1;
    }
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(&mut backend).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut event = OpenIec61850ArenaClientEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 2, 0, &raw mut event)
        }),
        0
    );
    assert_eq!(inspect(arena, len).phase, 13);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_command(arena, len, 2, 1, 3, &raw mut p)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_next(arena, len, 2, id, &raw mut p) }),
        0
    );
    let calls = backend.calls;
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_poll(arena, len, io, 3, 0, &raw mut event)
            }),
            8
        );
    }
    assert_eq!(backend.calls, calls);
    let p = inspect(arena, len);
    assert_eq!(
        (p.phase, p.has_pending, p.invoke_id, p.failure),
        (18, 1, id, 6)
    );
    let p = end(arena, len, 1);
    assert_eq!((p.lease_possible, p.mutation_possible), (1, 1));
    assert_eq!(unsafe { openiec61850_arena_client_deinit(arena, len) }, 0);
}
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let mut invalid = config(2, true, 0);
    invalid.reservation_seconds = 0;
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_begin(arena, len, 1, 50, invalid, &raw mut p)
        }),
        1
    );
    invalid = config(1, false, 0);
    invalid.optional_fields = [0xff; 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_rcb_begin(arena, len, 1, 50, invalid, &raw mut p)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_rcb_inspect(arena, len, &raw mut p) }),
        6
    );
    completed(arena, len, backend, peer, config(1, false, 0));
    for reservation in [false, true] {
        for start in 0..3 {
            completed(arena, len, backend, peer, config(2, reservation, start));
        }
    }
    malformed(arena, len, backend, peer);
    failed(arena, len, backend, peer, false);
    failed(arena, len, backend, peer, true);
    mismatch(arena, len, backend, peer);
    abandoned(arena, len, backend, peer);
    deadlines();
    metadata::profile(arena, len, backend, peer);
}
