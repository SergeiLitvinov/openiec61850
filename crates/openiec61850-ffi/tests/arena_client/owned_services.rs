//! Managed fixed-workspace services on a fragmented original association, counted after creation.
use super::*;
#[path = "owned_services/group.rs"]
mod group;
#[path = "owned_services/pool.rs"]
mod pool;
#[path = "owned_services/queue.rs"]
mod queue;
#[path = "owned_services/reports.rs"]
mod reports;
pub(super) struct Client {
    pub(super) raw: *mut OpenIec61850Client,
    pub(super) backend: Backend,
}
impl Drop for Client {
    fn drop(&mut self) {
        assert_eq!(unsafe { openiec61850_client_destroy(self.raw) }, 0);
    }
}
impl Client {
    fn poll(&mut self) -> OpenIec61850ArenaClientEvent {
        let io = OpenIec61850ArenaClientIo {
            context: core::ptr::from_mut(&mut self.backend).cast(),
            receive: Some(receive),
            transmit: Some(transmit),
        };
        let mut out = OpenIec61850ArenaClientEvent::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_client_poll(self.raw, io, 1, 0, &raw mut out) }),
            0
        );
        out
    }
    fn drain(&mut self) -> Wire {
        for _ in 0..10000 {
            if self.poll().transmit_idle != 0 {
                let bytes = self.backend.tx.clone();
                self.backend.tx.clear();
                return Wire {
                    bytes,
                    chunk: 1,
                    ..Default::default()
                };
            }
        }
        panic!("managed TX bound")
    }
    fn accept(&mut self, kind: u32) {
        for _ in 0..10000 {
            if self.poll().kind == kind {
                return;
            }
        }
        panic!("managed RX bound")
    }
    fn reply(&mut self, peer: &mut BorrowedMmsRunner<'_, '_>, bytes: &[u8]) {
        peer.queue_data::<Infallible>(bytes).unwrap();
        self.backend.rx = drain(peer, 1);
        self.accept(2);
    }
}
pub(super) fn connected(
    peer: &mut BorrowedMmsRunner<'_, '_>,
    extra: Option<OpenIec61850ArenaClientLayout>,
) -> Client {
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut memory = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_control_discovery_layout(
                config,
                discovery_config(),
                &raw mut memory,
            )
        },
        0
    );
    if let Some(extra) = extra {
        memory.bytes = memory.bytes.max(extra.bytes);
        memory.alignment = memory.alignment.max(extra.alignment);
    }
    // Exercise stronger allocation alignment; destroy must use this exact original layout.
    memory.alignment = memory.alignment.max(64);
    let mut raw = core::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_client_create_with_layout(config, memory, &raw mut raw) },
        0
    );
    assert_eq!(raw.addr() % memory.alignment, 0);
    let mut c = Client {
        raw,
        backend: Backend {
            rx: Wire {
                chunk: 1,
                ..Default::default()
            },
            tx: Vec::with_capacity(16384),
            calls: 0,
            fail: false,
        },
    };
    let mut wire = c.drain();
    pump(peer, &mut wire);
    assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
    c.backend.rx = drain(peer, 1);
    while c.backend.rx.offset != c.backend.rx.bytes.len() {
        c.poll();
    }
    let mut wire = c.drain();
    assert!(matches!(
        event(peer, &mut wire),
        BorrowedMmsEvent::AssociationRequested { .. }
    ));
    peer.respond::<Infallible>(
        None,
        None,
        BorrowedContextResults::from_slice(&results()),
        &response(AssociateResult::Accepted),
    )
    .unwrap();
    c.backend.rx = drain(peer, 1);
    c.accept(1);
    c
}
fn rcb_turn(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    config: OpenIec61850ArenaRcbConfig,
    id: u32,
) -> OpenIec61850ArenaRcbProgress {
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_next(c.raw, 1, id, &raw mut p) }),
        0
    );
    let mut wire = c.drain();
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let mut response = [0; 512];
    let n = if matches!(p.phase, 1 | 2) || p.verifying == 1 {
        let (actual, _) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(rcb_api::expected(
                p.phase, config,
            ))]),
            &mut response,
        )
        .unwrap()
    } else {
        let (actual, q) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        assert_eq!(
            q.values.iter().next(),
            Some(rcb_api::expected(p.phase, config))
        );
        encode_write_response_into(id, &[WriteResult::Success], &mut response).unwrap()
    };
    c.reply(peer, &response[..n]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_accept(c.raw, 1, &raw mut p) }),
        0
    );
    assert_eq!(p.has_pending, 0);
    p
}
fn rcb(c: &mut Client, peer: &mut BorrowedMmsRunner<'_, '_>, class: u32) {
    let config = rcb_api::config(class, class == 2, 0);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_begin(c.raw, 1, 50, config, &raw mut p) }),
        0
    );
    let mut current = true;
    let source = OpenIec61850ArenaSettingEngineering {
        context: core::ptr::from_mut(&mut current).cast(),
        evidence: Some(lcb_api::evidence),
        expected: OpenIec61850ArenaSettingEvidence {
            association_epoch: 9,
            model_version: 3,
        },
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_engineering(c.raw, source) }),
        0
    );
    let mut id = 1000 + class * 100;
    while p.phase != 13 {
        p = rcb_turn(c, peer, config, id);
        id += 1;
        assert!(id < 1040 + class * 100);
    }
    let address = OpenIec61850ArenaRcbAddress {
        report_class: class,
        domain: config.domain,
        logical_node: config.logical_node,
        instance: config.instance,
    };
    reports::capture_and_allocate(c, peer, class, &mut id);
    queue::profile(c, peer, class);
    group::profile(c, peer, class);
    pool::profile(c, peer, config);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_read_rcb(c.raw, id, 50, address, 1) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_command(c.raw, 1, 1, 60, &raw mut p) }),
        0
    );
    p = rcb_turn(c, peer, config, id);
    id += 1;
    assert_eq!(p.phase, 13);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_command(c.raw, 1, 2, 70, &raw mut p) }),
        0
    );
    while p.phase != 17 {
        p = rcb_turn(c, peer, config, id);
        id += 1;
        assert!(id < 1060 + class * 100);
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_end(c.raw, 0, &raw mut p) }),
        0
    );
    passive_read(c, peer, address, id);
}

fn passive_read(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    address: OpenIec61850ArenaRcbAddress,
    id: u32,
) {
    let calls = c.backend.calls;
    for selector in [0, 17, if address.report_class == 1 { 12 } else { 3 }] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_client_read_rcb(c.raw, id, 50, address, selector) }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    let aliased = OpenIec61850ArenaRcbAddress {
        domain: OpenIec61850ArenaIdentifier {
            bytes: c.raw.cast(),
            length: 1,
        },
        ..address
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_read_rcb(c.raw, id, 50, aliased, 7) }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(c.backend.calls, calls);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_read_rcb(c.raw, id, 50, address, 7) }),
        0
    );
    let mut wire = c.drain();
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (actual, q) = decode_read_request_borrowed(data).unwrap();
    assert_eq!(actual, id);
    let BorrowedVariableAccess::ListOfVariables(names) = q.variables else {
        panic!()
    };
    assert_eq!(names.len(), 1);
    let expected = if address.report_class == 1 {
        b"LLN0$RP$events$BufTm"
    } else {
        b"LLN0$BR$events$BufTm"
    };
    assert_eq!(
        names.iter().next().unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: expected
        }
    );
    let mut reply = [0; 64];
    let n = encode_read_response_into(
        id,
        BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
            BorrowedData::Unsigned(10),
        )]),
        &mut reply,
    )
    .unwrap();
    c.reply(peer, &reply[..n]);
    let mut out = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_take_access(c.raw, 1, core::ptr::null_mut(), 0, &raw mut out)
        }),
        0
    );
    assert_eq!(
        (
            out.invoke_id,
            out.failed,
            out.value.kind,
            out.value.unsigned_value
        ),
        (id, 0, 6, 10)
    );
}
pub(super) fn profile() {
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = server(&mut storage, &mut upper, true);
    let mut c = connected(&mut peer, None);
    rcb(&mut c, &mut peer, 1);
    rcb(&mut c, &mut peer, 2);
    control(&mut c, &mut peer);
}

fn control(c: &mut Client, peer: &mut BorrowedMmsRunner<'_, '_>) {
    let mut metadata = [0; 512];
    let n = control_api::metadata(&mut metadata);
    let profile = OpenIec61850ArenaControlProfile {
        model: 1,
        operate: metadata.as_ptr(),
        operate_length: n,
        select: core::ptr::null(),
        select_length: 0,
        cancel: metadata.as_ptr(),
        cancel_length: n,
        token: core::ptr::null(),
        token_length: 0,
    };
    let command = OpenIec61850ArenaControlCommand {
        value: OpenIec61850ArenaValue {
            kind: 3,
            unsigned_value: 1,
            ..Default::default()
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
    };
    let reference = b"LD/CSWI1.Pos";
    blocked_by_lcb(c, peer, profile, command, reference);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_control_begin(
                c.raw,
                1,
                50,
                control_api::config(0),
                reference.as_ptr(),
                reference.len(),
                profile,
                command,
            )
        }),
        0
    );
    let mut p = OpenIec61850ArenaControlProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_control_command(c.raw, 1, 2000, 2, 0, &raw mut p)
        }),
        0
    );
    let mut wire = c.drain();
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (id, q) = decode_write_request_borrowed(data).unwrap();
    assert_eq!(id, 2000);
    assert_eq!(q.values.len(), 1);
    let mut response = [0; 64];
    let n = encode_write_response_into(id, &[WriteResult::Success], &mut response).unwrap();
    c.reply(peer, &response[..n]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_control_accept(c.raw, 1, &raw mut p) }),
        0
    );
    assert_eq!(p.has_pending, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_control_end(c.raw, 0, &raw mut p) }),
        0
    );
}

fn discovery_config() -> OpenIec61850ArenaControlDiscoveryConfig {
    OpenIec61850ArenaControlDiscoveryConfig {
        control: control_api::config(0),
        discover_cancel: 1,
        maximum_retained_bytes: 1536,
    }
}
fn blocked_by_lcb(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    profile: OpenIec61850ArenaControlProfile,
    command: OpenIec61850ArenaControlCommand,
    reference: &[u8],
) {
    let mut current = true;
    let source = OpenIec61850ArenaSettingEngineering {
        context: core::ptr::from_mut(&mut current).cast(),
        evidence: Some(lcb_api::evidence),
        expected: OpenIec61850ArenaSettingEvidence {
            association_epoch: 9,
            model_version: 3,
        },
    };
    let mut p = OpenIec61850ArenaLcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_lcb_begin(c.raw, 1, 50, lcb_api::config(), source, &raw mut p)
        }),
        0
    );
    let calls = c.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_control_begin(
                c.raw,
                1,
                50,
                control_api::config(0),
                reference.as_ptr(),
                reference.len(),
                profile,
                command,
            )
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_control_discovery_begin(
                c.raw,
                1,
                50,
                discovery_config(),
                reference.as_ptr(),
                reference.len(),
            )
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_lcb_inspect(c.raw, &raw mut p) }),
        0
    );
    assert_eq!((p.phase, p.has_pending, p.admitted), (1, 0, 0));
    assert_eq!(c.backend.calls, calls);
    // Release LCB through its mandatory typed Read and explicit Finish, without stopping
    // or replacing this original connection. CO must still start with its original number.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_lcb_next(c.raw, 1, 1500, &raw mut p) }),
        0
    );
    let mut wire = c.drain();
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (id, q) = decode_read_request_borrowed(data).unwrap();
    assert_eq!(id, 1500);
    let BorrowedVariableAccess::ListOfVariables(names) = q.variables else {
        panic!()
    };
    assert_eq!(names.len(), 9);
    let values = [
        BorrowedData::Boolean(false),
        BorrowedData::VisibleString(b"LD/LLN0$values"),
        BorrowedData::VisibleString(b"LD/LLN0$journal"),
        BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x44],
        }),
        BorrowedData::Unsigned(250),
        BorrowedData::OctetString(&[0; 8]),
        BorrowedData::OctetString(&[0; 8]),
        BorrowedData::BinaryTime(&[0; 6]),
        BorrowedData::BinaryTime(&[0; 6]),
    ]
    .map(BorrowedAccessResult::Success);
    let mut response = [0; 512];
    let n = encode_read_response_into(
        id,
        BorrowedAccessResults::from_slice(&values),
        &mut response,
    )
    .unwrap();
    c.reply(peer, &response[..n]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_lcb_accept(c.raw, 1, &raw mut p) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_lcb_command(c.raw, 1, 5, &raw mut p) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_lcb_end(c.raw, 0, &raw mut p) }),
        0
    );
}
