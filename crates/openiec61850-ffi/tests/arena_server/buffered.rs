//! Counted original-server event admission and copied BufTm publication under queue pressure.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original model/RCB/workspaces/transport across refusal and recovery"
)]
use super::super::{model_api, outbox_api};
use super::snapshots_api;
use super::*;
#[path = "brcb_capture.rs"]
mod brcb_capture;
#[path = "event_group.rs"]
mod group_api;
#[path = "lcb.rs"]
mod lcb_api;
#[path = "lcb_catalog.rs"]
mod lcb_catalog_api;
#[path = "lcb_catalog_group.rs"]
mod lcb_catalog_group_api;
#[path = "lcb_group.rs"]
mod lcb_group_api;
#[path = "buffered_journal.rs"]
mod logged;
use openiec61850_mms::{
    caller_ied::report::CallerIedReport,
    variable_access::information_report::{
        InformationReportLimits, decode_information_report_borrowed,
    },
};
fn config() -> OpenIec61850ArenaEventConfig {
    OpenIec61850ArenaEventConfig {
        maximum_members: 2,
        maximum_value_bytes: 128,
        maximum_fields: 32,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_work: 4096,
        allow_branch_structure: 0,
    }
}
fn workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(config(), &raw mut layout) }),
        0
    );
    let mut memory = vec![0; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_init(memory.as_mut_ptr().cast(), layout.bytes, config())
        }),
        0
    );
    (memory, layout.bytes)
}
fn bindings() -> [OpenIec61850ArenaEventBinding; 2] {
    [0, 1].map(|index| OpenIec61850ArenaEventBinding {
        member: OpenIec61850ArenaCandidateReportMember {
            index,
            source: index,
            alternate_access: span(&[]),
            has_reference: 0,
            reference: span(&[]),
            has_reason: 0,
            reason: 0,
        },
        declaration: 0x50,
        updated: 1,
    })
}
struct Endpoints {
    lcb_catalogs: Option<(*const OpenIec61850ArenaLcbCatalog, usize)>,
    lcb_catalog: Option<OpenIec61850ArenaLcbCatalog>,
    lcb_group: Option<OpenIec61850ArenaLcbGroup>,
    lcb: Option<OpenIec61850ArenaLcbEndpoint>,
    association: u64,
    journal: Option<OpenIec61850ArenaJournalBinding>,
    group: Option<OpenIec61850ArenaEventGroup>,
    log: Option<OpenIec61850ArenaLogBinding>,
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    events: OpenIec61850ArenaEventStaging,
}
fn exchange(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    encoded: &[u8],
    permissions: u32,
    buffered: bool,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(encoded).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(e.server, e.server_length, driver, 2);
    let calls = driver.backend.calls;
    let policy = OpenIec61850ArenaModelPolicy {
        association: e.association,
        permissions,
        has_error: 1,
        error_class: 7,
        error_value: 3,
        ..Default::default()
    };
    if buffered {
        let bad = OpenIec61850ArenaEventStaging {
            bindings: e.model.cast(),
            ..e.events
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_buffered_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    e.rcb,
                    e.rcb_length,
                    bad,
                )
            }),
            1
        );
        let status = if let (Some(group), Some((catalogs, count))) = (e.lcb_group, e.lcb_catalogs) {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    group,
                    catalogs,
                    count,
                )
            })
        } else if let Some(group) = e.lcb_group {
            let mut inputs = unsafe { [group.endpoints.read(), group.endpoints.add(1).read()] };
            inputs[1].endpoint.data_set =
                span(unsafe { core::slice::from_raw_parts(e.model.cast(), 2) });
            let bad = OpenIec61850ArenaLcbGroup {
                endpoints: inputs.as_ptr(),
                ..group
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_dispatch_lcb_group_model(
                        e.server,
                        e.server_length,
                        1,
                        e.model,
                        e.model_length,
                        policy,
                        bad,
                    )
                }),
                1
            );
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_group_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    group,
                )
            })
        } else if let (Some(lcb), Some(catalog)) = (e.lcb, e.lcb_catalog) {
            if catalog.count == 2 {
                let mut inputs = unsafe { [catalog.inputs.read(), catalog.inputs.add(1).read()] };
                inputs[1].events.bindings = e.model.cast();
                let bad = OpenIec61850ArenaLcbCatalog {
                    inputs: inputs.as_ptr(),
                    ..catalog
                };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_dispatch_lcb_catalog_model(
                            e.server,
                            e.server_length,
                            1,
                            e.model,
                            e.model_length,
                            policy,
                            lcb,
                            bad,
                        )
                    }),
                    1
                );
            }
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    lcb,
                    catalog,
                )
            })
        } else if let (Some(lcb), Some(group)) = (e.lcb, e.group) {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_event_group_lcb(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    group,
                    lcb,
                    e.journal.unwrap(),
                )
            })
        } else if let Some(lcb) = e.lcb {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    lcb,
                    e.journal.unwrap(),
                )
            })
        } else if let Some(group) = e.group {
            let journal = e.journal.as_ref().map_or(ptr::null(), ptr::from_ref);
            let log = e.log.as_ref().map_or(ptr::null(), ptr::from_ref);
            // Late malformed binding after the first target was attached must drop all scoped
            // borrows, preserve the original DATA and permit this same complete group to retry.
            if group.count == 2 {
                let mut streams = unsafe { [group.streams.read(), group.streams.add(1).read()] };
                let mut binding = unsafe { streams[1].events.bindings.read() };
                binding.member.alternate_access = span(&[0]);
                streams[1].events.bindings = &raw const binding;
                streams[1].events.count = 1;
                let bad = OpenIec61850ArenaEventGroup {
                    streams: streams.as_ptr(),
                    ..group
                };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_dispatch_event_group(
                            e.server,
                            e.server_length,
                            1,
                            e.model,
                            e.model_length,
                            policy,
                            bad,
                            journal,
                            log,
                        )
                    }),
                    3
                );
            }
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_event_group(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    group,
                    journal,
                    log,
                )
            })
        } else if let Some(journal) = e.journal {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_logged_buffered_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    e.rcb,
                    e.rcb_length,
                    e.events,
                    journal,
                )
            })
        } else {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_buffered_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                    e.rcb,
                    e.rcb_length,
                    e.events,
                )
            })
        };
        assert_eq!(status, 0, "request: {encoded:02x?}");
    } else {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_model(
                    e.server,
                    e.server_length,
                    1,
                    e.model,
                    e.model_length,
                    policy,
                )
            }),
            0
        );
    }
    assert_eq!(driver.backend.calls, calls);
    let mut wire = drain_server(e.server, e.server_length, driver);
    let BorrowedMmsEvent::Data(bytes) = super::super::super::event(peer, &mut wire) else {
        panic!()
    };
    bytes.to_vec()
}
fn write(id: u32, value: bool) -> Vec<u8> {
    let names = [ObjectName::VmdSpecific(b"a")];
    let values = [BorrowedData::Boolean(value)];
    let mut bytes = [0; 128];
    let n = encode_write_request_into(
        id,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
fn current(e: &Endpoints) -> bool {
    let mut bytes = [0; 3];
    let mut length = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_value(
                e.model,
                e.model_length,
                0,
                bytes.as_mut_ptr(),
                3,
                &raw mut length,
            )
        }),
        0
    );
    openiec61850_mms::data::decode_data_borrowed(&bytes).unwrap() == BorrowedData::Boolean(true)
}
#[test]
fn native_event_workspace_bounds_retry_and_deinit_preserve_original_regions() {
    let mut c = config();
    c.maximum_depth = 0;
    let mut layout = OpenIec61850ArenaReportOutboxLayout {
        bytes: 77,
        alignment: 77,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(c, &raw mut layout) }),
        1
    );
    assert_eq!(layout.bytes, 77);
    assert_eq!(
        unsafe { openiec61850_arena_events_layout(config(), &raw mut layout) },
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let arena = memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_init(arena, layout.bytes - 1, config()) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_init(arena, layout.bytes, config()) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_init(arena, layout.bytes, config()) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(arena, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(arena, layout.bytes) }),
        6
    );
}
#[test]
fn native_buffered_writes_detect_events_freeze_values_and_retry_original_queue_atomically() {
    for class in [1, 2] {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut model, ml) = model_api::model();
        let model = model.as_mut_ptr().cast();
        let mut c = rcb_config();
        c.class_ = class;
        c.buffer_time_ms = 5;
        c.sequence = if class == 1 { 255 } else { 65535 };
        let (mut rmem, rl) = rcb(c);
        let r = rmem.as_mut_ptr().cast();
        let (mut event_memory, el) = workspace();
        let bindings = bindings();
        let mut e = Endpoints {
            lcb_catalogs: None,
            lcb_catalog: None,
            lcb_group: None,
            lcb: None,
            association: 7,
            journal: None,
            group: None,
            log: None,
            server,
            server_length: sl,
            model,
            model_length: ml,
            rcb: r,
            rcb_length: rl,
            events: OpenIec61850ArenaEventStaging {
                arena: event_memory.as_mut_ptr().cast(),
                length: el,
                bindings: bindings.as_ptr(),
                count: 1,
            },
        };
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let denied = exchange(&e, &mut driver, &mut peer, &write(1, false), 0, true);
        assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, 1);
        assert!(current(&e));
        let reply = exchange(&e, &mut driver, &mut peer, &write(2, false), 2, true);
        assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 2);
        assert!(!current(&e));
        assert_eq!(info(r, rl).pending_members, 0);
        let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 1, commands.as_ptr(), 1)
            }),
            0
        );
        let mut invalid_bindings = bindings;
        invalid_bindings[1].member.source = 99;
        e.events.bindings = invalid_bindings.as_ptr();
        e.events.count = 2;
        let refused = exchange(&e, &mut driver, &mut peer, &write(3, true), 2, true);
        assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 3);
        assert!(!current(&e));
        assert_eq!(info(r, rl).pending_members, 0);
        e.events.bindings = bindings.as_ptr();
        e.events.count = 1;
        for id in [4, 5] {
            let reply = exchange(&e, &mut driver, &mut peer, &write(id, true), 2, true);
            assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, id);
        }
        assert!(current(&e));
        assert_eq!(info(r, rl).pending_members, 1);
        assert_eq!(info(r, rl).wake_at, 6);
        // A later ordinary model update does not replace the original copied BufTm value.
        let reply = exchange(&e, &mut driver, &mut peer, &write(6, false), 2, false);
        assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 6);
        assert!(!current(&e));
        let (mut scratch, wl) = snapshots_api::workspace();
        let mut qm = snapshots_api::queue(1);
        let q = qm.region();
        let members = snapshots_api::snapshot_members();
        let mut plans = snapshots_api::plans(&members);
        plans[0].members = members.as_ptr();
        plans[0].count = 2;
        plans[0].header.more_segments = 0;
        let publication =
            snapshots_api::publication(scratch.as_mut_ptr().cast(), wl, q, &plans[..1]);
        let mut result = OpenIec61850ArenaServerRcbSample {
            kind: 77,
            ..Default::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    OWNER,
                    5,
                    model,
                    ml,
                    publication,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(result.kind, 0);
        let packet = report_api::packet();
        let filled = outbox_api::enqueue(
            q,
            5,
            &[OpenIec61850ArenaReportOutboxInput {
                encoded: span(&packet),
                class_: 1,
                not_before: 5,
                deadline: 100,
            }],
        );
        result.kind = 77;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    OWNER,
                    6,
                    model,
                    ml,
                    publication,
                    &raw mut result,
                )
            }),
            4
        );
        assert_eq!(result.kind, 77);
        assert_eq!(info(r, rl).sequence, c.sequence);
        assert_eq!(info(r, rl).pending_members, 1);
        outbox_api::retire(q, filled.first);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    OWNER,
                    6,
                    model,
                    ml,
                    publication,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(
            (result.kind, result.reason, result.batch.reports),
            (2, 0x50, 1)
        );
        assert_eq!(info(r, rl).sequence, 0);
        assert_eq!(info(r, rl).pending_members, 0);
        let (head, bytes) = outbox_api::head(q);
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&bytes, InformationReportLimits::default()).unwrap(),
            if class == 1 {
                ReportClass::Unbuffered
            } else {
                ReportClass::Buffered
            },
            2,
        )
        .unwrap();
        assert_eq!(report.members().len(), 1);
        let member = report.members().next().unwrap();
        assert_eq!(member.index, 0);
        assert_eq!(member.reference, Some("LD/a"));
        assert_eq!(member.reason, Some(0x50));
        assert_eq!(
            member.value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        );
        assert!(!current(&e));
        outbox_api::retire(q, head.token);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_events_deinit(e.events.arena, el) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(publication.arena, wl)
            }),
            0
        );
        outbox_api::deinit_queue(q);
        assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }, 0);
        assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
        assert_eq!(unsafe { openiec61850_arena_server_deinit(server, sl) }, 0);
    }
}
