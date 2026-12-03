//! Native mixed Write with original source-qualified SGCB/RCB owners and explicit event scratch.
use super::*;

#[test]
fn coordinated_retained_data_saves_exact_member_outcomes_and_never_replays_publication() {
    for mode in 0..3 {
        let mut r = router();
        let mut p = Publication::new(if mode == 2 { 1 } else { 64 });
        enable(&mut r);
        if mode == 1 {
            r.callbacks[1].refuse = 19;
        }
        let e = r.entries();
        let settings = r.table(&e, 127);
        let re = r.reports.each_mut().map(Report::entry);
        let reports = r.report_table(&re);
        let b = bindings();
        let streams = p.streams(&re, &b);
        let publication = p.table(&streams);
        let (mut connection, length) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, length, &mut driver, &mut peer, true);
        peer.queue_data::<Infallible>(&cycle()).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, length, &mut driver, 2);
        driver.blocked = true;
        let invoke = |r: &mut Router| {
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_ied_settings_reports(
                    server,
                    length,
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    r.controls.as_mut_ptr().cast(),
                    r.control_length,
                    r.work.as_mut_ptr().cast(),
                    r.work_length,
                    reports,
                    settings,
                    publication,
                    policy(),
                    1,
                )
            })
        };
        let status = invoke(&mut r);
        assert!(status == 0 || status == 4);
        let expected_calls = (1, usize::from(mode != 2));
        let expected_pending = if mode == 0 { [2, 2] } else { [1, 1] };
        assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), expected_calls);
        assert_eq!(r.reports.each_mut().map(pending), expected_pending);
        for _ in 0..3 {
            poll(server, length, &mut driver);
            assert_eq!(invoke(&mut r), OPENIEC61850_STATUS_INVALID_STATE);
            assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), expected_calls);
            assert_eq!(r.reports.each_mut().map(pending), expected_pending);
        }
        // A saved reply contains no borrowed IED/publication references. Retire and
        // release every original owner before transport can finally accept its bytes.
        p.clear();
        r.clear();
        drop(p);
        drop(r);
        driver.blocked = false;
        let mut wire = drain_server(server, length, &mut driver);
        let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
            panic!("coordinated settings reply")
        };
        let results: Vec<_> = decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .collect();
        assert_eq!(results.len(), 11);
        assert_eq!(results[3], WriteResult::Success);
        if mode == 0 {
            assert!(results.iter().all(|&v| v == WriteResult::Success));
        } else {
            assert_eq!(
                results[7],
                WriteResult::Failure(if mode == 1 { 11 } else { 7 })
            );
            assert!(
                results
                    .iter()
                    .enumerate()
                    .all(|(i, &v)| i == 7 || v == WriteResult::Success)
            );
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
            0
        );
    }
}

#[test]
fn native_coordinated_settings_keep_physical_refusal_and_retire_partially_prepared_views() {
    let mut r = router();
    let mut p = Publication::new(64);
    enable(&mut r);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let mut b = bindings();
    // Readable but malformed last selection must retire all partially prepared views.
    b[3].member.alternate_access = span(&[0]);
    let streams = p.streams(&re, &b);
    let publication = p.table(&streams);
    let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
    assert_ne!(out.0, 0);
    assert_eq!(out.1, 999);
    assert_eq!(out.2, [0xa5; 4096]);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    b = bindings();
    let streams = p.streams(&re, &b);
    let publication = p.table(&streams);
    r.callbacks[0].refuse = 19;
    let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
    assert_eq!(out.0, 0);
    let results: Vec<_> = decode_write_response_borrowed(&out.2[..out.1])
        .unwrap()
        .1
        .iter()
        .collect();
    assert_eq!(results[3], WriteResult::Failure(11));
    assert_eq!(results[7], WriteResult::Success);
    assert_eq!(r.reports.each_mut().map(pending), [1, 1]);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
    r.callbacks[0].refuse = 0;
    let retry = write(
        &[name(b"A", b"LLN0$SP$SGCB$ActSG")],
        &[BorrowedData::Unsigned(2)],
    );
    let out = call(&mut r, settings, reports, publication, &retry, 4096, 2);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Success)
    );
    assert_eq!(r.reports.each_mut().map(pending), [2, 2]);
    p.clear();
    r.clear();
}
pub(super) struct Publication {
    work: Vec<u128>,
    length: usize,
    events: [Vec<u128>; 4],
    event_lengths: [usize; 4],
}
impl Publication {
    pub(super) fn new(late_bytes: usize) -> Self {
        let mut l = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_ied_setting_reports_layout(4, &raw mut l) }),
            0
        );
        let mut work = poisoned(l.bytes);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_setting_reports_init(work.as_mut_ptr().cast(), l.bytes, 4)
            }),
            0
        );
        let mut lengths = [0; 4];
        let events = core::array::from_fn(|i| {
            let c = OpenIec61850ArenaEventConfig {
                maximum_members: 2,
                maximum_value_bytes: if i == 3 { late_bytes } else { 64 },
                maximum_fields: 16,
                maximum_depth: 8,
                maximum_nodes: 64,
                maximum_work: 4096,
                allow_branch_structure: 0,
            };
            let mut e = OpenIec61850ArenaReportOutboxLayout::default();
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_events_layout(c, &raw mut e) }),
                0
            );
            let mut memory = poisoned(e.bytes);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_events_init(memory.as_mut_ptr().cast(), e.bytes, c)
                }),
                0
            );
            lengths[i] = e.bytes;
            memory
        });
        Self {
            work,
            length: l.bytes,
            events,
            event_lengths: lengths,
        }
    }
    pub(super) fn streams(
        &mut self,
        reports: &[OpenIec61850ArenaIedReportEndpoint; 2],
        bindings: &[OpenIec61850ArenaEventBinding; 4],
    ) -> [OpenIec61850ArenaEventStream; 4] {
        core::array::from_fn(|i| OpenIec61850ArenaEventStream {
            arena: reports[i % 2].rcb,
            length: reports[i % 2].rcb_length,
            events: OpenIec61850ArenaEventStaging {
                arena: self.events[i].as_mut_ptr().cast(),
                length: self.event_lengths[i],
                bindings: &raw const bindings[i],
                count: 1,
            },
        })
    }
    pub(super) fn table(
        &mut self,
        streams: &[OpenIec61850ArenaEventStream; 4],
    ) -> OpenIec61850ArenaIedSettingReports {
        OpenIec61850ArenaIedSettingReports {
            workspace: self.work.as_mut_ptr().cast(),
            workspace_length: self.length,
            streams: streams.as_ptr(),
            count: 4,
        }
    }
    pub(super) fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_ied_setting_reports_deinit(
                    self.work.as_mut_ptr().cast(),
                    self.length,
                )
            }),
            0
        );
        for (m, &l) in self.events.iter_mut().zip(&self.event_lengths) {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_events_deinit(m.as_mut_ptr().cast(), l) }),
                0
            );
        }
    }
}
pub(super) fn router() -> Router {
    router_with_version(None)
}
pub(super) fn router_with_version(namespace: Option<u64>) -> Router {
    Router::with_versioned_source(Some(&source_xml()), namespace)
}
pub(super) fn source_xml() -> String {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_ied_services.icd"
    ));
    source.replace("<FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/>",
        "<FCDA ldInst=\"A\" lnClass=\"LLN0\" doName=\"Setting\" daName=\"setVal\" fc=\"SG\"/><FCDA ldInst=\"B\" lnClass=\"LLN0\" doName=\"Other\" daName=\"setVal\" fc=\"SG\"/>")
}
pub(super) fn source_xml_with_order(reversed: bool) -> String {
    if !reversed {
        return source_xml();
    }
    let original = source_xml();
    let first =
        "<FCDA ldInst=\"A\" lnClass=\"LLN0\" doName=\"Setting\" daName=\"setVal\" fc=\"SG\"/>";
    let second =
        "<FCDA ldInst=\"B\" lnClass=\"LLN0\" doName=\"Other\" daName=\"setVal\" fc=\"SG\"/>";
    original
        .replace(&format!("{first}{second}"), &format!("{second}{first}"))
        .replace("confRev=\"11\"", "confRev=\"21\"")
        .replace("confRev=\"12\"", "confRev=\"22\"")
}
pub(super) fn bindings() -> [OpenIec61850ArenaEventBinding; 4] {
    core::array::from_fn(|i| OpenIec61850ArenaEventBinding {
        member: OpenIec61850ArenaCandidateReportMember {
            index: i / 2,
            source: i / 2,
            alternate_access: span(&[]),
            has_reference: 1,
            has_reason: 0,
            reference: span(if i < 2 {
                b"A/LLN0$SG$Setting$setVal"
            } else {
                b"B/LLN0$SG$Other$setVal"
            }),
            reason: 0,
        },
        declaration: 0x50,
        updated: 1,
    })
}
fn call(
    r: &mut Router,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    publication: OpenIec61850ArenaIedSettingReports,
    request: &[u8],
    capacity: usize,
    now: u64,
) -> (i32, usize, [u8; 4096]) {
    let mut out = [0xa5; 4096];
    let mut used = 999;
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_ied_handle_settings_reports(
            r.runtime.model.as_mut_ptr().cast(),
            r.runtime.model_length,
            r.controls.as_mut_ptr().cast(),
            r.control_length,
            r.work.as_mut_ptr().cast(),
            r.work_length,
            reports,
            settings,
            publication,
            policy(),
            now,
            span(request),
            out.as_mut_ptr(),
            capacity,
            &raw mut used,
        )
    });
    (status, used, out)
}
pub(super) fn pending(r: &mut Report) -> usize {
    let mut s = OpenIec61850ArenaServerRcbState::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_state(
                r.arena.as_mut_ptr().cast(),
                r.layout.rcb.bytes,
                &raw mut s,
            )
        }),
        0
    );
    s.pending_members
}
pub(super) fn enable(r: &mut Router) {
    // Both original RCBs are enabled before publication; later mixed members use the same owners.
    for report in &mut r.reports {
        let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    owner(1),
                    0,
                    commands.as_ptr(),
                    1,
                )
            }),
            0
        );
    }
}
#[test]
fn native_coordinated_settings_publish_each_original_source_and_resume_mixed_rcb_members() {
    let mut r = router();
    let mut p = Publication::new(64);
    enable(&mut r);
    let settings_entries = r.entries();
    let settings = r.table(&settings_entries, 127);
    let reports_entries = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&reports_entries);
    let b = bindings();
    let streams = p.streams(&reports_entries, &b);
    let publication = p.table(&streams);
    // A short response cannot invoke physical activation or retain pending events.
    let small = call(&mut r, settings, reports, publication, &cycle(), 1, 1);
    assert_ne!(small.0, 0);
    assert_eq!(small.1, 999);
    assert_eq!(small.2, [0xa5; 4096]);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    assert_eq!(r.reports.each_mut().map(pending), [0, 0]);
    let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
    assert_eq!(out.0, 0);
    assert!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
    assert_eq!(r.reports.each_mut().map(pending), [2, 2]);
    // Original read/discovery path can use those services after all loans have ended.
    let out = r.call(
        &settings_entries,
        127,
        &read(&[
            name(b"A", b"LLN0$SG$Setting$setVal"),
            name(b"B", b"LLN0$SG$Other$setVal"),
        ]),
        4096,
        2,
    );
    assert_eq!(out.0, 0);
    p.clear();
    r.clear();
}
#[test]
fn native_coordinated_settings_late_publication_refusal_keeps_prior_member_commits_and_can_retry() {
    let mut r = router();
    let mut p = Publication::new(1);
    enable(&mut r);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let b = bindings();
    let streams = p.streams(&re, &b);
    let publication = p.table(&streams);
    let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
    assert_eq!(out.0, 0);
    let results: Vec<_> = decode_write_response_borrowed(&out.2[..out.1])
        .unwrap()
        .1
        .iter()
        .collect();
    assert_eq!(results[3], WriteResult::Success);
    assert_ne!(results[7], WriteResult::Success);
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 0));
    assert_eq!(r.reports.each_mut().map(pending), [1, 1]);
    p.clear();
    let mut p = Publication::new(64);
    let streams = p.streams(&re, &b);
    let publication = p.table(&streams);
    let retry = write(
        &[name(b"B", b"LLN0$SP$SGCB$ActSG")],
        &[BorrowedData::Unsigned(3)],
    );
    let out = call(&mut r, settings, reports, publication, &retry, 4096, 2);
    assert_eq!(out.0, 0);
    assert_eq!(
        decode_write_response_borrowed(&out.2[..out.1])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Success)
    );
    assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (1, 1));
    assert_eq!(r.reports.each_mut().map(pending), [2, 2]);
    p.clear();
    r.clear();
}
#[test]
fn native_coordinated_settings_reject_complete_owner_aliases_and_wrong_report_order_before_dispatch()
 {
    let mut r = router();
    let mut p = Publication::new(64);
    let e = r.entries();
    let settings = r.table(&e, 127);
    let re = r.reports.each_mut().map(Report::entry);
    let reports = r.report_table(&re);
    let b = bindings();
    let original = p.streams(&re, &b);
    for mode in 0..5 {
        let mut streams = original;
        match mode {
            0 => streams[3].events.arena = streams[0].events.arena,
            1 => {
                streams[3].arena = re[0].rcb;
                streams[3].length = re[0].rcb_length;
            }
            2 => streams[3].events.bindings = settings.workspace.cast(),
            3 => streams[3].events.arena = r.callbacks.as_mut_ptr().cast(),
            _ => streams[3].events.arena = r.work.as_mut_ptr().cast(),
        }
        let publication = p.table(&streams);
        let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
        assert_ne!(out.0, 0, "mode {mode}");
        assert_eq!(out.1, 999);
        assert_eq!(out.2, [0xa5; 4096]);
        assert_eq!((r.callbacks[0].calls, r.callbacks[1].calls), (0, 0));
    }
    let publication = p.table(&original);
    let out = call(&mut r, settings, reports, publication, &cycle(), 4096, 1);
    assert_eq!(out.0, 0);
    p.clear();
    r.clear();
}

#[test]
fn native_setting_event_map_preflights_all_members_and_preserves_foreign_outputs() {
    let mut r = router();
    let endpoints = r.entries();
    let endpoint = endpoints[0];
    let names = [
        b"LLN0$SG$Setting$setVal".as_slice(),
        b"LLN0$SE$Setting$setVal",
        b"LLN0$SP$SGCB$ActSG",
    ]
    .map(|item| OpenIec61850ArenaListName {
        scope: 2,
        domain: b"A".as_ptr(),
        domain_length: 1,
        item: item.as_ptr(),
        item_length: item.len(),
    });
    let template = bindings()[0];
    let mut templates = [template; 3];
    let mut output = [template; 3];
    for row in &mut output {
        row.member.index = 777;
    }
    let mut used = 999;
    for (quota, capacity, expected) in [
        (17, 3, OPENIEC61850_STATUS_RESOURCE_LIMIT),
        (18, 1, OPENIEC61850_STATUS_BUFFER_TOO_SMALL),
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_event_map(
                    endpoint.arena,
                    endpoint.length,
                    names.as_ptr(),
                    templates.as_ptr(),
                    3,
                    quota,
                    output.as_mut_ptr(),
                    capacity,
                    &raw mut used,
                )
            }),
            expected
        );
        assert_eq!(used, 999);
        assert!(output.iter().all(|row| row.member.index == 777));
    }
    templates[2].declaration = 0xff;
    assert_ne!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_event_map(
                endpoint.arena,
                endpoint.length,
                names.as_ptr(),
                templates.as_ptr(),
                3,
                18,
                output.as_mut_ptr(),
                3,
                &raw mut used,
            )
        }),
        0
    );
    assert_eq!(used, 999);
    assert!(output.iter().all(|row| row.member.index == 777));
    templates[2] = template;
    assert_ne!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_event_map(
                endpoint.arena,
                endpoint.length,
                names.as_ptr(),
                templates.as_ptr(),
                3,
                18,
                templates.as_mut_ptr(),
                3,
                &raw mut used,
            )
        }),
        0
    );
    assert_eq!(used, 999);
    assert_ne!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_event_map(
                endpoint.arena,
                endpoint.length,
                names.as_ptr(),
                templates.as_ptr(),
                3,
                18,
                r.runtime.model.as_mut_ptr().cast(),
                3,
                &raw mut used,
            )
        }),
        0
    );
    assert_eq!(used, 999);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_setting_event_map(
                endpoint.arena,
                endpoint.length,
                names.as_ptr(),
                templates.as_ptr(),
                3,
                18,
                output.as_mut_ptr(),
                3,
                &raw mut used,
            )
        }),
        0
    );
    assert_eq!(used, 2);
    assert_eq!((output[0].member.index, output[0].member.source), (0, 0));
    assert_eq!((output[1].member.index, output[1].member.source), (2, 1));
    assert_eq!(output[2].member.index, 777);
    assert_eq!(output[0].member.has_reference, 0);
    assert_eq!(output[0].member.has_reason, 0);
    r.clear();
}

#[test]
fn native_event_maps_use_copied_scl_members_after_plan_destruction() {
    let mut r = router();
    let graph = graph(&source_xml());
    let plan = plan(graph);
    let mut definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut definition) },
        0
    );
    let mut bytes = [[0xa5u8; 1024]; 2];
    let mut names: [OpenIec61850ArenaListName; 2] = unsafe { core::mem::zeroed() };
    let mut templates = [bindings()[0]; 2];
    for index in 0..2 {
        let mut required = 999;
        let mut access = span(&[]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_data_set_plan_member_copy(
                    definition,
                    index,
                    bytes[index].as_mut_ptr(),
                    bytes[index].len(),
                    &raw mut required,
                    &raw mut names[index],
                    &raw mut access,
                )
            }),
            0
        );
        assert!(bytes[index][required..].iter().all(|&b| b == 0xa5));
        templates[index].member.alternate_access = access;
    }
    unsafe {
        openiec61850_scl_data_set_plan_destroy(definition);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
    let endpoints = r.entries();
    for (source, endpoint) in endpoints.iter().enumerate() {
        let mut output = templates;
        let mut used = 999;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_setting_event_map(
                    endpoint.arena,
                    endpoint.length,
                    names.as_ptr(),
                    templates.as_ptr(),
                    2,
                    16,
                    output.as_mut_ptr(),
                    output.len(),
                    &raw mut used,
                )
            }),
            0
        );
        assert_eq!(used, 1);
        assert_eq!(
            (output[0].member.index, output[0].member.source),
            (source, source)
        );
    }
    r.clear();
}

#[test]
fn scl_member_copy_rejects_aliases_and_invalid_indices_before_touching_outputs() {
    let graph = graph(&source_xml());
    let plan = plan(graph);
    let mut definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut definition) },
        0
    );
    for refusal in 0..7 {
        let mut bytes = [u128::from_ne_bytes([0xa5; 16]); 64];
        let before = bytes;
        let mut name = OpenIec61850ArenaListName {
            scope: 99,
            domain: ptr::null(),
            domain_length: 0,
            item: ptr::null(),
            item_length: 0,
        };
        let mut access = OpenIec61850Bytes {
            data: ptr::null(),
            length: 777,
        };
        let mut required = 999;
        let output = bytes.as_mut_ptr().cast::<u8>();
        let name_out = match refusal {
            0 => output.cast(),
            3 => definition.cast(),
            _ => &raw mut name,
        };
        let access_out = match refusal {
            1 => output.cast(),
            4 => name_out.cast(),
            _ => &raw mut access,
        };
        let required_out = if refusal == 2 {
            output.cast()
        } else {
            &raw mut required
        };
        let buffer = if refusal == 5 {
            definition.cast()
        } else {
            output
        };
        let index = if refusal == 6 { usize::MAX } else { 0 };
        assert_ne!(
            no_alloc(|| unsafe {
                openiec61850_scl_data_set_plan_member_copy(
                    definition,
                    index,
                    buffer,
                    core::mem::size_of_val(&bytes),
                    required_out,
                    name_out,
                    access_out,
                )
            }),
            0,
            "refusal={refusal}"
        );
        assert_eq!(bytes, before);
        assert_eq!(name.scope, 99);
        assert_eq!(access.length, 777);
        assert_eq!(required, 999);
    }
    // Every refused alias leaves the original plan usable for the next caller.
    let mut bytes = [0u8; 1024];
    let mut name: OpenIec61850ArenaListName = unsafe { core::mem::zeroed() };
    let mut access = span(&[]);
    let mut required = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_member_copy(
                definition,
                0,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required,
                &raw mut name,
                &raw mut access,
            )
        }),
        0
    );
    assert_eq!(name.scope, 2);
    unsafe {
        openiec61850_scl_data_set_plan_destroy(definition);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[test]
fn bulk_scl_member_copy_preflights_both_capacities_and_keeps_caller_descriptors_live() {
    let graph = graph(&source_xml());
    let plan = plan(graph);
    let mut definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut definition) },
        0
    );
    let mut bytes = [0xa5u8; 2048];
    let mut names: [OpenIec61850ArenaListName; 3] = unsafe { core::mem::zeroed() };
    let mut access = [span(&[]); 3];
    names[2].scope = 99;
    access[2].length = 777;
    let mut required_bytes = 999;
    let mut required_members = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_members_copy(
                definition,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                &raw mut required_bytes,
                &raw mut required_members,
            )
        }),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(required_members, 2);
    for alias in 0..3 {
        required_bytes = 999;
        required_members = 999;
        let names_out = if alias == 0 {
            definition.cast()
        } else {
            names.as_mut_ptr()
        };
        let access_out = if alias == 1 {
            names.as_mut_ptr().cast()
        } else {
            access.as_mut_ptr()
        };
        let members_out = if alias == 2 {
            &raw mut required_bytes
        } else {
            &raw mut required_members
        };
        assert_ne!(
            no_alloc(|| unsafe {
                openiec61850_scl_data_set_plan_members_copy(
                    definition,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    names_out,
                    access_out,
                    3,
                    &raw mut required_bytes,
                    members_out,
                )
            }),
            0
        );
        assert_eq!((required_bytes, required_members), (999, 999));
        assert_eq!(bytes, [0xa5; 2048]);
        assert_eq!(
            (names[0].scope, names[2].scope, access[2].length),
            (0, 99, 777)
        );
    }
    for (capacity, slots) in [(0, 3), (bytes.len(), 1)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_data_set_plan_members_copy(
                    definition,
                    bytes.as_mut_ptr(),
                    capacity,
                    names.as_mut_ptr(),
                    access.as_mut_ptr(),
                    slots,
                    &raw mut required_bytes,
                    &raw mut required_members,
                )
            }),
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(required_members, 2);
        assert!(required_bytes > 0);
        assert_eq!(bytes, [0xa5; 2048]);
        assert_eq!(
            (names[0].scope, names[2].scope, access[2].length),
            (0, 99, 777)
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_members_copy(
                definition,
                bytes.as_mut_ptr(),
                bytes.len(),
                names.as_mut_ptr(),
                access.as_mut_ptr(),
                3,
                &raw mut required_bytes,
                &raw mut required_members,
            )
        }),
        0
    );
    assert_eq!(required_members, 2);
    assert!(bytes[required_bytes..].iter().all(|&b| b == 0xa5));
    assert_eq!((names[2].scope, access[2].length), (99, 777));
    unsafe {
        openiec61850_scl_data_set_plan_destroy(definition);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
    for (i, expected) in [b"A".as_slice(), b"B".as_slice()].into_iter().enumerate() {
        assert_eq!(
            unsafe { core::slice::from_raw_parts(names[i].domain, names[i].domain_length) },
            expected
        );
        assert_eq!(access[i].length, 0);
    }
}
