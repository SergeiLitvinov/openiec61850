//! Original native grouped source admission, complete alias checks and retry on the same request.
use super::*;
#[allow(
    clippy::too_many_arguments,
    reason = "Retain original native owners, policies and optional destination in one counted fixture"
)]
unsafe fn dispatch_named(
    logging: Option<&(
        OpenIec61850ArenaLcbEndpoint,
        OpenIec61850ArenaJournalBinding,
    )>,
    server: *mut core::ffi::c_void,
    server_length: usize,
    now: u64,
    model: *mut core::ffi::c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    identities: *const OpenIec61850ArenaNamedListIdentity,
    journal: *const OpenIec61850ArenaJournalBinding,
) -> i32 {
    if let Some((endpoint, journal)) = logging {
        unsafe {
            openiec61850_arena_server_dispatch_named_event_group_lcb(
                server,
                server_length,
                now,
                model,
                model_length,
                policy,
                group,
                identities,
                *endpoint,
                *journal,
            )
        }
    } else {
        unsafe {
            openiec61850_arena_server_dispatch_named_event_group(
                server,
                server_length,
                now,
                model,
                model_length,
                policy,
                group,
                identities,
                journal,
            )
        }
    }
}
#[test]
fn native_named_group_preserves_all_original_windows_on_late_source_refusal() {
    exercise_named_group(false);
}
#[test]
fn native_named_lcb_group_preserves_journal_and_original_sources_on_refusal() {
    exercise_named_group(true);
}
fn exercise_named_group(with_log: bool) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 801) }),
        0
    );
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, ml, 701, &raw mut version)
        }),
        0
    );
    let mut profile = rcb_config();
    profile.buffer_time_ms = 5;
    let (mut a, al) = rcb(profile);
    let ar = a.as_mut_ptr().cast();
    profile.class_ = 2;
    let (mut b, bl) = rcb(profile);
    let br = b.as_mut_ptr().cast();
    let (mut aw, awl) = workspace();
    let (mut bw, bwl) = workspace();
    let declarations = bindings();
    let streams = [
        OpenIec61850ArenaEventStream {
            arena: ar,
            length: al,
            events: OpenIec61850ArenaEventStaging {
                arena: aw.as_mut_ptr().cast(),
                length: awl,
                bindings: declarations.as_ptr(),
                count: 1,
            },
        },
        OpenIec61850ArenaEventStream {
            arena: br,
            length: bl,
            events: OpenIec61850ArenaEventStaging {
                arena: bw.as_mut_ptr().cast(),
                length: bwl,
                bindings: declarations.as_ptr(),
                count: 1,
            },
        },
    ];
    let (mut group_memory, gl) = group_workspace();
    let group = OpenIec61850ArenaEventGroup {
        arena: group_memory.as_mut_ptr().cast(),
        length: gl,
        streams: streams.as_ptr(),
        count: 2,
    };
    let endpoints = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: None,
        association: OWNER.id,
        journal: None,
        group: Some(group),
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb: ar,
        rcb_length: al,
        events: streams[0].events,
    };
    let (mut journal_memory, jl) = journal_api::domain_journal();
    let journal = journal_memory.as_mut_ptr().cast();
    let (mut log_memory, ll) = log_workspace();
    let log = log_memory.as_mut_ptr().cast();
    let (mut endpoint_memory, lg_length) = super::super::lcb_api::workspace_lg();
    let (mut log_events, log_event_length) = workspace();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 0x40) }),
        0
    );
    let tags = [span(b"a")];
    let mut journal_binding = journal_api::binding(journal, jl);
    journal_binding.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 1,
    };
    let logging = with_log.then_some((
        OpenIec61850ArenaLcbEndpoint {
            arena: endpoint_memory.as_mut_ptr().cast(),
            length: lg_length,
            log: OpenIec61850ArenaLogBinding {
                arena: log,
                length: ll,
                events: OpenIec61850ArenaEventStaging {
                    arena: log_events.as_mut_ptr().cast(),
                    length: log_event_length,
                    bindings: declarations.as_ptr(),
                    count: 1,
                },
            },
            domain: span(b"LD"),
            logical_node: span(b"LLN0"),
            name: span(b"events"),
            data_set: span(b"LD/set"),
            log_reference: span(b"LD/log"),
            policy: OpenIec61850ArenaServerRcbPolicy {
                association: OWNER,
                permissions: 7,
                has_error: 1,
                error_class: 7,
                error_value: 3,
            },
        },
        journal_binding,
    ));
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"set",
    };
    let mut encoded = [0; 512];
    let encoded_length = encode_define_named_variable_list_request_into(
        1,
        BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&[
                ObjectName::VmdSpecific(b"a"),
                ObjectName::VmdSpecific(b"b"),
            ]),
        },
        VariableAccessLimits::default(),
        &mut encoded,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(
        &endpoints,
        &mut driver,
        &mut peer,
        &encoded[..encoded_length],
        4,
        false,
    ))
    .unwrap();
    let name = OpenIec61850ArenaListName {
        scope: 2,
        domain: b"LD".as_ptr(),
        domain_length: 2,
        item: b"set".as_ptr(),
        item_length: 3,
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(
                model,
                ml,
                name,
                OWNER.id,
                &raw mut identity,
            )
        }),
        0
    );
    let sources = [identity; 2];
    let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
    for (r, l) in [(ar, al), (br, bl)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, l, OWNER, 0, commands.as_ptr(), 1)
            }),
            0
        );
    }
    let policy = OpenIec61850ArenaModelPolicy {
        association: OWNER.id,
        permissions: 2,
        has_error: 1,
        error_class: 7,
        error_value: 3,
        ..Default::default()
    };
    // Alias rejection happens before a pending request or any original owner is touched.
    assert_eq!(
        no_alloc(|| unsafe {
            dispatch_named(
                logging.as_ref(),
                server,
                sl,
                100,
                model,
                ml,
                policy,
                group,
                ar.cast(),
                ptr::null(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            dispatch_named(
                logging.as_ref(),
                server,
                sl,
                100,
                model,
                ml,
                policy,
                group,
                ptr::null(),
                ptr::null(),
            )
        }),
        1
    );
    for (id, now, stale) in [(2, 1, true), (3, 1, false)] {
        let mut ids = sources;
        if stale {
            ids[1].generation += 1;
        }
        peer.queue_data::<Infallible>(&write(id, false)).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, sl, &mut driver, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                dispatch_named(
                    logging.as_ref(),
                    server,
                    sl,
                    now,
                    model,
                    ml,
                    policy,
                    group,
                    ids.as_ptr(),
                    ptr::null(),
                )
            }),
            0
        );
        let mut wire = drain_server(server, sl, &mut driver);
        let BorrowedMmsEvent::Data(response) =
            super::super::super::super::super::event(&mut peer, &mut wire)
        else {
            panic!()
        };
        if stale {
            assert_eq!(decode_confirmed_error(response).unwrap().invoke_id, id);
            assert_eq!(info(ar, al).pending_members, 0);
            assert_eq!(info(br, bl).pending_members, 0);
            assert!(current(&endpoints));
            assert_eq!(journal_api::usage(journal, jl), 0);
        } else {
            assert!(decode_write_response_borrowed(response).is_ok());
            assert_eq!(info(ar, al).pending_members, 1);
            assert_eq!(info(br, bl).pending_members, 1);
            assert!(!current(&endpoints));
            assert_eq!(journal_api::usage(journal, jl), usize::from(with_log));
        }
    }
    // Existing unqualified group cannot silently downgrade either qualified original window.
    let refused = exchange(&endpoints, &mut driver, &mut peer, &write(4, true), 2, true);
    assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 4);
    assert!(!current(&endpoints));
    assert_eq!(info(ar, al).pending_members, 1);
    assert_eq!(info(br, bl).pending_members, 1);
    if let Some(mut logged) = logging {
        for (id, at, succeeds) in [(5, 1, false), (6, 1, true)] {
            if succeeds {
                logged.1.record.entry_id = span(b"two");
                logged.1.record.time_key = 2;
            }
            peer.queue_data::<Infallible>(&write(id, true)).unwrap();
            driver.backend.rx = drain(&mut peer, 1);
            until(server, sl, &mut driver, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    dispatch_named(
                        Some(&logged),
                        server,
                        sl,
                        at,
                        model,
                        ml,
                        policy,
                        group,
                        sources.as_ptr(),
                        ptr::null(),
                    )
                }),
                0
            );
            let mut wire = drain_server(server, sl, &mut driver);
            let BorrowedMmsEvent::Data(reply) =
                super::super::super::super::super::event(&mut peer, &mut wire)
            else {
                panic!()
            };
            if succeeds {
                assert!(decode_write_response_borrowed(reply).is_ok());
            } else {
                assert_eq!(decode_confirmed_error(reply).unwrap().invoke_id, id);
            }
            assert_eq!(current(&endpoints), succeeds);
            assert_eq!(
                journal_api::usage(journal, jl),
                if succeeds { 2 } else { 1 }
            );
            assert_eq!(info(ar, al).pending_members, 1);
            assert_eq!(info(br, bl).pending_members, 1);
        }
    }
    for stream in streams {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(stream.events.arena, stream.events.length)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(stream.arena, stream.length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_deinit(group.arena, gl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_deinit(endpoint_memory.as_mut_ptr().cast(), lg_length)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_deinit(log_events.as_mut_ptr().cast(), log_event_length)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(journal, jl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
