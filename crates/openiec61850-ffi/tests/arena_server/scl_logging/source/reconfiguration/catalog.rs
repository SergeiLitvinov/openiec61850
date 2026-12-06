//! One original tracked log grows to two stores, dispatches selected index one, then shrinks.
use super::super::wire_tests;
use super::*;
#[path = "history.rs"]
mod epochs;
#[path = "graph_peer.rs"]
mod graph_peer;
#[path = "observer.rs"]
mod observer;
#[path = "report_source.rs"]
mod report_source;
#[path = "services.rs"]
mod services;

#[test]
fn managed_catalog_growth_and_shrink_preserve_reachable_history_and_exact_selected_source() {
    run(false, false, None);
}
#[test]
fn joint_model_dataset_catalog_publication_preserves_history_and_refreshes_source_in_one_commit() {
    run(true, false, None);
}
#[test]
fn joint_native_services_keep_original_co_and_heterogeneous_settings_across_producer_publication() {
    run(true, true, None);
}
#[test]
fn graph_publication_refreshes_original_urcb_and_brcb_receipts_with_model_services_and_logs() {
    for index in 0..2 {
        run(true, true, Some(index));
    }
}
fn run(publish: bool, service_publication: bool, report_source_index: Option<usize>) {
    run_control(publish, service_publication, report_source_index, false);
}
#[test]
fn control_graph_renames_original_co_with_services_report_log_and_retained_epochs() {
    for index in 0..2 {
        run_control(true, true, Some(index), true);
    }
}
fn run_control(
    publish: bool,
    service_publication: bool,
    report_source_index: Option<usize>,
    rebind_controls: bool,
) {
    run_declarations(
        publish,
        service_publication,
        report_source_index,
        rebind_controls,
        SettingDeclarations::Compatible,
    );
}
#[test]
fn service_declarations_graph_renames_sgcbs_and_co_preserving_original_report_log_history_owners() {
    for index in 0..2 {
        run_declarations(true, true, Some(index), true, SettingDeclarations::Replace);
    }
}
#[derive(Clone, Copy)]
enum SettingDeclarations {
    Compatible,
    Replace,
    Peer(bool),
    Live(bool),
}
#[test]
#[ignore = "Requires run-setting-declarations-peer-test.py --graph and pinned public client"]
fn pinned_upstream_native_service_graph() {
    for fragmented in [false, true] {
        run_declarations(
            true,
            true,
            Some(1),
            true,
            SettingDeclarations::Peer(fragmented),
        );
    }
}
#[test]
#[ignore = "Requires run-setting-declarations-peer-test.py --live and pinned public client"]
fn pinned_upstream_native_live_service_graph() {
    for fragmented in [false, true] {
        run_declarations(
            true,
            true,
            Some(1),
            true,
            SettingDeclarations::Live(fragmented),
        );
    }
}
fn run_declarations(
    publish: bool,
    service_publication: bool,
    report_source_index: Option<usize>,
    rebind_controls: bool,
    declarations: SettingDeclarations,
) {
    let rebind_settings = matches!(
        declarations,
        SettingDeclarations::Replace | SettingDeclarations::Peer(_) | SettingDeclarations::Live(_)
    );
    let peer_profile = match declarations {
        SettingDeclarations::Peer(f) | SettingDeclarations::Live(f) => Some(f),
        _ => None,
    };
    let live_graph = matches!(declarations, SettingDeclarations::Live(_));
    let published_members = if live_graph { 4 } else { 3 };
    let original_xml = if service_publication {
        services::source(&source_xml())
    } else {
        source_xml()
    };
    // Capture each buffered epoch with its own engineering metadata before reconnect.
    let buffered_fields = |xml: String| {
        if live_graph {
            xml.replace(r#"entryID="true""#, r#"entryID="true" timeStamp="true" dataSet="true" dataRef="true" configRef="true" bufOvfl="true""#)
        } else {
            xml
        }
    };
    let original_xml = buffered_fields(original_xml);
    let g = graph(&original_xml);
    let old_plan = plan(g);
    let mut c = configuration();
    c.maximum_variables = 64;
    let mut runtime = Runtime::new_with(old_plan, c);
    assert_eq!(runtime.initialize(old_plan, c, 1024), 0);
    if publish {
        let mut version = OpenIec61850ArenaModelVersion::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_init(
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    7001,
                    &raw mut version,
                )
            }),
            0
        );
    }
    let mut services = service_publication.then(|| {
        if peer_profile.is_some() {
            services::Services::new_with_edit_timeout(old_plan, &mut runtime, 5_000)
        } else {
            services::Services::new(old_plan, &mut runtime)
        }
    });
    let mut history = Journal::new(old_plan, 0);
    assert_eq!(history.init(old_plan, 0, 20_001), 0);
    let mut tracked = Tracked::new(old_plan);
    let mut layout = OpenIec61850ArenaSclLogLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_capacity_layout(
                old_plan,
                0,
                log_config(),
                2,
                &raw mut layout,
            )
        }),
        0
    );
    tracked.log.catalog = poisoned(layout.catalog.bytes);
    tracked.log.layout.catalog = layout.catalog;
    let owner = tracked.owners(&mut runtime, &mut history);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_capacity_init_tracked(
                old_plan,
                0,
                log_config(),
                2,
                owner,
                20_101,
                tracked.source.as_mut_ptr().cast(),
                tracked.length,
                tracked.log.schemas.as_mut_ptr().cast(),
                tracked.log.layout.schema_bytes,
            )
        }),
        0
    );
    observe(owner, &tracked);
    let retained = history.memory.clone();
    let mut old = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_data_set(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                0,
                &raw mut old,
            )
        }),
        0
    );
    let mut next_xml = changed_xml(false)
        .replace("name=\"events\"", "name=\"other\"")
        .replace("logName=\"events\"", "logName=\"other\"");
    if publish {
        next_xml=next_xml.replace("</DOType>","<DA name=\"fresh\" bType=\"INT32\" fc=\"ST\"><Val>3</Val></DA></DOType>")
            .replace("</DataSet>","<FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"fresh\" fc=\"ST\"/></DataSet>");
    }
    if live_graph {
        next_xml = next_xml
            .replace(
                "</DOType>",
                r#"<DA name="t" bType="Timestamp" fc="ST"/></DOType>"#,
            )
            .replace(
                "</DataSet>",
                r#"<FCDA ldInst="D" lnClass="LLN0" doName="Mod" daName="t" fc="ST"/></DataSet>"#,
            );
    }
    if service_publication {
        next_xml = services::source(&next_xml);
    }
    if rebind_controls {
        assert!(next_xml.contains("lnClass=\"CSWI\" inst=\"1\""));
        next_xml = next_xml.replace("lnClass=\"CSWI\" inst=\"1\"", "lnClass=\"CSWI\" inst=\"2\"");
    }
    if rebind_settings {
        next_xml = next_xml
            .replace("ldName=\"A\"", "ldName=\"renamed_A\"")
            .replace("ldName=\"B\"", "ldName=\"renamed_B\"");
    }
    if report_source_index.is_some() {
        if live_graph {
            next_xml = next_xml.replace("rptID=\"unbuffered\"", "rptID=\"live\"");
        }
        next_xml = next_xml
            .replace("confRev=\"11\"", "confRev=\"42\"")
            .replace("confRev=\"12\"", "confRev=\"42\"")
            .replace("rptID=\"unbuffered\"", "rptID=\"published\"")
            .replace("rptID=\"buffered\"", "rptID=\"published\"");
    }
    let ng = graph(&buffered_fields(next_xml));
    let next_plan = plan(ng);
    if rebind_settings {
        services.as_mut().unwrap().stage_declarations(next_plan);
        services.as_ref().unwrap().check_graph(&runtime, g, 0);
        services
            .as_ref()
            .unwrap()
            .check_graph(&runtime, ng, OPENIEC61850_STATUS_INVALID_STATE);
    }
    if publish {
        super::publication::stage(&mut runtime, next_plan, 1);
    }
    let mut other = Journal::new(next_plan, 0);
    assert_eq!(other.init(next_plan, 0, 20_002), 0);
    let mut next = owner;
    next.journal = other.memory.as_mut_ptr().cast();
    next.journal_length = other.layout.journal.bytes;
    next.journal_source = other.source.as_ptr().cast();
    next.journal_source_length = other.layout.source_bytes;
    let mut definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(next_plan, 0, &raw mut definition) },
        0
    );
    let (mut work, wl) = transaction_workspace();
    let (mut scratch, sl) = staging(1);
    let mut first = poisoned(tracked.length);
    let mut second = poisoned(tracked.length);
    let (_event_memory, events) = wire_tests::events();
    let input = |owner: OpenIec61850ArenaSclLogInstance| OpenIec61850ArenaLcbDestinationInput {
        journal: OpenIec61850ArenaJournalBinding {
            arena: owner.journal,
            length: owner.journal_length,
            record: wire_tests::absent(),
            read: OpenIec61850ArenaJournalReadPolicy {
                allow_read: 1,
                time_key: None,
                context: ptr::null_mut(),
            },
        },
        events,
    };
    let inputs = [input(owner), input(next)];
    let entries = [
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"GRID/LLN0$values"),
            log_reference: span(b"GRID/LLN0$events"),
            members: 1,
            metadata: log_config().metadata,
        },
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"GRID/LLN0$next"),
            log_reference: span(b"GRID/LLN0$other"),
            members: if publish { published_members } else { 2 },
            metadata: log_config().metadata,
        },
    ];
    let model_policy = OpenIec61850ArenaModelPolicy {
        association: 17,
        permissions: 127,
        ..Default::default()
    };
    let policy = OpenIec61850ArenaServerRcbPolicy {
        association: OpenIec61850ArenaServerRcbAssociation {
            id: 17,
            generation: 3,
        },
        permissions: 7,
        has_error: 0,
        error_class: 0,
        error_value: 0,
    };
    let command = OpenIec61850ArenaLogCommand {
        kind: 3,
        value: 250,
    };
    let mut control = OpenIec61850ArenaLcbReconfiguration {
        endpoint: OpenIec61850ArenaLcbEndpoint {
            arena: owner.service,
            length: owner.service_length,
            log: OpenIec61850ArenaLogBinding {
                arena: owner.control,
                length: owner.control_length,
                events,
            },
            domain: span(b"GRID"),
            logical_node: span(b"LLN0"),
            name: span(b"logger"),
            data_set: span(&[]),
            log_reference: span(&[]),
            policy,
        },
        catalog: OpenIec61850ArenaLcbCatalog {
            arena: owner.catalog,
            length: owner.catalog_length,
            inputs: inputs.as_ptr(),
            count: 1,
        },
        entries: entries.as_ptr(),
        inputs: inputs.as_ptr(),
        selected: 1,
        expected: old,
        definition_update: 0,
        commands: &raw const command,
        command_count: 1,
    };
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: 1,
        expected: OpenIec61850ArenaNamedListIdentity::default(),
        association: 17,
        has_owner: 0,
        owner: 0,
        deletable: 0,
        plan: definition,
        definition: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    };
    let mut output_definition = old;
    let mut output_control = old;
    let mut report = publish.then(|| {
        report_source_index.map_or_else(Report::new, |index| {
            report_source::original(old_plan, index, &mut runtime)
        })
    });
    let mut refresh = report_source_index
        .map(|index| report_source::Refresh::new(report.as_ref().unwrap(), next_plan, index));
    let mut epoch = (report_source_index == Some(1))
        .then(|| epochs::Epoch::new(report.as_mut().unwrap(), &mut runtime, old));
    let history_rebindings = epoch.as_ref().map(epochs::Epoch::descriptor);
    let report_members = [
        b"GRID/LLN0$ST$Mod$stVal".as_slice(),
        b"GRID/LLN0$ST$Mod$q",
        b"GRID/LLN0$ST$Mod$fresh",
        b"GRID/LLN0$ST$Mod$t",
    ]
    .map(|reference| OpenIec61850ArenaServerRcbMember {
        present: 1,
        reference: span(reference),
    });
    let mut report_identity = old;
    let mut report_row = report
        .as_mut()
        .map(|report| OpenIec61850ArenaRcbReconfiguration {
            arena: report.memory.as_mut_ptr().cast(),
            length: report.length,
            outbox: report.queue.region(),
            binding: report_binding(b"GRID/LLN0$next"),
            members: report_members.as_ptr(),
            count: published_members,
            options: [4, 0],
            configuration_revision: 42,
            expected: old,
            definition_update: 0,
            association: policy.association,
            commands: ptr::null(),
            command_count: 0,
        });
    if let Some(index) = report_source_index {
        let mut info = OpenIec61850SclCallerReportInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_plan_report_info(next_plan, index, &raw mut info)
            }),
            0
        );
        let row = report_row.as_mut().unwrap();
        row.binding.name = span(if index == 0 { b"r" } else { b"b" });
        row.options = info.options;
    }
    let mut request = OpenIec61850ArenaProducerReconfiguration {
        definitions: OpenIec61850ArenaReconfiguration {
            updates: &raw const update,
            update_count: 1,
            controls: &raw const control,
            control_count: 1,
            definition_identities: &raw mut output_definition,
            control_identities: &raw mut output_control,
        },
        reports: report_row.as_ref().map_or(ptr::null(), ptr::from_ref),
        report_count: usize::from(publish),
        report_identities: if publish {
            &raw mut report_identity
        } else {
            ptr::null_mut()
        },
    };
    let mut row = OpenIec61850ArenaSclLogRebind {
        control_index: 0,
        source: tracked.source.as_ptr().cast(),
        source_length: tracked.length,
        expected: owner,
        replacement: next,
        namespace: 20_201,
        plan: next_plan,
        index: 0,
        checkpoint: first.as_mut_ptr().cast(),
        checkpoint_length: tracked.length,
    };
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    let source = OpenIec61850ArenaEngineeringSource {
        arena: server,
        length,
    };
    let mut version = OpenIec61850ArenaModelVersion {
        namespace: 99,
        generation: 99,
        staged: 99,
        staged_variables: 99,
    };
    let version_output = &raw mut version;
    let service_owners = services.as_ref().map(services::Services::owners);
    let report_rebindings = refresh.as_ref().map(report_source::Refresh::descriptor);
    let control_index = core::cell::Cell::new(0usize);
    let control_rebindings = rebind_controls.then_some(OpenIec61850ArenaSclControlRebindings {
        plan: next_plan,
        indices: control_index.as_ptr(),
        count: 1,
    });
    if publish {
        let count = 2;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_reconfiguration_commit_scl_logs(
                    work.as_mut_ptr().cast(),
                    wl,
                    scratch.as_mut_ptr().cast(),
                    sl,
                    owner.model,
                    owner.model_length,
                    2,
                    request,
                    &raw const count,
                    &raw const row,
                    1,
                )
            }),
            6
        );
        assert_eq!(first[0].to_ne_bytes()[..8], [0; 8]);
        let invoke = |publication, version| {
            no_alloc(|| unsafe {
                openiec61850_arena_reconfiguration_publish_scl_logs(
                    work.as_mut_ptr().cast(),
                    wl,
                    scratch.as_mut_ptr().cast(),
                    sl,
                    owner.model,
                    owner.model_length,
                    2,
                    OpenIec61850ArenaModelProducerReconfiguration {
                        producers: request,
                        publication,
                        version,
                    },
                    &raw const count,
                    &raw const row,
                    1,
                )
            })
        };
        let mut invoke = invoke;
        let publication = OpenIec61850ArenaModelPublication {
            expected_namespace: 7001,
            expected_generation: 1,
            sources: &raw const source,
            source_count: 1,
            consumers: ptr::null(),
            consumer_count: 0,
            allow_branch_structure: 0,
        };
        assert_eq!(invoke(publication, owner.model.cast()), 1);
        assert_eq!(invoke(publication, first.as_mut_ptr().cast()), 1);
        assert_eq!(
            invoke(
                OpenIec61850ArenaModelPublication {
                    sources: version_output.cast(),
                    ..publication
                },
                version_output
            ),
            1
        );
        assert_eq!(
            invoke(
                OpenIec61850ArenaModelPublication {
                    expected_generation: 99,
                    ..publication
                },
                version_output
            ),
            6
        );
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(tracked.check(owner, g), 0);
        assert_eq!(history.memory, retained);
        assert_eq!(first[0].to_ne_bytes()[..8], [0; 8]);
        if let Some(services) = service_owners {
            let mut invoke_services = |services| {
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_publish_scl_services(
                        work.as_mut_ptr().cast(),
                        wl,
                        scratch.as_mut_ptr().cast(),
                        sl,
                        owner.model,
                        owner.model_length,
                        2,
                        OpenIec61850ArenaModelProducerReconfiguration {
                            producers: request,
                            publication,
                            version: version_output,
                        },
                        services,
                        &raw const count,
                        &raw const row,
                        1,
                    )
                })
            };
            assert_eq!(
                invoke_services(OpenIec61850ArenaModelServiceOwners {
                    controls: owner.model,
                    controls_length: owner.model_length,
                    ..services
                }),
                1
            );
            let mut aliased = services;
            aliased.settings.endpoints = first.as_ptr().cast();
            assert_eq!(invoke_services(aliased), 1);
            let mut duplicate = unsafe { *services.settings.endpoints };
            duplicate.arena = services.controls;
            duplicate.length = services.controls_length;
            aliased = services;
            aliased.settings.endpoints = &raw const duplicate;
            aliased.settings.count = 1;
            assert_eq!(invoke_services(aliased), 1);
            aliased = services;
            aliased.settings.permissions = 1;
            assert_eq!(invoke_services(aliased), 1);
            assert_eq!((version.namespace, version.generation), (99, 99));
            assert_eq!(tracked.check(owner, g), 0);
            assert_eq!(history.memory, retained);
        }
    }
    let mut apply = |row: OpenIec61850ArenaSclLogRebind, request, count: usize, now| {
        if publish {
            let mut observed = OpenIec61850ArenaModelVersion::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_publication_inspect(
                        owner.model,
                        owner.model_length,
                        &raw mut observed,
                    )
                }),
                0
            );
            let transaction = OpenIec61850ArenaModelProducerReconfiguration {
                producers: request,
                publication: OpenIec61850ArenaModelPublication {
                    expected_namespace: observed.namespace,
                    expected_generation: observed.generation,
                    sources: &raw const source,
                    source_count: 1,
                    consumers: ptr::null(),
                    consumer_count: 0,
                    allow_branch_structure: 0,
                },
                version: version_output,
            };
            if let Some(services) = service_owners {
                if let Some(reports) = report_rebindings {
                    if let Some(controls) = control_rebindings {
                        return no_alloc(|| unsafe {
                            (if rebind_settings {
                                openiec61850_arena_reconfiguration_publish_scl_service_declarations_graph
                            } else {
                                openiec61850_arena_reconfiguration_publish_scl_control_graph
                            })(
                                work.as_mut_ptr().cast(),
                                wl,
                                scratch.as_mut_ptr().cast(),
                                sl,
                                owner.model,
                                owner.model_length,
                                now,
                                transaction,
                                services,
                                &raw const count,
                                &raw const row,
                                1,
                                reports,
                                history_rebindings.unwrap_or(
                                    OpenIec61850ArenaBrcbHistoryReconfigurations {
                                        targets: ptr::null(),
                                        count: 0,
                                    },
                                ),
                                controls,
                            )
                        });
                    }
                    if let Some(histories) = history_rebindings {
                        return no_alloc(|| unsafe {
                            openiec61850_arena_reconfiguration_publish_scl_graph_history(
                                work.as_mut_ptr().cast(),
                                wl,
                                scratch.as_mut_ptr().cast(),
                                sl,
                                owner.model,
                                owner.model_length,
                                now,
                                transaction,
                                services,
                                &raw const count,
                                &raw const row,
                                1,
                                reports,
                                histories,
                            )
                        });
                    }
                    return no_alloc(|| unsafe {
                        openiec61850_arena_reconfiguration_publish_scl_graph(
                            work.as_mut_ptr().cast(),
                            wl,
                            scratch.as_mut_ptr().cast(),
                            sl,
                            owner.model,
                            owner.model_length,
                            now,
                            transaction,
                            services,
                            &raw const count,
                            &raw const row,
                            1,
                            reports,
                        )
                    });
                }
                return no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_publish_scl_services(
                        work.as_mut_ptr().cast(),
                        wl,
                        scratch.as_mut_ptr().cast(),
                        sl,
                        owner.model,
                        owner.model_length,
                        now,
                        transaction,
                        services,
                        &raw const count,
                        &raw const row,
                        1,
                    )
                });
            }
            return no_alloc(|| unsafe {
                openiec61850_arena_reconfiguration_publish_scl_logs(
                    work.as_mut_ptr().cast(),
                    wl,
                    scratch.as_mut_ptr().cast(),
                    sl,
                    owner.model,
                    owner.model_length,
                    now,
                    transaction,
                    &raw const count,
                    &raw const row,
                    1,
                )
            });
        }
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_scl_logs(
                work.as_mut_ptr().cast(),
                wl,
                scratch.as_mut_ptr().cast(),
                sl,
                owner.model,
                owner.model_length,
                now,
                request,
                &raw const count,
                &raw const row,
                1,
            )
        })
    };
    let mut bad = row;
    if rebind_controls {
        control_index.set(usize::MAX);
        assert_ne!(apply(row, request, 2, 2), 0);
        control_index.set(0);
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(tracked.check(owner, g), 0);
    }
    bad.replacement.journal_source = owner.journal_source;
    assert_ne!(apply(bad, request, 2, 2), 0);
    assert_eq!(first[0].to_ne_bytes()[..8], [0; 8]);
    assert_eq!(tracked.check(owner, g), 0);
    assert_eq!(identity(output_control), identity(old));
    if publish {
        assert_eq!((version.namespace, version.generation), (99, 99));
    }
    assert_eq!(history.memory, retained);
    if let Some(services) = &mut services {
        // A failed joint transaction must preserve the original edit and private bytes.
        services.edit(0, 1, 2);
        assert_ne!(apply(row, request, 2, 2), 0);
        services.check_edit(0, 2, 2);
        assert_eq!(tracked.check(owner, g), 0);
        assert_eq!(history.memory, retained);
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(first[0].to_ne_bytes()[..8], [0; 8]);
        services.edit(0, 2, 0);
        services.check_edit(0, 2, 0);
    }
    if let Some(refresh) = &mut refresh {
        refresh.bad_index();
        assert_ne!(apply(row, request, 2, 2), 0);
        refresh.restore_index();
        assert_eq!(tracked.check(owner, g), 0);
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(history.memory, retained);
    }
    let mut observe = observer::start(peer_profile, live_graph, owner.model, owner.model_length);
    observe(0, None);
    if publish {
        // A late RCB membership mismatch must not commit the earlier model/LCB work.
        report_row.as_mut().unwrap().count = 2;
        assert_ne!(apply(row, request, 2, 2), 0);
        assert_eq!(tracked.check(owner, g), 0);
        assert_eq!(history.memory, retained);
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(identity(report_identity), identity(old));
        assert_eq!(first[0].to_ne_bytes()[..8], [0; 8]);
        report_row.as_mut().unwrap().count = published_members;
        observe(1, None);
    }
    if let Some(epoch) = &mut epoch {
        epoch.target.report_index = 1;
        assert_ne!(apply(row, request, 2, 2), 0);
        epoch.target.report_index = 0;
        let saved = epoch.target.history;
        epoch.target.history = OpenIec61850ArenaBrcbHistoryRef {
            arena: report_row.as_ref().unwrap().arena,
            length: report_row.as_ref().unwrap().length,
        };
        assert_ne!(apply(row, request, 2, 2), 0);
        epoch.target.history = saved;
        assert_eq!((version.namespace, version.generation), (99, 99));
        assert_eq!(tracked.check(owner, g), 0);
        epoch.unchanged();
    }
    assert_eq!(apply(row, request, 2, 2), 0);
    observe(2, None);
    if let Some(epoch) = &mut epoch {
        epoch.next(report.as_mut().unwrap(), &mut runtime, report_identity);
    }
    if publish {
        assert_eq!(
            (version.namespace, version.generation, version.staged),
            (7001, 2, 0)
        );
        assert_eq!(identity(report_identity), identity(output_definition));
        let report = report.as_mut().unwrap();
        let mut state = OpenIec61850ArenaServerRcbState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    report.memory.as_mut_ptr().cast(),
                    report.length,
                    &raw mut state,
                )
            }),
            0
        );
        assert_eq!((state.enabled, state.members), (0, published_members));
    }
    assert_ne!(identity(output_control), identity(old));
    if let Some(refresh) = &mut refresh {
        refresh.check(report.as_ref().unwrap(), &mut runtime, ng);
    }
    assert_eq!(history.memory, retained);
    if let Some(services) = &mut services {
        services.check(&mut runtime, 2);
        if rebind_settings {
            services.check_graph(&runtime, ng, 0);
            services.check_graph(&runtime, g, OPENIEC61850_STATUS_INVALID_STATE);
        }
        services.metadata(&mut runtime, rebind_controls);
    }
    assert_eq!(tracked.check(owner, g), 6);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_check(first.as_ptr().cast(), tracked.length, next, ng)
        }),
        0
    );
    let catalog = OpenIec61850ArenaLcbCatalog {
        arena: owner.catalog,
        length: owner.catalog_length,
        inputs: inputs.as_ptr(),
        count: 2,
    };
    let read = if publish {
        let names = [
            ObjectName::DomainSpecific {
                domain_id: b"GRID",
                item_id: b"LLN0$LG$logger$LogEna",
            },
            ObjectName::DomainSpecific {
                domain_id: b"GRID",
                item_id: b"LLN0$LG$logger$IntgPd",
            },
        ];
        let mut data = vec![0; 1024];
        let n = encode_read_request_into(
            82,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            },
            &mut data,
        )
        .unwrap();
        data.truncate(n);
        data
    } else {
        wire_tests::request(false)
    };
    peer.queue_data::<Infallible>(&read).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    let call = |catalog| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_scl_log_catalog(
                server,
                length,
                2,
                first.as_ptr().cast(),
                tracked.length,
                model_policy,
                policy,
                catalog,
            )
        })
    };
    let mut invalid = catalog;
    invalid.count = 1;
    assert_eq!(call(invalid), 6);
    invalid = catalog;
    invalid.inputs = first.as_ptr().cast();
    assert_eq!(call(invalid), 1);
    let mut aliased = inputs;
    aliased[0].events.arena = first.as_ptr().cast_mut().cast();
    aliased[0].events.length = tracked.length;
    invalid = catalog;
    invalid.inputs = aliased.as_ptr();
    assert_eq!(call(invalid), 1);
    assert_eq!(call(catalog), 0);
    let mut wire = drain_server_at(server, length, &mut driver, 2);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("tracked selected catalog reply")
    };
    let expected = vec![
        AccessResult::Success(Data::Boolean(false)),
        AccessResult::Success(Data::Unsigned(250)),
    ];
    assert_eq!(decode_read_response(reply).unwrap().1.results, expected);
    if publish {
        // This source-qualified standalone LG route deliberately refuses mixed LG/process
        // batches. A process-only request uses its existing model fallback on the same
        // original connection, with the newly committed source receipt.
        let names = [ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$ST$Mod$fresh",
        }];
        let mut data = [0; 1024];
        let n = encode_read_request_into(
            83,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            },
            &mut data,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&data[..n]).unwrap();
        driver.backend.rx = drain(&mut peer, 2);
        let mut ready = false;
        for _ in 0..10000 {
            if poll_at(server, length, &mut driver, 2).kind == 2 {
                ready = true;
                break;
            }
        }
        assert!(ready, "published process request retained");
        assert_eq!(call(catalog), 0);
        let mut wire = drain_server_at(server, length, &mut driver, 2);
        let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
            panic!("published process variable reply")
        };
        assert_eq!(
            decode_read_response(reply).unwrap().1.results,
            [AccessResult::Success(Data::Integer(3))]
        );
    }
    assert_eq!(history.memory, retained);
    assert_eq!(usage(next), 0);
    // Removing the inactive old destination cannot silently abandon retained history.
    control.catalog = catalog;
    control.entries = unsafe { entries.as_ptr().add(1) };
    control.inputs = unsafe { inputs.as_ptr().add(1) };
    control.selected = 0;
    control.expected = output_control;
    control.definition_update = usize::MAX;
    request.definitions.controls = &raw const control;
    request.definitions.update_count = 0;
    request.definitions.updates = ptr::null();
    if let Some(report) = &mut report_row {
        report.expected = report_identity;
        report.definition_update = usize::MAX;
    }
    row.source = first.as_ptr().cast();
    row.expected = next;
    row.replacement = next;
    row.namespace = 20_301;
    row.checkpoint = second.as_mut_ptr().cast();
    if publish {
        super::publication::stage(&mut runtime, next_plan, 2);
    }
    if rebind_settings {
        services.as_mut().unwrap().stage_declarations(next_plan);
    }
    let mut active = (peer_profile.is_some()
        && std::env::var_os("OPENIEC_GRAPH_OBSERVER").is_some())
    .then(|| {
        let report = report.as_mut().unwrap();
        let (source, source_length) = refresh.as_ref().unwrap().receipt();
        observer::Active::new(
            service_owners.unwrap(),
            OpenIec61850ArenaIedReportEndpoint {
                rcb: report.memory.as_mut_ptr().cast(),
                rcb_length: report.length,
                source,
                source_length,
                permissions: 31,
                history: epoch.as_ref().unwrap().target.history,
                principal: span(b"epoch-reader"),
            },
        )
    });
    if let Some(refresh) = &mut refresh {
        refresh.advance();
    }
    observe(3, None);
    if let Some(a) = active.as_mut() {
        observe(6, Some(a));
        observe(7, Some(a));
        assert_ne!(apply(row, request, 1, 3), 0);
        assert_eq!(second[0].to_ne_bytes()[..8], [0; 8]);
        assert_eq!(history.memory, retained);
        observe(8, Some(a));
        observe(9, Some(a));
    }
    assert_ne!(apply(row, request, 1, 3), 0);
    observe(4, None);
    assert_eq!(second[0].to_ne_bytes()[..8], [0; 8]);
    assert_eq!(history.memory, retained);
    let mut removed = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_remove_oldest(
                owner.journal,
                owner.journal_length,
                1,
                &raw mut removed,
            )
        }),
        0
    );
    assert_eq!(removed, 1);
    assert_eq!(apply(row, request, 1, 3), 0);
    observe(5, None);
    if publish {
        assert_eq!(
            (version.namespace, version.generation, version.staged),
            (7001, 3, 0)
        );
    }
    if let Some(services) = &mut services {
        services.check(&mut runtime, 3);
    }
    if let Some(refresh) = &mut refresh {
        refresh.check(report.as_ref().unwrap(), &mut runtime, ng);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_check(
                first.as_ptr().cast(),
                tracked.length,
                next,
                ptr::null(),
            )
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_check(second.as_ptr().cast(), tracked.length, next, ng)
        }),
        0
    );
    let live = live_graph.then(|| graph_peer::prepare_live(next_plan, &mut runtime));
    unsafe {
        openiec61850_scl_data_set_plan_destroy(definition);
        openiec61850_scl_caller_plan_destroy(old_plan);
        openiec61850_scl_engineering_destroy(ng);
        openiec61850_scl_engineering_destroy(g);
    }
    if let Some(fragmented) = peer_profile {
        epoch.as_mut().unwrap().replay(report.as_mut().unwrap());
        graph_peer::run(
            services.as_mut().unwrap(),
            &mut runtime,
            report.as_mut().unwrap(),
            refresh.as_ref().unwrap(),
            epoch.as_ref().unwrap().target.history,
            control.endpoint,
            OpenIec61850ArenaLcbCatalog {
                inputs: control.inputs,
                count: 1,
                ..control.catalog
            },
            fragmented,
            live,
            live_graph.then(|| {
                (
                    next_plan.cast_const(),
                    other.source.as_mut_ptr().cast(),
                    other.layout.source_bytes,
                )
            }),
        );
    }
    unsafe { openiec61850_scl_caller_plan_destroy(next_plan) };
    for source in [&mut first, &mut second] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_source_deinit(source.as_mut_ptr().cast(), tracked.length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(events.arena, events.length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_rebind_deinit(scratch.as_mut_ptr().cast(), sl)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(work.as_mut_ptr().cast(), wl)
        }),
        0
    );
    tracked.clear();
    if let Some(epoch) = &mut epoch {
        if peer_profile.is_none() {
            epoch.replay(report.as_mut().unwrap());
        }
        epoch.clear();
    }
    if let Some(report) = &mut report {
        report.clear();
    }
    if let Some(refresh) = &mut refresh {
        refresh.clear();
    }
    if let Some(services) = &mut services {
        if rebind_settings && peer_profile.is_none() {
            services.activate_renamed();
        }
        if peer_profile.is_none() {
            services.metadata(&mut runtime, rebind_controls);
        }
        services.clear();
    }
    other.clear();
    history.clear();
    runtime.clear();
}

fn report_binding(set: &[u8]) -> OpenIec61850ArenaServerRcbBinding {
    OpenIec61850ArenaServerRcbBinding {
        domain: span(b"GRID"),
        logical_node: span(b"LLN0"),
        name: span(b"report"),
        report_id: span(b"published"),
        data_set: span(set),
    }
}
struct Report {
    memory: Vec<u128>,
    length: usize,
    queue: crate::server_arena::outbox_api::Memory,
    source: Option<(Vec<u128>, usize)>,
}
impl Report {
    fn new() -> Self {
        let config = OpenIec61850ArenaServerRcbConfig {
            members: 1,
            configuration_revision: 1,
            ..crate::server_arena::rcb_api::rcb_config()
        };
        let mut layout = OpenIec61850ArenaServerRcbLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_capacity_layout(config, 3, &raw mut layout)
            }),
            0
        );
        let mut memory = poisoned(layout.bytes);
        let member = OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(b"GRID/LLN0$ST$Mod$stVal"),
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_capacity_init(
                    memory.as_mut_ptr().cast(),
                    layout.bytes,
                    config,
                    3,
                    report_binding(b"GRID/LLN0$values"),
                    &raw const member,
                    1,
                )
            }),
            0
        );
        let queue = crate::server_arena::outbox_api::new_queue(
            crate::server_arena::outbox_api::queue_config(2),
            8801,
            1,
        );
        let reserve = OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    memory.as_mut_ptr().cast(),
                    layout.bytes,
                    OpenIec61850ArenaServerRcbAssociation {
                        id: 17,
                        generation: 3,
                    },
                    0,
                    &raw const reserve,
                    1,
                )
            }),
            0
        );
        Self {
            memory,
            length: layout.bytes,
            queue,
            source: None,
        }
    }
    fn clear(&mut self) {
        if let Some((source, length)) = &mut self.source {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_report_source_deinit(source.as_mut_ptr().cast(), *length)
                }),
                0
            );
        }
        let q = self.queue.region();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_outbox_deinit(q.arena, q.length) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(self.memory.as_mut_ptr().cast(), self.length)
            }),
            0
        );
    }
}
