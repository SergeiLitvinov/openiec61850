//! Joint publication over the new live drained TCP source and all original native services.
use super::*;

fn workspace(
    query: impl FnOnce(&mut OpenIec61850ArenaReportOutboxLayout) -> i32,
    init: impl FnOnce(*mut c_void, usize) -> i32,
) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(no_alloc(|| query(&mut layout)), 0);
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| init(bytes.as_mut_ptr().cast(), layout.bytes)),
        0
    );
    (bytes, layout.bytes)
}

#[allow(
    clippy::too_many_arguments,
    reason = "Every original engineering owner is explicit"
)]
pub(super) fn publish(
    r: &mut Router,
    l: &mut Logs,
    deliveries: &mut [Delivery; 2],
    history: OpenIec61850ArenaBrcbHistoryRef,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    publication: OpenIec61850ArenaIedSettingLogs,
    report_group: OpenIec61850ArenaIedReports,
    server: *mut c_void,
    server_length: usize,
    old: OpenIec61850ArenaNamedListIdentity,
    now: u64,
) -> OpenIec61850ArenaNamedListIdentity {
    for report in &mut r.reports {
        let reserve = OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    owner(1),
                    now,
                    &raw const reserve,
                    1,
                )
            }),
            0
        );
    }
    for control in &mut l.controls {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_configure(
                    control.0.as_mut_ptr().cast(),
                    control.1,
                    now,
                    0,
                    0x40,
                )
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_set_buffering(
                r.reports[1].arena.as_mut_ptr().cast(),
                r.reports[1].layout.rcb.bytes,
                0,
                now,
            )
        }),
        0
    );
    let source = report::source_xml_with_order(true);
    let graph = graph(&source);
    let plan = plan(graph);
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
        0
    );
    let fields: Vec<_> = (0..info.variables)
        .map(|i| {
            [
                plan_field(plan, 1, i),
                plan_field(plan, 2, i),
                plan_field(plan, 4, i),
            ]
        })
        .collect();
    let values: Vec<_> = (0..info.variables)
        .map(|i| {
            let mut bytes = vec![0u8; 1024];
            let mut used = 0;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_copy_value(
                        r.runtime.model.as_mut_ptr().cast(),
                        r.runtime.model_length,
                        i,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut used,
                    )
                }),
                0
            );
            bytes.truncate(used);
            bytes
        })
        .collect();
    let rows: Vec<_> = fields
        .iter()
        .zip(&values)
        .map(|(f, value)| OpenIec61850ArenaModelVariable {
            scope: 1,
            writable: u32::from(f[1].windows(4).any(|v| v == b"$ST$")),
            domain: span(&f[0]),
            item: span(&f[1]),
            schema: span(&f[2]),
            value: span(value),
        })
        .collect();
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                7001,
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                rows.as_ptr(),
                rows.len(),
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!((version.generation, version.staged), (1, 1));
    let config = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 2,
        maximum_controls: 2,
        maximum_catalog_entries: 8,
        maximum_definition_bytes: 4096,
        maximum_commands: 4,
    };
    let (mut work, length) = workspace(
        |out| unsafe { openiec61850_arena_reconfiguration_layout(config, out) },
        |data, length| unsafe { openiec61850_arena_reconfiguration_init(data, length, config) },
    );
    let (mut log_work, log_length) = workspace(
        |out| unsafe { openiec61850_arena_scl_log_rebind_layout(2, out) },
        |data, length| unsafe { openiec61850_arena_scl_log_rebind_init(data, length, 2) },
    );
    let (mut report_work, report_length) = workspace(
        |out| unsafe { openiec61850_arena_scl_report_rebind_layout(2, out) },
        |data, length| unsafe { openiec61850_arena_scl_report_rebind_init(data, length, 2) },
    );
    let mut definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut definition) },
        0
    );
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: 2,
        expected: old,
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
    let catalog_entries =
        core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"GRID/LLN0$values"),
            log_reference: span(if i == 0 {
                b"LD/firstlog"
            } else {
                b"LD/secondlog"
            }),
            members: 2,
            metadata: OpenIec61850ArenaLcbMetadataConfig {
                maximum_entry_id: 8,
                includes_date: u32::from(std::env::var_os("OPENIEC_EVENT_OBSERVER").is_some()),
                permissions: 3,
            },
        });
    let controls = core::array::from_fn::<_, 2, _>(|i| {
        let catalog = unsafe { *logs.catalogs.add(i) };
        OpenIec61850ArenaLcbReconfiguration {
            endpoint: unsafe { (*logs.group.endpoints.add(i)).endpoint },
            catalog,
            entries: catalog_entries.as_ptr(),
            inputs: catalog.inputs,
            selected: 0,
            expected: old,
            definition_update: 0,
            commands: ptr::null(),
            command_count: 0,
        }
    });
    let members = [
        b"B/LLN0$SG$Other$setVal".as_slice(),
        b"A/LLN0$SG$Setting$setVal".as_slice(),
    ]
    .map(|r| OpenIec61850ArenaServerRcbMember {
        present: 1,
        reference: span(r),
    });
    let report_targets = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaRcbReconfiguration {
        arena: r.reports[i].arena.as_mut_ptr().cast(),
        length: r.reports[i].layout.rcb.bytes,
        outbox: deliveries[i].queue.region(),
        binding: OpenIec61850ArenaServerRcbBinding {
            domain: span(b"GRID"),
            logical_node: span(b"LLN0"),
            name: span(if i == 0 { b"r" } else { b"b" }),
            report_id: span(if i == 0 { b"unbuffered" } else { b"buffered" }),
            data_set: span(b"GRID/LLN0$values"),
        },
        members: members.as_ptr(),
        count: 2,
        options: if i == 0 { [0x50, 0] } else { [0x53, 0] },
        configuration_revision: 21 + u32::try_from(i).unwrap(),
        expected: old,
        definition_update: 0,
        association: owner(1),
        commands: ptr::null(),
        command_count: 0,
    });
    let mut outputs = r
        .reports
        .each_ref()
        .map(|report| vec![0u128; report.layout.source_bytes.div_ceil(16)]);
    let source_rows = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaSclReportRebind {
        report_index: i,
        source: r.reports[i].source.as_ptr().cast(),
        source_length: r.reports[i].layout.source_bytes,
        namespace: 9400 + i as u64,
        plan,
        index: i,
        checkpoint: outputs[i].as_mut_ptr().cast(),
        checkpoint_length: r.reports[i].layout.source_bytes,
    });
    let source_rebindings = OpenIec61850ArenaSclReportRebindings {
        workspace: report_work.as_mut_ptr().cast(),
        length: report_length,
        sources: source_rows.as_ptr(),
        count: 2,
    };
    let history_target = OpenIec61850ArenaBrcbHistoryReconfiguration {
        report_index: 1,
        history,
    };
    let mut setting_entries: [OpenIec61850ArenaIedSettingEndpoint; 2] =
        unsafe { core::slice::from_raw_parts(settings.endpoints, 2) }
            .try_into()
            .unwrap();
    for e in &mut setting_entries {
        e.activate = None;
        e.context = ptr::null_mut();
    }
    let services = OpenIec61850ArenaModelServiceOwners {
        controls: r.controls.as_mut_ptr().cast(),
        controls_length: r.control_length,
        settings: OpenIec61850ArenaIedSettings {
            endpoints: setting_entries.as_ptr(),
            permissions: 0,
            ..settings
        },
    };
    let source = OpenIec61850ArenaEngineeringSource {
        arena: server,
        length: server_length,
    };
    let mut definition_id = old;
    let mut control_ids = [old; 2];
    let mut report_ids = [old; 2];
    let mut published = OpenIec61850ArenaModelVersion {
        namespace: 99,
        generation: 99,
        staged: 99,
        staged_variables: 99,
    };
    let request = OpenIec61850ArenaModelProducerReconfiguration {
        producers: OpenIec61850ArenaProducerReconfiguration {
            definitions: OpenIec61850ArenaReconfiguration {
                updates: &raw const update,
                update_count: 1,
                controls: controls.as_ptr(),
                control_count: 2,
                definition_identities: &raw mut definition_id,
                control_identities: control_ids.as_mut_ptr(),
            },
            reports: report_targets.as_ptr(),
            report_count: 2,
            report_identities: report_ids.as_mut_ptr(),
        },
        publication: OpenIec61850ArenaModelPublication {
            expected_namespace: 7001,
            expected_generation: 1,
            sources: &raw const source,
            source_count: 1,
            consumers: ptr::null(),
            consumer_count: 0,
            allow_branch_structure: 0,
        },
        version: &raw mut published,
    };
    let apply = |request| {
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_publish_scl_graph_history(
                work.as_mut_ptr().cast(),
                length,
                log_work.as_mut_ptr().cast(),
                log_length,
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                now,
                request,
                services,
                [2usize, 2].as_ptr(),
                ptr::null(),
                0,
                source_rebindings,
                OpenIec61850ArenaBrcbHistoryReconfigurations {
                    targets: &raw const history_target,
                    count: 1,
                },
            )
        })
    };
    let mut apply = apply;
    assert_ne!(
        apply(OpenIec61850ArenaModelProducerReconfiguration {
            publication: OpenIec61850ArenaModelPublication {
                expected_generation: 99,
                ..request.publication
            },
            ..request
        }),
        0
    );
    assert_eq!((published.namespace, published.generation), (99, 99));
    assert_eq!(definition_id.generation, old.generation);
    let status = apply(request);
    assert_eq!(status, 0, "joint named SGCB/source/history publication");
    assert_eq!((published.namespace, published.generation), (7001, 2));
    assert_eq!(
        control_ids.each_ref().map(|v| v.generation),
        [definition_id.generation; 2]
    );
    assert_eq!(
        report_ids.each_ref().map(|v| v.generation),
        [definition_id.generation; 2]
    );
    assert_ne!(definition_id.generation, old.generation);
    for (i, output) in outputs.into_iter().enumerate() {
        let report = &mut r.reports[i];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_source_deinit(
                    report.source.as_mut_ptr().cast(),
                    report.layout.source_bytes,
                )
            }),
            0
        );
        report.source = output;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_report_check(
                    report.source.as_ptr().cast(),
                    report.layout.source_bytes,
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    graph,
                )
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(work.as_mut_ptr().cast(), length)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_rebind_deinit(log_work.as_mut_ptr().cast(), log_length)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_report_rebind_deinit(
                report_work.as_mut_ptr().cast(),
                report_length,
            )
        }),
        0
    );
    unsafe {
        openiec61850_scl_data_set_plan_destroy(definition);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
    // The maps already describe the new member order and fresh report receipts. Only the
    // DataSet generation supplied to the named ingress is stale; disabled logs cannot mask it.
    let mut views = source_views::Views::new(publication, owner(1));
    views.derive(settings, true);
    let publication = views.publication();
    let entries = r.reports.each_mut().map(Report::entry);
    let reports = OpenIec61850ArenaIedReports {
        endpoints: entries.as_ptr(),
        count: 2,
        ..report_group
    };
    let stale = [old; 2];
    let request = write(
        &[name(b"A", b"LLN0$SP$SGCB$ActSG")],
        &[BorrowedData::Unsigned(1)],
    );
    let before = r.callbacks.each_ref().map(|c| c.calls);
    let mut output = [0u8; 4096];
    let mut used = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle_named_settings_logs(
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                r.controls.as_mut_ptr().cast(),
                r.control_length,
                r.work.as_mut_ptr().cast(),
                r.work_length,
                reports,
                settings,
                logs,
                OpenIec61850ArenaIedNamedSettingLogs {
                    publication,
                    data_sets: stale.as_ptr(),
                    count: 2,
                },
                policy(),
                now,
                span(&request),
                output.as_mut_ptr(),
                output.len(),
                &raw mut used,
            )
        }),
        0
    );
    assert!(matches!(
        decode_write_response_borrowed(&output[..used])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Failure(_))
    ));
    assert_eq!(r.callbacks.each_ref().map(|c| c.calls), before);
    for report in &mut r.reports {
        assert_eq!(report::pending(report), 0);
    }
    assert_eq!(
        l.journals
            .each_mut()
            .map(|j| journal_api::usage(j.0.as_mut_ptr().cast(), j.1)),
        [4, 0]
    );
    for control in &mut l.controls {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_configure(
                    control.0.as_mut_ptr().cast(),
                    control.1,
                    now,
                    1,
                    0x40,
                )
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_set_buffering(
                r.reports[1].arena.as_mut_ptr().cast(),
                r.reports[1].layout.rcb.bytes,
                1,
                now,
            )
        }),
        0
    );
    for report in &mut r.reports {
        let release = OpenIec61850ArenaServerRcbCommand { kind: 1, value: 0 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    owner(1),
                    now,
                    &raw const release,
                    1,
                )
            }),
            0
        );
    }
    definition_id
}
