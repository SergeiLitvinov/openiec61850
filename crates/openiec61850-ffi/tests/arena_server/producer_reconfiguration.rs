//! Native copied metadata, bank reuse, bounded member resizing and named report publication.
#![allow(
    clippy::too_many_lines,
    reason = "Retain native owners and input copies through refusal, two bank switches and report readback"
)]
use super::*;
pub(super) fn rcb(class: u32, set: &[u8]) -> (Vec<u128>, usize) {
    let mut config = super::super::super::rcb_config();
    config.class_ = class;
    config.sequence = 9;
    config.options = [4, 0];
    config.trigger_options = 8;
    config.integrity_period_ms = 5;
    config.configuration_revision = 1;
    let binding = OpenIec61850ArenaServerRcbBinding {
        data_set: span(set),
        ..super::super::super::binding()
    };
    let members = super::super::super::members();
    let mut layout = OpenIec61850ArenaServerRcbLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capacity_layout(config, 3, &raw mut layout)
        }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capacity_init(
                bytes.as_mut_ptr().cast(),
                layout.bytes,
                config,
                3,
                binding,
                members.as_ptr(),
                members.len(),
            )
        }),
        0
    );
    let owner = OpenIec61850ArenaServerRcbAssociation {
        id: 11,
        generation: 1,
    };
    let reserve = OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(
                bytes.as_mut_ptr().cast(),
                layout.bytes,
                owner,
                0,
                &raw const reserve,
                1,
            )
        }),
        0
    );
    (bytes, layout.bytes)
}
pub(super) fn info(arena: *mut c_void, length: usize) -> OpenIec61850ArenaServerRcbState {
    super::super::super::info(arena, length)
}
fn wire(item: &[u8], members: &[ObjectName<'_>]) -> Vec<u8> {
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            variables: BorrowedVariables::from_names(members),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
#[test]
fn native_joint_report_banks_resize_copy_metadata_refuse_aliases_and_publish_named_values() {
    for class in [1, 2] {
        let (mut memory, ml) = model_api::model();
        let model = memory.as_mut_ptr().cast();
        assert_eq!(
            unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1601) },
            0
        );
        let (mut staging, wl) = super::reconfiguration::workspace();
        let work = staging.as_mut_ptr().cast();
        let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
        let original = wire(b"set", &names);
        let mut output = OpenIec61850ArenaNamedListIdentity::default();
        let mut update = OpenIec61850ArenaNamedListUpdate {
            kind: 1,
            expected: OpenIec61850ArenaNamedListIdentity::default(),
            association: 11,
            has_owner: 0,
            owner: 0,
            deletable: 0,
            plan: ptr::null(),
            definition: span(&original),
        };
        let base = OpenIec61850ArenaReconfiguration {
            updates: &raw const update,
            update_count: 1,
            controls: ptr::null(),
            control_count: 0,
            definition_identities: &raw mut output,
            control_identities: ptr::null_mut(),
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_reconfiguration_commit(work, wl, model, ml, 0, base)
            }),
            0
        );
        let old = output;
        let (mut rcb_bytes, rl) = rcb(class, b"LD/set");
        let r = rcb_bytes.as_mut_ptr().cast();
        let mut queue = snapshots_api::queue(2);
        let q = queue.region();
        let owner = OpenIec61850ArenaServerRcbAssociation {
            id: 11,
            generation: 1,
        };
        let refs = [
            OpenIec61850ArenaServerRcbMember {
                present: 1,
                reference: span(b"new_b"),
            },
            OpenIec61850ArenaServerRcbMember {
                present: 1,
                reference: span(b"new_a"),
            },
            OpenIec61850ArenaServerRcbMember {
                present: 1,
                reference: span(b"new_c"),
            },
        ];
        let enable = [OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 }];
        let mut report_output = old;
        let mut id = old;
        for (position, vars) in [
            &[names[0], names[1], names[0]][..],
            &[names[1], names[0]][..],
        ]
        .into_iter()
        .enumerate()
        {
            let definition = wire(b"renamed", vars);
            let mut report_name = b"new".to_vec();
            update = OpenIec61850ArenaNamedListUpdate {
                kind: 2,
                expected: id,
                definition: span(&definition),
                ..update
            };
            let report = OpenIec61850ArenaRcbReconfiguration {
                arena: r,
                length: rl,
                outbox: q,
                binding: OpenIec61850ArenaServerRcbBinding {
                    report_id: span(&report_name),
                    data_set: span(b"LD/renamed"),
                    ..super::super::super::binding()
                },
                members: refs.as_ptr(),
                count: vars.len(),
                options: [0x5c, 0xc0],
                configuration_revision: u32::try_from(position + 2).unwrap(),
                expected: id,
                definition_update: 0,
                association: owner,
                commands: enable.as_ptr(),
                command_count: 1,
            };
            let request = OpenIec61850ArenaProducerReconfiguration {
                definitions: OpenIec61850ArenaReconfiguration {
                    updates: &raw const update,
                    ..base
                },
                reports: &raw const report,
                report_count: 1,
                report_identities: &raw mut report_output,
            };
            let duplicate = OpenIec61850ArenaRcbReconfiguration { count: 1, ..report };
            let duplicates = [duplicate, duplicate];
            let mut duplicate_output = [id; 2];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work,
                        wl,
                        model,
                        ml,
                        0,
                        OpenIec61850ArenaProducerReconfiguration {
                            reports: duplicates.as_ptr(),
                            report_count: 2,
                            report_identities: duplicate_output.as_mut_ptr(),
                            ..request
                        },
                    )
                }),
                1
            );
            assert_eq!(duplicate_output[0].generation, id.generation);
            let bad_span = OpenIec61850ArenaRcbReconfiguration {
                members: model.cast(),
                ..report
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work,
                        wl,
                        model,
                        ml,
                        0,
                        OpenIec61850ArenaProducerReconfiguration {
                            reports: &raw const bad_span,
                            ..request
                        },
                    )
                }),
                1
            );
            let bad_queue = OpenIec61850ArenaRcbReconfiguration {
                outbox: OpenIec61850ArenaReportOutboxRef {
                    arena: unsafe { r.byte_add(16) },
                    length: rl - 16,
                },
                ..report
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work,
                        wl,
                        model,
                        ml,
                        0,
                        OpenIec61850ArenaProducerReconfiguration {
                            reports: &raw const bad_queue,
                            ..request
                        },
                    )
                }),
                1
            );
            let now = u64::try_from(position * 10 + 1).unwrap();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work,
                        wl,
                        model,
                        ml,
                        now,
                        OpenIec61850ArenaProducerReconfiguration {
                            report_identities: r.cast(),
                            ..request
                        },
                    )
                }),
                1
            );
            let bad = OpenIec61850ArenaRcbReconfiguration {
                association: OpenIec61850ArenaServerRcbAssociation {
                    generation: 99,
                    ..owner
                },
                ..report
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work,
                        wl,
                        model,
                        ml,
                        100,
                        OpenIec61850ArenaProducerReconfiguration {
                            reports: &raw const bad,
                            ..request
                        },
                    )
                }),
                6
            );
            assert_eq!(output.generation, id.generation);
            assert_eq!(report_output.generation, id.generation);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_reconfiguration_commit_producers(
                        work, wl, model, ml, now, request,
                    )
                }),
                0
            );
            id = output;
            assert_eq!(report_output.generation, id.generation);
            report_name.fill(b'?');
            let state = info(r, rl);
            assert_eq!(
                (state.members, state.sequence, state.enabled),
                (vars.len(), 9, 1)
            );
            let disable = OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 };
            if position == 0 {
                assert_eq!(
                    unsafe {
                        openiec61850_arena_server_rcb_control(
                            r,
                            rl,
                            owner,
                            now + 1,
                            &raw const disable,
                            1,
                        )
                    },
                    0
                );
            }
        }
        let (mut scratch, sl) = snapshots_api::workspace();
        let members = snapshots_api::snapshot_members();
        let mut plans = snapshots_api::plans(&members);
        for plan in &mut plans {
            plan.members = ptr::null();
        }
        let input = OpenIec61850ArenaNamedSnapshotPublication {
            identity: id,
            publication: snapshots_api::publication(scratch.as_mut_ptr().cast(), sl, q, &plans),
        };
        let mut sampled = OpenIec61850ArenaServerRcbSample::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample_named_snapshot(
                    r,
                    rl,
                    owner,
                    16,
                    model,
                    ml,
                    input,
                    &raw mut sampled,
                )
            }),
            0
        );
        assert_eq!(sampled.kind, 1);
        assert_eq!(info(r, rl).sequence, 10);
        let mut head = OpenIec61850ArenaReportOutboxHead::default();
        let mut bytes = [0; 512];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_outbox_copy_head(
                    q.arena,
                    q.length,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &raw mut head,
                )
            }),
            0
        );
        assert!(bytes[..head.required].windows(3).any(|w| w == b"new"));
        assert!(!bytes[..head.required].windows(3).any(|w| w == b"???"));
        assert_eq!(
            unsafe { openiec61850_arena_snapshot_reports_deinit(scratch.as_mut_ptr().cast(), sl) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_report_outbox_deinit(q.arena, q.length) },
            0
        );
        assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }, 0);
        assert_eq!(
            unsafe { openiec61850_arena_reconfiguration_deinit(work, wl) },
            0
        );
        assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    }
}
