//! Event selection and independently enabled local report/journal publication.
#![allow(
    clippy::too_many_lines,
    reason = "Keep the same prepared write and retained stores across refusal/success assertions"
)]
use super::*;
use openiec61850_mms::caller_ied::rcb::TriggerOptions;
struct Permit;
impl CallerMmsAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}

fn flags(bits: u8) -> TriggerOptions {
    TriggerOptions::from_wire(bits).unwrap()
}
fn binding(
    index: usize,
    source: usize,
    element: u32,
    updated: bool,
) -> CallerMmsEventBinding<'static> {
    CallerMmsEventBinding {
        member: CallerMmsReportMemberMapping {
            index,
            source,
            selection: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(element),
            )),
            reference: Some("LD/a"),
            reason: Some(0xff), // Must never escape as the detected reason.
        },
        declaration: flags(0x7c),
        updated,
    }
}
#[test]
fn inferred_updates_distinguish_equal_assignments_siblings_and_whole_parents() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(2); 2];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut staging,
            )
            .unwrap();
        let mut bindings = [
            binding(0, 0, 0, true),
            binding(1, 0, 1, false),
            binding(2, 1, 0, true),
            binding(3, 1, 1, false),
            binding(4, 0, 0, false),
        ];
        bindings[4].member.selection = None;
        prepared
            .infer_event_updates(&mut bindings, CallerMmsReadLimits::default())
            .unwrap();
        assert_eq!(
            bindings.map(|b| b.updated),
            [false, true, false, true, true]
        );
        let mut output = [bindings[0].member; 5];
        let count = prepared
            .collect_candidate_events(
                &bindings,
                flags(0x10),
                CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(),
                CallerMmsEventWorkspace {
                    members: &mut output,
                    previous: &mut [0; 32],
                    candidate: &mut [0; 32],
                },
            )
            .unwrap();
        assert_eq!(
            output[..count]
                .iter()
                .map(|m| (m.index, m.reason))
                .collect::<Vec<_>>(),
            [(1, Some(0x10)), (3, Some(0x10)), (4, Some(0x10))]
        );
        drop(prepared);
        assert_eq!(snapshot(model), before);
    });
}

#[test]
fn inferred_updates_validate_disabled_late_members_and_bound_total_work() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(2); 2];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut staging,
            )
            .unwrap();
        let mut bindings = [binding(0, 0, 1, false), binding(1, 1, 99, false)];
        bindings[1].declaration = flags(0);
        assert!(matches!(
            prepared.infer_event_updates(&mut bindings, CallerMmsReadLimits::default()),
            Err(CallerMmsEventError::Projection {
                member: 1,
                candidate: false,
                ..
            })
        ));
        bindings[1] = binding(1, 99, 1, false);
        assert!(matches!(
            prepared.infer_event_updates(&mut bindings, CallerMmsReadLimits::default()),
            Err(CallerMmsEventError::Projection {
                member: 1,
                error: CallerMmsModelError::UnknownObject(99),
                ..
            })
        ));
        bindings[1] = binding(0, 1, 1, false);
        assert_eq!(
            prepared.infer_event_updates(&mut bindings, CallerMmsReadLimits::default()),
            Err(CallerMmsEventError::Order { member: 1 })
        );
        let mut many = vec![binding(0, 0, 1, false); 128];
        for (index, b) in many.iter_mut().enumerate() {
            b.member.index = index;
        }
        assert!(matches!(
            prepared.infer_event_updates(
                &mut many,
                CallerMmsReadLimits {
                    max_projection_work: 64,
                    ..Default::default()
                }
            ),
            Err(CallerMmsEventError::Projection {
                error: CallerMmsModelError::Limit { .. },
                ..
            })
        ));
        prepared
            .infer_event_updates(&mut many, CallerMmsReadLimits::default())
            .unwrap();
        assert!(many.iter().all(|b| b.updated));
        drop(prepared);
        assert_eq!(snapshot(model), before);
    });
}

#[test]
fn inferred_updates_include_every_repeated_parent_assignment_and_ranges() {
    fixture(|model| {
        let mut names = members();
        names[0].alternate_access = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(0),
        ));
        names[1].name = names[0].name;
        let proposed = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits {
                    allow_repeated_parent: true,
                    ..Default::default()
                },
                &mut staging,
            )
            .unwrap();
        let mut bindings = [
            binding(0, 0, 1, false),
            binding(1, 1, 0, false),
            binding(2, 0, 0, false),
        ];
        bindings[2].member.selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::AllElements,
        ));
        prepared
            .infer_event_updates(&mut bindings, CallerMmsReadLimits::default())
            .unwrap();
        assert!(bindings.iter().all(|b| b.updated));
    });
}

#[test]
fn inferred_ranges_and_branches_use_semantic_intersection() {
    use AlternateAccessStep::{AllElements, Index, IndexRange};
    fixture(|model| {
        let selections = [
            None,
            Some(BorrowedAlternateAccess::Selection(Index(0))),
            Some(BorrowedAlternateAccess::Selection(Index(1))),
            Some(BorrowedAlternateAccess::Selection(IndexRange {
                low_index: 0,
                number_of_elements: 1,
            })),
            Some(BorrowedAlternateAccess::Selection(IndexRange {
                low_index: 1,
                number_of_elements: 1,
            })),
            Some(BorrowedAlternateAccess::Selection(AllElements)),
        ];
        for (selection, mask) in selections.into_iter().zip([3, 1, 2, 1, 2, 3]) {
            let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
            let proposed = match mask {
                1 if matches!(
                    selection,
                    Some(BorrowedAlternateAccess::Selection(Index(_)))
                ) =>
                {
                    values[0]
                }
                2 if matches!(
                    selection,
                    Some(BorrowedAlternateAccess::Selection(Index(_)))
                ) =>
                {
                    values[1]
                }
                1 => BorrowedData::Array(BorrowedDataValues::from_slice(&values[..1])),
                2 => BorrowedData::Array(BorrowedDataValues::from_slice(&values[1..])),
                _ => BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            };
            let variables = [BorrowedVariableSpecification {
                name: NAMES[0],
                alternate_access: selection,
            }];
            let mut bytes = [0; 32];
            let mut scratch = [CallerMmsWriteBuffer::new(&mut bytes)];
            let prepared = model
                .prepare_process_update(
                    BorrowedVariables::from_slice(&variables),
                    BorrowedDataValues::from_slice(&[proposed]),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                )
                .unwrap();
            let path = [Index(1)];
            let branches = [BorrowedAccessBranch {
                component_name: Some(b"selected"),
                path: BorrowedAccessPath::from_slice(&path),
            }];
            let mut bindings = [binding(0, 0, 0, false); 7];
            for (i, b) in bindings.iter_mut().enumerate() {
                b.member.index = i;
                b.member.selection = if i < 6 {
                    selections[i]
                } else {
                    Some(BorrowedAlternateAccess::Branches(
                        BorrowedAccessBranches::from_slice(&branches),
                    ))
                };
            }
            let limits = CallerMmsReadLimits {
                allow_branch_structure: true,
                ..Default::default()
            };
            prepared.infer_event_updates(&mut bindings, limits).unwrap();
            assert_eq!(
                bindings.map(|b| b.updated),
                [
                    true,
                    mask & 1 != 0,
                    mask & 2 != 0,
                    mask & 1 != 0,
                    mask & 2 != 0,
                    true,
                    mask & 2 != 0
                ]
            );
            assert!(matches!(
                prepared.infer_event_updates(&mut bindings, CallerMmsReadLimits::default()),
                Err(CallerMmsEventError::Projection { member: 6, .. })
            ));
        }
    });
}

#[test]
fn inferred_nested_range_continuations_do_not_mark_other_columns_updated() {
    use AlternateAccessStep::{AllElements, Index};
    let scalar = BorrowedTypeDescription::Integer(16);
    let inner = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&scalar),
    };
    let outer = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&inner),
    };
    let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let arrays = [BorrowedData::Array(BorrowedDataValues::from_slice(&values)); 2];
    let mut retained = [0; 64];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&arrays)),
        &mut retained,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut retained,
        length,
        Some(BorrowedType::from_node(&outer)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(NAMES[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let write_path = [AllElements, Index(1)];
    let variables = [BorrowedVariableSpecification {
        name: NAMES[0],
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&write_path),
        )),
    }];
    let replacements = [BorrowedData::Integer(2); 2];
    let proposed = [BorrowedData::Array(BorrowedDataValues::from_slice(
        &replacements,
    ))];
    let mut bytes = [0; 64];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut bytes)];
    let prepared = model
        .prepare_process_update(
            BorrowedVariables::from_slice(&variables),
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
        )
        .unwrap();
    let paths = [
        [Index(0), Index(0)],
        [Index(0), Index(1)],
        [Index(1), Index(0)],
        [Index(1), Index(1)],
        [AllElements, Index(0)],
        [AllElements, Index(1)],
    ];
    let mut bindings = [binding(0, 0, 0, true); 6];
    for (index, b) in bindings.iter_mut().enumerate() {
        b.member.index = index;
        b.member.selection = Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&paths[index]),
        ));
    }
    prepared
        .infer_event_updates(&mut bindings, CallerMmsReadLimits::default())
        .unwrap();
    assert_eq!(
        bindings.map(|b| b.updated),
        [false, true, false, true, false, true]
    );
}

#[test]
fn trigger_intersection_preserves_combined_reasons_and_ignores_snapshot_flags() {
    for enabled in (0..=0x7c).step_by(4) {
        for declaration in (0..=0x7c).step_by(4) {
            for changed in [false, true] {
                for updated in [false, true] {
                    let expected: u8 = [0x40, 0x20, 0x10]
                        .into_iter()
                        .filter(|bit| {
                            enabled & bit != 0
                                && declaration & bit != 0
                                && if *bit == 0x10 { updated } else { changed }
                        })
                        .sum();
                    assert_eq!(
                        flags(enabled).change_reason(flags(declaration), changed, updated),
                        (expected != 0).then_some(expected)
                    );
                }
            }
        }
    }
    for invalid in [0x80, 0x81, 1, 2, 0xff] {
        assert!(TriggerOptions::from_wire(invalid).is_err());
    }
}
#[test]
fn sparse_change_equal_update_integrity_and_gi_use_original_final_projections() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(2)];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut staging,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        let bindings = [
            binding(0, 0, 0, false),
            binding(1, 0, 1, true),
            binding(2, 1, 1, true),
            binding(3, 1, 1, false),
        ];
        let mut output = [bindings[0].member; 5];
        let mut previous = [0xa5; 32];
        let mut candidate = [0xa5; 32];
        for (trigger, enabled, expected) in [
            (
                CallerMmsEventTrigger::Changes,
                0x7c,
                vec![(1, 0x70), (2, 0x10)],
            ),
            (
                CallerMmsEventTrigger::Changes,
                0x50,
                vec![(1, 0x50), (2, 0x10)],
            ),
            (CallerMmsEventTrigger::Changes, 0x20, vec![(1, 0x20)]),
            (CallerMmsEventTrigger::Changes, 0x0c, vec![]),
            (
                CallerMmsEventTrigger::Integrity,
                0x08,
                vec![(0, 8), (1, 8), (2, 8), (3, 8)],
            ),
            (
                CallerMmsEventTrigger::GeneralInterrogation,
                0x04,
                vec![(0, 4), (1, 4), (2, 4), (3, 4)],
            ),
            (CallerMmsEventTrigger::Integrity, 0x74, vec![]),
            (CallerMmsEventTrigger::GeneralInterrogation, 0x78, vec![]),
        ] {
            let n = prepared
                .collect_candidate_events(
                    &bindings,
                    flags(enabled),
                    trigger,
                    CallerMmsReadLimits::default(),
                    CallerMmsEventWorkspace {
                        members: &mut output,
                        previous: &mut previous,
                        candidate: &mut candidate,
                    },
                )
                .unwrap();
            assert_eq!(
                output[..n]
                    .iter()
                    .map(|m| (m.index, m.reason.unwrap()))
                    .collect::<Vec<_>>(),
                expected
            );
            assert_eq!((output[4].index, output[4].reason), (0, Some(0xff)));
        }
        let n = prepared
            .encode_original_projection_into(
                0,
                bindings[1].member.selection,
                CallerMmsReadLimits::default(),
                &mut previous,
            )
            .unwrap();
        assert_eq!(
            decode_data_borrowed(&previous[..n]).unwrap(),
            BorrowedData::Integer(2)
        );
        let n = prepared
            .encode_candidate_projection_into(
                0,
                bindings[1].member.selection,
                CallerMmsReadLimits::default(),
                &mut candidate,
            )
            .unwrap();
        assert_eq!(decode_data_borrowed(&candidate[..n]).unwrap(), proposed[0]);
        drop(prepared);
        assert_eq!(snapshot(model), before);
    });
}
#[test]
fn late_invalid_projection_disabled_triggers_order_and_workspace_do_not_publish() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut staging,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        let valid = [binding(0, 0, 1, true), binding(1, 1, 1, true)];
        let mut output = [valid[0].member; 2];
        let mut previous = [0xa5; 32];
        let mut candidate = [0xa5; 32];
        assert_eq!(
            prepared.collect_candidate_events(
                &valid,
                flags(0x7c),
                CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(),
                CallerMmsEventWorkspace {
                    members: &mut output[..1],
                    previous: &mut previous,
                    candidate: &mut candidate,
                }
            ),
            Err(CallerMmsEventError::Workspace { required: 2 })
        );
        assert_eq!(previous, [0xa5; 32]);
        let mut bad_order = valid;
        bad_order[1].member.index = 0;
        assert_eq!(
            prepared.collect_candidate_events(
                &bad_order,
                flags(0),
                CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(),
                CallerMmsEventWorkspace {
                    members: &mut output,
                    previous: &mut previous,
                    candidate: &mut candidate,
                }
            ),
            Err(CallerMmsEventError::Order { member: 1 })
        );
        for bindings in [
            [valid[0], binding(1, 99, 1, true)],
            [valid[0], binding(1, 1, 99, true)],
        ] {
            let error = prepared
                .collect_candidate_events(
                    &bindings,
                    flags(0),
                    CallerMmsEventTrigger::Changes,
                    CallerMmsReadLimits::default(),
                    CallerMmsEventWorkspace {
                        members: &mut output,
                        previous: &mut previous,
                        candidate: &mut candidate,
                    },
                )
                .unwrap_err();
            assert!(matches!(
                error,
                CallerMmsEventError::Projection {
                    member: 1,
                    candidate: false,
                    ..
                }
            ));
        }
        // Candidate INTEGER 128 needs one more content octet than original INTEGER 2.
        for (old_capacity, new_capacity, failed_candidate) in [(2, 32, false), (32, 3, true)] {
            assert!(
                matches!(prepared.collect_candidate_events(&valid, flags(0x7c), CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(), CallerMmsEventWorkspace {
                    members: &mut output, previous: &mut previous[..old_capacity], candidate: &mut candidate[..new_capacity],
                }), Err(CallerMmsEventError::Projection { member: 0, candidate, .. }) if candidate == failed_candidate)
            );
        }
        let limits = CallerMmsReadLimits {
            max_projection_work: 0,
            ..Default::default()
        };
        assert!(
            prepared
                .collect_candidate_events(
                    &valid,
                    flags(0x7c),
                    CallerMmsEventTrigger::Changes,
                    limits,
                    CallerMmsEventWorkspace {
                        members: &mut output,
                        previous: &mut previous,
                        candidate: &mut candidate,
                    }
                )
                .is_err()
        );
        drop(prepared);
        assert_eq!(snapshot(model), before);
    });
}
#[test]
fn independent_report_log_gates_preserve_atomic_participants_and_original_serials() {
    // All combinations: neither consumer, journal only, report only, and both.
    for (report_enabled, log_enabled) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        fixture(|model| {
            let names = members();
            let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
            let mut raw = [[0; 32]; 2];
            let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let mut queue_bytes = [[0; 256]; 1];
            let mut slots = queue_bytes
                .each_mut()
                .map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(&mut slots, outbox_limits(1), 7, 1).unwrap();
            let mut journal_bytes = [0; 256];
            let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                LOG,
                &mut journal_slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let bindings = [binding(0, 0, 1, true), binding(1, 1, 1, true)];
            let mut detected = [bindings[0].member; 2];
            let mut previous = [0; 32];
            let mut candidate = [0; 32];
            let mut value_bytes = [[0; 32]; 2];
            let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let mut packet_bytes = [0; 256];
            let mut packets = [CallerMmsWriteBuffer::new(&mut packet_bytes)];
            let prepared = model
                .prepare_selected_authorized_write(
                    BorrowedVariables::from_slice(&names),
                    BorrowedDataValues::from_slice(&proposed),
                    CallerMmsWriteLimits::default(),
                    &mut staging,
                    &mut ProbePolicy::default(),
                )
                .unwrap();
            let count = prepared
                .collect_candidate_events(
                    &bindings,
                    flags(if report_enabled { 0x40 } else { 0 }),
                    CallerMmsEventTrigger::Changes,
                    CallerMmsReadLimits::default(),
                    CallerMmsEventWorkspace {
                        members: &mut detected,
                        previous: &mut previous,
                        candidate: &mut candidate,
                    },
                )
                .unwrap();
            let plans = [CallerMmsCandidateReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0],
                    ..header(0, false)
                },
                members: &detected[..count],
                not_before: 1,
                deadline: 100,
            }];
            let publication = CallerMmsCandidatePublication {
                outbox: &mut queue,
                plans: if count == 0 { &[] } else { &plans },
                projection: CallerMmsReadLimits::default(),
                encoding: CallerIedReportEncodeLimits::default(),
                values: &mut values,
                packets: &mut packets,
                inclusion: &mut [0],
                lengths: &mut [0],
                now: 1,
            };
            let receipt = prepared
                .publish_candidate_reports(
                    publication,
                    log_enabled.then_some((&mut journal, record())),
                )
                .unwrap();
            assert_eq!(receipt.is_some(), report_enabled);
            assert_eq!(journal.len(), usize::from(log_enabled));
            for (name, proposed) in NAMES.iter().zip(proposed) {
                let BorrowedData::Array(values) = model.get(*name).unwrap().value().unwrap() else {
                    panic!()
                };
                assert_eq!(values.iter().nth(1), Some(proposed));
            }
            if report_enabled {
                assert_eq!(receipt.unwrap().first.serial, 1);
                let head = queue.front().unwrap();
                let envelope = decode_information_report_borrowed(
                    head.encoded,
                    InformationReportLimits::default(),
                )
                .unwrap();
                let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 2).unwrap();
                assert_eq!(
                    report.members().map(|m| m.reason).collect::<Vec<_>>(),
                    [Some(0x40); 2]
                );
            } else {
                assert!(queue.front().is_none());
                // No report admitted => no queue time observation at now=1.
                let bytes = packet();
                let token = queue
                    .enqueue_encoded(&bytes, ReportClass::Unbuffered, 0, 0, 100)
                    .unwrap();
                assert_eq!(token.serial, 1);
            }
        });
    }
}
#[test]
fn repeated_parent_sources_compare_with_original_and_share_the_merged_final_parent() {
    fixture(|model| {
        let mut names = members();
        names[0].alternate_access = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(0),
        ));
        names[1].name = names[0].name;
        let proposed = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits {
                    allow_repeated_parent: true,
                    ..Default::default()
                },
                &mut staging,
                &mut Permit,
            )
            .unwrap();
        assert_eq!(prepared.candidate_encoded(0), prepared.candidate_encoded(1));
        let bindings = [binding(0, 0, 1, true), binding(1, 1, 0, true)];
        let mut output = [bindings[0].member; 2];
        let mut previous = [0; 32];
        let mut candidate = [0; 32];
        let count = prepared
            .collect_candidate_events(
                &bindings,
                flags(0x40),
                CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(),
                CallerMmsEventWorkspace {
                    members: &mut output,
                    previous: &mut previous,
                    candidate: &mut candidate,
                },
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(output.map(|m| m.reason), [Some(0x40); 2]);
        let n = prepared
            .encode_original_projection_into(
                1,
                bindings[1].member.selection,
                CallerMmsReadLimits::default(),
                &mut previous,
            )
            .unwrap();
        assert_eq!(
            decode_data_borrowed(&previous[..n]).unwrap(),
            BorrowedData::Integer(1)
        );
        let n = prepared
            .encode_candidate_projection_into(
                1,
                bindings[1].member.selection,
                CallerMmsReadLimits::default(),
                &mut candidate,
            )
            .unwrap();
        assert_eq!(decode_data_borrowed(&candidate[..n]).unwrap(), proposed[0]);
    });
}
#[test]
fn report_only_capacity_refusal_preserves_model_queue_and_next_serial() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut raw = [[0; 32]; 2];
        let mut staging = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut queue_bytes = [0; 256];
        let mut slots = [CallerReportOutboxSlot::new(&mut queue_bytes)];
        let mut queue = CallerReportOutbox::new(&mut slots, outbox_limits(1), 7, 1).unwrap();
        let original = packet();
        let token = queue
            .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
            .unwrap();
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut staging,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        let bindings = [binding(0, 0, 1, true), binding(1, 1, 1, true)];
        let mut detected = [bindings[0].member; 2];
        let count = prepared
            .collect_candidate_events(
                &bindings,
                flags(0x40),
                CallerMmsEventTrigger::Changes,
                CallerMmsReadLimits::default(),
                CallerMmsEventWorkspace {
                    members: &mut detected,
                    previous: &mut [0; 32],
                    candidate: &mut [0; 32],
                },
            )
            .unwrap();
        let plans = [CallerMmsCandidateReportPlan {
            header: CallerIedReportHeader {
                options: [0x54, 0],
                ..header(0, false)
            },
            members: &detected[..count],
            not_before: 1,
            deadline: 100,
        }];
        let mut value_bytes = [[0; 32]; 2];
        let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut packet_bytes = [0; 256];
        let mut packets = [CallerMmsWriteBuffer::new(&mut packet_bytes)];
        assert!(matches!(
            prepared.publish_candidate_reports(
                CallerMmsCandidatePublication {
                    outbox: &mut queue,
                    plans: &plans,
                    projection: CallerMmsReadLimits::default(),
                    encoding: CallerIedReportEncodeLimits::default(),
                    values: &mut values,
                    packets: &mut packets,
                    inclusion: &mut [0],
                    lengths: &mut [0],
                    now: 1,
                },
                None
            ),
            Err(CallerMmsCandidateReportError::Publication(
                CallerMmsPublicationError::Reports(_)
            ))
        ));
        assert_eq!(snapshot(model), before);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.front().unwrap().encoded, original);
        assert_eq!(queue.front().unwrap().token, token);
        queue.retire(token).unwrap();
        assert_eq!(
            queue
                .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
                .unwrap()
                .serial,
            token.serial + 1
        );
    });
}
