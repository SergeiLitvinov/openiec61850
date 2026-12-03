//! Original native model/RCB/queue ownership through atomic snapshot refusal and recovery.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original copied regions through refusal, retry, wrap and disconnect"
)]
use super::super::{model_api, outbox_api};
use super::*;
use openiec61850_mms::{
    caller_ied::report::CallerIedReport,
    variable_access::information_report::{
        InformationReportLimits, decode_information_report_borrowed,
    },
};
fn config() -> OpenIec61850ArenaCandidateReportConfig {
    OpenIec61850ArenaCandidateReportConfig {
        maximum_reports: 2,
        maximum_members: 2,
        maximum_value_bytes: 128,
        maximum_packet_bytes: 256,
        maximum_data_set_members: 2,
        maximum_fields: 32,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_work: 4096,
        allow_branch_structure: 0,
    }
}
pub(in crate::server_arena) fn workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_layout(config(), &raw mut layout)
        }),
        0
    );
    let mut bytes = vec![0; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_init(
                bytes.as_mut_ptr().cast(),
                layout.bytes,
                config(),
            )
        }),
        0
    );
    (bytes, layout.bytes)
}
pub(super) fn snapshot_members() -> [OpenIec61850ArenaSnapshotMember; 2] {
    [b"a", b"b"].map(|name| OpenIec61850ArenaSnapshotMember {
        index: usize::from(name == b"b"),
        scope: 0,
        domain: span(&[]),
        item: span(name),
        alternate_access: span(&[]),
        has_reference: 0,
        reference: span(&[]),
    })
}
pub(super) fn plans(
    members: &[OpenIec61850ArenaSnapshotMember; 2],
) -> [OpenIec61850ArenaSnapshotPlan; 2] {
    [0, 1].map(|i| OpenIec61850ArenaSnapshotPlan {
        header: OpenIec61850ArenaCandidateReportHeader {
            report_id: span(b"explicit"),
            class_: 1,
            options: [0x50, 0x40],
            sequence: 5,
            timestamp: span(&[]),
            data_set: span(&[]),
            buffer_overflow: 0,
            entry_id: span(&[]),
            configuration_revision: 0,
            subsequence: u32::try_from(i).unwrap(),
            more_segments: u32::from(i == 0),
            member_count: 2,
        },
        members: &raw const members[i],
        count: 1,
        reason: 8,
        not_before: 1,
        deadline: 100,
    })
}
pub(super) fn publication(
    arena: *mut c_void,
    length: usize,
    queue: OpenIec61850ArenaReportOutboxRef,
    plans: &[OpenIec61850ArenaSnapshotPlan],
) -> OpenIec61850ArenaSnapshotPublication {
    OpenIec61850ArenaSnapshotPublication {
        arena,
        length,
        outbox: queue,
        plans: plans.as_ptr(),
        count: plans.len(),
    }
}
pub(super) fn queue(count: usize) -> outbox_api::Memory {
    let mut c = outbox_api::queue_config(count);
    c.maximum_members = 2;
    c.maximum_fields = 32;
    outbox_api::new_queue(c, 7, 1)
}
fn deinit_workspace(arena: *mut c_void, length: usize) {
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_deinit(arena, length) }),
        0
    );
}
#[test]
fn native_snapshot_workspace_bounds_aliases_and_lifecycle_preserve_outputs() {
    let mut bad = config();
    bad.maximum_reports = 0;
    let mut layout = OpenIec61850ArenaReportOutboxLayout {
        bytes: 77,
        alignment: 77,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_layout(bad, &raw mut layout) }),
        1
    );
    assert_eq!(layout.bytes, 77);
    assert_eq!(
        unsafe { openiec61850_arena_snapshot_reports_layout(config(), &raw mut layout) },
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16) + 16];
    let arena = memory.as_mut_ptr().cast();
    let length = memory.len() * 16;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_init(arena, layout.bytes - 1, config())
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_init(arena, length, config()) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_init(arena, length, config()) }),
        6
    );
    let (mut model, ml) = model_api::model();
    let model = model.as_mut_ptr().cast();
    let mut qm = queue(2);
    let q = qm.region();
    let members = snapshot_members();
    let mut ps = plans(&members);
    let mut p = publication(memory.as_mut_ptr().cast(), length, q, &ps);
    let mut result = OpenIec61850ArenaReportOutboxBatch {
        reports: 77,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, arena.cast())
        }),
        1
    );
    ps[1].header.report_id = OpenIec61850Bytes {
        data: unsafe { arena.byte_add(length - 1).cast() },
        length: 1,
    };
    p = publication(memory.as_mut_ptr().cast(), length, q, &ps);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        1
    );
    assert_eq!(result.reports, 77);
    assert_eq!(outbox_api::head(q).0.present, 0);
    p.outbox = OpenIec61850ArenaReportOutboxRef {
        arena: model,
        length: ml,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        1
    );
    deinit_workspace(memory.as_mut_ptr().cast(), length);
    assert_eq!(
        unsafe { openiec61850_arena_snapshot_reports_deinit(arena, length) },
        6
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    outbox_api::deinit_queue(q);
}
#[test]
fn native_model_snapshots_late_projection_and_queue_pressure_are_atomic() {
    let (mut model, ml) = model_api::model();
    let model = model.as_mut_ptr().cast();
    let (mut memory, length) = workspace();
    let mut qm = queue(2);
    let q = qm.region();
    let mut members = snapshot_members();
    members[1].item = span(b"missing");
    let mut ps = plans(&members);
    let p = publication(memory.as_mut_ptr().cast(), length, q, &ps);
    let mut result = OpenIec61850ArenaReportOutboxBatch {
        reports: 77,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        4
    );
    assert_eq!(result.reports, 77);
    assert_eq!(outbox_api::head(q).0.present, 0);
    // Replace descriptors after a failed scoped call: no stale member pointers survive.
    members[1].item = span(b"b");
    ps = plans(&members);
    let p = publication(p.arena, length, q, &ps);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        0
    );
    assert_eq!(
        (result.reports, result.first.serial, result.last.serial),
        (2, 1, 2)
    );
    let saved = result;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        4
    );
    assert_eq!(result.first, saved.first);
    for index in 0..2 {
        let (head, bytes) = outbox_api::head(q);
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&bytes, InformationReportLimits::default()).unwrap(),
            ReportClass::Unbuffered,
            2,
        )
        .unwrap();
        assert_eq!(report.report_id, "explicit");
        assert_eq!(report.sequence, Some(5));
        assert_eq!(report.subsequence, Some(index));
        let member = report.members().next().unwrap();
        assert_eq!(
            member.value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        );
        outbox_api::retire(q, head.token);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publish_snapshots(model, ml, 1, p, &raw mut result)
        }),
        0
    );
    assert_eq!(result.first.serial, 3);
    deinit_workspace(memory.as_mut_ptr().cast(), length);
    outbox_api::deinit_queue(q);
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
}
#[test]
fn native_rcb_samples_original_engineering_counters_and_fair_due_causes() {
    for class in [1, 2] {
        let mut c = rcb_config();
        c.class_ = class;
        c.sequence = if class == 1 { 255 } else { 65535 };
        c.options = [0x5c, 0xc0];
        let (mut rmem, rl) = rcb(c);
        let r = rmem.as_mut_ptr().cast();
        let (mut model, ml) = model_api::model();
        let model = model.as_mut_ptr().cast();
        let (mut memory, length) = workspace();
        let mut qm = queue(2);
        let q = qm.region();
        let members = snapshot_members();
        let ps = plans(&members);
        let p = publication(memory.as_mut_ptr().cast(), length, q, &ps);
        let commands = [
            OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 },
            OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 1, commands.as_ptr(), 2)
            }),
            0
        );
        let mut result = OpenIec61850ArenaServerRcbSample {
            kind: 77,
            ..Default::default()
        };
        let stale = OpenIec61850ArenaServerRcbAssociation {
            generation: 2,
            ..OWNER
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    stale,
                    u64::MAX,
                    model,
                    ml,
                    p,
                    &raw mut result,
                )
            }),
            6
        );
        assert_eq!(result.kind, 77);
        // Both causes are due: successful turns consume each once despite the other remaining due.
        let mut reasons = 0;
        for turn in 0..2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_sample(
                        r,
                        rl,
                        OWNER,
                        11,
                        model,
                        ml,
                        p,
                        &raw mut result,
                    )
                }),
                0
            );
            assert_eq!(result.kind, 1);
            reasons |= result.reason;
            assert_eq!(result.batch.reports, 2);
            let sequence = info(r, rl).sequence;
            let saved = result.batch.first;
            if turn == 0 {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_rcb_sample(
                            r,
                            rl,
                            OWNER,
                            11,
                            model,
                            ml,
                            p,
                            &raw mut result,
                        )
                    }),
                    4
                );
            }
            assert_eq!(info(r, rl).sequence, sequence);
            assert_eq!(result.batch.first, saved);
            for index in 0..2 {
                let (head, bytes) = outbox_api::head(q);
                let report = CallerIedReport::decode(
                    decode_information_report_borrowed(&bytes, InformationReportLimits::default())
                        .unwrap(),
                    if class == 1 {
                        ReportClass::Unbuffered
                    } else {
                        ReportClass::Buffered
                    },
                    2,
                )
                .unwrap();
                assert_eq!(report.report_id, "report");
                assert_eq!(report.data_set, Some("LD/set"));
                assert_eq!(report.configuration_revision, Some(7));
                assert_eq!(report.options(), c.options);
                assert_eq!(
                    report.sequence,
                    Some(if turn == 0 {
                        u16::try_from(c.sequence).unwrap()
                    } else {
                        0
                    })
                );
                let member = report.members().next().unwrap();
                assert_eq!(
                    member.reference,
                    Some(if index == 0 { "LD/a" } else { "LD/b" })
                );
                assert_eq!(u32::from(member.reason.unwrap()), result.reason);
                outbox_api::retire(q, head.token);
            }
        }
        assert_eq!(reasons, 12);
        assert_eq!(info(r, rl).sequence, 1);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    OWNER,
                    11,
                    model,
                    ml,
                    p,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(result.kind, 0);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_disconnect(r, rl, OWNER, 12) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    r,
                    rl,
                    OWNER,
                    12,
                    model,
                    ml,
                    p,
                    &raw mut result,
                )
            }),
            6
        );
        assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }, 0);
        deinit_workspace(memory.as_mut_ptr().cast(), length);
        outbox_api::deinit_queue(q);
        assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    }
}
