//! Opt-in owned preparation benchmark, excluding sockets and scheduler waits.
use super::{
    A, AssociationId, Data, FixedMmsModel, InclusionReason, ReportClass, ReportConfig,
    ReportLimits, TriggerOptions,
};
use alloc::vec::Vec;
use openiec61850_alloc_profile::{CountingAllocator, measure};
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
mod peer;
fn model(history: usize, pending: usize, mode: &str) -> FixedMmsModel {
    use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
    use openiec61850_scl::{
        model::DocumentKind,
        version::{CompatibilityPolicy, SclEdition},
    };
    let xml = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B">
<Header id="report-profile"/><IED name="I"><AccessPoint name="A"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln">
<DataSet name="set"><FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/></DataSet>
</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="ln" lnClass="LLN0">
<DO name="Mod" type="sps"/></LNodeType><DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"/>
</DOType></DataTypeTemplates></SCL>"#;
    let mut model = fixed_model_from_document(
        xml,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        b"profile",
        b"one-boolean",
        b"1",
        SclBuildLimits::default(),
    )
    .unwrap();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
        .add_report_control(
            b"ILD0",
            b"LLN0$BR$b",
            ReportConfig {
                report_id: "profile".into(),
                data_set: "ILD0/LLN0$set".into(),
                class: ReportClass::Buffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let report = &mut model.reports[0];
    let owner = AssociationId(8);
    report.core.reserve(owner).unwrap();
    report
        .core
        .write_attribute(owner, A::ReportEnabled, &[0x83, 1, 0xff], 0)
        .unwrap();
    // Seed bounded retained history directly; construction time is deliberately excluded.
    // Native retention/engine code and real SCL-derived member metadata remain in use.
    for i in 0..history {
        report
            .core
            .record_data(
                0,
                &Data::Boolean(i % 2 == 0),
                InclusionReason::DataChange,
                0,
            )
            .unwrap();
        let value = report.core.poll_with_entry_limit(0, 1).unwrap().unwrap();
        report.buffered.retain(value, [0; 6]);
    }
    for i in 0..pending {
        report
            .core
            .record_data(
                0,
                &Data::Boolean(i % 2 == 0),
                InclusionReason::DataChange,
                0,
            )
            .unwrap();
    }
    if mode == "replay" {
        report.buffered.rewind();
    }
    if mode == "idle" {
        report
            .core
            .write_attribute(owner, A::ReportEnabled, &[0x83, 1, 0], 0)
            .unwrap();
    }
    assert_eq!(report.buffered.profile_records(), history);
    assert_eq!(report.core.engine().profile_pending(), pending);
    model
}
#[test]
fn owned_preparation_keeps_short_output_and_foreign_owner_transactional() {
    for mode in ["idle", "fresh", "replay"] {
        let mut actual = model(1024, 1024, mode);
        if mode == "idle" {
            let (frame, _, calls, bytes) = measure(|| {
                actual
                    .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                    .unwrap()
            });
            assert!(frame.is_none());
            assert_eq!((calls, bytes), (0, 0));
            assert_eq!(actual.reports[0].buffered.profile_records(), 1024);
            assert_eq!(actual.reports[0].core.engine().profile_pending(), 1024);
            continue;
        }
        let mut expected = model(1024, 1024, mode);
        assert!(
            actual
                .poll_report(AssociationId(9), 0, 65000, |_, _| true)
                .unwrap()
                .is_none()
        );
        assert!(
            actual
                .poll_report(AssociationId(8), 0, 1, |_, _| true)
                .is_err()
        );
        assert!(actual.reports[0].pending.is_none());
        assert_eq!(actual.reports[0].buffered.profile_records(), 1024);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), 1024);
        let first = actual
            .poll_report(AssociationId(8), 0, 65000, |_, _| true)
            .unwrap()
            .unwrap();
        assert_eq!(
            Some(first.clone()),
            expected
                .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                .unwrap()
        );
        let exact = first.len();
        assert!(matches!(
            actual.poll_report(AssociationId(8), 0, exact - 1, |_, _| true),
            Err(crate::fixed_model::FixedModelError::ResourceLimit(
                "prepared report exceeds peer PDU"
            ))
        ));
        assert_eq!(actual.reports[0].buffered.profile_records(), 1024);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), 1024);
        assert_eq!(
            Some(first),
            actual
                .poll_report(AssociationId(8), 0, exact, |_, _| true)
                .unwrap()
        );
        actual.report_queued(AssociationId(8));
        expected.report_queued(AssociationId(8));
        assert_eq!(
            actual
                .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                .unwrap(),
            expected
                .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                .unwrap()
        );
    }
}
#[test]
fn replay_admission_preserves_live_updates_and_overflow_during_backpressure() {
    for pending in [8, 16384] {
        let mut actual = model(8, pending, "replay");
        let owner = AssociationId(8);
        let first = actual
            .poll_report(owner, 0, 65000, |_, _| true)
            .unwrap()
            .unwrap();
        assert!(!actual.reports[0].pending.as_ref().unwrap().fresh);
        actual.reports[0]
            .core
            .record_data(0, &Data::Boolean(false), InclusionReason::DataChange, 0)
            .unwrap();
        let count = (pending + 1).min(16384);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), count);
        let overflow = actual.reports[0].core.engine().has_buffer_overflow();
        assert_eq!(overflow, pending == 16384);
        assert_eq!(
            actual.poll_report(owner, 0, 65000, |_, _| true).unwrap(),
            Some(first)
        );
        // A different association cannot acknowledge this prepared replay.
        actual.report_queued(AssociationId(9));
        assert!(actual.reports[0].pending.is_some());
        actual.report_queued(owner);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), count);
        assert_eq!(
            actual.reports[0].core.engine().has_buffer_overflow(),
            overflow
        );
        assert_eq!(actual.reports[0].buffered.profile_records(), 8);
        assert_eq!(
            super::decode_data(&actual.reports[0].cache[11]).unwrap(),
            Data::Boolean(overflow)
        );
        // All later history remains replayable, independently of the live event queue.
        for _ in 1..8 {
            assert!(
                actual
                    .poll_report(owner, 0, 65000, |_, _| true)
                    .unwrap()
                    .is_some()
            );
            actual.report_queued(owner);
            assert_eq!(actual.reports[0].core.engine().profile_pending(), count);
        }
        assert!(
            actual
                .poll_report(owner, 0, 65000, |_, _| true)
                .unwrap()
                .is_some()
        );
        actual.report_queued(owner);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), count - 1);
    }
}

#[test]
fn segment_preparation_allocation_is_independent_of_history_and_pending_capacity() {
    for (size, mode) in [8, 1024, 16384]
        .into_iter()
        .flat_map(|n| [(n, "fresh"), (n, "replay")])
    {
        let mut actual = model(size, size, mode);
        let (frame, _, calls, bytes) = measure(|| {
            actual
                .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                .unwrap()
        });
        assert!(frame.is_some());
        // A complete history/event snapshot would require hundreds of KiB here.
        // Allow bounded encoder/cache metadata without imposing a timing assertion.
        assert!(calls < 100, "size={size} calls={calls}");
        assert!(bytes < 16384, "size={size} bytes={bytes}");
        assert_eq!(actual.reports[0].buffered.profile_records(), size);
        assert_eq!(actual.reports[0].core.engine().profile_pending(), size);
    }
}

#[test]
fn fresh_admission_preserves_later_events_values_overflow_and_original_owner() {
    for pending in [8, 16384] {
        let mut actual = model(8, pending, "fresh");
        let owner = AssociationId(8);
        let first = actual
            .poll_report(owner, 0, 65000, |_, _| true)
            .unwrap()
            .unwrap();
        assert!(actual.reports[0].pending.as_ref().unwrap().fresh);
        let sequence = actual.reports[0].core.engine().next_sequence_number();
        actual.reports[0]
            .core
            .record_data(0, &Data::Boolean(false), InclusionReason::DataChange, 0)
            .unwrap();
        assert_eq!(
            actual.poll_report(owner, 0, 65000, |_, _| true).unwrap(),
            Some(first)
        );
        actual.report_queued(AssociationId(9));
        assert_eq!(
            actual.reports[0].core.engine().next_sequence_number(),
            sequence
        );
        actual.report_queued(owner);
        // At capacity, eviction removes the already prepared prefix. Admission must
        // not then remove another event or overwrite the newly appended value.
        assert_eq!(actual.reports[0].core.engine().profile_pending(), pending);
        assert_eq!(
            actual.reports[0].core.engine().next_sequence_number(),
            sequence + 1
        );
        assert_eq!(
            actual.reports[0].core.engine().has_buffer_overflow(),
            pending == 16384
        );
        assert_eq!(
            super::decode_data(&actual.reports[0].cache[11]).unwrap(),
            Data::Boolean(pending == 16384)
        );
        assert_eq!(actual.reports[0].buffered.profile_records(), 9);
    }
}

#[test]
fn fresh_pending_admission_blocks_direct_rcb_mutation_and_disconnect_releases_it() {
    use super::{OBJECT_ACCESS_DENIED, ObjectName, VariableSpecification, WriteResult};
    let mut actual = model(8, 8, "fresh");
    let owner = AssociationId(8);
    let first = actual
        .poll_report(owner, 0, 65000, |_, _| true)
        .unwrap()
        .unwrap();
    let name = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"ILD0",
            item_id: b"LLN0$BR$b$RptEna",
        },
        alternate_access: None,
    };
    assert_eq!(
        actual
            .write_remote(&name, &Data::Boolean(false), owner)
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        actual.poll_report(owner, 0, 65000, |_, _| true).unwrap(),
        Some(first.clone())
    );
    actual.reports[0].disconnect(owner, 0);
    assert!(actual.reports[0].pending.is_none());
    assert_eq!(actual.reports[0].core.engine().profile_pending(), 8);
    let next = AssociationId(10);
    actual.reports[0].core.reserve(next).unwrap();
    actual.reports[0]
        .core
        .write_attribute(next, A::ReportEnabled, &[0x83, 1, 0xff], 0)
        .unwrap();
    // The original history replays before the still-unconsumed fresh prefix.
    for _ in 0..8 {
        assert!(
            actual
                .poll_report(next, 0, 65000, |_, _| true)
                .unwrap()
                .is_some()
        );
        actual.report_queued(next);
    }
    assert_eq!(
        actual.poll_report(next, 0, 65000, |_, _| true).unwrap(),
        Some(first)
    );
    actual.report_queued(next);
    assert_eq!(actual.reports[0].core.engine().profile_pending(), 7);
}

#[test]
fn member_read_revocation_discards_prepared_replay_without_consuming_history() {
    for (mode, history) in [("fresh", 0), ("replay", 8)] {
        let mut model = model(history, 8, mode);
        let owner = AssociationId(8);
        let first = model
            .poll_report(owner, 0, 65000, |_, _| true)
            .unwrap()
            .unwrap();
        model.disconnect(AssociationId(9));
        assert!(model.reports[0].pending.is_some());
        assert!(
            model
                .poll_report(owner, 0, 65000, |service, reference| {
                    (service, reference)
                        != (
                            crate::authorization::AuthorizedService::Read,
                            "ILD0/LLN0$ST$Mod$stVal",
                        )
                })
                .unwrap()
                .is_none()
        );
        model.report_queued(owner);
        assert!(model.reports[0].pending.is_none());
        assert_eq!(model.reports[0].core.owner(), None);
        assert_eq!(model.reports[0].buffered.profile_records(), history);
        assert_eq!(model.reports[0].core.engine().profile_pending(), 8);

        let replacement = AssociationId(10);
        let report = &mut model.reports[0];
        report.core.reserve(replacement).unwrap();
        report
            .core
            .write_attribute(replacement, A::ReportEnabled, &[0x83, 1, 0xff], 0)
            .unwrap();
        assert_eq!(
            model
                .poll_report(replacement, 0, 65000, |_, _| true)
                .unwrap(),
            Some(first.clone())
        );
        // A late transport acknowledgement for the retired owner cannot consume the replacement frame.
        model.report_queued(owner);
        assert_eq!(
            model
                .poll_report(replacement, 0, 65000, |_, _| true)
                .unwrap(),
            Some(first)
        );
        model.report_queued(replacement);
        assert!(model.reports[0].pending.is_none());
    }
}

#[test]
fn integrity_short_output_does_not_publish_snapshot_or_consume_queued_events() {
    let owner = AssociationId(8);
    let mut actual = model(8, 8, "fresh");
    let mut expected = model(8, 8, "fresh");
    for model in [&mut actual, &mut expected] {
        model.reports[0]
            .core
            .write_attribute(owner, A::ReportEnabled, &[0x83, 1, 0], 0)
            .unwrap();
        model.reports[0]
            .core
            .write_attribute(owner, A::IntegrityPeriod, &[0x86, 1, 1], 0)
            .unwrap();
        model.reports[0]
            .core
            .write_attribute(owner, A::ReportEnabled, &[0x83, 1, 0xff], 0)
            .unwrap();
    }
    assert!(actual.poll_report(owner, 1, 1, |_, _| true).is_err());
    assert!(actual.reports[0].pending.is_none());
    assert_eq!(actual.reports[0].core.engine().profile_pending(), 8);
    assert_eq!(
        actual.poll_report(owner, 1, 65000, |_, _| true).unwrap(),
        expected.poll_report(owner, 1, 65000, |_, _| true).unwrap()
    );
    actual.report_queued(owner);
    expected.report_queued(owner);
    assert_eq!(actual.reports[0].core.engine().profile_pending(), 8);
    assert_eq!(
        actual.poll_report(owner, 1, 65000, |_, _| true).unwrap(),
        expected.poll_report(owner, 1, 65000, |_, _| true).unwrap()
    );
}

#[test]
#[ignore = "Opt-in native owned preparation timing/allocation profile; run serially with --nocapture"]
fn owned_report_prepare_profile() {
    println!(
        "OWNED_PROFILE os={} arch={} debug={} clock=Instant allocator=System/thread-local setup=excluded",
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(debug_assertions)
    );
    for history in [8, 1024, 16384] {
        for pending in [8, 1024, 16384] {
            for mode in ["idle", "fresh", "replay"] {
                let mut model = model(history, pending, mode);
                let (frame, ns, calls, bytes) = measure(|| {
                    model
                        .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                        .unwrap()
                });
                assert_eq!(frame.is_some(), mode != "idle");
                println!(
                    "OWNED_PREPARE mode={mode} history={history} pending={pending} ns={ns} allocations={calls} requested_bytes={bytes} frame_bytes={}",
                    frame.as_ref().map_or(0, Vec::len)
                );
                if let Some(frame) = frame {
                    let (cached, ns, calls, bytes) = measure(|| {
                        model
                            .poll_report(AssociationId(8), 0, 65000, |_, _| true)
                            .unwrap()
                            .unwrap()
                    });
                    assert_eq!(cached, frame);
                    println!(
                        "OWNED_CACHED mode={mode} history={history} pending={pending} ns={ns} allocations={calls} requested_bytes={bytes}"
                    );
                    let ((), ns, calls, bytes) = measure(|| model.report_queued(AssociationId(8)));
                    println!(
                        "OWNED_COMMIT mode={mode} history={history} pending={pending} ns={ns} allocations={calls} requested_bytes={bytes}"
                    );
                }
            }
        }
    }
}
