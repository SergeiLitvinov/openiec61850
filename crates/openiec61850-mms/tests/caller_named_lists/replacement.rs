//! Member-count growth and shrink return the actual original buffer without losing ownership.
#![allow(
    clippy::too_many_lines,
    reason = "Keep both original buffer allocations alive through failed admission, growth and shrink"
)]
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::*},
    data::DataLimits,
};
#[test]
fn replacement_storage_grows_and_shrinks_original_runtime_and_returns_old_storage() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        super::batch::model(|model| {
            let name = ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            };
            let one = [ObjectName::VmdSpecific(b"x")];
            let two = [ObjectName::VmdSpecific(b"y"), one[0]];
            let mut definition_bytes = [0; 512];
            let mut definitions = [CallerNamedListSlot::new(&mut definition_bytes)];
            let mut registry =
                CallerNamedListRegistry::attach(&mut definitions, CallerNamedListLimits::default())
                    .unwrap();
            registry.enable_bindings(211).unwrap();
            registry
                .define(definition(name, &one), None, false)
                .unwrap();
            let mut identity = registry.identity(name, 0).unwrap();
            let original = identity;
            let mut first_bytes = [0; 16];
            let mut first_slots = [CallerMmsReportChangeSlot::new(
                Some("old"),
                &mut first_bytes,
            )];
            let first =
                CallerMmsReportChangeBuffer::attach(&mut first_slots, 3, DataLimits::default(), 1)
                    .unwrap();
            let mut second_bytes = [[0; 128]; 2];
            let mut second_slots = second_bytes
                .each_mut()
                .map(|b| CallerMmsReportChangeSlot::new(None, b));
            let mut second = CallerMmsReportChangeBuffer::attach(
                &mut second_slots,
                99,
                DataLimits::default(),
                2,
            )
            .unwrap();
            second.clear(50).unwrap();
            let mut replacement = Some(second);
            let owner = CallerMmsReportAssociation {
                id: 4,
                generation: 1,
            };
            let mut runtime = CallerMmsReportRuntime::new(
                CallerMmsReportSampleConfig {
                    class,
                    triggers: TriggerOptions::from_wire(8).unwrap(),
                    integrity_period: Some(5),
                },
                9,
                first,
            )
            .unwrap();
            runtime.reserve(owner).unwrap();
            let mut metadata = CallerMmsRcbBinding {
                reference: CallerRcbReference::new("LD", "LLN0", "r", class).unwrap(),
                report_id: "r",
                data_set: "LD/set",
                options: ReportOptions::from_wire([4, 0]).unwrap(),
                configuration_revision: 1,
            };
            let mut queue_bytes = [0; 256];
            let mut queue_slots = [CallerReportOutboxSlot::new(&mut queue_bytes)];
            let queue = CallerReportOutbox::new(
                &mut queue_slots,
                CallerReportOutboxLimits {
                    maximum_reports: 1,
                    maximum_report_bytes: 256,
                    maximum_total_bytes: 256,
                    encoding: CallerIedReportEncodeLimits::default(),
                },
                1,
                1,
            )
            .unwrap();
            let mut staged_bytes = [0; 512];
            let mut staged = [CallerNamedListUpdateSlot::new(&mut staged_bytes)];
            let mut candidates = [CallerMmsRcbReconfigurationSlot::default()];
            let mut output = [Some(original)];
            let grow = [Some("LD/y"), Some("LD/x")];
            let shrink = [Some("LD/x")];
            let enable = [CallerMmsReportCommand::Enable(true)];
            for (now, members, refs, success) in [
                (49, two.as_slice(), grow.as_slice(), false),
                (50, two.as_slice(), grow.as_slice(), true),
                (52, one.as_slice(), shrink.as_slice(), true),
            ] {
                let update = [CallerNamedListUpdate::Replace {
                    expected: identity,
                    association: 4,
                    definition: definition(name, members),
                    owner: None,
                    deletable: false,
                }];
                let proposed = CallerMmsRcbBinding {
                    configuration_revision: metadata.configuration_revision + 1,
                    ..metadata
                };
                let prepared = registry
                    .prepare_update_batch(
                        model,
                        &update,
                        CallerMmsReadLimits::default(),
                        2,
                        &mut staged,
                    )
                    .unwrap();
                let mut reports = [CallerMmsRcbReconfiguration {
                    runtime: &mut runtime,
                    binding: &mut metadata,
                    identity: &mut identity,
                    proposed,
                    references: refs,
                    replacement: Some(&mut replacement),
                    outbox: &queue,
                    association: owner,
                    definition_update: Some(0),
                    commands: &enable,
                }];
                let result = prepared.commit_with_producers(
                    now,
                    &mut [],
                    &mut reports,
                    2,
                    CallerMmsProducerReconfigurationWorkspace {
                        logs: &mut [],
                        reports: &mut candidates,
                        identities: &mut output,
                    },
                );
                assert_eq!(result.is_ok(), success);
                if success {
                    assert_eq!(runtime.changes().member_count(), members.len());
                    assert_eq!(runtime.changes().buffer_time(), 3);
                    assert_eq!(runtime.clock().sequence(), 9);
                    assert_eq!(runtime.wake_at(), Some(now + 5));
                    assert_eq!(runtime.changes().member_reference(0), refs[0]);
                    runtime.disable(owner, now + 1).unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(CallerMmsProducerReconfigurationError::Runtime { index: 0, .. })
                    ));
                    assert_eq!(identity, original);
                    assert_eq!(output, [Some(original)]);
                    assert_eq!(runtime.changes().member_count(), 1);
                    assert_eq!(replacement.as_ref().unwrap().member_count(), 2);
                    assert_eq!(metadata.configuration_revision, 1);
                }
            }
            assert_eq!(identity.generation, original.generation + 2);
            assert_eq!(metadata.configuration_revision, 3);
            assert_eq!(replacement.as_ref().unwrap().member_count(), 2);
            assert_eq!(
                replacement.as_ref().unwrap().member_reference(0),
                Some("LD/y")
            );
            assert!(queue.is_empty());
        });
    }
}
