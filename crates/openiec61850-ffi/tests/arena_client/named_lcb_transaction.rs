//! Count coordinated original definition/control admission, including late failure and retry.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original model, definition version, control and history across counted late refusal/retry"
)]
use super::*;
use crate::{Storage, Upper, client, connect, server};
use openiec61850_mms::{
    caller_ied::{
        rcb::{CallerRcbReference, ReportOptions, TriggerOptions},
        report::*,
    },
    journal::*,
    variable_access::{BorrowedNamedVariableList, BorrowedVariables},
};
#[test]
fn prepared_registry_and_lcb_publication_use_only_explicit_caller_storage() {
    let member = ObjectName::VmdSpecific(b"x");
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"set",
    };
    let boolean = BorrowedTypeDescription::Boolean;
    let mut value_bytes = [0x83, 1, 0xff];
    let value = CallerMmsValue::attach(
        &mut value_bytes,
        3,
        Some(BorrowedType::from_node(&boolean)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(member, value, true)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let members = [member];
    let definition = BorrowedNamedVariableList {
        name,
        variables: BorrowedVariables::from_names(&members),
    };
    let mut bytes = [0; 256];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(1401).unwrap();
    let mut identity = registry
        .define_projected_bound_identity(
            &model,
            definition,
            None,
            false,
            CallerMmsReadLimits::default(),
        )
        .unwrap();
    let original = identity;
    let mut record_bytes = [0; 256];
    let mut record_slots = [CallerJournalRecordSlot::new(&mut record_bytes)];
    let journal = CallerJournalStore::attach(
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"log",
        },
        &mut record_slots,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let mut control = CallerMmsLogControl::new(1, TriggerOptions::from_wire(8).unwrap());
    control.configure_period(0, Some(5)).unwrap();
    let mut destination = CallerMmsLcbDestinationConfig::new("LD/set", "LD/log", 1, None).unwrap();
    let proposed = destination.clone();
    let updates = [CallerNamedListUpdate::Replace {
        expected: original,
        association: 0,
        definition,
        owner: None,
        deletable: false,
    }];
    let mut staging = [0; 256];
    let mut workspace = [CallerNamedListUpdateSlot::new(&mut staging)];
    let mut candidates = [CallerMmsLcbReconfigurationSlot::default()];
    let mut change_bytes = [0; 64];
    let mut change_slots = [CallerMmsReportChangeSlot::new(
        Some("old"),
        &mut change_bytes,
    )];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut change_slots, 3, DataLimits::default(), 1)
            .unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        CallerMmsReportSampleConfig {
            class: ReportClass::Unbuffered,
            triggers: TriggerOptions::from_wire(8).unwrap(),
            integrity_period: Some(5),
        },
        9,
        changes,
    )
    .unwrap();
    let owner = CallerMmsReportAssociation {
        id: 0,
        generation: 1,
    };
    runtime.reserve(owner).unwrap();
    let mut metadata = CallerMmsRcbBinding {
        reference: CallerRcbReference::new("LD", "LLN0", "r", ReportClass::Unbuffered).unwrap(),
        report_id: "old",
        data_set: "LD/set",
        options: ReportOptions::from_wire([4, 0]).unwrap(),
        configuration_revision: 1,
    };
    let proposed_report = CallerMmsRcbBinding {
        report_id: "new",
        configuration_revision: 2,
        ..metadata
    };
    let references = [Some("LD/x")];
    let mut report_identity = original;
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
    let mut report_candidates = [CallerMmsRcbReconfigurationSlot::default()];
    let mut replacement_bytes = [0; 128];
    let mut replacement_slots = [CallerMmsReportChangeSlot::new(None, &mut replacement_bytes)];
    let mut replacement = Some(
        CallerMmsReportChangeBuffer::attach(&mut replacement_slots, 99, DataLimits::default(), 1)
            .unwrap(),
    );
    let report_commands = [CallerMmsReportCommand::Enable(true)];
    let sentinel = Some(CallerNamedListIdentity {
        namespace: 999,
        slot: 999,
        generation: 999,
    });
    let mut out = [sentinel; 2];
    let bad = [
        CallerMmsLogCommand::Enable(true),
        CallerMmsLogCommand::Period(7),
    ];
    let good = [CallerMmsLogCommand::Enable(true)];
    let (mut network, mut counterpart, mut network_upper, mut counterpart_upper) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut connection = server(&mut network, &mut network_upper, true);
    let mut peer = client(&mut counterpart, &mut counterpart_upper, true);
    connect(&mut peer, &mut connection, true);
    let leases = [no_alloc(|| connection.engineering_lease()).unwrap()];
    let abandoned = registry
        .prepare_update_batch(
            &model,
            &updates,
            CallerMmsReadLimits::default(),
            4,
            &mut workspace,
        )
        .unwrap();
    assert!(matches!(
        no_alloc(|| abandoned.commit_with_drained_producers(
            0,
            &mut [],
            &mut [],
            4,
            CallerMmsProducerReconfigurationWorkspace {
                logs: &mut [],
                reports: &mut [],
                identities: &mut out
            },
            &[]
        )),
        Err(CallerMmsProducerReconfigurationError::Transports)
    ));
    assert_eq!(out, [sentinel; 2]);
    for now in [100, 1] {
        let prepared = no_alloc(|| {
            registry.prepare_update_batch(
                &model,
                &updates,
                CallerMmsReadLimits::default(),
                4,
                &mut workspace,
            )
        })
        .unwrap();
        let mut targets = [CallerMmsLcbReconfiguration {
            control: &mut control,
            destination: &mut destination,
            identity: &mut identity,
            original_journal: &journal,
            proposed: &proposed,
            journal: &journal,
            association: 0,
            definition_update: Some(0),
            commands: if now == 100 { &bad } else { &good },
        }];
        let mut reports = [CallerMmsRcbReconfiguration {
            runtime: &mut runtime,
            binding: &mut metadata,
            identity: &mut report_identity,
            proposed: proposed_report,
            references: &references,
            replacement: Some(&mut replacement),
            outbox: &queue,
            association: owner,
            definition_update: Some(0),
            commands: &report_commands,
        }];
        let result = no_alloc(|| {
            prepared.commit_with_drained_producers(
                now,
                &mut targets,
                &mut reports,
                4,
                CallerMmsProducerReconfigurationWorkspace {
                    logs: &mut candidates,
                    reports: &mut report_candidates,
                    identities: &mut out,
                },
                &leases,
            )
        });
        if now == 100 {
            assert!(result.is_err());
            assert_eq!(out, [sentinel; 2]);
            assert_eq!(identity, original);
            assert_eq!(report_identity, original);
            assert_eq!(metadata.report_id, "old");
            assert!(!runtime.clock().is_enabled());
            assert_eq!(replacement.as_ref().unwrap().member_reference(0), None);
            assert_eq!(registry.identity(name, 0).unwrap(), original);
            assert_eq!(
                (control.last_now(), control.enabled(), journal.len()),
                (Some(0), false, 0)
            );
        } else {
            assert_eq!(result.unwrap(), 1);
        }
    }
    assert_eq!(out[1], sentinel);
    assert_eq!(identity, out[0].unwrap());
    assert_eq!(identity.generation, 2);
    assert_eq!(report_identity, identity);
    assert_eq!(
        (metadata.report_id, metadata.configuration_revision),
        ("new", 2)
    );
    assert_eq!(
        (runtime.clock().sequence(), runtime.wake_at()),
        (9, Some(6))
    );
    assert_eq!(runtime.changes().member_reference(0), Some("LD/x"));
    assert_eq!(runtime.changes().buffer_time(), 3);
    assert_eq!(
        replacement.as_ref().unwrap().member_reference(0),
        Some("old")
    );
    assert_eq!((control.entries(), control.integrity_at()), (0, Some(6)));
    assert_eq!(model.get(member).unwrap().encoded(), [0x83, 1, 0xff]);
}
