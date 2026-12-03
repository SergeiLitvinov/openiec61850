//! Actual periodic history uses version-checked retained order and AlternateAccess selections.
use super::*;
#[test]
fn named_log_snapshot_uses_original_retained_selections_and_rejects_reused_definitions() {
    fixture(true, |model| {
        let mut definition_bytes = [0; 256];
        let mut slots = [CallerNamedListSlot::new(&mut definition_bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(901).unwrap();
        let variables = [
            BorrowedVariableSpecification {
                name: NAMES[1],
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(0),
                )),
            },
            BorrowedVariableSpecification {
                name: NAMES[0],
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(1),
                )),
            },
        ];
        let name = ObjectName::AssociationSpecific(b"set");
        let definition = BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_slice(&variables),
        };
        registry.define(definition, Some(7), true).unwrap();
        let identity = registry.identity(name, 7).unwrap();
        let mut bytes = [[0; 256]; 1];
        let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
        control.configure_period(0, Some(5)).unwrap();
        control.configure(0, true, control.triggers()).unwrap();
        {
            let dataset = registry.bind(identity, 7).unwrap();
            let mut workspace = core::array::from_fn::<_, 2, _>(|index| CallerMmsSnapshotMember {
                index,
                variable: BorrowedVariableSpecification {
                    name: ObjectName::VmdSpecific(b"placeholder"),
                    alternate_access: None,
                },
                reference: None,
            });
            let mut bytes = [[0; 64]; 2];
            let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            assert!(
                dataset
                    .poll_log_snapshot(
                        5,
                        &mut control,
                        model,
                        &mut journal,
                        CallerMmsNamedLogSnapshot {
                            members: &mut workspace,
                            projection: CallerMmsReadLimits::default(),
                            values: &mut values,
                            record: record(),
                        }
                    )
                    .unwrap()
            );
            let entry = journal.entry_at(0).unwrap();
            assert_eq!(
                entry
                    .variables
                    .iter()
                    .map(|value| value.value)
                    .collect::<Vec<_>>(),
                [BorrowedData::Integer(1), BorrowedData::Integer(2)]
            );
        }
        registry.remove(name, 7).unwrap();
        registry.define(definition, Some(7), true).unwrap();
        assert!(matches!(
            registry.bind(identity, 7),
            Err(CallerNamedListBindingError::Stale)
        ));
        assert_eq!(
            (
                control.entries(),
                control.last_now(),
                control.integrity_at(),
                journal.len()
            ),
            (1, Some(5), Some(10), 1)
        );
    });
}
